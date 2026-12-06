import json
from pathlib import Path
import uuid

import pyarrow as pa

import holonomy
from ._holonomy import (
    iceberg_scan_planned as _rust_iceberg_scan_planned,
    iceberg_write_data_file as _rust_iceberg_write_data_file,
)


def _require_pyiceberg():
    """Imports pyiceberg lazily so base `holonomy` plain-Parquet usage has no Iceberg dependency."""
    try:
        import pyiceberg  # noqa: F401
    except ImportError as exc:
        raise ImportError(
            "Apache Iceberg support requires the optional 'pyiceberg' dependency. "
            "Install it with: pip install 'holonomy[iceberg]'"
        ) from exc


def _normalize_storage_uri(path: str) -> str:
    trimmed = str(path).strip()
    if trimmed.startswith(("s3://", "s3a://", "r2://", "file://", "http://", "https://")):
        return trimmed
    return Path(trimmed).resolve().as_uri()


def _table_identifier_str(table) -> str:
    name_attr = getattr(table, "name", None)
    if callable(name_attr):
        parts = name_attr()
        if isinstance(parts, (tuple, list)):
            return ".".join(str(p) for p in parts)
        return str(parts)
    if name_attr is not None:
        return str(name_attr)
    return "iceberg_table"


def extract_vended_s3_config(table) -> dict | None:
    """Extracts short-lived S3 STS credentials, endpoint, and region from `table.io.properties`."""
    props: dict[str, str] = {}
    table_props = getattr(table, "properties", None)
    if isinstance(table_props, dict):
        props.update({str(k): str(v) for k, v in table_props.items() if v is not None})
    io_obj = getattr(table, "io", None)
    io_props = getattr(io_obj, "properties", None)
    if isinstance(io_props, dict):
        props.update({str(k): str(v) for k, v in io_props.items() if v is not None})

    access_key = props.get("s3.access-key-id")
    secret_key = props.get("s3.secret-access-key")

    if not access_key and not secret_key:
        return None
    if not access_key or not secret_key:
        raise ValueError(
            "Incomplete vended S3 credentials: both 's3.access-key-id' and 's3.secret-access-key' are required"
        )

    session_token = props.get("s3.session-token")
    endpoint = props.get("s3.endpoint")
    region = props.get("s3.region") or props.get("client.region")

    return {
        "access_key_id": access_key,
        "secret_access_key": secret_key,
        "session_token": session_token if session_token else None,
        "endpoint": endpoint if endpoint else None,
        "region": region if region else None,
    }


def _format_literal(value) -> str:
    if isinstance(value, str):
        escaped = value.replace("'", "\\'")
        return f"'{escaped}'"
    if isinstance(value, bool):
        return "true" if value else "false"
    return str(value)


def _serialize_residual_expr(expr) -> str | None:
    if expr is None:
        return None
    cls_name = type(expr).__name__
    if cls_name == "AlwaysTrue":
        return None

    op_map = {
        "EqualTo": "==",
        "NotEqualTo": "!=",
        "GreaterThan": ">",
        "LessThan": "<",
    }
    if cls_name in op_map:
        term = getattr(expr, "term", None)
        literal = getattr(expr, "literal", None)
        col_name = getattr(term, "name", None)
        lit_val = getattr(literal, "value", literal)
        if col_name and lit_val is not None and isinstance(lit_val, (str, int)):
            return f"{col_name} {op_map[cls_name]} {_format_literal(lit_val)}"

    raise NotImplementedError(
        f"Unsupported Iceberg scan task residual expression '{expr}'. "
        "Rewrite row_filter so residual evaluation is exact or unsupported expressions fail closed."
    )


def _classify_delete_file(df, fallback_data_file_path: str) -> dict:
    file_format = getattr(df, "file_format", None)
    format_name = getattr(file_format, "name", str(file_format or "")).upper()
    content = getattr(df, "content", None)
    content_name = getattr(content, "name", str(content or "")).upper()

    content_offset = getattr(df, "content_offset", None)
    content_size = getattr(df, "content_size_in_bytes", None)
    referenced = getattr(df, "referenced_data_file", None)
    ref_uri = _normalize_storage_uri(referenced) if referenced else None

    if format_name == "PUFFIN" or content_offset is not None:
        kind = "deletion_vector"
        eq_ids: list[int] = []
    elif "EQUALITY" in content_name:
        kind = "equality"
        eq_ids = [int(i) for i in (getattr(df, "equality_ids", None) or [])]
    else:
        kind = "positional"
        eq_ids = []

    return {
        "path": _normalize_storage_uri(df.file_path),
        "kind": kind,
        "equality_field_ids": eq_ids,
        "content_offset": int(content_offset) if content_offset is not None else None,
        "content_size_in_bytes": int(content_size) if content_size is not None else None,
        "referenced_data_file": ref_uri,
    }


def plan_iceberg_scan_tasks(
    table,
    columns: list[str] | None = None,
    row_filter=None,
    snapshot_id: int | None = None,
) -> tuple[str, str, pa.Schema, list[dict]]:
    """Plans Iceberg scan tasks via `pyiceberg` `plan_files()` and extracts field-ID Arrow schema."""
    _require_pyiceberg()
    from pyiceberg.io.pyarrow import schema_to_pyarrow

    table_identifier = _table_identifier_str(table)
    table_location = _normalize_storage_uri(table.location())
    table_schema = schema_to_pyarrow(table.schema(), include_field_ids=True)

    scan_kwargs: dict = {}
    if row_filter is not None:
        scan_kwargs["row_filter"] = row_filter
    if columns is not None:
        scan_kwargs["selected_fields"] = tuple(columns)
    if snapshot_id is not None:
        scan_kwargs["snapshot_id"] = snapshot_id

    scan_obj = table.scan(**scan_kwargs)
    planned_tasks = scan_obj.plan_files()

    serialized_tasks: list[dict] = []
    for task in planned_tasks:
        data_file_path = _normalize_storage_uri(task.file.file_path)
        file_size = getattr(task.file, "file_size_in_bytes", None)
        delete_files = [
            _classify_delete_file(df, data_file_path)
            for df in (getattr(task, "delete_files", None) or [])
        ]
        residual_filter = _serialize_residual_expr(getattr(task, "residual", None))
        serialized_tasks.append(
            {
                "data_file_path": data_file_path,
                "file_size_in_bytes": int(file_size) if file_size is not None else None,
                "delete_files": delete_files,
                "residual_filter": residual_filter,
            }
        )

    return table_identifier, table_location, table_schema, serialized_tasks


def scan(
    table,
    columns: list[str] | None = None,
    row_filter=None,
    purpose: str | None = None,
    user_context: str | None = None,
    filters=None,
    contract_json: str | None = None,
    assumed_role: str | None = None,
    snapshot_id: int | None = None,
) -> pa.RecordBatchReader:
    """Scans a catalog-managed Apache Iceberg table lazily with Rust MoR, RBAC, and masking."""
    _require_pyiceberg()
    if user_context is None:
        user_context = holonomy._resolve_credentials()

    table_identifier, table_location, table_schema, tasks = plan_iceberg_scan_tasks(
        table,
        columns=columns,
        row_filter=row_filter,
        snapshot_id=snapshot_id,
    )
    vended_creds = extract_vended_s3_config(table)
    filters_json = holonomy.serialize_filters(filters) if filters is not None else None

    return _rust_iceberg_scan_planned(
        table_identifier=table_identifier,
        table_location=table_location,
        table_schema=table_schema,
        tasks_json=json.dumps(tasks),
        user_context=user_context,
        columns_to_read=list(columns) if columns is not None else None,
        purpose=purpose,
        filters_json=filters_json,
        contract_json=contract_json,
        assumed_role=assumed_role,
        vended_credentials_json=json.dumps(vended_creds) if vended_creds is not None else None,
    )


def read(
    table,
    columns: list[str] | None = None,
    row_filter=None,
    purpose: str | None = None,
    user_context: str | None = None,
    filters=None,
    contract_json: str | None = None,
    assumed_role: str | None = None,
    snapshot_id: int | None = None,
) -> pa.Table:
    """Eagerly materializes a governed Apache Iceberg table scan into a `pyarrow.Table`."""
    return scan(
        table,
        columns=columns,
        row_filter=row_filter,
        purpose=purpose,
        user_context=user_context,
        filters=filters,
        contract_json=contract_json,
        assumed_role=assumed_role,
        snapshot_id=snapshot_id,
    ).read_all()


def _coerce_to_batches(data) -> list[pa.RecordBatch]:
    if isinstance(data, pa.RecordBatch):
        batches = [data]
    elif isinstance(data, pa.Table):
        combined = data.combine_chunks()
        batches = combined.to_batches()
    elif hasattr(data, "to_arrow"):
        arrow_obj = data.to_arrow()
        return _coerce_to_batches(arrow_obj)
    elif hasattr(data, "read_all"):
        return _coerce_to_batches(data.read_all())
    else:
        raise TypeError(
            f"Unsupported data type '{type(data).__name__}': expected pyarrow.RecordBatch, pyarrow.Table, or object exposing to_arrow()"
        )

    non_empty = [b for b in batches if b.num_rows > 0]
    if not non_empty:
        raise ValueError("Cannot write an empty batch to an Apache Iceberg table")
    return non_empty


def _align_batch_to_table_write_schema(batch: pa.RecordBatch, table_schema) -> pa.RecordBatch:
    from pyiceberg.io.pyarrow import schema_to_pyarrow

    target_arrow = schema_to_pyarrow(table_schema, include_field_ids=False)
    arrays = []
    target_fields = []
    seen_names: set[str] = set()

    for field in target_arrow:
        seen_names.add(field.name)
        idx = batch.schema.get_field_index(field.name)
        if idx != -1:
            col_arr = batch.column(idx)
            if col_arr.type != field.type:
                col_arr = col_arr.cast(field.type)
            if not field.nullable and col_arr.null_count > 0:
                raise ValueError(
                    f"Required Iceberg field '{field.name}' contains {col_arr.null_count} null values"
                )
            arrays.append(col_arr)
            target_fields.append(field)
        elif field.nullable:
            arrays.append(pa.nulls(batch.num_rows, type=field.type))
            target_fields.append(field)
        else:
            raise ValueError(f"Missing required Iceberg field '{field.name}' in input batch")

    # Preserve any undocumented extra columns so the contract Validator fails closed with ExtraColumn.
    for i, src_field in enumerate(batch.schema):
        if src_field.name not in seen_names:
            arrays.append(batch.column(i))
            target_fields.append(src_field)

    return pa.RecordBatch.from_arrays(arrays, schema=pa.schema(target_fields))


def _write_table_batches(
    table,
    data,
    purpose: str | None,
    user_context: str | None,
    contract_json: str | None,
    key_material_format: str,
    master_key_id: str | None,
) -> list[dict]:
    if not table.spec().is_unpartitioned():
        raise NotImplementedError(
            "Writing to partitioned Apache Iceberg tables is not yet supported"
        )

    batches = [
        _align_batch_to_table_write_schema(b, table.schema())
        for b in _coerce_to_batches(data)
    ]
    user_identity = holonomy._resolve_write_identity(user_context)

    table_identifier = _table_identifier_str(table)
    table_location = _normalize_storage_uri(table.location())
    field_id_map = {field.name: int(field.field_id) for field in table.schema().fields}
    field_id_map_json = json.dumps(field_id_map)

    vended_creds = extract_vended_s3_config(table)
    vended_json = json.dumps(vended_creds) if vended_creds is not None else None

    written_files: list[dict] = []
    try:
        for idx, batch in enumerate(batches):
            target_uri = f"{table_location.rstrip('/')}/data/00000-{idx:03d}-{uuid.uuid4().hex}.parquet"
            result_json = _rust_iceberg_write_data_file(
                batch=batch,
                table_identifier=table_identifier,
                table_location=table_location,
                target_file_uri=target_uri,
                field_id_map_json=field_id_map_json,
                user_context=user_identity,
                purpose=purpose,
                contract_json=contract_json,
                key_material_format=key_material_format,
                master_key_id=master_key_id,
                vended_credentials_json=vended_json,
            )
            written_files.append(json.loads(result_json))
    except Exception:
        _cleanup_local_files([w["file_uri"] for w in written_files])
        raise

    return written_files


def _cleanup_local_files(file_uris: list[str]) -> None:
    from urllib.parse import unquote, urlparse

    for uri in file_uris:
        if uri.startswith("file://"):
            parsed = urlparse(uri)
            local_path = Path(unquote(parsed.path))
            try:
                if local_path.exists():
                    local_path.unlink()
            except OSError:
                pass


def _build_iceberg_data_file(table_metadata, written: dict):
    from pyiceberg.manifest import DataFile, DataFileContent, FileFormat
    from pyiceberg.typedef import Record

    return DataFile.from_args(
        _table_format_version=table_metadata.format_version,
        content=DataFileContent.DATA,
        file_path=written["file_uri"],
        file_format=FileFormat.PARQUET,
        partition=Record(),
        record_count=int(written["record_count"]),
        file_size_in_bytes=int(written["file_size_in_bytes"]),
        spec_id=table_metadata.default_spec_id,
        sort_order_id=None,
    )


def _append_written_data_files(tx, written_files: list[dict], props: dict[str, str]) -> None:
    from pyiceberg.table import TableProperties
    from pyiceberg.utils.properties import property_as_bool

    if tx.table_metadata.name_mapping() is None:
        tx.set_properties(
            **{
                TableProperties.DEFAULT_NAME_MAPPING: tx.table_metadata.schema().name_mapping.model_dump_json()
            }
        )

    manifest_merge_enabled = property_as_bool(
        tx.table_metadata.properties,
        TableProperties.MANIFEST_MERGE_ENABLED,
        TableProperties.MANIFEST_MERGE_ENABLED_DEFAULT,
    )
    updater = tx.update_snapshot(snapshot_properties=props)
    producer = updater.merge_append() if manifest_merge_enabled else updater.fast_append()
    with producer as append_files:
        for written in written_files:
            append_files.append_data_file(
                _build_iceberg_data_file(tx.table_metadata, written)
            )


def append(
    table,
    data,
    purpose: str | None = None,
    user_context: str | None = None,
    contract_json: str | None = None,
    key_material_format: str = "pkmt1",
    master_key_id: str | None = None,
    snapshot_properties: dict[str, str] | None = None,
) -> dict:
    """Validates `data`, writes encrypted Parquet data file(s), and atomically appends a snapshot."""
    _require_pyiceberg()
    written_files = _write_table_batches(
        table=table,
        data=data,
        purpose=purpose,
        user_context=user_context,
        contract_json=contract_json,
        key_material_format=key_material_format,
        master_key_id=master_key_id,
    )
    file_uris = [w["file_uri"] for w in written_files]
    props = {str(k): str(v) for k, v in (snapshot_properties or {}).items()}

    try:
        with table.transaction() as tx:
            _append_written_data_files(tx, written_files, props)
    except Exception:
        _cleanup_local_files(file_uris)
        raise

    current_snap = table.current_snapshot()
    return {
        "operation": "append",
        "snapshot_id": current_snap.snapshot_id if current_snap is not None else None,
        "files": written_files,
        "total_records": sum(w["record_count"] for w in written_files),
    }


def overwrite(
    table,
    data,
    purpose: str | None = None,
    user_context: str | None = None,
    contract_json: str | None = None,
    key_material_format: str = "pkmt1",
    master_key_id: str | None = None,
    snapshot_properties: dict[str, str] | None = None,
) -> dict:
    """Validates `data`, writes encrypted Parquet data file(s), and atomically overwrites the table."""
    _require_pyiceberg()
    from pyiceberg.expressions import AlwaysTrue
    from pyiceberg.table.snapshots import Operation

    written_files = _write_table_batches(
        table=table,
        data=data,
        purpose=purpose,
        user_context=user_context,
        contract_json=contract_json,
        key_material_format=key_material_format,
        master_key_id=master_key_id,
    )
    file_uris = [w["file_uri"] for w in written_files]
    props = {str(k): str(v) for k, v in (snapshot_properties or {}).items()}

    try:
        with table.transaction() as tx:
            tx.delete(
                delete_filter=AlwaysTrue(),
                snapshot_properties=props,
                _isolation_operation=Operation.OVERWRITE,
            )
            _append_written_data_files(tx, written_files, props)
    except Exception:
        _cleanup_local_files(file_uris)
        raise

    current_snap = table.current_snapshot()
    return {
        "operation": "overwrite",
        "snapshot_id": current_snap.snapshot_id if current_snap is not None else None,
        "files": written_files,
        "total_records": sum(w["record_count"] for w in written_files),
    }


iceberg_scan = scan
iceberg_read = read
iceberg_append = append
iceberg_overwrite = overwrite

__all__ = [
    "append",
    "extract_vended_s3_config",
    "iceberg_append",
    "iceberg_overwrite",
    "iceberg_read",
    "iceberg_scan",
    "overwrite",
    "plan_iceberg_scan_tasks",
    "read",
    "scan",
]
