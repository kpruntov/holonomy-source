from __future__ import annotations

import inspect
import json
from pathlib import Path
from urllib.parse import unquote, urlparse
import uuid

import pyarrow as pa
import pyarrow.compute as pc

from ._errors import _raise_typed_runtime_error
from ._holonomy import (
    iceberg_scan_planned as _rust_iceberg_scan_planned,
    iceberg_validate_partition_columns as _rust_iceberg_validate_partition_columns,
    iceberg_write_data_file as _rust_iceberg_write_data_file,
)
from ._iceberg_partition import (
    DEFAULT_MAX_PARTITIONS,
    partition_source_columns,
    route_partitioned_batches,
    validate_max_partitions,
    validate_partition_spec,
)
from ._internal import _resolve_credentials, _resolve_write_identity, serialize_filters

_SUPPORTED_STORAGE_SCHEMES = {"s3", "s3a", "r2", "file"}
_I64_MIN = -(1 << 63)
_I64_MAX = (1 << 63) - 1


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
    if "://" in trimmed:
        parsed = urlparse(trimmed)
        scheme = (parsed.scheme or "").lower()
        if scheme not in _SUPPORTED_STORAGE_SCHEMES:
            raise ValueError(
                f"Unsupported storage URI scheme '{scheme or '<empty>'}://' in '{trimmed}': "
                "expected s3://, s3a://, r2://, or file://"
            )
        return f"{scheme}://{trimmed[len(scheme) + 3:]}"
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


def _validate_http_endpoint(endpoint: str | None) -> str | None:
    if endpoint is None:
        return None
    trimmed = str(endpoint).strip()
    if not trimmed:
        return None
    parsed = urlparse(trimmed)
    if parsed.scheme.lower() not in ("http", "https") or not parsed.netloc:
        raise ValueError(
            f"Invalid S3 endpoint URL '{trimmed}': expected http:// or https:// with a valid host"
        )
    return trimmed


def _io_properties_dict(table) -> dict[str, str]:
    io_obj = getattr(table, "io", None)
    io_props = getattr(io_obj, "properties", None)
    if isinstance(io_props, dict):
        return {str(k): str(v) for k, v in io_props.items() if v is not None}
    return {}


def extract_vended_s3_config(table) -> dict | None:
    """Extracts short-lived S3 STS credentials, endpoint, and region exclusively from `table.io.properties`."""
    props = _io_properties_dict(table)

    access_key = props.get("s3.access-key-id")
    secret_key = props.get("s3.secret-access-key")

    if not access_key and not secret_key:
        return None
    if not access_key or not secret_key:
        raise ValueError(
            "Incomplete vended S3 credentials: both 's3.access-key-id' and 's3.secret-access-key' are required"
        )

    session_token = props.get("s3.session-token")
    endpoint = _validate_http_endpoint(props.get("s3.endpoint"))
    region = props.get("s3.region") or props.get("client.region")

    return {
        "access_key_id": access_key,
        "secret_access_key": secret_key,
        "session_token": session_token if session_token else None,
        "endpoint": endpoint,
        "region": region if region else None,
    }


def _extract_io_s3_hints(table) -> tuple[str | None, str | None]:
    props = _io_properties_dict(table)
    endpoint = _validate_http_endpoint(props.get("s3.endpoint"))
    region = props.get("s3.region") or props.get("client.region")
    return endpoint, (region if region else None)


def _serialize_residual_predicates(expr) -> tuple[bool, list[dict]]:
    """Serializes supported PyIceberg residual expressions into structured Rust `Predicate` dicts."""
    if expr is None:
        return False, []
    cls_name = type(expr).__name__
    if cls_name == "AlwaysTrue":
        return False, []
    if cls_name == "AlwaysFalse":
        return True, []
    if cls_name == "And":
        left_false, left_preds = _serialize_residual_predicates(getattr(expr, "left", None))
        right_false, right_preds = _serialize_residual_predicates(getattr(expr, "right", None))
        if left_false or right_false:
            return True, []
        return False, left_preds + right_preds

    op_map = {
        "EqualTo": "Eq",
        "NotEqualTo": "Neq",
        "GreaterThan": "Gt",
        "LessThan": "Lt",
    }
    if cls_name in op_map:
        term = getattr(expr, "term", None)
        literal = getattr(expr, "literal", None)
        col_name = getattr(term, "name", None)
        lit_val = getattr(literal, "value", literal)
        if col_name and lit_val is not None and not isinstance(lit_val, bool):
            if isinstance(lit_val, str):
                return False, [{"op": op_map[cls_name], "column": str(col_name), "value": {"String": lit_val}}]
            if isinstance(lit_val, int) and _I64_MIN <= lit_val <= _I64_MAX:
                return False, [{"op": op_map[cls_name], "column": str(col_name), "value": {"Int64": lit_val}}]

    raise NotImplementedError(
        f"Unsupported Iceberg scan task residual expression '{expr}'. "
        "Rewrite row_filter so residual evaluation is exact or unsupported expressions fail closed."
    )


def _file_format_name(raw_format) -> str:
    return str(getattr(raw_format, "name", raw_format or "")).strip().upper()


def _classify_delete_file(df) -> dict:
    format_name = _file_format_name(getattr(df, "file_format", None))
    content = getattr(df, "content", None)
    content_name = str(getattr(content, "name", content or "")).strip().upper()

    content_offset = getattr(df, "content_offset", None)
    content_size = getattr(df, "content_size_in_bytes", None)
    referenced = getattr(df, "referenced_data_file", None)
    ref_uri = _normalize_storage_uri(referenced) if referenced else None

    if format_name == "PUFFIN":
        kind = "deletion_vector"
        eq_ids: list[int] = []
    elif format_name == "PARQUET":
        if content_name == "POSITION_DELETES" or content == 1:
            kind = "positional"
            eq_ids = []
        elif content_name == "EQUALITY_DELETES" or content == 2:
            kind = "equality"
            eq_ids = [int(i) for i in (getattr(df, "equality_ids", None) or [])]
        else:
            raise NotImplementedError(
                f"Unsupported Iceberg delete file content '{content!r}' for '{getattr(df, 'file_path', '<unknown>')}'"
            )
    else:
        raise NotImplementedError(
            f"Unsupported Iceberg delete file format '{format_name or '<empty>'}' for '{getattr(df, 'file_path', '<unknown>')}'"
        )

    return {
        "path": _normalize_storage_uri(df.file_path),
        "kind": kind,
        "equality_field_ids": eq_ids,
        "content_offset": int(content_offset) if content_offset is not None else None,
        "content_size_in_bytes": int(content_size) if content_size is not None else None,
        "referenced_data_file": ref_uri,
    }


def _resolve_scan_schema(table, snapshot_id: int | None):
    if snapshot_id is None:
        return table.schema()
    snap = table.snapshot_by_id(snapshot_id)
    if snap is None:
        raise ValueError(f"Unknown Iceberg snapshot_id: {snapshot_id}")
    schema_id = getattr(snap, "schema_id", None)
    if schema_id is not None:
        schemas = table.schemas() if callable(getattr(table, "schemas", None)) else {}
        if schema_id in schemas:
            return schemas[schema_id]
    return table.schema()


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
    active_schema = _resolve_scan_schema(table, snapshot_id)
    table_schema = schema_to_pyarrow(active_schema, include_field_ids=True)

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
        data_format = _file_format_name(getattr(task.file, "file_format", "PARQUET"))
        if data_format != "PARQUET":
            raise NotImplementedError(
                f"Unsupported Iceberg data file format '{data_format}' for '{task.file.file_path}'"
            )

        is_always_false, residual_predicates = _serialize_residual_predicates(
            getattr(task, "residual", None)
        )
        if is_always_false:
            continue

        data_file_path = _normalize_storage_uri(task.file.file_path)
        file_size = getattr(task.file, "file_size_in_bytes", None)
        delete_files = [
            _classify_delete_file(df)
            for df in (getattr(task, "delete_files", None) or [])
        ]
        serialized_tasks.append(
            {
                "data_file_path": data_file_path,
                "file_size_in_bytes": int(file_size) if file_size is not None else None,
                "delete_files": delete_files,
                "residual_filter": None,
                "residual_predicates": residual_predicates,
            }
        )

    return table_identifier, table_location, table_schema, serialized_tasks


def _extract_expr_referenced_columns(expr) -> list[str]:
    if expr is None:
        return []
    cols: list[str] = []
    cls_name = type(expr).__name__
    if cls_name in ("AlwaysTrue", "AlwaysFalse"):
        return cols
    if cls_name in ("And", "Or"):
        cols.extend(_extract_expr_referenced_columns(getattr(expr, "left", None)))
        cols.extend(_extract_expr_referenced_columns(getattr(expr, "right", None)))
        return cols
    if cls_name == "Not":
        return _extract_expr_referenced_columns(getattr(expr, "child", None))
    term = getattr(expr, "term", None)
    if term is not None:
        name = getattr(term, "name", None)
        if not name and getattr(term, "field", None) is not None:
            name = getattr(term.field, "name", None)
        if not name and callable(getattr(term, "ref", None)):
            name = getattr(term.ref(), "name", None)
        if name:
            cols.append(str(name))
    return cols


def _extract_scan_filter_columns(table, row_filter) -> list[str]:
    if row_filter is None:
        return []
    if isinstance(row_filter, str):
        from pyiceberg.expressions.parser import parse as parse_iceberg_expr

        expr = parse_iceberg_expr(row_filter)
    else:
        expr = table.scan(row_filter=row_filter).row_filter
    seen: list[str] = []
    for col in _extract_expr_referenced_columns(expr):
        if col not in seen:
            seen.append(col)
    return seen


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
        user_context = _resolve_credentials()

    filters_json = serialize_filters(filters) if filters is not None else None
    caller_filter_columns = _extract_scan_filter_columns(table, row_filter)
    if filters_json is not None:
        for pred in json.loads(filters_json):
            col = pred.get("column")
            if col and col not in caller_filter_columns:
                caller_filter_columns.append(col)

    table_identifier, table_location, table_schema, tasks = plan_iceberg_scan_tasks(
        table,
        columns=columns,
        row_filter=row_filter,
        snapshot_id=snapshot_id,
    )
    vended_creds = extract_vended_s3_config(table)
    storage_endpoint, storage_region = (
        (None, None) if vended_creds is not None else _extract_io_s3_hints(table)
    )

    try:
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
            storage_endpoint=storage_endpoint,
            storage_region=storage_region,
            caller_filter_columns=caller_filter_columns or None,
        )
    except RuntimeError as exc:
        _raise_typed_runtime_error(exc)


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


def _iter_raw_batches(data):
    """Yields `pyarrow.RecordBatch` chunks lazily without full-table consolidation."""
    if isinstance(data, pa.RecordBatch):
        if data.num_rows > 0:
            yield data
        return
    if isinstance(data, pa.Table):
        for batch in data.to_batches():
            if batch.num_rows > 0:
                yield batch
        return
    if isinstance(data, pa.RecordBatchReader) or (
        hasattr(data, "__iter__") and hasattr(data, "schema")
    ):
        for batch in data:
            if batch.num_rows > 0:
                yield batch
        return
    if hasattr(data, "to_arrow"):
        yield from _iter_raw_batches(data.to_arrow())
        return
    raise TypeError(
        f"Unsupported data type '{type(data).__name__}': expected pyarrow.RecordBatch, "
        "pyarrow.Table, pyarrow.RecordBatchReader, or object exposing to_arrow()"
    )


def _is_safe_representation_cast(src_type: pa.DataType, dst_type: pa.DataType) -> bool:
    """Only permits representation-equivalent Arrow casts (never lossy or cross-domain coercions)."""
    if src_type == dst_type:
        return True
    if (pa.types.is_string(src_type) or pa.types.is_string_view(src_type)) and pa.types.is_large_string(dst_type):
        return True
    if (pa.types.is_binary(src_type) or pa.types.is_binary_view(src_type)) and pa.types.is_large_binary(dst_type):
        return True
    if pa.types.is_timestamp(src_type) and pa.types.is_timestamp(dst_type):
        return src_type.unit == dst_type.unit and ((src_type.tz is None) == (dst_type.tz is None))
    return False


def _align_batch_to_table_write_schema(batch: pa.RecordBatch, target_arrow: pa.Schema) -> pa.RecordBatch:
    src_names = [f.name for f in batch.schema]
    if len(src_names) != len(set(src_names)):
        raise ValueError("Input batch contains duplicate column names")

    arrays = []
    target_fields = []
    seen_names: set[str] = set()

    for field in target_arrow:
        seen_names.add(field.name)
        idx = batch.schema.get_field_index(field.name)
        if idx != -1:
            col_arr = batch.column(idx)
            if col_arr.type != field.type:
                if _is_safe_representation_cast(col_arr.type, field.type):
                    col_arr = col_arr.cast(field.type)
                    target_field = field
                else:
                    # Leave mismatched types intact so Rust Validator fails closed with TypeMismatch.
                    target_field = batch.schema.field(idx).with_nullable(field.nullable)
            else:
                target_field = field

            if not target_field.nullable and col_arr.null_count > 0:
                raise ValueError(
                    f"Required Iceberg field '{field.name}' contains {col_arr.null_count} null values"
                )
            arrays.append(col_arr)
            target_fields.append(target_field)
        elif field.nullable:
            arrays.append(pa.nulls(batch.num_rows, type=field.type))
            target_fields.append(field)
        else:
            raise ValueError(f"Missing required Iceberg field '{field.name}' in input batch")

    # Preserve undocumented extra columns so contract Validator fails closed with ExtraColumn.
    for i, src_field in enumerate(batch.schema):
        if src_field.name not in seen_names:
            arrays.append(batch.column(i))
            target_fields.append(src_field)

    return pa.RecordBatch.from_arrays(arrays, schema=pa.schema(target_fields))


class _RunningColumnStats:
    """Accumulates Iceberg manifest metrics over streamed batches for non-encrypted columns."""

    def __init__(self, table_schema):
        from pyiceberg.types import DoubleType, FloatType, PrimitiveType

        self.fields = list(table_schema.fields)
        self._primitive_type = PrimitiveType
        self._float_types = (FloatType, DoubleType)
        self.value_counts: dict[int, int] = {int(f.field_id): 0 for f in self.fields}
        self.null_value_counts: dict[int, int] = {int(f.field_id): 0 for f in self.fields}
        self.nan_value_counts: dict[int, int] = {}
        self._min_vals: dict[int, object] = {}
        self._max_vals: dict[int, object] = {}

    def update(self, batch: pa.RecordBatch) -> None:
        for field in self.fields:
            fid = int(field.field_id)
            idx = batch.schema.get_field_index(field.name)
            if idx == -1:
                continue
            col = batch.column(idx)
            self.value_counts[fid] += len(col)
            self.null_value_counts[fid] += col.null_count

            if isinstance(field.field_type, self._float_types):
                nan_count = pc.sum(pc.is_nan(col)).as_py()
                self.nan_value_counts[fid] = self.nan_value_counts.get(fid, 0) + int(nan_count or 0)

            if not isinstance(field.field_type, self._primitive_type):
                continue
            if col.null_count >= len(col):
                continue

            try:
                mm = pc.min_max(col).as_py()
            except Exception:
                mm = None
            if not mm:
                continue

            b_min = mm.get("min")
            b_max = mm.get("max")
            if b_min is not None:
                if fid not in self._min_vals or b_min < self._min_vals[fid]:
                    self._min_vals[fid] = b_min
            if b_max is not None:
                if fid not in self._max_vals or b_max > self._max_vals[fid]:
                    self._max_vals[fid] = b_max

    def to_manifest_kwargs(self, encrypted_columns: set[str]) -> dict:
        from pyiceberg.conversions import to_bytes

        encrypted_fids = {int(f.field_id) for f in self.fields if f.name in encrypted_columns}
        value_counts = {fid: cnt for fid, cnt in self.value_counts.items() if fid not in encrypted_fids}
        null_counts = {fid: cnt for fid, cnt in self.null_value_counts.items() if fid not in encrypted_fids}
        nan_counts = {fid: cnt for fid, cnt in self.nan_value_counts.items() if fid not in encrypted_fids}

        lower_bounds: dict[int, bytes] = {}
        upper_bounds: dict[int, bytes] = {}
        for field in self.fields:
            fid = int(field.field_id)
            if fid in encrypted_fids or not isinstance(field.field_type, self._primitive_type):
                continue
            if fid in self._min_vals:
                try:
                    lower_bounds[fid] = to_bytes(field.field_type, self._min_vals[fid])
                except Exception:
                    pass
            if fid in self._max_vals:
                try:
                    upper_bounds[fid] = to_bytes(field.field_type, self._max_vals[fid])
                except Exception:
                    pass

        return {
            "value_counts": value_counts or None,
            "null_value_counts": null_counts or None,
            "nan_value_counts": nan_counts or None,
            "lower_bounds": lower_bounds or None,
            "upper_bounds": upper_bounds or None,
        }


def _write_table_data_stream(
    table,
    data,
    purpose: str | None,
    user_context: str | None,
    contract_json: str | None,
    key_material_format: str,
    master_key_id: str | None,
) -> tuple[dict, _RunningColumnStats]:
    from pyiceberg.io.pyarrow import schema_to_pyarrow

    iceberg_schema = table.schema()
    target_arrow = schema_to_pyarrow(iceberg_schema, include_field_ids=False)

    raw_iter = _iter_raw_batches(data)
    try:
        first_raw = next(raw_iter)
    except StopIteration as exc:
        raise ValueError("Cannot write an empty batch to an Apache Iceberg table") from exc

    stats = _RunningColumnStats(iceberg_schema)
    first_aligned = _align_batch_to_table_write_schema(first_raw, target_arrow)
    stats.update(first_aligned)
    stream_schema = first_aligned.schema

    def aligned_batch_gen():
        yield first_aligned
        for raw_batch in raw_iter:
            aligned = _align_batch_to_table_write_schema(raw_batch, target_arrow)
            stats.update(aligned)
            yield aligned

    batch_reader = pa.RecordBatchReader.from_batches(stream_schema, aligned_batch_gen())

    user_identity = _resolve_write_identity(user_context)
    table_identifier = _table_identifier_str(table)
    table_location = _normalize_storage_uri(table.location())
    field_id_map = {field.name: int(field.field_id) for field in iceberg_schema.fields}
    field_id_map_json = json.dumps(field_id_map)

    vended_creds = extract_vended_s3_config(table)
    vended_json = json.dumps(vended_creds) if vended_creds is not None else None
    storage_endpoint, storage_region = (
        (None, None) if vended_creds is not None else _extract_io_s3_hints(table)
    )

    target_uri = f"{table_location.rstrip('/')}/data/00000-000-{uuid.uuid4().hex}.parquet"
    try:
        result_json = _rust_iceberg_write_data_file(
            batch_reader=batch_reader,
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
            storage_endpoint=storage_endpoint,
            storage_region=storage_region,
        )
        written = json.loads(result_json)
        written["partition_path"] = None
        return written, stats
    except RuntimeError as exc:
        _cleanup_uploaded_files(table, [target_uri])
        _raise_typed_runtime_error(exc)
    except Exception:
        _cleanup_uploaded_files(table, [target_uri])
        raise


def _cleanup_uploaded_files(table, file_uris: list[str]) -> None:
    io_obj = getattr(table, "io", None)
    table_root_path: Path | None = None
    try:
        loc = _normalize_storage_uri(table.location())
        if loc.lower().startswith("file://"):
            table_root_path = Path(unquote(urlparse(loc).path)).resolve()
    except Exception:
        table_root_path = None

    for uri in file_uris:
        if uri.lower().startswith("file://"):
            local_path = Path(unquote(urlparse(uri).path)).resolve()
            if table_root_path is not None and not local_path.is_relative_to(table_root_path):
                continue
        deleted = False
        if io_obj is not None and callable(getattr(io_obj, "delete", None)):
            try:
                io_obj.delete(uri)
                deleted = True
            except Exception:
                pass
        if not deleted and uri.lower().startswith("file://"):
            local_path = Path(unquote(urlparse(uri).path)).resolve()
            if table_root_path is not None and not local_path.is_relative_to(table_root_path):
                continue
            try:
                if local_path.exists():
                    local_path.unlink()
            except OSError:
                pass


def _write_table_data_files(
    table,
    data,
    purpose: str | None,
    user_context: str | None,
    contract_json: str | None,
    key_material_format: str,
    master_key_id: str | None,
    max_partitions: int = DEFAULT_MAX_PARTITIONS,
) -> list[tuple[dict, _RunningColumnStats, object]]:
    from pyiceberg.io.pyarrow import schema_to_pyarrow

    cap = validate_max_partitions(max_partitions)
    spec = table.spec()
    if spec.is_unpartitioned():
        written, stats = _write_table_data_stream(
            table=table,
            data=data,
            purpose=purpose,
            user_context=user_context,
            contract_json=contract_json,
            key_material_format=key_material_format,
            master_key_id=master_key_id,
        )
        return [(written, stats, None)]

    iceberg_schema = table.schema()
    # 1. Fail closed on unsupported transforms (incl. VoidTransform, nested cols) BEFORE policy/KMS.
    field_specs = validate_partition_spec(spec, iceberg_schema)

    table_identifier = _table_identifier_str(table)
    table_location = _normalize_storage_uri(table.location())
    part_cols = partition_source_columns(field_specs)

    # 2. Fail closed if any partition source column is policy-encrypted (zero KMS calls).
    try:
        _rust_iceberg_validate_partition_columns(
            table_identifier=table_identifier,
            table_location=table_location,
            partition_source_columns=part_cols,
            contract_json=contract_json,
        )
    except RuntimeError as exc:
        _raise_typed_runtime_error(exc)

    # 3. Route batches into bounded partition groups (fails closed on 0-row or > max_partitions).
    target_arrow = schema_to_pyarrow(iceberg_schema, include_field_ids=False)
    groups = route_partitioned_batches(
        table=table,
        data=data,
        target_arrow=target_arrow,
        iter_batches_fn=_iter_raw_batches,
        align_fn=_align_batch_to_table_write_schema,
        stats_cls=_RunningColumnStats,
        table_location=table_location,
        max_partitions=cap,
        field_specs=field_specs,
    )

    user_identity = _resolve_write_identity(user_context)
    field_id_map = {field.name: int(field.field_id) for field in iceberg_schema.fields}
    field_id_map_json = json.dumps(field_id_map)
    vended_creds = extract_vended_s3_config(table)
    vended_json = json.dumps(vended_creds) if vended_creds is not None else None
    storage_endpoint, storage_region = (
        (None, None) if vended_creds is not None else _extract_io_s3_hints(table)
    )

    part_cols_lower = {c.lower() for c in part_cols}
    staged_uris: list[str] = []
    results: list[tuple[dict, _RunningColumnStats, object]] = []
    try:
        for group in groups:
            staged_uris.append(group.target_uri)
            batch_reader = pa.RecordBatchReader.from_batches(
                group.batches[0].schema,
                group.batches,
            )
            result_json = _rust_iceberg_write_data_file(
                batch_reader=batch_reader,
                table_identifier=table_identifier,
                table_location=table_location,
                target_file_uri=group.target_uri,
                field_id_map_json=field_id_map_json,
                user_context=user_identity,
                purpose=purpose,
                contract_json=contract_json,
                key_material_format=key_material_format,
                master_key_id=master_key_id,
                vended_credentials_json=vended_json,
                storage_endpoint=storage_endpoint,
                storage_region=storage_region,
            )
            written = json.loads(result_json)
            # Defense-in-depth TOCTOU check: if policy changed mid-write and encrypted a
            # partition column, abort and clean up all staged files before snapshot commit.
            overlap = {
                c for c in (written.get("encrypted_columns") or []) if c.lower() in part_cols_lower
            }
            if overlap:
                raise ValueError(
                    f"Partition source column(s) {sorted(overlap)} became policy-encrypted during write; aborting commit"
                )
            written["partition_path"] = group.partition_path
            results.append((written, group.stats, group.partition_record))
        return results
    except RuntimeError as exc:
        _cleanup_uploaded_files(table, staged_uris)
        _raise_typed_runtime_error(exc)
    except Exception:
        _cleanup_uploaded_files(table, staged_uris)
        raise


def _build_iceberg_data_file(
    table_metadata,
    written: dict,
    stats: _RunningColumnStats,
    partition_record=None,
):
    from pyiceberg.manifest import DataFile, DataFileContent, FileFormat
    from pyiceberg.typedef import Record

    encrypted_cols = set(written.get("encrypted_columns") or [])
    stats_kwargs = stats.to_manifest_kwargs(encrypted_cols)
    args = {
        "content": DataFileContent.DATA,
        "file_path": written["file_uri"],
        "file_format": FileFormat.PARQUET,
        "partition": partition_record if partition_record is not None else Record(),
        "record_count": int(written["record_count"]),
        "file_size_in_bytes": int(written["file_size_in_bytes"]),
        "spec_id": table_metadata.default_spec_id,
        "sort_order_id": None,
        **stats_kwargs,
    }
    sig = inspect.signature(DataFile.from_args)
    if "_table_format_version" in sig.parameters:
        args["_table_format_version"] = table_metadata.format_version
    return DataFile.from_args(**args)


def _ensure_default_name_mapping(tx) -> None:
    from pyiceberg.table import TableProperties

    if tx.table_metadata.name_mapping() is None:
        tx.set_properties(
            **{
                TableProperties.DEFAULT_NAME_MAPPING: tx.table_metadata.schema().name_mapping.model_dump_json()
            }
        )


def _is_definite_precommit_error(exc: Exception) -> bool:
    from pyiceberg import exceptions as ice_exc

    definite_types = [
        ice_exc.CommitFailedException,
        ice_exc.ValidationException,
        ValueError,
        TypeError,
        NotImplementedError,
    ]
    for name in ("BadRequestError", "ForbiddenError", "NoSuchTableError", "UnauthorizedError"):
        cls = getattr(ice_exc, name, None)
        if isinstance(cls, type):
            definite_types.append(cls)
    return isinstance(exc, tuple(definite_types))


def _resolve_write_payload(data, batch):
    if data is not None and batch is not None:
        raise ValueError("Pass either 'data' or 'batch', not both")
    payload = data if data is not None else batch
    if payload is None:
        raise ValueError("Missing required write payload ('data' / 'batch')")
    return payload


def append(
    table,
    data=None,
    purpose: str | None = None,
    user_context: str | None = None,
    contract_json: str | None = None,
    key_material_format: str = "pkmt1",
    master_key_id: str | None = None,
    snapshot_properties: dict[str, str] | None = None,
    batch=None,
    max_partitions: int = DEFAULT_MAX_PARTITIONS,
) -> dict:
    """Validates data, streams encrypted Parquet file(s), and atomically appends one Iceberg snapshot."""
    _require_pyiceberg()
    from pyiceberg.table import TableProperties
    from pyiceberg.utils.properties import property_as_bool

    payload = _resolve_write_payload(data, batch)
    staged = _write_table_data_files(
        table=table,
        data=payload,
        purpose=purpose,
        user_context=user_context,
        contract_json=contract_json,
        key_material_format=key_material_format,
        master_key_id=master_key_id,
        max_partitions=max_partitions,
    )
    staged_uris = [w["file_uri"] for w, _, _ in staged]
    props = {str(k): str(v) for k, v in (snapshot_properties or {}).items()}

    try:
        with table.transaction() as tx:
            _ensure_default_name_mapping(tx)
            manifest_merge_enabled = property_as_bool(
                tx.table_metadata.properties,
                TableProperties.MANIFEST_MERGE_ENABLED,
                TableProperties.MANIFEST_MERGE_ENABLED_DEFAULT,
            )
            updater = tx.update_snapshot(snapshot_properties=props)
            producer = updater.merge_append() if manifest_merge_enabled else updater.fast_append()
            with producer as append_files:
                for written_file, stats, partition_record in staged:
                    append_files.append_data_file(
                        _build_iceberg_data_file(
                            tx.table_metadata,
                            written_file,
                            stats,
                            partition_record=partition_record,
                        )
                    )
    except Exception as exc:
        if _is_definite_precommit_error(exc):
            _cleanup_uploaded_files(table, staged_uris)
        raise

    current_snap = table.current_snapshot()
    files = [w for w, _, _ in staged]
    return {
        "operation": "append",
        "snapshot_id": current_snap.snapshot_id if current_snap is not None else None,
        "files": files,
        "total_records": sum(int(w["record_count"]) for w in files),
    }


def overwrite(
    table,
    data=None,
    purpose: str | None = None,
    user_context: str | None = None,
    contract_json: str | None = None,
    key_material_format: str = "pkmt1",
    master_key_id: str | None = None,
    snapshot_properties: dict[str, str] | None = None,
    batch=None,
    max_partitions: int = DEFAULT_MAX_PARTITIONS,
) -> dict:
    """Validates data, streams encrypted Parquet file(s), and commits one full-table OVERWRITE snapshot."""
    _require_pyiceberg()
    from pyiceberg.manifest import DataFileContent, ManifestContent

    payload = _resolve_write_payload(data, batch)
    staged = _write_table_data_files(
        table=table,
        data=payload,
        purpose=purpose,
        user_context=user_context,
        contract_json=contract_json,
        key_material_format=key_material_format,
        master_key_id=master_key_id,
        max_partitions=max_partitions,
    )
    staged_uris = [w["file_uri"] for w, _, _ in staged]
    props = {str(k): str(v) for k, v in (snapshot_properties or {}).items()}

    try:
        with table.transaction() as tx:
            _ensure_default_name_mapping(tx)
            with tx.update_snapshot(snapshot_properties=props).overwrite() as overwrite_files:
                if current := tx.table_metadata.current_snapshot():
                    for manifest_file in current.manifests(io=table.io):
                        if manifest_file.content in (ManifestContent.DATA, ManifestContent.DELETES):
                            for entry in manifest_file.fetch_manifest_entry(
                                io=table.io, discard_deleted=True
                            ):
                                if entry.data_file.content in (
                                    DataFileContent.DATA,
                                    DataFileContent.POSITION_DELETES,
                                    DataFileContent.EQUALITY_DELETES,
                                ):
                                    overwrite_files.delete_data_file(entry.data_file)
                for written_file, stats, partition_record in staged:
                    overwrite_files.append_data_file(
                        _build_iceberg_data_file(
                            tx.table_metadata,
                            written_file,
                            stats,
                            partition_record=partition_record,
                        )
                    )
    except Exception as exc:
        if _is_definite_precommit_error(exc):
            _cleanup_uploaded_files(table, staged_uris)
        raise

    current_snap = table.current_snapshot()
    files = [w for w, _, _ in staged]
    return {
        "operation": "overwrite",
        "snapshot_id": current_snap.snapshot_id if current_snap is not None else None,
        "files": files,
        "total_records": sum(int(w["record_count"]) for w in files),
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
