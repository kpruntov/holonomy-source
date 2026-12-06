# @trace TASK-084
from ._holonomy import read as _rust_read, write as _rust_write, init, _get_active_config, Writer as _rust_Writer
from ._holonomy import scan as _rust_scan
from ._internal import _resolve_credentials, _resolve_write_identity, serialize_filters
from . import iceberg


def scan(target, user_context=None, columns_to_read=None, purpose=None, filters=None, contract_json=None, assumed_role=None):
    """
    Scans data lazily from the target URI using the globally resolved configuration.

    Parameters
    ----------
    target : str or list of str
        The target URI (e.g., s3://bucket/dataset) or list of target URIs.
    user_context : str
        The identity/context of the caller.
    columns_to_read : list of str, optional
        Specific columns to fetch.
    purpose : str, optional
        The business purpose of the read request (used for data governance).
    filters : pyarrow.compute.Expression, optional
        Predicate expression to prune data partitions before decryption.
    contract_json : str, optional
        Data contract JSON string.

    Returns
    -------
    pyarrow.RecordBatchReader
    """
    if user_context is None:
        user_context = _resolve_credentials()
    filters_json = serialize_filters(filters) if filters is not None else None
    return _rust_scan(target, user_context, columns_to_read, purpose, filters_json, contract_json, assumed_role)


def read(target, user_context=None, columns_to_read=None, purpose=None, filters_json=None, contract_json=None, assumed_role=None):
    if user_context is None:
        user_context = _resolve_credentials()
    return _rust_read(target, user_context, columns_to_read, purpose, filters_json, contract_json, assumed_role)


def write(batch, target, user_context=None, purpose=None, contract_json=None):
    user_context = _resolve_write_identity(user_context)
    return _rust_write(batch, target, user_context, purpose, contract_json)


class Writer:
    def __init__(self, target, user_context=None, purpose=None, contract_json=None):
        user_context = _resolve_write_identity(user_context)
        self._writer = _rust_Writer(target, user_context, purpose, contract_json)

    def __enter__(self):
        self._writer.__enter__()
        return self

    def __exit__(self, exc_type, exc_val, exc_tb):
        return self._writer.__exit__(exc_type, exc_val, exc_tb)

    def write_batch(self, batch):
        return self._writer.write_batch(batch)


scan_iceberg = iceberg.scan
read_iceberg = iceberg.read


def write_iceberg(
    table,
    data=None,
    mode="append",
    purpose=None,
    user_context=None,
    contract_json=None,
    key_material_format="pkmt1",
    master_key_id=None,
    snapshot_properties=None,
    batch=None,
):
    if mode == "append":
        return iceberg.append(
            table=table,
            data=data,
            purpose=purpose,
            user_context=user_context,
            contract_json=contract_json,
            key_material_format=key_material_format,
            master_key_id=master_key_id,
            snapshot_properties=snapshot_properties,
            batch=batch,
        )
    if mode == "overwrite":
        return iceberg.overwrite(
            table=table,
            data=data,
            purpose=purpose,
            user_context=user_context,
            contract_json=contract_json,
            key_material_format=key_material_format,
            master_key_id=master_key_id,
            snapshot_properties=snapshot_properties,
            batch=batch,
        )
    raise ValueError(f"Unsupported Iceberg write mode '{mode}': expected 'append' or 'overwrite'")


__all__ = [
    "read",
    "write",
    "init",
    "scan",
    "_get_active_config",
    "Writer",
    "iceberg",
    "scan_iceberg",
    "read_iceberg",
    "write_iceberg",
]
