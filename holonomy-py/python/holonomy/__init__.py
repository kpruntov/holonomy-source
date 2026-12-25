# @trace TASK-084
import atexit
from importlib.metadata import PackageNotFoundError, version as _pkg_version
import json
import sys

from ._errors import (
    HolonomyAccessDeniedError,
    HolonomyAuthError,
    HolonomyError,
    HolonomyKmsError,
    HolonomyPolicyError,
    _raise_typed_runtime_error,
)
from ._holonomy import (
    read as _rust_read,
    write as _rust_write,
    init as _rust_init,
    flush_audit as _rust_flush_audit,
    kms_stats as _rust_kms_stats,
    reset_kms_stats as _rust_reset_kms_stats,
    _debug_config_json,
    _get_active_config,
    Writer as _rust_Writer,
)
from ._holonomy import scan as _rust_scan
from ._internal import _resolve_credentials, _resolve_write_identity, serialize_filters
from ._iceberg_partition import DEFAULT_MAX_PARTITIONS
from . import iceberg

try:
    __version__ = _pkg_version("holonomy")
except PackageNotFoundError:
    __version__ = "0.4.1"


def init(*args, **kwargs):
    """Initialize Holonomy configuration overrides before the first operation."""
    try:
        return _rust_init(*args, **kwargs)
    except RuntimeError as exc:
        _raise_typed_runtime_error(exc)


def debug_config() -> dict:
    """Return non-secret resolved configuration values and their winning-tier sources."""
    return json.loads(_debug_config_json())


def flush_audit() -> int:
    """Synchronously drains and flushes buffered audit events to local/stdout sinks."""
    try:
        return _rust_flush_audit()
    except RuntimeError as exc:
        _raise_typed_runtime_error(exc)


def kms_stats() -> dict[str, int]:
    """Return non-secret process-lifetime KMS call and read/write DEK cache counters."""
    return _rust_kms_stats()


def reset_kms_stats() -> None:
    """Reset process-lifetime KMS call and read/write DEK cache counters to zero."""
    _rust_reset_kms_stats()


def _atexit_flush_audit() -> None:
    try:
        _rust_flush_audit()
    except Exception as exc:
        print(f"holonomy: failed to flush audit events at exit: {exc}", file=sys.stderr)


atexit.register(_atexit_flush_audit)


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
    try:
        if user_context is None:
            user_context = _resolve_credentials()
        filters_json = serialize_filters(filters) if filters is not None else None
        return _rust_scan(target, user_context, columns_to_read, purpose, filters_json, contract_json, assumed_role)
    except RuntimeError as exc:
        _raise_typed_runtime_error(exc)


def read(target, user_context=None, columns_to_read=None, purpose=None, filters_json=None, contract_json=None, assumed_role=None):
    try:
        if user_context is None:
            user_context = _resolve_credentials()
        return _rust_read(target, user_context, columns_to_read, purpose, filters_json, contract_json, assumed_role)
    except RuntimeError as exc:
        _raise_typed_runtime_error(exc)


def write(batch, target, user_context=None, purpose=None, contract_json=None):
    try:
        user_context = _resolve_write_identity(user_context)
        return _rust_write(batch, target, user_context, purpose, contract_json)
    except RuntimeError as exc:
        _raise_typed_runtime_error(exc)


class Writer:
    def __init__(self, target, user_context=None, purpose=None, contract_json=None):
        try:
            user_context = _resolve_write_identity(user_context)
            self._writer = _rust_Writer(target, user_context, purpose, contract_json)
        except RuntimeError as exc:
            _raise_typed_runtime_error(exc)

    def __enter__(self):
        self._writer.__enter__()
        return self

    def __exit__(self, exc_type, exc_val, exc_tb):
        try:
            return self._writer.__exit__(exc_type, exc_val, exc_tb)
        except RuntimeError as exc:
            _raise_typed_runtime_error(exc)

    def write_batch(self, batch):
        try:
            return self._writer.write_batch(batch)
        except RuntimeError as exc:
            _raise_typed_runtime_error(exc)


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
    max_partitions=DEFAULT_MAX_PARTITIONS,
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
            max_partitions=max_partitions,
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
            max_partitions=max_partitions,
        )
    raise ValueError(f"Unsupported Iceberg write mode '{mode}': expected 'append' or 'overwrite'")


__all__ = [
    "__version__",
    "read",
    "write",
    "init",
    "debug_config",
    "flush_audit",
    "kms_stats",
    "reset_kms_stats",
    "scan",
    "_get_active_config",
    "Writer",
    "iceberg",
    "scan_iceberg",
    "read_iceberg",
    "write_iceberg",
    "HolonomyError",
    "HolonomyAuthError",
    "HolonomyAccessDeniedError",
    "HolonomyKmsError",
    "HolonomyPolicyError",
]
