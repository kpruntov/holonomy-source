"""Partition validation and routing helpers for encrypted Apache Iceberg writes."""
from __future__ import annotations

from dataclasses import dataclass
import math
from urllib.parse import unquote
import uuid

import pyarrow as pa

DEFAULT_MAX_PARTITIONS = 1000


def validate_max_partitions(max_partitions: int) -> int:
    """Validates caller-supplied partition cardinality cap (rejects bool, non-int, and <= 0)."""
    if isinstance(max_partitions, bool) or not isinstance(max_partitions, int):
        raise ValueError(
            f"max_partitions must be a positive integer, got {max_partitions!r}"
        )
    if max_partitions <= 0:
        raise ValueError(
            f"max_partitions must be > 0, got {max_partitions}"
        )
    return max_partitions


def _supported_transform_types() -> tuple[type, ...]:
    from pyiceberg.transforms import (
        BucketTransform,
        DayTransform,
        HourTransform,
        IdentityTransform,
        MonthTransform,
        TruncateTransform,
        YearTransform,
    )

    return (
        IdentityTransform,
        YearTransform,
        MonthTransform,
        DayTransform,
        HourTransform,
        BucketTransform,
        TruncateTransform,
    )


def validate_partition_spec(spec, schema) -> list[tuple]:
    """Validates all partition fields use the 7 standard Iceberg v2 transforms.

    Fails closed with `NotImplementedError` on `VoidTransform`, `UnknownTransform`, nested struct
    partition columns, or any unsupported transform before policy checks, KMS wrapping, or staging.
    """
    supported = _supported_transform_types()
    field_specs: list[tuple] = []
    for pf in spec.fields:
        if not isinstance(pf.transform, supported):
            raise NotImplementedError(
                f"Unsupported Iceberg partition transform '{pf.transform}' on field '{pf.name}'. "
                "Supported transforms: identity, year, month, day, hour, bucket, truncate."
            )
        source_field = schema.find_field(pf.source_id)
        source_name = schema.find_column_name(pf.source_id)
        if source_name is None:
            raise ValueError(
                f"Could not find source column name for Iceberg field_id={pf.source_id}"
            )
        if "." in source_name:
            raise NotImplementedError(
                f"Nested Iceberg partition source column '{source_name}' is not supported"
            )
        field_specs.append((pf, source_field, source_name))
    return field_specs


def partition_source_columns(field_specs: list[tuple]) -> list[str]:
    """Returns deduplicated source column names from pre-validated `field_specs`."""
    seen: list[str] = []
    for _pf, _source_field, source_name in field_specs:
        if source_name not in seen:
            seen.append(source_name)
    return seen


@dataclass
class PartitionGroup:
    partition_record: object
    partition_path: str
    target_uri: str
    batches: list[pa.RecordBatch]
    stats: object


def _normalize_float_zero(val):
    if isinstance(val, float) and val == 0.0:
        return 0.0
    return val


def _hashable_partition_value(val):
    if isinstance(val, float):
        if math.isnan(val):
            return (float, "nan")
        if val == 0.0:
            return 0.0
    return val


def _validate_relative_partition_path(rel_path: str) -> None:
    if not rel_path or rel_path.startswith("/"):
        raise ValueError(f"Invalid Iceberg partition path '{rel_path}'")
    decoded = unquote(rel_path)
    if decoded.startswith("/") or any(seg == ".." for seg in decoded.split("/")):
        raise ValueError(f"Iceberg partition path escapes table root: '{rel_path}'")


def route_partitioned_batches(
    table,
    data,
    target_arrow: pa.Schema,
    iter_batches_fn,
    align_fn,
    stats_cls,
    table_location: str,
    max_partitions: int = DEFAULT_MAX_PARTITIONS,
    field_specs: list[tuple] | None = None,
) -> list[PartitionGroup]:
    """Routes aligned Arrow batches into bounded Iceberg partition groups using pyiceberg primitives."""
    from pyiceberg.partitioning import partition_record_value
    from pyiceberg.transforms import BucketTransform
    from pyiceberg.typedef import Record

    cap = validate_max_partitions(max_partitions)
    spec = table.spec()
    schema = table.schema()
    if field_specs is None:
        field_specs = validate_partition_spec(spec, schema)

    bound_transforms = [
        (
            pf,
            source_name,
            pf.transform.transform(source_field.field_type),
            isinstance(pf.transform, BucketTransform),
        )
        for pf, source_field, source_name in field_specs
    ]

    # dict key -> (raw_tuple, list[RecordBatch], stats)
    groups: dict[tuple, tuple[tuple, list[pa.RecordBatch], object]] = {}

    for raw_batch in iter_batches_fn(data):
        aligned = align_fn(raw_batch, target_arrow)

        # Ensure partition source columns match target Iceberg types before transform.
        for _pf, source_name, _fn, _is_bucket in bound_transforms:
            dst_idx = target_arrow.get_field_index(source_name)
            src_idx = aligned.schema.get_field_index(source_name)
            if dst_idx != -1 and src_idx != -1:
                if aligned.schema.field(src_idx).type != target_arrow.field(dst_idx).type:
                    raise ValueError(
                        f"Partition source column '{source_name}' type mismatch: "
                        f"got {aligned.schema.field(src_idx).type}, expected {target_arrow.field(dst_idx).type}"
                    )

        # Precompute transformed internal partition representations per column.
        transformed_cols: list[list] = []
        for pf, source_name, transform_fn, is_bucket in bound_transforms:
            idx = aligned.schema.get_field_index(source_name)
            if idx == -1:
                raise ValueError(
                    f"Missing partition source column '{source_name}' in input batch"
                )
            col_vals = aligned.column(idx).to_pylist()
            rep_vals = []
            for v in col_vals:
                if v is None:
                    rep_vals.append(None)
                else:
                    tv = transform_fn(v)
                    # BucketTransform already yields int | None; passing int into
                    # partition_record_value for TimeType crashes inside pyiceberg.
                    rv = tv if is_bucket else partition_record_value(pf, tv, schema)
                    rep_vals.append(_normalize_float_zero(rv))
            transformed_cols.append(rep_vals)

        row_indices_by_key: dict[tuple, list[int]] = {}
        raw_vals_by_key: dict[tuple, tuple] = {}
        new_keys_in_batch = 0
        num_rows = aligned.num_rows
        for row_idx in range(num_rows):
            raw_tuple = tuple(col[row_idx] for col in transformed_cols)
            key_tuple = tuple(_hashable_partition_value(v) for v in raw_tuple)
            if key_tuple not in row_indices_by_key:
                if key_tuple not in groups:
                    if len(groups) + new_keys_in_batch >= cap:
                        raise ValueError(
                            f"Write exceeds max_partitions={cap} limit; narrow batch or raise max_partitions"
                        )
                    new_keys_in_batch += 1
                row_indices_by_key[key_tuple] = [row_idx]
                raw_vals_by_key[key_tuple] = raw_tuple
            else:
                row_indices_by_key[key_tuple].append(row_idx)

        for key_tuple, indices in row_indices_by_key.items():
            sub_batch = aligned.take(pa.array(indices, type=pa.int32()))
            if key_tuple not in groups:
                groups[key_tuple] = (raw_vals_by_key[key_tuple], [], stats_cls(schema))
            _raw, batch_list, p_stats = groups[key_tuple]
            p_stats.update(sub_batch)
            batch_list.append(sub_batch)

    if not groups:
        raise ValueError("Cannot write an empty batch to an Apache Iceberg table")

    base_location = table_location.rstrip("/")
    result: list[PartitionGroup] = []
    for part_idx, (raw_tuple, batch_list, p_stats) in enumerate(groups.values()):
        rec = Record(*raw_tuple)
        rel_path = spec.partition_to_path(rec, schema)
        _validate_relative_partition_path(rel_path)
        target_uri = f"{base_location}/data/{rel_path}/{part_idx:05d}-000-{uuid.uuid4().hex}.parquet"
        result.append(
            PartitionGroup(
                partition_record=rec,
                partition_path=rel_path,
                target_uri=target_uri,
                batches=batch_list,
                stats=p_stats,
            )
        )
    return result
