"""E2E tests for fchain_017: Partitioned encrypted Apache Iceberg writes."""
from __future__ import annotations

import json
import os
from pathlib import Path
import subprocess
import sys
import textwrap

from _policy_helpers import make_ed25519_keypair, write_signed_policy


def _run_isolated(code: str, cwd: Path):
    env = os.environ.copy()
    for k in list(env):
        if k.startswith("HOLONOMY_"):
            env.pop(k, None)
    proc = subprocess.run(
        [sys.executable, "-c", textwrap.dedent(code)],
        cwd=str(cwd),
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, f"STDOUT:\n{proc.stdout}\nSTDERR:\n{proc.stderr}"
    return proc


def _setup_env(tmp_path: Path, encryption_block: dict | None = None):
    key_dir = tmp_path / "keys"
    key_dir.mkdir(mode=0o700, exist_ok=True)
    key_file = key_dir / "ice_kek.key"
    key_file.write_text("88" * 32)
    os.chmod(key_file, 0o600)

    policy_dir = tmp_path / "policies"
    sk, pk = make_ed25519_keypair(bytes([61]) * 32)
    enc = encryption_block or {"mode": "required", "required_tags": ["pii"]}
    write_signed_policy(
        policy_dir,
        sk,
        {
            "version": "1.0",
            "principals": {
                "admin": {
                    "tag_masks": {"pii": "PLAINTEXT"},
                    "column_masks": {
                        "id": "PLAINTEXT",
                        "region": "PLAINTEXT",
                        "event_date": "PLAINTEXT",
                        "ts": "PLAINTEXT",
                        "code": "PLAINTEXT",
                        "email": "PLAINTEXT",
                    },
                }
            },
            "encryption": enc,
        },
        rel_path="holonomy_master_policy.json",
    )
    return key_dir, policy_dir, pk


def test_all_seven_transforms_round_trip_bounds_and_kms_reuse(tmp_path):
    key_dir, policy_dir, pk = _setup_env(tmp_path)
    contract = json.dumps(
        {
            "name": "analytics.part_events",
            "version": "1.0",
            "columns": [
                {"name": "id", "type": "int64", "required": True},
                {"name": "region", "type": "string", "required": False},
                {"name": "event_date", "type": "date32", "required": False},
                {"name": "ts", "type": "timestamptz", "required": False},
                {"name": "code", "type": "string", "required": False},
                {"name": "email", "type": "string", "required": True, "tags": ["pii"]},
            ],
        }
    )

    _run_isolated(
        f"""
        from datetime import date, datetime, timedelta, timezone
        from pathlib import Path
        import pyarrow as pa
        from pyiceberg.catalog.sql import SqlCatalog
        from pyiceberg.conversions import from_bytes
        from pyiceberg.partitioning import PartitionField, PartitionSpec
        from pyiceberg.schema import Schema
        from pyiceberg.transforms import (
            BucketTransform,
            DayTransform,
            HourTransform,
            IdentityTransform,
            MonthTransform,
            TruncateTransform,
            YearTransform,
        )
        from pyiceberg.types import DateType, LongType, NestedField, StringType, TimestamptzType
        import holonomy

        holonomy.init(
            kms_provider="keyfile",
            kms_key_id="local://ice_kek",
            kms_key_dir={str(key_dir)!r},
            dek_cache_ttl_secs=900,
            policy_bucket={policy_dir.as_uri()!r},
            policy_cache_ttl_secs=900,
            public_key={pk!r},
            identity_provider="declared",
            ignore_config_files=True,
        )

        warehouse = Path({str(tmp_path / "warehouse")!r})
        warehouse.mkdir(parents=True, exist_ok=True)
        catalog = SqlCatalog("local", uri=f"sqlite:///{tmp_path / 'catalog.db'}", warehouse=str(warehouse))
        catalog.create_namespace("analytics")

        schema = Schema(
            NestedField(1, "id", LongType(), required=True),
            NestedField(2, "region", StringType(), required=False),
            NestedField(3, "event_date", DateType(), required=False),
            NestedField(4, "ts", TimestamptzType(), required=False),
            NestedField(5, "code", StringType(), required=False),
            NestedField(6, "email", StringType(), required=True),
        )
        contract_str = {contract!r}

        # 1. Test identity (with NULL + Hive escaping), year, month, day, hour (pre-epoch + non-UTC tz),
        #    bucket(4), and truncate(3) (Unicode multi-byte).
        spec = PartitionSpec(
            PartitionField(2, 1000, IdentityTransform(), "region_id"),
            PartitionField(4, 1001, YearTransform(), "ts_year"),
            PartitionField(3, 1002, MonthTransform(), "ed_month"),
            PartitionField(3, 1003, DayTransform(), "ed_day"),
            PartitionField(4, 1004, HourTransform(), "ts_hour"),
            PartitionField(1, 1005, BucketTransform(4), "id_bucket"),
            PartitionField(5, 1006, TruncateTransform(3), "code_trunc"),
        )
        table = catalog.create_table("analytics.part_events", schema=schema, partition_spec=spec)

        # Include pre-1970 UTC timestamp, +02:00 crossing UTC midnight, Unicode, NULL, and special chars.
        t_pre = datetime(1969, 12, 31, 23, 30, 0, tzinfo=timezone.utc)
        t_tz = datetime(2026, 1, 1, 1, 0, 0, tzinfo=timezone(timedelta(hours=2)))  # 2025-12-31T23:00Z
        t_std = datetime(2026, 6, 15, 12, 0, 0, tzinfo=timezone.utc)

        data = pa.table({{
            "id": pa.array([10, 20, 30, 40], type=pa.int64()),
            "region": pa.array(["us/east", "a=b c", None, "eu"], type=pa.string()),
            "event_date": pa.array([date(1969, 12, 31), date(2025, 12, 31), None, date(2026, 6, 15)], type=pa.date32()),
            "ts": pa.array([t_pre, t_tz, None, t_std], type=pa.timestamp("us", tz="UTC")),
            "code": pa.array(["héllo", "αβγδε", None, "world"], type=pa.string()),
            "email": pa.array(["a@x.com", "b@x.com", "c@x.com", "d@x.com"], type=pa.string()),
        }})

        holonomy.reset_kms_stats()
        res = holonomy.write_iceberg(
            table,
            data=data,
            mode="append",
            purpose="etl",
            user_context="admin",
            contract_json=contract_str,
            key_material_format="pkmt1",
            master_key_id="local://ice_kek",
        )
        assert res["operation"] == "append"
        assert res["total_records"] == 4
        assert len(res["files"]) == 4
        assert len(list(table.snapshots())) == 1

        # Verify NULL partition path and Hive escaping.
        paths = [f["partition_path"] for f in res["files"]]
        assert any("region_id=null" in p and "ts_year=null" in p and "ed_month=null" in p for p in paths), paths
        assert any("region_id=us%2Feast" in p for p in paths), paths
        assert any("region_id=a%3Db+c" in p for p in paths), paths
        assert any("ts_year=1969" in p for p in paths), paths
        assert any("ts_year=2025" in p for p in paths), paths
        assert any("code_trunc=h%C3%A9l" in p for p in paths), paths
        assert any("code_trunc=%CE%B1%CE%B2%CE%B3" in p for p in paths), paths

        # Verify table-scoped WriteDekCache reuse: only 2 wrap calls (__footer__ + email) across 4 partitions!
        stats = holonomy.kms_stats()
        assert stats["wrap_calls"] == 2, stats
        assert stats["write_cache_hits"] == 6, stats  # 3 subsequent partitions x 2 keys

        # Verify manifest stats omit encrypted email (field_id=6) bounds while keeping id (field_id=1) bounds.
        snap = table.current_snapshot()
        entries = [
            e
            for m in snap.manifests(table.io)
            for e in m.fetch_manifest_entry(table.io, discard_deleted=True)
        ]
        assert len(entries) == 4
        for e in entries:
            assert 1 in (e.data_file.lower_bounds or {{}})
            assert 1 in (e.data_file.upper_bounds or {{}})
            assert 6 not in (e.data_file.lower_bounds or {{}})
            assert 6 not in (e.data_file.upper_bounds or {{}})

        # Exact round-trip read across all 4 partitions.
        out = holonomy.read_iceberg(table, purpose="audit", user_context="admin", contract_json=contract_str)
        assert sorted(zip(out.column("id").to_pylist(), out.column("email").to_pylist())) == [
            (10, "a@x.com"),
            (20, "b@x.com"),
            (30, "c@x.com"),
            (40, "d@x.com"),
        ]

        # Partition pruning with row_filter.
        pruned = holonomy.read_iceberg(
            table,
            row_filter="region == 'eu'",
            purpose="audit",
            user_context="admin",
            contract_json=contract_str,
        )
        assert pruned.column("id").to_pylist() == [40]
        """,
        cwd=tmp_path,
    )


def test_fail_closed_guards_zero_kms_and_zero_staged_files(tmp_path):
    key_dir, policy_dir, pk = _setup_env(
        tmp_path,
        encryption_block={"mode": "required", "required_columns": ["region"]},
    )
    contract = json.dumps(
        {
            "name": "analytics.guarded",
            "version": "1.0",
            "columns": [
                {"name": "id", "type": "int64", "required": True},
                {"name": "region", "type": "string", "required": True},
                {"name": "email", "type": "string", "required": True},
            ],
        }
    )

    _run_isolated(
        f"""
        from pathlib import Path
        import pyarrow as pa
        from pyiceberg.catalog.sql import SqlCatalog
        from pyiceberg.partitioning import PartitionField, PartitionSpec
        from pyiceberg.schema import Schema
        from pyiceberg.transforms import IdentityTransform, VoidTransform
        from pyiceberg.types import LongType, NestedField, StringType
        import holonomy

        holonomy.init(
            kms_provider="keyfile",
            kms_key_id="local://ice_kek",
            kms_key_dir={str(key_dir)!r},
            policy_bucket={policy_dir.as_uri()!r},
            public_key={pk!r},
            identity_provider="declared",
            ignore_config_files=True,
        )

        warehouse = Path({str(tmp_path / "warehouse")!r})
        warehouse.mkdir(parents=True, exist_ok=True)
        catalog = SqlCatalog("local", uri=f"sqlite:///{tmp_path / 'catalog.db'}", warehouse=str(warehouse))
        catalog.create_namespace("analytics")

        schema = Schema(
            NestedField(1, "id", LongType(), required=True),
            NestedField(2, "region", StringType(), required=True),
            NestedField(3, "email", StringType(), required=True),
        )
        contract_str = {contract!r}

        # 1. VoidTransform -> NotImplementedError, 0 KMS calls, 0 files.
        t_void = catalog.create_table(
            "analytics.t_void",
            schema=schema,
            partition_spec=PartitionSpec(PartitionField(2, 1000, VoidTransform(), "reg_v")),
        )
        batch = pa.record_batch({{"id": [1, 2, 3], "region": ["us", "eu", "ap"], "email": ["a@x.com", "b@x.com", "c@x.com"]}})
        holonomy.reset_kms_stats()
        try:
            holonomy.write_iceberg(t_void, batch, purpose="etl", user_context="admin", contract_json=contract_str)
            raise AssertionError("Expected NotImplementedError for VoidTransform")
        except NotImplementedError:
            pass
        assert holonomy.kms_stats()["wrap_calls"] == 0

        # 2. Policy-encrypted partition column -> ValueError, 0 KMS calls, 0 staged files.
        t_enc = catalog.create_table(
            "analytics.t_enc",
            schema=schema,
            partition_spec=PartitionSpec(PartitionField(2, 1000, IdentityTransform(), "reg")),
        )
        try:
            holonomy.write_iceberg(t_enc, batch, purpose="etl", user_context="admin", contract_json=contract_str)
            raise AssertionError("Expected ValueError for encrypted partition column")
        except ValueError as exc:
            assert "policy-encrypted" in str(exc)
        assert holonomy.kms_stats()["wrap_calls"] == 0
        assert list((warehouse / "analytics" / "t_enc").glob("**/*.parquet")) == []

        # 3. max_partitions <= 0 and bool -> ValueError, 0 KMS calls.
        for bad_cap in (0, -5, False, True):
            try:
                holonomy.write_iceberg(t_enc, batch, purpose="etl", user_context="admin", contract_json=contract_str, max_partitions=bad_cap)
                raise AssertionError(f"Expected ValueError for max_partitions={{bad_cap!r}}")
            except ValueError:
                pass
        assert holonomy.kms_stats()["wrap_calls"] == 0

        # 4. 0-row input and > max_partitions on unencrypted partition column -> ValueError, 0 KMS calls.
        t_ok = catalog.create_table(
            "analytics.t_ok",
            schema=schema,
            partition_spec=PartitionSpec(PartitionField(1, 1000, IdentityTransform(), "id_p")),
        )
        empty = batch.slice(0, 0)
        try:
            holonomy.write_iceberg(t_ok, empty, purpose="etl", user_context="admin", contract_json=contract_str)
            raise AssertionError("Expected ValueError for empty input")
        except ValueError:
            pass

        try:
            holonomy.write_iceberg(t_ok, batch, purpose="etl", user_context="admin", contract_json=contract_str, max_partitions=2)
            raise AssertionError("Expected ValueError for exceeding max_partitions=2")
        except ValueError as exc:
            assert "max_partitions" in str(exc)
        assert holonomy.kms_stats()["wrap_calls"] == 0
        assert list((warehouse / "analytics" / "t_ok").glob("**/*.parquet")) == []
        """,
        cwd=tmp_path,
    )


def test_partitioned_record_batch_reader_atomic_overwrite_and_cleanup(tmp_path):
    key_dir, policy_dir, pk = _setup_env(tmp_path)
    contract = json.dumps(
        {
            "name": "analytics.stream_part",
            "version": "1.0",
            "columns": [
                {"name": "id", "type": "int64", "required": True},
                {"name": "region", "type": "string", "required": True},
                {"name": "email", "type": "string", "required": True, "tags": ["pii"]},
            ],
        }
    )

    _run_isolated(
        f"""
        from pathlib import Path
        from unittest.mock import patch
        import pyarrow as pa
        from pyiceberg.catalog.sql import SqlCatalog
        from pyiceberg.exceptions import CommitFailedException
        from pyiceberg.partitioning import PartitionField, PartitionSpec
        from pyiceberg.schema import Schema
        from pyiceberg.transforms import IdentityTransform
        from pyiceberg.types import LongType, NestedField, StringType
        import holonomy

        holonomy.init(
            kms_provider="keyfile",
            kms_key_id="local://ice_kek",
            kms_key_dir={str(key_dir)!r},
            policy_bucket={policy_dir.as_uri()!r},
            public_key={pk!r},
            identity_provider="declared",
            ignore_config_files=True,
        )

        warehouse = Path({str(tmp_path / "warehouse")!r})
        warehouse.mkdir(parents=True, exist_ok=True)
        catalog = SqlCatalog("local", uri=f"sqlite:///{tmp_path / 'catalog.db'}", warehouse=str(warehouse))
        catalog.create_namespace("analytics")
        schema = Schema(
            NestedField(1, "id", LongType(), required=True),
            NestedField(2, "region", StringType(), required=True),
            NestedField(3, "email", StringType(), required=True),
        )
        spec = PartitionSpec(PartitionField(2, 1000, IdentityTransform(), "region"))
        table = catalog.create_table("analytics.stream_part", schema=schema, partition_spec=spec)
        contract_str = {contract!r}

        s = pa.schema([("id", pa.int64()), ("region", pa.string()), ("email", pa.string())])
        b1 = pa.record_batch({{"id": [1, 2], "region": ["us", "eu"], "email": ["a@x.com", "b@x.com"]}}, schema=s)
        b2 = pa.record_batch({{"id": [3], "region": ["us"], "email": ["c@x.com"]}}, schema=s)
        reader = pa.RecordBatchReader.from_batches(s, [b1, b2])

        res_app = holonomy.write_iceberg(
            table,
            reader,
            mode="append",
            purpose="etl",
            user_context="admin",
            contract_json=contract_str,
            key_material_format="pkmt1",
            master_key_id="local://ice_kek",
        )
        assert res_app["total_records"] == 3
        assert len(res_app["files"]) == 2
        snaps_after_append = len(list(table.snapshots()))

        # Full-table atomic overwrite replaces all previous partitions in ONE OVERWRITE snapshot.
        ov_batch = pa.record_batch({{"id": [99], "region": ["ap"], "email": ["z@x.com"]}}, schema=s)
        res_ov = holonomy.write_iceberg(
            table,
            ov_batch,
            mode="overwrite",
            purpose="etl",
            user_context="admin",
            contract_json=contract_str,
            key_material_format="pkmt1",
            master_key_id="local://ice_kek",
        )
        assert len(list(table.snapshots())) == snaps_after_append + 1
        assert table.current_snapshot().summary.operation.value == "overwrite"
        out = holonomy.read_iceberg(table, purpose="audit", user_context="admin", contract_json=contract_str)
        assert out.column("id").to_pylist() == [99]
        assert out.column("region").to_pylist() == ["ap"]

        # Definite pre-commit error deletes ALL staged partition files.
        data_dir = warehouse / "analytics" / "stream_part" / "data"
        before_fail = set(data_dir.glob("**/*.parquet"))
        with patch.object(type(table), "transaction", side_effect=CommitFailedException("conflict")):
            try:
                holonomy.write_iceberg(table, b1, purpose="etl", user_context="admin", contract_json=contract_str, key_material_format="pkmt1", master_key_id="local://ice_kek")
                raise AssertionError("Expected CommitFailedException")
            except CommitFailedException:
                pass
        assert set(data_dir.glob("**/*.parquet")) == before_fail

        # Overlapping multi-batch max_partitions boundary: cap=2 with batch1=[us], batch2=[us, eu] MUST PASS.
        b_us = pa.record_batch({{"id": [1], "region": ["us"], "email": ["a@x.com"]}}, schema=s)
        b_useu = pa.record_batch({{"id": [2, 3], "region": ["us", "eu"], "email": ["b@x.com", "c@x.com"]}}, schema=s)
        overlap_reader = pa.RecordBatchReader.from_batches(s, [b_us, b_useu])
        res_overlap = holonomy.write_iceberg(
            table,
            overlap_reader,
            mode="append",
            purpose="etl",
            user_context="admin",
            contract_json=contract_str,
            key_material_format="pkmt1",
            master_key_id="local://ice_kek",
            max_partitions=2,
        )
        assert len(res_overlap["files"]) == 2
        before_ambiguous = set(data_dir.glob("**/*.parquet"))

        # Ambiguous CommitStateUnknownException error MUST NOT delete staged partition files.
        from pyiceberg.exceptions import CommitStateUnknownException
        with patch.object(type(table), "transaction", side_effect=CommitStateUnknownException("ambiguous commit")):
            try:
                holonomy.write_iceberg(table, b1, purpose="etl", user_context="admin", contract_json=contract_str, key_material_format="pkmt1", master_key_id="local://ice_kek")
                raise AssertionError("Expected CommitStateUnknownException")
            except CommitStateUnknownException:
                pass
        after_timeout = set(data_dir.glob("**/*.parquet"))
        assert len(after_timeout - before_ambiguous) == 2, f"Expected 2 preserved staged files, got {{after_timeout - before_ambiguous}}"
        """,
        cwd=tmp_path,
    )
