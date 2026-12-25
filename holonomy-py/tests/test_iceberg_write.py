import json
import subprocess
import sys
from pathlib import Path


def _run_py_isolated(script: str, cwd: Path):
    proc = subprocess.run(
        [sys.executable, "-c", script],
        cwd=str(cwd),
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, (
        f"Subprocess failed (rc={proc.returncode}).\nSTDOUT:\n{proc.stdout}\nSTDERR:\n{proc.stderr}"
    )
    return proc


def test_iceberg_append_and_overwrite_with_contract_enforcement(tmp_path):
    from _policy_helpers import make_ed25519_keypair, write_signed_policy

    policy_dir = tmp_path / ".holonomy" / "policies"
    sk, pk = make_ed25519_keypair(bytes([91]) * 32)
    write_signed_policy(
        policy_dir,
        sk,
        {
            "version": "1.0",
            "principals": {
                "admin": {"tag_masks": {"pii": "PLAINTEXT"}},
            },
            "encryption": {"required_tags": ["pii"]},
        },
    )

    contract = {
        "name": "analytics.orders",
        "version": "1.0",
        "columns": [
            {"name": "order_id", "type": "int64", "required": True},
            {
                "name": "customer_email",
                "type": "string",
                "required": True,
                "tags": ["pii"],
                "regex": r"^[^@]+@[^@]+$",
            },
        ],
    }

    script = f"""
from pathlib import Path
import pyarrow as pa
from pyiceberg.catalog.sql import SqlCatalog
from pyiceberg.schema import Schema
from pyiceberg.types import LongType, NestedField, StringType
import holonomy

holonomy.init(
    kms_provider="mock",
    kms_key_id="mock-orders-key",
    policy_bucket={policy_dir.as_uri()!r},
    public_key={pk!r},
    identity_provider="mock",
)

warehouse = Path({str(tmp_path / "warehouse")!r})
warehouse.mkdir(parents=True, exist_ok=True)
catalog = SqlCatalog("local", **{{
    "uri": f"sqlite:///{tmp_path / 'catalog.db'}",
    "warehouse": str(warehouse),
}})
catalog.create_namespace("analytics")

schema = Schema(
    NestedField(field_id=1, name="order_id", field_type=LongType(), required=True),
    NestedField(field_id=2, name="customer_email", field_type=StringType(), required=True),
)
table = catalog.create_table("analytics.orders", schema=schema)
contract_str = {json.dumps(contract)!r}

# 1. Invalid batch MUST fail contract linting BEFORE writing any file or creating a snapshot
bad_batch = pa.record_batch({{"order_id": [1], "customer_email": ["not-an-email"]}})
try:
    holonomy.iceberg.append(
        table,
        bad_batch,
        purpose="etl",
        user_context="admin",
        contract_json=contract_str,
    )
    raise AssertionError("Expected RuntimeError for contract regex failure")
except RuntimeError as exc:
    assert "RegexViolation" in str(exc) or "Lint" in str(exc)

# H6: Incompatible types MUST fail closed with TypeMismatch (never silently coerced by PyIceberg cast)
wrong_type_batch = pa.record_batch({{"order_id": ["101"], "customer_email": ["a@shop.com"]}})
try:
    holonomy.iceberg.append(
        table,
        wrong_type_batch,
        purpose="etl",
        user_context="admin",
        contract_json=contract_str,
    )
    raise AssertionError("Expected RuntimeError for TypeMismatch")
except RuntimeError as exc:
    assert "TypeMismatch" in str(exc)

assert table.current_snapshot() is None
data_files_after_abort = list((warehouse / "analytics" / "orders").glob("**/*.parquet"))
assert data_files_after_abort == []

# 2. M5: overwrite() on empty table succeeds cleanly with a single snapshot and supports `batch=` kwarg (L1)
empty_overwrite_batch = pa.record_batch({{"order_id": [50], "customer_email": ["seed@shop.com"]}})
res_0 = holonomy.write_iceberg(
    table,
    batch=empty_overwrite_batch,
    mode="overwrite",
    purpose="etl",
    user_context="admin",
    contract_json=contract_str,
)
assert res_0["operation"] == "overwrite"
snap_0 = res_0["snapshot_id"]
assert len(list(table.snapshots())) == 1

# 3. Valid append commits atomic encrypted snapshot #2 with non-encrypted manifest bounds (H5)
batch_1 = pa.record_batch({{"order_id": [101, 102], "customer_email": ["a@shop.com", "b@shop.com"]}})
res_1 = holonomy.write_iceberg(
    table,
    batch_1,
    mode="append",
    purpose="etl",
    user_context="admin",
    contract_json=contract_str,
)
assert res_1["operation"] == "append"
assert res_1["total_records"] == 2
assert res_1["files"][0]["encrypted_columns"] == ["customer_email"]
snap_1 = res_1["snapshot_id"]
assert snap_1 != snap_0

# H5: Inspect Iceberg manifest entries: plaintext order_id (field_id=1) has bounds, encrypted email (field_id=2) does NOT
from pyiceberg.conversions import from_bytes
from pyiceberg.types import LongType
snap = table.current_snapshot()
manifest_entries = [
    e
    for m in snap.manifests(table.io)
    for e in m.fetch_manifest_entry(table.io, discard_deleted=True)
]
entry_for_batch1 = [e for e in manifest_entries if e.data_file.file_path == res_1["files"][0]["file_uri"]][0]
assert from_bytes(LongType(), entry_for_batch1.data_file.lower_bounds[1]) == 101
assert from_bytes(LongType(), entry_for_batch1.data_file.upper_bounds[1]) == 102
assert 2 not in (entry_for_batch1.data_file.lower_bounds or {{}})
assert 2 not in (entry_for_batch1.data_file.upper_bounds or {{}})

# 4. Second append commits snapshot #3 combining rows across snapshots
batch_2 = pa.table({{"order_id": [103], "customer_email": ["c@shop.com"]}})
res_2 = holonomy.iceberg.append(
    table,
    batch=batch_2,
    purpose="etl",
    user_context="admin",
    contract_json=contract_str,
)
assert res_2["snapshot_id"] != snap_1

after_append = holonomy.iceberg.read(
    table,
    purpose="audit",
    user_context="admin",
    contract_json=contract_str,
)
assert sorted(after_append.column("order_id").to_pylist()) == [50, 101, 102, 103]

# 5. M5: Atomic overwrite produces ONE single OVERWRITE snapshot (not DELETE + APPEND)
snaps_before = len(list(table.snapshots()))
batch_3 = pa.record_batch({{"order_id": [201], "customer_email": ["only@shop.com"]}})
res_3 = holonomy.write_iceberg(
    table,
    batch_3,
    mode="overwrite",
    purpose="etl",
    user_context="admin",
    contract_json=contract_str,
)
assert res_3["operation"] == "overwrite"
assert res_3["snapshot_id"] != res_2["snapshot_id"]
assert len(list(table.snapshots())) == snaps_before + 1
assert table.current_snapshot().summary.operation.value == "overwrite"

after_overwrite = holonomy.read_iceberg(
    table,
    purpose="audit",
    user_context="admin",
    contract_json=contract_str,
)
assert after_overwrite.column("order_id").to_pylist() == [201]
assert after_overwrite.column("customer_email").to_pylist() == ["only@shop.com"]
"""
    _run_py_isolated(script, cwd=tmp_path)


def test_iceberg_streaming_multibatch_abort_and_binary_timestamptz(tmp_path):
    from _policy_helpers import make_ed25519_keypair, write_signed_policy

    # M7 + H7 + H6: multi-batch streaming RecordBatchReader, late-batch failure cleanup, Binary & Timestamptz
    policy_dir = tmp_path / ".holonomy" / "policies"
    sk, pk = make_ed25519_keypair(bytes([92]) * 32)
    write_signed_policy(
        policy_dir,
        sk,
        {
            "version": "1.0",
            "principals": {"admin": {"tag_masks": {"pii": "PLAINTEXT"}}},
            "encryption": {"required_tags": ["pii"]},
        },
    )

    contract = {
        "name": "analytics.stream_events",
        "version": "1.0",
        "columns": [
            {"name": "id", "type": "int64", "required": True},
            {"name": "payload", "type": "binary", "required": True},
            {"name": "ts", "type": "timestamptz", "required": True},
            {
                "name": "email",
                "type": "string",
                "required": True,
                "tags": ["pii"],
                "regex": r"^[^@]+@[^@]+$",
            },
        ],
    }

    script = f"""
from datetime import datetime, timezone
from pathlib import Path
import pyarrow as pa
from pyiceberg.catalog.sql import SqlCatalog
from pyiceberg.schema import Schema
from pyiceberg.types import BinaryType, LongType, NestedField, StringType, TimestamptzType
import holonomy

holonomy.init(
    kms_provider="mock",
    kms_key_id="mock-stream-key",
    policy_bucket={policy_dir.as_uri()!r},
    public_key={pk!r},
    identity_provider="mock",
)

warehouse = Path({str(tmp_path / "warehouse")!r})
warehouse.mkdir(parents=True, exist_ok=True)
catalog = SqlCatalog("local", **{{
    "uri": f"sqlite:///{tmp_path / 'catalog.db'}",
    "warehouse": str(warehouse),
}})
catalog.create_namespace("analytics")

schema = Schema(
    NestedField(field_id=1, name="id", field_type=LongType(), required=True),
    NestedField(field_id=2, name="payload", field_type=BinaryType(), required=True),
    NestedField(field_id=3, name="ts", field_type=TimestamptzType(), required=True),
    NestedField(field_id=4, name="email", field_type=StringType(), required=True),
)
table = catalog.create_table("analytics.stream_events", schema=schema)
contract_str = {json.dumps(contract)!r}
t0 = datetime(2026, 1, 2, 3, 4, 5, tzinfo=timezone.utc)

stream_schema = pa.schema([
    pa.field("id", pa.int64()),
    pa.field("payload", pa.binary()),
    pa.field("ts", pa.timestamp("us", tz="UTC")),
    pa.field("email", pa.string()),
])

# 1. Batch 1 passes, batch 2 fails regex -> abort and clean up temp/data files atomically
b_ok = pa.record_batch({{"id": [1], "payload": [b"abc"], "ts": [t0], "email": ["ok@x.com"]}}, schema=stream_schema)
b_bad = pa.record_batch({{"id": [2], "payload": [b"def"], "ts": [t0], "email": ["invalid"]}}, schema=stream_schema)
bad_reader = pa.RecordBatchReader.from_batches(stream_schema, [b_ok, b_bad])

try:
    holonomy.iceberg.append(table, bad_reader, purpose="etl", user_context="admin", contract_json=contract_str)
    raise AssertionError("Expected RuntimeError when late batch violates regex")
except RuntimeError as exc:
    assert "RegexViolation" in str(exc)

assert table.current_snapshot() is None
leftover = list((warehouse / "analytics" / "stream_events").glob("**/*"))
assert all(f.is_dir() or f.suffix == ".json" for f in leftover), f"Leftover artifacts: {{leftover}}"

# 2. Multi-batch streaming append writes one combined Parquet file and reads back Binary + Timestamptz
b_ok2 = pa.record_batch({{"id": [2], "payload": [b"xyz"], "ts": [t0], "email": ["two@x.com"]}}, schema=stream_schema)
good_reader = pa.RecordBatchReader.from_batches(stream_schema, [b_ok, b_ok2])
res = holonomy.iceberg.append(table, good_reader, purpose="etl", user_context="admin", contract_json=contract_str)
assert res["total_records"] == 2

out = holonomy.read_iceberg(table, purpose="audit", user_context="admin", contract_json=contract_str)
assert out.column("id").to_pylist() == [1, 2]
assert out.column("payload").to_pylist() == [b"abc", b"xyz"]
assert out.column("email").to_pylist() == ["ok@x.com", "two@x.com"]
"""
    _run_py_isolated(script, cwd=tmp_path)


def test_iceberg_write_rejects_void_partition_transform_fail_closed(tmp_path):
    script = f"""
from pathlib import Path
import pyarrow as pa
from pyiceberg.catalog.sql import SqlCatalog
from pyiceberg.partitioning import PartitionField, PartitionSpec
from pyiceberg.schema import Schema
from pyiceberg.transforms import VoidTransform
from pyiceberg.types import LongType, NestedField, StringType
import holonomy

warehouse = Path({str(tmp_path / "warehouse")!r})
warehouse.mkdir(parents=True, exist_ok=True)
catalog = SqlCatalog("local", **{{
    "uri": f"sqlite:///{tmp_path / 'catalog.db'}",
    "warehouse": str(warehouse),
}})
catalog.create_namespace("analytics")

schema = Schema(
    NestedField(field_id=1, name="id", field_type=LongType(), required=True),
    NestedField(field_id=2, name="region", field_type=StringType(), required=True),
)
spec = PartitionSpec(PartitionField(source_id=2, field_id=1000, transform=VoidTransform(), name="region_void"))
table = catalog.create_table("analytics.void_partitioned", schema=schema, partition_spec=spec)

batch = pa.record_batch({{"id": [1], "region": ["us"]}})
try:
    holonomy.iceberg.append(table, batch, purpose="etl", user_context="admin")
    raise AssertionError("Expected NotImplementedError for VoidTransform partitioned table write")
except NotImplementedError:
    pass
"""
    _run_py_isolated(script, cwd=tmp_path)


def test_iceberg_write_rejects_local_path_escape_and_symlink_escape(tmp_path):
    from _policy_helpers import make_ed25519_keypair, write_signed_policy

    policy_dir = tmp_path / "policies"
    sk, pk = make_ed25519_keypair(bytes([93]) * 32)
    write_signed_policy(
        policy_dir,
        sk,
        {"version": "1.0", "principals": {}, "encryption": {"mode": "guardrail_only"}},
    )

    table_dir = (tmp_path / "warehouse" / "tbl").resolve()
    (table_dir / "data").mkdir(parents=True, exist_ok=True)
    outside_dir = (tmp_path / "outside").resolve()
    outside_dir.mkdir(parents=True, exist_ok=True)
    symlink_dir = table_dir / "data" / "evil_link"
    symlink_dir.symlink_to(outside_dir)

    outside_uri = (outside_dir / "escape.parquet").as_uri()
    dotdot_uri = f"{table_dir.as_uri()}/data/../../outside/escape.parquet"
    symlink_uri = (symlink_dir / "sym_escape.parquet").as_uri()
    contract = json.dumps(
        {
            "name": "tbl",
            "version": "1.0",
            "columns": [{"name": "id", "type": "int64", "required": True}],
        }
    )

    script = f"""
import json
import pyarrow as pa
import holonomy
from holonomy._holonomy import iceberg_write_data_file

holonomy.init(
    kms_provider="none",
    policy_bucket={policy_dir.as_uri()!r},
    public_key={pk!r},
    identity_provider="declared",
)

schema = pa.schema([pa.field("id", pa.int64())])
for bad_uri in ({outside_uri!r}, {dotdot_uri!r}, {symlink_uri!r}):
    reader = pa.RecordBatchReader.from_batches(schema, [pa.record_batch({{"id": [1]}}, schema=schema)])
    try:
        iceberg_write_data_file(
            batch_reader=reader,
            table_identifier="ns.tbl",
            table_location={table_dir.as_uri()!r},
            target_file_uri=bad_uri,
            field_id_map_json=json.dumps({{"id": 1}}),
            user_context="admin",
            purpose="etl",
            contract_json={contract!r},
        )
        raise AssertionError(f"Expected ValueError for escaping URI {{bad_uri}}")
    except ValueError as exc:
        msg = str(exc)
        assert "escapes" in msg or ".." in msg, f"Unexpected error for {{bad_uri}}: {{msg}}"
"""
    _run_py_isolated(script, cwd=tmp_path)
