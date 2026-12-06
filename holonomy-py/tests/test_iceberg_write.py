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
    policy_dir = tmp_path / ".holonomy" / "policies"
    policy_dir.mkdir(parents=True)
    (policy_dir / "policy.json").write_text(
        json.dumps(
            {
                "version": "1.0",
                "principals": {
                    "admin": {"tag_masks": {"pii": "PLAINTEXT"}},
                },
                "encryption": {"required_tags": ["pii"]},
            }
        )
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
    policy_bucket="mock",
    public_key={"0" * 64!r},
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
except RuntimeError:
    pass

assert table.current_snapshot() is None
data_files_after_abort = list((warehouse / "analytics" / "orders").glob("**/*.parquet"))
assert data_files_after_abort == []

# 2. First valid append commits atomic encrypted snapshot #1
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
assert snap_1 is not None

# 3. Second append commits snapshot #2 combining rows across both snapshots
batch_2 = pa.table({{"order_id": [103], "customer_email": ["c@shop.com"]}})
res_2 = holonomy.iceberg.append(
    table,
    batch_2,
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
assert sorted(after_append.column("order_id").to_pylist()) == [101, 102, 103]

# 4. Atomic overwrite replaces active table data cleanly in a single transaction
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


def test_iceberg_write_rejects_partitioned_table_fail_closed(tmp_path):
    script = f"""
from pathlib import Path
import pyarrow as pa
from pyiceberg.catalog.sql import SqlCatalog
from pyiceberg.partitioning import PartitionField, PartitionSpec
from pyiceberg.schema import Schema
from pyiceberg.transforms import IdentityTransform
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
spec = PartitionSpec(PartitionField(source_id=2, field_id=1000, transform=IdentityTransform(), name="region"))
table = catalog.create_table("analytics.partitioned", schema=schema, partition_spec=spec)

batch = pa.record_batch({{"id": [1], "region": ["us"]}})
try:
    holonomy.iceberg.append(table, batch, purpose="etl", user_context="admin")
    raise AssertionError("Expected NotImplementedError for partitioned table write")
except NotImplementedError:
    pass
"""
    _run_py_isolated(script, cwd=tmp_path)
