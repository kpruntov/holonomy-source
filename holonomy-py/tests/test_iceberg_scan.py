import json
import subprocess
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest
import holonomy


def _run_py_isolated(script: str, cwd: Path, env_overrides: dict[str, str] | None = None):
    import os

    env = os.environ.copy()
    if env_overrides:
        env.update(env_overrides)
    proc = subprocess.run(
        [sys.executable, "-c", script],
        cwd=str(cwd),
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, (
        f"Subprocess failed (rc={proc.returncode}).\nSTDOUT:\n{proc.stdout}\nSTDERR:\n{proc.stderr}"
    )
    return proc


def test_missing_pyiceberg_error_and_plain_parquet_unaffected(monkeypatch):
    monkeypatch.setitem(sys.modules, "pyiceberg", None)

    assert hasattr(holonomy, "read")
    assert hasattr(holonomy, "scan")
    assert hasattr(holonomy, "write")
    assert hasattr(holonomy, "Writer")

    with pytest.raises(ImportError, match=r"holonomy\[iceberg\]"):
        holonomy.iceberg.scan(SimpleNamespace())


def test_extract_vended_s3_config_variants():
    full_table = SimpleNamespace(
        properties={},
        io=SimpleNamespace(
            properties={
                "s3.access-key-id": "ASIATESTKEY",
                "s3.secret-access-key": "test-secret",
                "s3.session-token": "sts-token-xyz",
                "s3.endpoint": "http://127.0.0.1:9000",
                "s3.region": "eu-west-1",
            }
        ),
    )
    extracted = holonomy.iceberg.extract_vended_s3_config(full_table)
    assert extracted == {
        "access_key_id": "ASIATESTKEY",
        "secret_access_key": "test-secret",
        "session_token": "sts-token-xyz",
        "endpoint": "http://127.0.0.1:9000",
        "region": "eu-west-1",
    }

    no_creds_table = SimpleNamespace(properties={}, io=SimpleNamespace(properties={}))
    assert holonomy.iceberg.extract_vended_s3_config(no_creds_table) is None

    half_creds_table = SimpleNamespace(
        properties={},
        io=SimpleNamespace(properties={"s3.access-key-id": "ONLY_KEY"}),
    )
    with pytest.raises(ValueError, match="Incomplete vended S3 credentials"):
        holonomy.iceberg.extract_vended_s3_config(half_creds_table)


def test_sql_catalog_e2e_scan_with_schema_evolution_and_rbac(tmp_path):
    policy_dir = tmp_path / ".holonomy" / "policies"
    policy_dir.mkdir(parents=True)
    (policy_dir / "policy.json").write_text(
        json.dumps(
            {
                "version": "1.0",
                "principals": {
                    "analyst": {"tag_masks": {"pii": "REDACT"}},
                    "admin": {"tag_masks": {"pii": "PLAINTEXT"}},
                },
                "encryption": {"required_tags": ["pii"]},
            }
        )
    )

    contract = {
        "name": "analytics.users",
        "version": "1.0",
        "columns": [
            {"name": "id", "type": "int64", "required": True},
            {"name": "cust_email", "type": "string", "required": True, "tags": ["pii"]},
            {"name": "email", "type": "string", "required": False, "tags": ["pii"]},
            {"name": "country", "type": "string", "required": False},
        ],
    }

    script = f"""
import json
from pathlib import Path
import pyarrow as pa
from pyiceberg.catalog.sql import SqlCatalog
from pyiceberg.schema import Schema
from pyiceberg.types import LongType, NestedField, StringType
import holonomy

holonomy.init(
    kms_provider="mock",
    kms_key_id="mock-iceberg-key",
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

v1_schema = Schema(
    NestedField(field_id=1, name="id", field_type=LongType(), required=True),
    NestedField(field_id=2, name="cust_email", field_type=StringType(), required=True),
)
table = catalog.create_table("analytics.users", schema=v1_schema)

batch_v1 = pa.record_batch({{"id": [1, 2], "cust_email": ["alice@x.com", "bob@x.com"]}})
res = holonomy.iceberg.append(
    table,
    batch_v1,
    purpose="etl",
    user_context="admin",
    contract_json={json.dumps(contract)!r},
    key_material_format="pkmt1",
    master_key_id="mock-iceberg-key",
)
assert res["total_records"] == 2
assert res["snapshot_id"] is not None

# Evolve Iceberg schema: rename cust_email -> email (field_id=2 remains intact!) and add country (field_id=3)
with table.update_schema() as upd:
    upd.rename_column("cust_email", "email")
    upd.add_column("country", StringType())

table = catalog.load_table("analytics.users")

# Scan as analyst -> email masked as ***, evolved missing country is null-filled
reader = holonomy.iceberg.scan(
    table,
    purpose="reporting",
    user_context="analyst",
    contract_json={json.dumps(contract)!r},
)
tbl_analyst = reader.read_all()
assert tbl_analyst.num_rows == 2
assert tbl_analyst.column("email").to_pylist() == ["***", "***"]
assert tbl_analyst.column("country").to_pylist() == [None, None]

# Read as admin -> plaintext decrypted across historical column rename
tbl_admin = holonomy.read_iceberg(
    table,
    columns=["id", "email"],
    purpose="audit",
    user_context="admin",
    contract_json={json.dumps(contract)!r},
)
assert tbl_admin.column("id").to_pylist() == [1, 2]
assert tbl_admin.column("email").to_pylist() == ["alice@x.com", "bob@x.com"]

# Unauthorized caller must fail closed
try:
    holonomy.iceberg.scan(table, purpose="reporting", user_context="unknown_role")
    raise AssertionError("Expected RuntimeError for unauthorized role")
except RuntimeError:
    pass
"""
    _run_py_isolated(script, cwd=tmp_path)


def test_iceberg_scan_mor_positional_delete_and_unsupported_residual(tmp_path):
    policy_dir = tmp_path / ".holonomy" / "policies"
    policy_dir.mkdir(parents=True)
    (policy_dir / "policy.json").write_text(
        json.dumps(
            {
                "version": "1.0",
                "principals": {"analyst": {"tag_masks": {"pii": "REDACT"}}},
                "encryption": {"required_tags": ["pii"]},
            }
        )
    )

    contract = {
        "name": "analytics.items",
        "version": "1.0",
        "columns": [
            {"name": "id", "type": "int64", "required": True},
            {"name": "secret_code", "type": "string", "required": True, "tags": ["pii"]},
        ],
    }

    script = f"""
import json
from pathlib import Path
from types import SimpleNamespace
import pyarrow as pa
import pyarrow.parquet as pq
from pyiceberg.catalog.sql import SqlCatalog
from pyiceberg.expressions import AlwaysTrue, And, EqualTo, GreaterThan
from pyiceberg.manifest import DataFileContent, FileFormat
from pyiceberg.schema import Schema
from pyiceberg.types import LongType, NestedField, StringType
import holonomy

holonomy.init(
    kms_provider="mock",
    kms_key_id="mock-key",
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
    NestedField(field_id=1, name="id", field_type=LongType(), required=True),
    NestedField(field_id=2, name="secret_code", field_type=StringType(), required=True),
)
table = catalog.create_table("analytics.items", schema=schema)
batch = pa.record_batch({{"id": [10, 20, 30], "secret_code": ["s1", "s2", "s3"]}})
commit = holonomy.iceberg.append(
    table,
    batch,
    purpose="etl",
    user_context="analyst",
    contract_json={json.dumps(contract)!r},
    key_material_format="pkmt1",
    master_key_id="mock-key",
)
data_uri = commit["files"][0]["file_uri"]

# Write a v2 Iceberg positional delete Parquet file removing row position 1 (id=20)
pos_del_path = warehouse / "pos-del.parquet"
pos_del_schema = pa.schema([
    pa.field("file_path", pa.string(), nullable=False, metadata={{"PARQUET:field_id": "2147483546"}}),
    pa.field("pos", pa.int64(), nullable=False, metadata={{"PARQUET:field_id": "2147483545"}}),
])
pq.write_table(pa.table({{"file_path": [data_uri], "pos": [1]}}, schema=pos_del_schema), pos_del_path)

# Wrap real PyIceberg table to inject the MoR FileScanTask with positional delete file
orig_scan = table.scan
def scan_with_pos_del(**kwargs):
    real_scan = orig_scan(**kwargs)
    tasks = list(real_scan.plan_files())
    del_descriptor = SimpleNamespace(
        file_path=str(pos_del_path),
        file_format=FileFormat.PARQUET,
        content=DataFileContent.POSITION_DELETES,
        equality_ids=[],
    )
    wrapped_tasks = [SimpleNamespace(file=t.file, delete_files=[del_descriptor], residual=AlwaysTrue()) for t in tasks]
    return SimpleNamespace(plan_files=lambda: wrapped_tasks)

mor_table = SimpleNamespace(
    name=table.name,
    location=table.location,
    schema=table.schema,
    properties=table.properties,
    io=table.io,
    scan=scan_with_pos_del,
)

result_tbl = holonomy.iceberg.read(
    mor_table,
    purpose="reporting",
    user_context="analyst",
    contract_json={json.dumps(contract)!r},
)
assert result_tbl.column("id").to_pylist() == [10, 30]
assert result_tbl.column("secret_code").to_pylist() == ["***", "***"]

# Non-trivial unsupported residual expression must fail closed with NotImplementedError
def scan_with_complex_residual(**kwargs):
    real_scan = orig_scan(**kwargs)
    tasks = list(real_scan.plan_files())
    complex_expr = And(EqualTo("id", 10), GreaterThan("id", 5))
    return SimpleNamespace(plan_files=lambda: [SimpleNamespace(file=t.file, delete_files=[], residual=complex_expr) for t in tasks])

bad_residual_table = SimpleNamespace(
    name=table.name,
    location=table.location,
    schema=table.schema,
    properties=table.properties,
    io=table.io,
    scan=scan_with_complex_residual,
)
try:
    holonomy.iceberg.scan(bad_residual_table, purpose="reporting", user_context="analyst")
    raise AssertionError("Expected NotImplementedError on unsupported residual expression")
except NotImplementedError:
    pass
"""
    _run_py_isolated(script, cwd=tmp_path)
