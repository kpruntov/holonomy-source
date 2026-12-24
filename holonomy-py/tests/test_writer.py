import json
import os
from pathlib import Path
import pyarrow as pa
import pyarrow.parquet as pq
import pytest
import holonomy
from _policy_helpers import make_ed25519_keypair, write_signed_policy


def test_writer_context_manager(tmp_path, monkeypatch):
    policy_dir = tmp_path / "policies"
    sk, pk = make_ed25519_keypair(bytes([51]) * 32)
    write_signed_policy(
        policy_dir,
        sk,
        {
            "version": "1.0",
            "principals": {"test-user": {"column_masks": {"name": "PLAINTEXT"}}},
            "encryption": {"required_columns": ["name"]},
        },
    )

    monkeypatch.setenv("HOLONOMY_PUBLIC_KEY", pk)
    monkeypatch.setenv("HOLONOMY_KMS_PROVIDER", "mock")
    monkeypatch.setenv("HOLONOMY_POLICY_BUCKET", policy_dir.as_uri())
    monkeypatch.setenv("HOLONOMY_IDENTITY_PROVIDER", "mock")

    schema = pa.schema([("id", pa.int32()), ("name", pa.string())])
    batch1 = pa.RecordBatch.from_arrays(
        [pa.array([1, 2]), pa.array(["alice", "bob"])], schema=schema
    )
    batch2 = pa.RecordBatch.from_arrays(
        [pa.array([3, 4]), pa.array(["charlie", "david"])], schema=schema
    )

    contract = {
        "name": "test_contract",
        "domain": "test",
        "dataset": "users",
        "version": "1.0",
        "columns": [
            {"name": "id", "type": "int32", "nullable": False, "required": True},
            {"name": "name", "type": "string", "nullable": False, "required": True},
        ],
    }

    out_path = (tmp_path / "test_writer_output.parquet").resolve()
    target = out_path.as_uri()

    with holonomy.Writer(
        target=target,
        user_context="test-user",
        purpose="testing context manager",
        contract_json=json.dumps(contract),
    ) as writer:
        writer.write_batch(batch1)
        writer.write_batch(batch2)

    assert out_path.exists()
    pf = pq.ParquetFile(out_path)
    assert pf.metadata.num_rows == 4
    assert pf.schema_arrow.names == ["id", "name"]
    with pytest.raises(OSError, match="decrypt|encrypted"):
        pq.read_table(out_path)
