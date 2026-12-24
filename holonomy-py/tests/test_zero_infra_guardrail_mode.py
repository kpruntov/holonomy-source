"""E2E tests for fchain_015: Guardrail-only unencrypted mode with kms='none'."""
from __future__ import annotations

import json
import os
from pathlib import Path
import subprocess
import sys
import textwrap

from _policy_helpers import make_ed25519_keypair, write_keyfile, write_signed_policy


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


def test_guardrail_only_parquet_writer_and_iceberg_masking_and_oracles(tmp_path):
    policy_dir = tmp_path / "policies"
    warehouse = (tmp_path / "warehouse").resolve()
    warehouse.mkdir(parents=True, exist_ok=True)
    catalog_db = (tmp_path / "catalog.db").resolve()

    policy_sk, policy_pk = make_ed25519_keypair(bytes([31]) * 32)
    write_signed_policy(
        policy_dir,
        policy_sk,
        {
            "version": "1.0",
            "principals": {
                "analyst": {
                    "column_masks": {"email": "REDACT"},
                    "global_row_filters": ["region == 'US'"],
                    "sampling_cap": 1,
                },
                "admin": {"column_masks": {"email": "PLAINTEXT"}},
            },
            "encryption": {"mode": "guardrail_only"},
        },
    )

    out_write = (tmp_path / "g_write.parquet").resolve()
    out_writer = (tmp_path / "g_writer.parquet").resolve()
    contract = json.dumps(
        {
            "name": "g_users",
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
        import pyarrow as pa
        import pyarrow.compute as pc
        import pyarrow.parquet as pq
        from pyiceberg.catalog.sql import SqlCatalog
        from pyiceberg.expressions import EqualTo
        import holonomy

        holonomy.init(
            kms_provider="none",
            policy_bucket={policy_dir.as_uri()!r},
            public_key={policy_pk!r},
            identity_provider="declared",
        )

        schema = pa.schema([
            pa.field("id", pa.int64(), nullable=False),
            pa.field("region", pa.string(), nullable=False),
            pa.field("email", pa.string(), nullable=False),
        ])
        batch = pa.RecordBatch.from_arrays(
            [
                pa.array([1, 2, 3], type=pa.int64()),
                pa.array(["US", "EU", "US"]),
                pa.array(["a@us.com", "b@eu.com", "c@us.com"]),
            ],
            schema=schema,
        )

        # Plain unencrypted write() and Writer() readable by raw pyarrow
        holonomy.write(batch, {out_write.as_uri()!r}, user_context="admin", purpose="etl", contract_json={contract!r})
        with holonomy.Writer({out_writer.as_uri()!r}, user_context="admin", purpose="etl", contract_json={contract!r}) as w:
            w.write_batch(batch)
        assert pq.read_table({str(out_write)!r}).num_rows == 3
        assert pq.read_table({str(out_writer)!r}).num_rows == 3

        # Read enforces RLS + sampling_cap + REDACT masking
        assert holonomy.read({out_write.as_uri()!r}, user_context="analyst", columns_to_read=["email"], purpose="report").to_pylist() == ["***"]
        # Scan enforces caller-filter oracle blocking on masked column using real PyArrow Expression
        email_eq = pc.field("email") == "a@us.com"
        try:
            holonomy.scan({out_write.as_uri()!r}, user_context="analyst", columns_to_read=["id"], filters=email_eq, purpose="report").read_all()
            raise AssertionError("expected caller filter oracle rejection")
        except RuntimeError as exc:
            assert "Caller filter on masked column" in str(exc), exc

        # Iceberg guardrail_only write + scan
        catalog = SqlCatalog("local", uri="sqlite:///{catalog_db}", warehouse={warehouse.as_uri()!r})
        catalog.create_namespace("analytics")
        table = catalog.create_table("analytics.users", schema=schema)
        holonomy.write_iceberg(table, data=batch, mode="append", user_context="admin", purpose="etl", contract_json={contract!r})
        ice_out = holonomy.read_iceberg(table, user_context="analyst", columns=["id", "email"], purpose="report")
        assert ice_out.num_rows == 1
        assert ice_out.column("email").to_pylist() == ["***"]
        try:
            holonomy.read_iceberg(table, user_context="analyst", columns=["id"], row_filter=EqualTo("email", "a@us.com"), purpose="report")
            raise AssertionError("expected Iceberg caller filter oracle rejection")
        except (RuntimeError, pa.ArrowInvalid) as exc:
            assert "Caller filter on masked column" in str(exc), exc

        # Empty-task Iceberg scan must still reject caller oracle filter on masked column
        from types import SimpleNamespace
        from pyiceberg.expressions import AlwaysTrue
        empty_tbl = SimpleNamespace(
            name=table.name,
            location=table.location,
            schema=table.schema,
            properties=table.properties,
            io=table.io,
            scan=lambda **kwargs: SimpleNamespace(row_filter=kwargs.get("row_filter", AlwaysTrue()), plan_files=lambda: []),
        )
        try:
            holonomy.iceberg.scan(empty_tbl, user_context="analyst", columns=["id"], row_filter=EqualTo("email", "a@us.com"), purpose="report")
            raise AssertionError("expected empty-task Iceberg caller filter oracle rejection")
        except RuntimeError as exc:
            assert "Caller filter on masked column" in str(exc), exc
        """,
        cwd=tmp_path,
    )


def test_kms_none_fails_closed_on_omitted_encryption_and_encrypted_parquet(tmp_path):
    policy_dir = tmp_path / "policies"
    key_dir = tmp_path / "keys"
    key_file = write_keyfile(key_dir / "k1.key", "aa" * 32, mode=0o600)
    policy_sk, policy_pk = make_ed25519_keypair(bytes([32]) * 32)
    enc_file = (tmp_path / "enc.parquet").resolve()
    contract = json.dumps(
        {
            "name": "s",
            "version": "1.0",
            "columns": [
                {"name": "id", "type": "int32", "required": True},
                {"name": "email", "type": "string", "required": True, "tags": ["pii"]},
            ],
        }
    )

    # 1. Write encrypted parquet under keyfile KMS
    write_signed_policy(
        policy_dir,
        policy_sk,
        {"version": "1.0", "principals": {"analyst": {}}, "encryption": {"required_tags": ["pii"]}},
    )
    _run_isolated(
        f"""
        import pyarrow as pa
        import holonomy
        holonomy.init(
            kms_provider="keyfile",
            kms_key_id="local://k1",
            kms_key_file={str(key_file)!r},
            policy_bucket={policy_dir.as_uri()!r},
            public_key={policy_pk!r},
            identity_provider="declared",
        )
        batch = pa.RecordBatch.from_arrays([pa.array([1], type=pa.int32()), pa.array(["sec@x.com"])], names=["id", "email"])
        holonomy.write(batch, {enc_file.as_uri()!r}, user_context="analyst", purpose="etl", contract_json={contract!r})
        """,
        cwd=tmp_path,
    )

    # 2. kms=none + omitted encryption MUST fail closed on read, write, and Writer
    write_signed_policy(policy_dir, policy_sk, {"version": "1.0", "principals": {"analyst": {}}})
    out_omitted = (tmp_path / "omitted.parquet").resolve()
    _run_isolated(
        f"""
        import pyarrow as pa
        import holonomy
        holonomy.init(
            kms_provider="none",
            policy_bucket={policy_dir.as_uri()!r},
            public_key={policy_pk!r},
            identity_provider="declared",
        )
        try:
            holonomy.read({enc_file.as_uri()!r}, user_context="analyst", columns_to_read=["id"], purpose="etl")
            raise AssertionError("kms=none must fail closed on omitted encryption (read)")
        except RuntimeError as exc:
            assert "KMS is disabled" in str(exc), exc

        batch = pa.RecordBatch.from_arrays([pa.array([1], type=pa.int32()), pa.array(["sec@x.com"])], names=["id", "email"])
        try:
            holonomy.write(batch, {out_omitted.as_uri()!r}, user_context="analyst", purpose="etl", contract_json={contract!r})
            raise AssertionError("kms=none must fail closed on omitted encryption (write)")
        except RuntimeError as exc:
            assert "KMS is disabled" in str(exc), exc

        try:
            with holonomy.Writer({out_omitted.as_uri()!r}, user_context="analyst", purpose="etl", contract_json={contract!r}) as w:
                w.write_batch(batch)
            raise AssertionError("kms=none must fail closed on omitted encryption (Writer)")
        except RuntimeError as exc:
            assert "KMS is disabled" in str(exc), exc
        """,
        cwd=tmp_path,
    )

    # 3. kms=none + guardrail_only MUST still reject physically encrypted parquet even on public column
    write_signed_policy(
        policy_dir,
        policy_sk,
        {"version": "1.0", "principals": {"analyst": {}}, "encryption": {"mode": "guardrail_only"}},
    )
    _run_isolated(
        f"""
        import holonomy
        holonomy.init(
            kms_provider="none",
            policy_bucket={policy_dir.as_uri()!r},
            public_key={policy_pk!r},
            identity_provider="declared",
        )
        try:
            holonomy.read({enc_file.as_uri()!r}, user_context="analyst", columns_to_read=["id"], purpose="etl")
            raise AssertionError("kms=none must reject encrypted parquet")
        except RuntimeError as exc:
            assert "cannot read an encrypted" in str(exc), exc
        """,
        cwd=tmp_path,
    )
