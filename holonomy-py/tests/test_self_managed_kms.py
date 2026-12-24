"""E2E tests for fchain_013: Self-managed KMS (keyfile, age X25519 write-only, fallback migration, mock guard)."""
from __future__ import annotations

import json
import os
from pathlib import Path
import subprocess
import sys
import textwrap

from _policy_helpers import (
    make_age_keypair,
    make_ed25519_keypair,
    write_keyfile,
    write_signed_policy,
)


def _run_isolated(code: str, cwd: Path, env_extra: dict[str, str] | None = None):
    env = os.environ.copy()
    for k in list(env):
        if k.startswith("HOLONOMY_"):
            env.pop(k, None)
    if env_extra:
        env.update(env_extra)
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


def test_keyfile_dir_aliases_write_writer_read_scan_and_column_isolation(tmp_path):
    policy_dir = tmp_path / "policies"
    key_dir = tmp_path / "keys"
    if os.name == "posix":
        key_dir.mkdir(parents=True, exist_ok=True)
        os.chmod(key_dir, 0o700)
    general_key = write_keyfile(key_dir / "general-v1.key", "11" * 32, mode=0o600)
    write_keyfile(key_dir / "pii-v1.key", "22" * 32, mode=0o400)

    policy_sk, policy_pk = make_ed25519_keypair(bytes([13]) * 32)
    write_signed_policy(
        policy_dir,
        policy_sk,
        {
            "version": "1.0",
            "principals": {
                "producer": {"tag_masks": {"pii": "PLAINTEXT"}},
                "reader": {"tag_masks": {"pii": "REDACT"}},
            },
            "encryption": {
                "required_tags": ["pii"],
                "footer_key_alias": "general",
                "tag_keys": {"pii": "pii_kek"},
            },
        },
    )

    out_write = (tmp_path / "out_write.parquet").resolve()
    out_writer = (tmp_path / "out_writer.parquet").resolve()
    contract = json.dumps(
        {
            "name": "users",
            "version": "1.0",
            "columns": [
                {"name": "id", "type": "int32", "required": True},
                {"name": "email", "type": "string", "required": True, "tags": ["pii"]},
            ],
        }
    )

    write_code = f"""
        import pyarrow as pa
        import pyarrow.parquet as pq
        import holonomy

        holonomy.init(
            kms_provider="keyfile",
            kms_key_id="local://general-v1",
            kms_key_dir={str(key_dir)!r},
            kms_key_aliases={{"general": "local://general-v1", "pii_kek": "local://pii-v1"}},
            policy_bucket={policy_dir.as_uri()!r},
            public_key={policy_pk!r},
            identity_provider="declared",
        )

        schema = pa.schema([("id", pa.int32()), ("email", pa.string())])
        batch = pa.RecordBatch.from_arrays(
            [pa.array([1, 2], type=pa.int32()), pa.array(["a@x.com", "b@x.com"])],
            schema=schema,
        )
        holonomy.write(batch, {out_write.as_uri()!r}, user_context="producer", purpose="etl", contract_json={contract!r})

        with holonomy.Writer({out_writer.as_uri()!r}, user_context="producer", purpose="etl", contract_json={contract!r}) as w:
            w.write_batch(batch)

        for path in ({str(out_write)!r}, {str(out_writer)!r}):
            try:
                pq.read_table(path)
                raise AssertionError(f"raw pyarrow must fail on encrypted {{path}}")
            except OSError:
                pass

        assert holonomy.read({out_write.as_uri()!r}, user_context="reader", columns_to_read=["email"], purpose="report").to_pylist() == ["***", "***"]
        tbl = holonomy.scan({out_writer.as_uri()!r}, user_context="producer", columns_to_read=["id", "email"], purpose="audit").read_all()
        assert tbl.column("email").to_pylist() == ["a@x.com", "b@x.com"]
    """
    _run_isolated(write_code, cwd=tmp_path)

    # Reader holding ONLY general-v1.key MUST fail to decrypt pii-v1 column
    restricted_code = f"""
        import holonomy

        holonomy.init(
            kms_provider="keyfile",
            kms_key_id="local://general-v1",
            kms_key_file={str(general_key)!r},
            policy_bucket={policy_dir.as_uri()!r},
            public_key={policy_pk!r},
            identity_provider="declared",
        )
        try:
            holonomy.read({out_write.as_uri()!r}, user_context="producer", columns_to_read=["email"], purpose="audit")
            raise AssertionError("expected failure without pii-v1 key")
        except RuntimeError:
            pass
    """
    _run_isolated(restricted_code, cwd=tmp_path)


def test_age_write_only_and_keyfile_fallback_migration(tmp_path):
    policy_dir = tmp_path / "policies"
    key_dir = tmp_path / "keys"
    if os.name == "posix":
        key_dir.mkdir(parents=True, exist_ok=True)
        os.chmod(key_dir, 0o700)
    hist_key = write_keyfile(key_dir / "hist-v1.key", "33" * 32, mode=0o600)
    age_secret, age_recipient = make_age_keypair()
    age_id_file = write_keyfile(key_dir / "age_id.txt", age_secret, mode=0o600)

    policy_sk, policy_pk = make_ed25519_keypair(bytes([14]) * 32)
    write_signed_policy(
        policy_dir,
        policy_sk,
        {
            "version": "1.0",
            "principals": {"etl": {"tag_masks": {"pii": "PLAINTEXT"}}},
            "encryption": {"required_tags": ["pii"]},
        },
    )

    hist_file = (tmp_path / "hist.parquet").resolve()
    new_age_file = (tmp_path / "new_age.parquet").resolve()
    contract = json.dumps(
        {
            "name": "mig",
            "version": "1.0",
            "columns": [
                {"name": "id", "type": "int32", "required": True},
                {"name": "email", "type": "string", "required": True, "tags": ["pii"]},
            ],
        }
    )

    # 1. Historical write under local://hist-v1
    _run_isolated(
        f"""
        import pyarrow as pa
        import holonomy
        holonomy.init(
            kms_provider="keyfile",
            kms_key_id="local://hist-v1",
            kms_key_file={str(hist_key)!r},
            policy_bucket={policy_dir.as_uri()!r},
            public_key={policy_pk!r},
            identity_provider="declared",
        )
        batch = pa.RecordBatch.from_arrays([pa.array([1], type=pa.int32()), pa.array(["old@x.com"])], names=["id", "email"])
        holonomy.write(batch, {hist_file.as_uri()!r}, user_context="etl", purpose="etl", contract_json={contract!r})
        """,
        cwd=tmp_path,
    )

    # 2. Write-only age producer + keyfile fallback reads historical & seals new file under age://
    _run_isolated(
        f"""
        import pyarrow as pa
        import holonomy
        holonomy.init(
            kms_provider="age",
            kms_key_id={"age://" + age_recipient!r},
            kms_credential={age_recipient!r},
            kms_fallback_providers=[{{"provider": "keyfile", "key_id": "local://hist-v1", "key_file": {str(hist_key)!r}}}],
            policy_bucket={policy_dir.as_uri()!r},
            public_key={policy_pk!r},
            identity_provider="declared",
        )
        assert holonomy.read({hist_file.as_uri()!r}, user_context="etl", columns_to_read=["email"], purpose="etl").to_pylist() == ["old@x.com"]
        batch = pa.RecordBatch.from_arrays([pa.array([2], type=pa.int32()), pa.array(["new@x.com"])], names=["id", "email"])
        holonomy.write(batch, {new_age_file.as_uri()!r}, user_context="etl", purpose="etl", contract_json={contract!r})
        try:
            holonomy.read({new_age_file.as_uri()!r}, user_context="etl", columns_to_read=["email"], purpose="etl")
            raise AssertionError("write-only age producer must NOT decrypt")
        except RuntimeError:
            pass
        """,
        cwd=tmp_path,
    )

    # 3. Reader with 0600 age identity decrypts cleanly
    _run_isolated(
        f"""
        import holonomy
        holonomy.init(
            kms_provider="age",
            kms_key_id={"age://" + age_recipient!r},
            kms_key_file={str(age_id_file)!r},
            policy_bucket={policy_dir.as_uri()!r},
            public_key={policy_pk!r},
            identity_provider="declared",
        )
        assert holonomy.read({new_age_file.as_uri()!r}, user_context="etl", columns_to_read=["email"], purpose="etl").to_pylist() == ["new@x.com"]
        """,
        cwd=tmp_path,
    )


def test_mock_kms_refuses_non_localhost_s3_target(tmp_path):
    policy_dir = tmp_path / "policies"
    policy_sk, policy_pk = make_ed25519_keypair(bytes([15]) * 32)
    write_signed_policy(
        policy_dir,
        policy_sk,
        {"version": "1.0", "principals": {}, "encryption": {"mode": "guardrail_only"}},
    )
    _run_isolated(
        f"""
        import pyarrow as pa
        import holonomy
        holonomy.init(
            kms_provider="mock",
            policy_bucket={policy_dir.as_uri()!r},
            public_key={policy_pk!r},
            identity_provider="declared",
        )
        batch = pa.RecordBatch.from_arrays([pa.array([1], type=pa.int32())], names=["id"])
        contract = '{{"name":"t","version":"1.0","columns":[{{"name":"id","type":"int32","required":true}}]}}'
        try:
            holonomy.write(batch, "s3://prod-bucket/data.parquet", user_context="dev", purpose="etl", contract_json=contract)
            raise AssertionError("mock KMS must reject s3://prod-bucket")
        except RuntimeError as exc:
            assert "non-localhost" in str(exc), exc

        try:
            with holonomy.Writer("s3://prod-bucket/w.parquet", user_context="dev", purpose="etl", contract_json=contract) as w:
                w.write_batch(batch)
            raise AssertionError("Writer with mock KMS must reject s3://prod-bucket")
        except RuntimeError as exc:
            assert "non-localhost" in str(exc), exc
        """,
        cwd=tmp_path,
    )

    # Reject mock inside kms_fallback_providers (use valid primary keyfile so fallback validation runs)
    valid_key = write_keyfile(tmp_path / "keys" / "k1.key", "44" * 32, mode=0o600)
    _run_isolated(
        f"""
        import holonomy
        holonomy.init(
            kms_provider="keyfile",
            kms_key_id="local://k1",
            kms_key_file={str(valid_key)!r},
            kms_fallback_providers=[{{"provider": "mock"}}],
            policy_bucket={policy_dir.as_uri()!r},
            public_key={policy_pk!r},
            identity_provider="declared",
        )
        try:
            holonomy.read("file:///tmp/x.parquet", user_context="dev", columns_to_read=["id"], purpose="etl")
            raise AssertionError("mock in kms_fallback_providers must be rejected")
        except RuntimeError as exc:
            assert "mock" in str(exc).lower(), exc
        """,
        cwd=tmp_path,
    )

    # Reject unknown key in kms_fallback_providers
    _run_isolated(
        f"""
        import holonomy
        try:
            holonomy.init(
                kms_provider="keyfile",
                kms_key_id="local://k1",
                kms_fallback_providers=[{{"provider": "keyfile", "bogus_key": "x"}}],
                policy_bucket={policy_dir.as_uri()!r},
                public_key={policy_pk!r},
                identity_provider="declared",
            )
            raise AssertionError("unknown key in kms_fallback_providers must raise ValueError")
        except ValueError as exc:
            assert "bogus_key" in str(exc), exc
        """,
        cwd=tmp_path,
    )
