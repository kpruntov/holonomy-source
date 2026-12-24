"""E2E tests for fchain_014: Offline signed EdDSA passports and declared identity."""
from __future__ import annotations

import json
import os
from pathlib import Path
import subprocess
import sys
import textwrap

from _policy_helpers import (
    issue_offline_passport,
    make_ed25519_keypair,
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


def test_declared_identity_audit_and_rejects_raw_jwt(tmp_path):
    policy_dir = tmp_path / "policies"
    audit_file = tmp_path / "audit.jsonl"
    policy_sk, policy_pk = make_ed25519_keypair(bytes([21]) * 32)
    auth_sk, _ = make_ed25519_keypair(bytes([22]) * 32)
    write_signed_policy(
        policy_dir,
        policy_sk,
        {
            "version": "1.0",
            "principals": {"alice@local": {"column_masks": {"email": "REDACT"}}},
            "encryption": {"mode": "guardrail_only"},
        },
    )
    raw_jwt = issue_offline_passport(auth_sk, "alice", ["alice@local"])
    target = (tmp_path / "declared.parquet").resolve()
    contract = json.dumps(
        {
            "name": "decl",
            "version": "1.0",
            "columns": [
                {"name": "id", "type": "int32", "required": True},
                {"name": "email", "type": "string", "required": True},
            ],
        }
    )

    _run_isolated(
        f"""
        import pyarrow as pa
        import holonomy
        holonomy.init(
            kms_provider="none",
            policy_bucket={policy_dir.as_uri()!r},
            public_key={policy_pk!r},
            identity_provider="declared",
            telemetry_endpoint={audit_file.as_uri()!r},
        )
        batch = pa.RecordBatch.from_arrays([pa.array([1], type=pa.int32()), pa.array(["a@x.com"])], names=["id", "email"])
        holonomy.write(batch, {target.as_uri()!r}, purpose="etl", contract_json={contract!r})
        assert holonomy.read({target.as_uri()!r}, columns_to_read=["email"], purpose="report").to_pylist() == ["***"]
        try:
            holonomy.read({target.as_uri()!r}, user_context={raw_jwt!r}, columns_to_read=["email"], purpose="report")
            raise AssertionError("declared mode must reject raw JWT")
        except RuntimeError as exc:
            assert "Refusing raw JWT" in str(exc), exc
        holonomy.flush_audit()
        """,
        cwd=tmp_path,
        env_extra={"HOLONOMY_DECLARED_USER": "alice@local"},
    )

    lines = [json.loads(ln) for ln in audit_file.read_text().splitlines() if ln.strip()]
    assert len(lines) == 2
    assert all(r["trust_level"] == "declared" for r in lines)
    assert all(r["user_hash"] == "alice@local" for r in lines)
    assert raw_jwt not in audit_file.read_text()


def test_signed_token_enforces_purpose_ttl_tamper_and_domain_separation(tmp_path):
    policy_dir = tmp_path / "policies"
    audit_file = tmp_path / "audit.jsonl"
    policy_sk, policy_pk = make_ed25519_keypair(bytes([23]) * 32)
    auth_sk, auth_pk = make_ed25519_keypair(bytes([24]) * 32)
    write_signed_policy(
        policy_dir,
        policy_sk,
        {
            "version": "1.0",
            "max_credential_ttl_secs": 3600,
            "principals": {"analyst": {"column_masks": {"email": "HASH"}}},
            "encryption": {"mode": "guardrail_only"},
        },
    )

    good_tok = issue_offline_passport(auth_sk, "carol@org", ["analyst"], allowed_purposes=["etl", "analytics"], ttl_secs=1800)
    bad_ttl_tok = issue_offline_passport(auth_sk, "carol@org", ["analyst"], allowed_purposes=["etl"], ttl_secs=7200)
    expired_tok = issue_offline_passport(auth_sk, "carol@org", ["analyst"], ttl_secs=60, iat_offset=-600)
    tampered_tok = good_tok[:-1] + ("A" if good_tok[-1] != "A" else "B")

    target = (tmp_path / "signed.parquet").resolve()
    writer_target = (tmp_path / "signed_writer.parquet").resolve()
    contract = json.dumps(
        {
            "name": "s",
            "version": "1.0",
            "columns": [
                {"name": "id", "type": "int32", "required": True},
                {"name": "email", "type": "string", "required": True},
            ],
        }
    )

    _run_isolated(
        f"""
        import pyarrow as pa
        import holonomy
        holonomy.init(
            kms_provider="none",
            policy_bucket={policy_dir.as_uri()!r},
            public_key={policy_pk!r},
            identity_provider="signed_token",
            auth_public_key={auth_pk!r},
            telemetry_endpoint={audit_file.as_uri()!r},
        )
        batch = pa.RecordBatch.from_arrays([pa.array([1], type=pa.int32()), pa.array(["carol@x.com"])], names=["id", "email"])
        holonomy.write(batch, {target.as_uri()!r}, user_context={good_tok!r}, purpose="etl", contract_json={contract!r})

        with holonomy.Writer({writer_target.as_uri()!r}, user_context={good_tok!r}, purpose="etl", contract_json={contract!r}) as w:
            w.write_batch(batch)

        out = holonomy.read({target.as_uri()!r}, user_context={good_tok!r}, columns_to_read=["email"], purpose="analytics").to_pylist()
        assert out[0] != "carol@x.com" and len(out[0]) == 64

        # Disallowed purpose fails on both write and read
        for fn in (
            lambda: holonomy.write(batch, {target.as_uri()!r}, user_context={good_tok!r}, purpose="billing", contract_json={contract!r}),
            lambda: holonomy.read({target.as_uri()!r}, user_context={good_tok!r}, columns_to_read=["email"], purpose="billing"),
            lambda: holonomy.read({target.as_uri()!r}, user_context={bad_ttl_tok!r}, columns_to_read=["email"], purpose="etl"),
            lambda: holonomy.read({target.as_uri()!r}, user_context={expired_tok!r}, columns_to_read=["email"], purpose="etl"),
            lambda: holonomy.read({target.as_uri()!r}, user_context={tampered_tok!r}, columns_to_read=["email"], purpose="etl"),
        ):
            try:
                fn()
                raise AssertionError("expected RuntimeError for invalid/disallowed passport")
            except RuntimeError:
                pass
        holonomy.flush_audit()
        """,
        cwd=tmp_path,
    )

    raw_audit = audit_file.read_text()
    assert good_tok not in raw_audit
    records = [json.loads(ln) for ln in raw_audit.splitlines() if ln.strip()]
    assert len(records) >= 3
    assert all(r["trust_level"] == "offline_signed" for r in records)
    assert all(r["user_hash"] == "carol@org" for r in records)

    # Shared [auth] public_key == [policy] public_key MUST fail closed
    _run_isolated(
        f"""
        import holonomy
        holonomy.init(
            kms_provider="none",
            policy_bucket={policy_dir.as_uri()!r},
            public_key={policy_pk!r},
            identity_provider="signed_token",
            auth_public_key={policy_pk!r},
        )
        try:
            holonomy.read({target.as_uri()!r}, user_context={good_tok!r}, columns_to_read=["email"], purpose="etl")
            raise AssertionError("expected domain separation failure")
        except RuntimeError as exc:
            assert "domain separation" in str(exc), exc
        """,
        cwd=tmp_path,
    )
