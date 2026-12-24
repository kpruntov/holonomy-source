"""E2E tests for fchain_016: Local signed policies, local contracts, atexit JSONL audit, and unsigned opt-in."""
from __future__ import annotations

import json
import os
from pathlib import Path
import subprocess
import sys
import textwrap

from _policy_helpers import make_ed25519_keypair, write_signed_policy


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


def test_local_signed_policies_local_contract_publish_and_atexit_jsonl_audit(tmp_path):
    policy_dir = tmp_path / "policies"
    audit_file = tmp_path / "nested" / "audit.jsonl"
    policy_sk, policy_pk = make_ed25519_keypair(bytes([41]) * 32)

    write_signed_policy(
        policy_dir,
        policy_sk,
        {"version": "1.0", "principals": {}, "encryption": {"mode": "guardrail_only"}},
        rel_path="holonomy_master_policy.json",
    )
    write_signed_policy(
        policy_dir,
        policy_sk,
        {
            "version": "1.0",
            "principals": {
                "domain_reader": {"column_masks": {"event": "REDACT"}},
            },
            "encryption": {"mode": "guardrail_only"},
        },
        rel_path="analytics/holonomy_policy.json",
    )

    # Use relative file://analytics/events.parquet so S3PolicyProvider::policy_keys_for_target
    # resolves domain segment 'analytics' -> analytics/holonomy_policy.json.
    target = "file://analytics/events.parquet"
    actual_out = (tmp_path / "analytics" / "events.parquet").resolve()
    actual_out.parent.mkdir(parents=True, exist_ok=True)
    contract_file = tmp_path / "events_contract.json"
    contract_file.write_text(
        json.dumps(
            {
                "name": "events",
                "version": "1.0",
                "columns": [
                    {"name": "id", "type": "int32", "required": True},
                    {"name": "event", "type": "string", "required": True},
                ],
            }
        )
    )

    # Publish contract via bundled Python CLI into LocalSchemaRegistryProvider (same file:// dir)
    _run_isolated(
        f"""
        from holonomy._holonomy import _cli_main
        _cli_main(["holonomy", "contract", "publish", {target!r}, "--file", {str(contract_file)!r}, "--bucket", {policy_dir.as_uri()!r}])
        """,
        cwd=tmp_path,
    )

    # Write WITHOUT inline contract_json AND exit WITHOUT calling flush_audit() -> atexit flushes JSONL!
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
        batch = pa.RecordBatch.from_arrays([pa.array([1], type=pa.int32()), pa.array(["click"])], names=["id", "event"])
        holonomy.write(batch, {target!r}, user_context="producer", purpose="ingest")
        # Verify domain-level analytics/holonomy_policy.json mask rule is merged and enforced
        assert holonomy.read({target!r}, user_context="domain_reader", columns_to_read=["event"], purpose="report").to_pylist() == ["***"]
        # Intentionally do NOT call holonomy.flush_audit(); rely on atexit hook
        """,
        cwd=tmp_path,
    )

    assert actual_out.exists()
    assert audit_file.exists(), "atexit hook must flush local JSONL audit file before process exit"
    lines = [ln for ln in audit_file.read_text().splitlines() if ln.strip()]
    assert len(lines) == 2, f"expected 2 JSONL lines (WRITE + READ), got: {lines}"
    rec = json.loads(lines[0])
    assert rec["trust_level"] == "declared"
    assert rec["action"] == "WRITE"
    assert rec["business_purpose"] == "ingest"
    assert "license_status" in rec
    rec_read = json.loads(lines[1])
    assert rec_read["action"] == "READ"
    assert rec_read["user_hash"] != ""

    # Writer batch-2 lint abort lockout: once batch 2 fails lint, subsequent writes fail
    # and __exit__ does NOT create the output file or emit an audit record.
    aborted_out = (tmp_path / "analytics" / "aborted.parquet").resolve()
    aborted_audit = tmp_path / "nested" / "aborted_audit.jsonl"
    _run_isolated(
        f"""
        import pyarrow as pa
        import holonomy
        holonomy.init(
            kms_provider="none",
            policy_bucket={policy_dir.as_uri()!r},
            public_key={policy_pk!r},
            identity_provider="declared",
            telemetry_endpoint={aborted_audit.as_uri()!r},
        )
        ok_batch = pa.RecordBatch.from_arrays([pa.array([1], type=pa.int32()), pa.array(["ok"])], names=["id", "event"])
        bad_batch = pa.RecordBatch.from_arrays([pa.array(["wrong"], type=pa.string()), pa.array(["bad"])], names=["id", "event"])
        contract = {contract_file.read_text()!r}
        w = holonomy.Writer("file://analytics/aborted.parquet", user_context="producer", purpose="ingest", contract_json=contract)
        w.__enter__()
        w.write_batch(ok_batch)
        try:
            w.write_batch(bad_batch)
            raise AssertionError("batch 2 must fail lint")
        except ValueError as exc:
            assert "LintFailed" in str(exc), exc
        try:
            w.write_batch(ok_batch)
            raise AssertionError("aborted Writer must reject further batches")
        except RuntimeError as exc:
            assert "aborted" in str(exc).lower(), exc
        w.__exit__(None, None, None)
        holonomy.flush_audit()
        """,
        cwd=tmp_path,
    )
    assert not aborted_out.exists(), "aborted Writer must not write output file"
    assert not aborted_audit.exists() or not aborted_audit.read_text().strip(), "aborted Writer must not emit audit event"


def test_unsigned_local_opt_in_narrow_guards(tmp_path):
    policy_dir = tmp_path / "unsigned"
    policy_dir.mkdir(parents=True)
    _, policy_pk = make_ed25519_keypair(bytes([42]) * 32)
    (policy_dir / "holonomy_master_policy.json").write_text(
        json.dumps({"version": "1.0", "principals": {}, "encryption": {"mode": "guardrail_only"}})
    )
    target = (tmp_path / "u.parquet").resolve()
    contract = json.dumps(
        {
            "name": "u",
            "version": "1.0",
            "columns": [{"name": "id", "type": "int32", "required": True}],
        }
    )

    # 1. Succeeds strictly on file:// + no public_key + guardrail_only
    _run_isolated(
        f"""
        import pyarrow as pa
        import holonomy
        holonomy.init(
            kms_provider="none",
            policy_bucket={policy_dir.as_uri()!r},
            allow_unsigned_local=True,
            identity_provider="declared",
        )
        batch = pa.RecordBatch.from_arrays([pa.array([1], type=pa.int32())], names=["id"])
        holonomy.write(batch, {target.as_uri()!r}, user_context="dev", purpose="etl", contract_json={contract!r})
        """,
        cwd=tmp_path,
    )

    # 2. Rejected when public_key is also configured
    _run_isolated(
        f"""
        import holonomy
        holonomy.init(
            kms_provider="none",
            policy_bucket={policy_dir.as_uri()!r},
            public_key={policy_pk!r},
            allow_unsigned_local=True,
            identity_provider="declared",
        )
        try:
            holonomy.read({target.as_uri()!r}, user_context="dev", columns_to_read=["id"], purpose="etl")
            raise AssertionError("allow_unsigned_local + public_key must fail")
        except RuntimeError as exc:
            assert "allow_unsigned_local" in str(exc), exc
        """,
        cwd=tmp_path,
    )

    # 3. Rejected on S3 policy bucket
    _run_isolated(
        f"""
        import holonomy
        holonomy.init(
            kms_provider="none",
            policy_bucket="s3://prod-policy-bucket",
            allow_unsigned_local=True,
            identity_provider="declared",
        )
        try:
            holonomy.read({target.as_uri()!r}, user_context="dev", columns_to_read=["id"], purpose="etl")
            raise AssertionError("allow_unsigned_local on s3:// must fail")
        except RuntimeError as exc:
            assert "allow_unsigned_local" in str(exc), exc
        """,
        cwd=tmp_path,
    )

    # 4. Rejected when unsigned manifest demands required_tags
    (policy_dir / "holonomy_master_policy.json").write_text(
        json.dumps({"version": "1.0", "principals": {}, "encryption": {"required_tags": ["pii"]}})
    )
    _run_isolated(
        f"""
        import holonomy
        holonomy.init(
            kms_provider="none",
            policy_bucket={policy_dir.as_uri()!r},
            allow_unsigned_local=True,
            identity_provider="declared",
        )
        try:
            holonomy.read({target.as_uri()!r}, user_context="dev", columns_to_read=["id"], purpose="etl")
            raise AssertionError("unsigned manifest with required_tags must fail")
        except RuntimeError:
            pass
        """,
        cwd=tmp_path,
    )
