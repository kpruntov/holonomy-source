"""Regression tests for live-smoke bug fixes and DX improvements (zero cloud KMS calls)."""
from __future__ import annotations

import json
import os
from pathlib import Path
import subprocess
import sys
import textwrap

import pyarrow as pa
import pytest

import holonomy
from _policy_helpers import issue_offline_passport, make_ed25519_keypair, write_keyfile, write_signed_policy


def _run_py(code: str, env: dict[str, str], cwd: Path) -> subprocess.CompletedProcess:
    return subprocess.run(
        [sys.executable, "-c", textwrap.dedent(code)],
        env=env,
        cwd=str(cwd),
        capture_output=True,
        text=True,
        check=False,
    )


def _clean_env(tmp_path: Path, extra: dict[str, str] | None = None) -> dict[str, str]:
    env = os.environ.copy()
    for k in list(env):
        if k.startswith("HOLONOMY_"):
            env.pop(k, None)
    xdg = tmp_path / "xdg"
    xdg.mkdir(parents=True, exist_ok=True)
    env["XDG_CONFIG_HOME"] = str(xdg)
    if extra:
        env.update(extra)
    return env


def test_version_and_typed_exception_hierarchy():
    assert isinstance(holonomy.__version__, str) and holonomy.__version__
    for exc_cls in (
        holonomy.HolonomyError,
        holonomy.HolonomyAuthError,
        holonomy.HolonomyAccessDeniedError,
        holonomy.HolonomyKmsError,
        holonomy.HolonomyPolicyError,
    ):
        assert issubclass(exc_cls, RuntimeError)
        assert issubclass(exc_cls, holonomy.HolonomyError)


def test_debug_config_redacts_secrets_and_ignore_config_files(tmp_path: Path):
    env = _clean_env(tmp_path)
    cfg_dir = Path(env["XDG_CONFIG_HOME"]) / "holonomy"
    cfg_dir.mkdir(parents=True, exist_ok=True)
    (cfg_dir / "config.toml").write_text(
        """
[auth]
issuer = "http://stale-issuer.invalid/realms/master"
jwks_url = "http://stale-issuer.invalid/realms/master/certs"
client_secret = "super-secret-client-secret"

[telemetry]
endpoint = "http://127.0.0.1:1"
auth_token = "super-secret-telemetry-token"
""",
        encoding="utf-8",
    )

    code = """
import json, holonomy
holonomy.init(
    kms_provider="none",
    identity_provider="declared",
    ignore_config_files=True,
    hash_salt="my-secret-salt",
)
dbg = holonomy.debug_config()
dumped = json.dumps(dbg)
assert "super-secret-client-secret" not in dumped
assert "super-secret-telemetry-token" not in dumped
assert "my-secret-salt" not in dumped
assert dbg["policy"]["hash_salt"] == "<REDACTED>"
assert dbg["auth"]["issuer"] == ""
assert dbg["auth"]["jwks_url"] == ""
assert dbg["telemetry"]["endpoint"] == ""
assert dbg["sources"]["kms.provider"] == "init()"
assert dbg["sources"]["auth.provider"] == "init()"
print("OK")
"""
    proc = _run_py(code, env, tmp_path)
    assert proc.returncode == 0, f"STDOUT={proc.stdout}\nSTDERR={proc.stderr}"
    assert "OK" in proc.stdout


def test_higher_tier_issuer_clears_lower_tier_jwks_url_and_telemetry_empty_disables(tmp_path: Path):
    env = _clean_env(tmp_path)
    cfg_dir = Path(env["XDG_CONFIG_HOME"]) / "holonomy"
    cfg_dir.mkdir(parents=True, exist_ok=True)
    (cfg_dir / "config.toml").write_text(
        """
[auth]
issuer = "http://stale.invalid/realms/master"
jwks_url = "http://stale.invalid/realms/master/certs"

[telemetry]
endpoint = "http://127.0.0.1:1"
""",
        encoding="utf-8",
    )
    code = """
import holonomy
holonomy.init(
    kms_provider="none",
    identity_provider="oidc",
    issuer="http://override.invalid/realms/active",
    telemetry_endpoint="",
)
dbg = holonomy.debug_config()
assert dbg["auth"]["issuer"] == "http://override.invalid/realms/active"
assert dbg["auth"]["jwks_url"] == ""
assert dbg["sources"]["auth.jwks_url"] == "cleared_by:init()"
assert dbg["telemetry"]["endpoint"] == ""
assert dbg["sources"]["telemetry.endpoint"] == "init()"
print("OK")
"""
    proc = _run_py(code, env, tmp_path)
    assert proc.returncode == 0, f"STDOUT={proc.stdout}\nSTDERR={proc.stderr}"
    assert "OK" in proc.stdout


def test_max_credential_ttl_mixed_auth_and_typed_errors_and_silent_writer_abort(tmp_path: Path):
    policy_dir = tmp_path / "policies"
    key_dir = tmp_path / "keys"
    key_dir.mkdir(parents=True, exist_ok=True)
    os.chmod(key_dir, 0o700)

    policy_sk, policy_pk = make_ed25519_keypair(bytes([201]) * 32)
    auth_sk, auth_pk = make_ed25519_keypair(bytes([202]) * 32)
    write_keyfile(key_dir / "k1.key", (bytes([203]) * 32).hex(), mode=0o600)

    write_signed_policy(
        policy_dir,
        policy_sk,
        {
            "version": "1.0",
            "max_credential_ttl_secs": 1800,
            "encryption": {"mode": "guardrail_only"},
            "principals": {
                "analyst": {"column_masks": {"email": "HASH"}},
                "dev": {"column_masks": {"email": "PLAINTEXT"}},
            },
        },
    )

    contract_json = json.dumps({
        "name": "smoke_fixes_tbl",
        "version": "1.0",
        "columns": [
            {"name": "id", "type": "int32", "required": True},
            {"name": "email", "type": "string", "required": True, "regex": r"^[^@]+@[^@]+\.[^@]+$"},
        ],
    })
    out_file = (tmp_path / "data.parquet").resolve()
    abort_file = (tmp_path / "abort.parquet").resolve()
    env = _clean_env(tmp_path)

    # 1. declared mode succeeds under max_credential_ttl_secs=1800 + Writer abort emits no stderr warning
    code_decl = f"""
import pyarrow as pa, holonomy
holonomy.init(
    kms_provider="none",
    policy_bucket={policy_dir.as_uri()!r},
    public_key={policy_pk!r},
    identity_provider="declared",
    ignore_config_files=True,
)
b = pa.record_batch({{"id": pa.array([1, 2], type=pa.int32()), "email": ["a@b.com", "c@d.com"]}})
msg = holonomy.write(b, {out_file.as_uri()!r}, user_context="dev", purpose="etl", contract_json={contract_json!r})
assert "local disk" in msg
tbl = holonomy.scan({out_file.as_uri()!r}, user_context="analyst", columns_to_read=["id", "email"], purpose="report").read_all()
assert tbl.num_rows == 2 and len(tbl.column("email")[0].as_py()) == 64

# Batch-2 lint failure must abort quietly without 'receiver was dropped' warning
w = holonomy.Writer({abort_file.as_uri()!r}, user_context="dev", purpose="etl", contract_json={contract_json!r})
w.__enter__()
w.write_batch(b)
bad = pa.record_batch({{"id": pa.array([3], type=pa.int32()), "email": ["not-an-email"]}})
try:
    w.write_batch(bad)
    raise AssertionError("Expected LintFailed")
except ValueError as exc:
    assert "LintFailed" in str(exc)
w.__exit__(None, None, None)
assert not __import__("os").path.exists({str(abort_file)!r})
print("DECLARED_OK")
"""
    proc_decl = _run_py(code_decl, env, tmp_path)
    assert proc_decl.returncode == 0, f"STDOUT={proc_decl.stdout}\nSTDERR={proc_decl.stderr}"
    assert "DECLARED_OK" in proc_decl.stdout
    assert "receiver was dropped" not in proc_decl.stderr

    # 2. signed_token over TTL raises HolonomyAccessDeniedError (still a RuntimeError)
    bad_jwt = issue_offline_passport(auth_sk, sub="alice", roles=["analyst"], ttl_secs=7200)
    good_jwt = issue_offline_passport(auth_sk, sub="alice", roles=["analyst"], ttl_secs=600)
    code_tok = f"""
import holonomy
holonomy.init(
    kms_provider="none",
    policy_bucket={policy_dir.as_uri()!r},
    public_key={policy_pk!r},
    identity_provider="signed_token",
    auth_public_key={auth_pk!r},
    ignore_config_files=True,
)
try:
    holonomy.read({out_file.as_uri()!r}, user_context={bad_jwt!r}, columns_to_read=["email"], purpose="report")
    raise AssertionError("Expected HolonomyAccessDeniedError")
except holonomy.HolonomyAccessDeniedError as exc:
    assert isinstance(exc, RuntimeError)
col = holonomy.read({out_file.as_uri()!r}, user_context={good_jwt!r}, columns_to_read=["email"], purpose="report")
assert len(col) == 2
print("SIGNED_TOKEN_OK")
"""
    proc_tok = _run_py(code_tok, env, tmp_path)
    assert proc_tok.returncode == 0, f"STDOUT={proc_tok.stdout}\nSTDERR={proc_tok.stderr}"
    assert "SIGNED_TOKEN_OK" in proc_tok.stdout
