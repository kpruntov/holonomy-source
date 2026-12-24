import base64
import json
import os
import subprocess
import sys
import textwrap
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs

import pytest

FIXTURE_DIR = Path(__file__).resolve().parents[2] / "test_fixtures"
DUMMY_JWKS = json.loads((FIXTURE_DIR / "dummy_jwks.json").read_text())
DUMMY_TOKEN = (FIXTURE_DIR / "dummy_token.txt").read_text().strip()


def _make_unsigned_expired_jwt() -> str:
    header = base64.urlsafe_b64encode(b'{"alg":"RS256","typ":"JWT"}').rstrip(b"=").decode("ascii")
    payload = (
        base64.urlsafe_b64encode(json.dumps({"sub": "alice", "exp": int(time.time()) - 120}).encode())
        .rstrip(b"=")
        .decode("ascii")
    )
    return f"{header}.{payload}.sig"


@pytest.fixture()
def mock_oidc_server():
    state = {
        "token_calls": [],
        "jwks_calls": 0,
        "discovery_calls": 0,
    }

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, format, *args):
            return

        def _send_json(self, code, payload):
            body = json.dumps(payload).encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_GET(self):
            base = f"http://127.0.0.1:{self.server.server_port}"
            if self.path == "/.well-known/openid-configuration":
                state["discovery_calls"] += 1
                self._send_json(
                    200,
                    {
                        "issuer": base,
                        "token_endpoint": f"{base}/oauth2/token",
                        "jwks_uri": f"{base}/oauth2/keys",
                    },
                )
                return
            if self.path == "/oauth2/keys":
                state["jwks_calls"] += 1
                self._send_json(200, DUMMY_JWKS)
                return
            self._send_json(404, {"error": "not_found"})

        def do_POST(self):
            if self.path != "/oauth2/token":
                self._send_json(404, {"error": "not_found"})
                return
            length = int(self.headers.get("Content-Length", "0"))
            raw = self.rfile.read(length).decode("utf-8")
            form = {k: v[0] for k, v in parse_qs(raw).items()}
            state["token_calls"].append(form)

            grant_type = form.get("grant_type")
            if grant_type == "refresh_token":
                self._send_json(
                    200,
                    {
                        "access_token": DUMMY_TOKEN,
                        "refresh_token": "rt-rotated",
                        "expires_in": 3600,
                    },
                )
                return

            if grant_type == "client_credentials":
                self._send_json(
                    200,
                    {
                        "access_token": DUMMY_TOKEN,
                        "expires_in": 3600,
                    },
                )
                return

            self._send_json(400, {"error": "unsupported_grant_type"})

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield server, state
    finally:
        server.shutdown()
        server.server_close()


def _run_isolated(code_str, env_overrides, cwd=None):
    env = os.environ.copy()
    for k in (
        "HOLONOMY_JWKS_URL",
        "HOLONOMY_ISSUER",
        "HOLONOMY_AUDIENCE",
        "HOLONOMY_CLIENT_ID",
        "HOLONOMY_CLIENT_SECRET",
        "HOLONOMY_AUTH_SCOPE",
        "HOLONOMY_CREDENTIAL_FILE",
        "HOLONOMY_JWT",
        "HOLONOMY_IDENTITY_PROVIDER",
        "HOLONOMY_AUTH_PROVIDER",
    ):
        env.pop(k, None)
    env.update(env_overrides)
    res = subprocess.run(
        [sys.executable, "-c", textwrap.dedent(code_str)],
        env=env,
        cwd=cwd,
        capture_output=True,
        text=True,
        check=False,
    )
    assert res.returncode == 0, f"STDOUT:\n{res.stdout}\nSTDERR:\n{res.stderr}"
    return res


def test_python_silent_refresh_and_jwks_autodiscovery(mock_oidc_server, tmp_path):
    from _policy_helpers import make_ed25519_keypair, write_signed_policy

    server, state = mock_oidc_server
    base = f"http://127.0.0.1:{server.server_port}"
    expired_jwt = _make_unsigned_expired_jwt()
    policy_dir = tmp_path / "policies"
    sk, pk = make_ed25519_keypair(bytes([61]) * 32)
    write_signed_policy(
        policy_dir,
        sk,
        {"version": "1.0", "principals": {}, "encryption": {"mode": "guardrail_only"}},
    )

    creds_file = tmp_path / "credentials"
    creds_file.write_text(
        json.dumps(
            {
                "access_token": expired_jwt,
                "refresh_token": "rt-initial",
                "expires_at": int(time.time()) - 60,
                "token_endpoint": f"{base}/oauth2/token",
                "client_id": "holonomy-cli",
                "issuer": base,
            }
        )
    )

    code = f"""
        import json
        import holonomy

        holonomy.init(
            kms_provider="mock",
            policy_bucket={policy_dir.as_uri()!r},
            public_key={pk!r},
            issuer="{base}",
            audience="holonomy-test-audience",
        )
        # Note: jwks_url is omitted so OIDC discovery resolves /oauth2/keys.
        # _resolve_credentials() refreshes the expired file before JWT validation runs.
        try:
            holonomy.read("file:///nonexistent_oidc_test.parquet", columns_to_read=["id"], purpose="analytics")
        except RuntimeError as exc:
            msg = str(exc)
            assert "MissingIdentityConfigurationError" not in msg, msg
            assert "jwks_url" not in msg, msg
            assert "issuer mismatch" in msg and "holonomy-test-issuer" in msg, msg

        saved = json.loads(open("{creds_file}").read())
        assert saved["access_token"] == "{DUMMY_TOKEN}", saved
        assert saved["refresh_token"] == "rt-rotated", saved
    """
    _run_isolated(code, {"HOLONOMY_CREDENTIAL_FILE": str(creds_file)})

    assert any(c.get("grant_type") == "refresh_token" for c in state["token_calls"])
    assert state["discovery_calls"] >= 1
    assert state["jwks_calls"] >= 1


def test_python_client_credentials_fetch_and_cache(mock_oidc_server, tmp_path):
    from _policy_helpers import make_ed25519_keypair, write_signed_policy

    server, state = mock_oidc_server
    base = f"http://127.0.0.1:{server.server_port}"
    policy_dir = tmp_path / "policies"
    sk, pk = make_ed25519_keypair(bytes([62]) * 32)
    write_signed_policy(
        policy_dir,
        sk,
        {"version": "1.0", "principals": {}, "encryption": {"mode": "guardrail_only"}},
    )

    code = f"""
        import holonomy
        from holonomy._internal import _resolve_credentials

        holonomy.init(
            kms_provider="mock",
            policy_bucket={policy_dir.as_uri()!r},
            public_key={pk!r},
            issuer="{base}",
            audience="holonomy-test-audience",
            client_id="etl-pipeline",
            client_secret="etl-secret",
            auth_scope="data:read",
        )

        t1 = _resolve_credentials()
        t2 = _resolve_credentials()
        assert t1 == "{DUMMY_TOKEN}"
        assert t1 == t2

        try:
            holonomy.read("file:///nonexistent_m2m_test.parquet", columns_to_read=["id"], purpose="etl")
        except RuntimeError as exc:
            msg = str(exc)
            assert "MissingIdentityConfigurationError" not in msg, msg
            assert "issuer mismatch" in msg and "holonomy-test-issuer" in msg, msg
    """
    _run_isolated(code, {})

    cc_calls = [c for c in state["token_calls"] if c.get("grant_type") == "client_credentials"]
    assert len(cc_calls) == 1
    assert cc_calls[0]["client_id"] == "etl-pipeline"
    assert cc_calls[0]["client_secret"] == "etl-secret"
    assert cc_calls[0]["scope"] == "data:read"
    assert state["jwks_calls"] >= 1


def test_mock_identity_ignores_stale_expired_oidc_credentials(tmp_path):
    from _policy_helpers import make_ed25519_keypair, write_signed_policy

    # Simulate a workstation where `holonomy auth login` previously wrote an expired JWT.
    holonomy_dir = tmp_path / ".holonomy"
    policies_dir = holonomy_dir / "policies"
    policies_dir.mkdir(parents=True)

    (holonomy_dir / "credentials").write_text(
        json.dumps(
            {
                "access_token": _make_unsigned_expired_jwt(),
                "refresh_token": "stale-rt",
                "expires_at": int(time.time()) - 120,
                "issuer": "http://127.0.0.1:1",
            }
        )
    )

    sk, pk = make_ed25519_keypair(bytes([63]) * 32)
    write_signed_policy(
        policies_dir,
        sk,
        {
            "version": "1.0",
            "encryption": {"required_columns": ["email"]},
            "principals": {
                "data-sci-role": {
                    "column_masks": {"email": "REDACT"}
                }
            },
        },
    )

    parquet_path = (tmp_path / "users_encrypted.parquet").resolve()
    code = f"""
        import warnings
        import polars as pl
        import pyarrow as pa
        import pyarrow.compute as pc
        import holonomy

        holonomy.init(
            kms_provider="mock",
            policy_bucket={policies_dir.as_uri()!r},
            public_key={pk!r},
            identity_provider="mock",
        )

        schema = pa.schema([("id", pa.int64()), ("email", pa.string())])
        batch = pa.RecordBatch.from_arrays(
            [pa.array([1, 2]), pa.array(["user@test.com", "admin@test.com"])],
            schema=schema,
        )
        contract_json = '{{"name": "Users", "version": "1.0", "columns": [{{"name": "id", "type": "int64", "required": true}}, {{"name": "email", "type": "string", "required": true}}]}}'

        with warnings.catch_warnings(record=True) as caught:
            warnings.simplefilter("always")
            holonomy.write(
                batch=batch,
                target={parquet_path.as_uri()!r},
                user_context="data-eng-role",
                purpose="business-analysis",
                contract_json=contract_json,
            )
        assert not [w for w in caught if "overridden by active ID token" in str(w.message)], caught

        # Raw Polars read must fail on encrypted Parquet
        try:
            pl.read_parquet({str(parquet_path)!r})
        except Exception:
            pass
        else:
            raise AssertionError("Expected raw Polars read of encrypted Parquet to fail")

        # 1. Explicit mock role read
        arrow_data = holonomy.read(
            target={parquet_path.as_uri()!r},
            user_context="data-sci-role",
            columns_to_read=["email"],
            purpose="data-science-analytics",
        )
        emails = arrow_data.to_pylist()
        assert len(emails) == 2
        assert all(v not in ("user@test.com", "admin@test.com") for v in emails), emails

        # 2. Omitted user_context in mock mode must NOT load stale expired ~/.holonomy/credentials
        try:
            holonomy.read(
                target={parquet_path.as_uri()!r},
                columns_to_read=["email"],
                purpose="data-science-analytics",
            )
        except RuntimeError as exc:
            msg = str(exc)
            assert "ExpiredSignature" not in msg, msg
            assert "JWT" not in msg, msg
            assert "Access Denied" in msg, msg
        else:
            raise AssertionError("Expected Access Denied for unmapped default mock-user")

        # 3. Lazy scan + filter + Polars
        stream = holonomy.scan(
            target={parquet_path.as_uri()!r},
            user_context="data-sci-role",
            columns_to_read=["id", "email"],
            purpose="large-scale-analytics",
            filters=pc.field("id") == 1,
        )
        df = pl.from_arrow(stream).filter(pl.col("id") == 1)
        assert df.height == 1
        assert df["id"].to_list() == [1]
    """
    _run_isolated(
        code,
        {
            "HOME": str(tmp_path),
            "HOLONOMY_ISSUER": "http://127.0.0.1:1",
        },
        cwd=str(tmp_path),
    )
