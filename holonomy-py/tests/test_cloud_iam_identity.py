import base64
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
import subprocess
import sys
import textwrap
import threading
import time
from urllib.parse import parse_qs

import pytest


def _make_unsigned_expired_jwt() -> str:
    header = base64.urlsafe_b64encode(b'{"alg":"RS256","typ":"JWT"}').rstrip(b"=").decode("ascii")
    payload = (
        base64.urlsafe_b64encode(json.dumps({"sub": "stale-user", "exp": int(time.time()) - 120}).encode())
        .rstrip(b"=")
        .decode("ascii")
    )
    return f"{header}.{payload}.sig"


def _plant_stale_oidc_credentials(home_dir) -> None:
    cred_dir = home_dir / ".holonomy"
    cred_dir.mkdir(parents=True, exist_ok=True)
    (cred_dir / "credentials").write_text(
        json.dumps(
            {
                "access_token": _make_unsigned_expired_jwt(),
                "refresh_token": "stale-rt",
                "expires_at": int(time.time()) - 120,
                "issuer": "http://127.0.0.1:1",
            }
        )
    )


def _write_local_redaction_policy(base_dir, principal_name: str) -> tuple[str, str]:
    from _policy_helpers import make_ed25519_keypair, write_signed_policy

    policies_dir = base_dir / ".holonomy" / "policies"
    sk, pk = make_ed25519_keypair(bytes([71]) * 32)
    write_signed_policy(
        policies_dir,
        sk,
        {
            "version": "1.0",
            "encryption": {"required_columns": ["email"]},
            "principals": {
                principal_name: {
                    "column_masks": {"email": "REDACT"}
                }
            },
        },
        rel_path="holonomy_master_policy.json",
    )
    return policies_dir.as_uri(), pk


@contextmanager
def _mock_cloud_iam_server(
    *,
    sts_status: int = 200,
    sts_arn: str = "arn:aws:sts::123456789012:assumed-role/DataScientistRole/alice@company.com",
    gcp_expected_token: str = "gcp-e2e-token",
    gcp_status: int = 200,
    gcp_email: str = "etl@my-proj.iam.gserviceaccount.com",
):
    state = {"sts_calls": 0, "gcp_calls": 0}

    sts_ok_xml = f"""<GetCallerIdentityResponse xmlns="https://sts.amazonaws.com/doc/2011-06-15/">
  <GetCallerIdentityResult>
    <Arn>{sts_arn}</Arn>
    <UserId>AROAIOSFODNN7EXAMPLE:alice@company.com</UserId>
    <Account>123456789012</Account>
  </GetCallerIdentityResult>
  <ResponseMetadata>
    <RequestId>01234567-89ab-cdef-0123-456789abcdef</RequestId>
  </ResponseMetadata>
</GetCallerIdentityResponse>"""

    sts_err_xml = """<ErrorResponse xmlns="https://sts.amazonaws.com/doc/2011-06-15/">
  <Error>
    <Type>Sender</Type>
    <Code>InvalidClientTokenId</Code>
    <Message>The security token included in the request is invalid.</Message>
  </Error>
</ErrorResponse>"""

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, format, *args):
            return

        def _send_bytes(self, code: int, content_type: str, body: bytes):
            self.send_response(code)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_POST(self):
            length = int(self.headers.get("Content-Length", "0"))
            raw = self.rfile.read(length).decode("utf-8")
            if self.path == "/tokeninfo":
                state["gcp_calls"] += 1
                form = parse_qs(raw)
                if gcp_status == 200 and form.get("access_token") == [gcp_expected_token]:
                    payload = json.dumps(
                        {
                            "sub": "1122334455",
                            "email": gcp_email,
                            "email_verified": "true",
                            "expires_in": "3599",
                        }
                    ).encode("utf-8")
                    self._send_bytes(200, "application/json", payload)
                else:
                    err_code = gcp_status if gcp_status != 200 else 401
                    self._send_bytes(err_code, "application/json", b'{"error":"invalid_token"}')
                return

            state["sts_calls"] += 1
            if sts_status == 200:
                self._send_bytes(200, "text/xml", sts_ok_xml.encode("utf-8"))
            else:
                self._send_bytes(sts_status, "text/xml", sts_err_xml.encode("utf-8"))

        def do_GET(self):
            self._send_bytes(405, "application/json", b'{"error":"method_not_allowed"}')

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
        "HOLONOMY_STS_ENDPOINT",
        "HOLONOMY_GCP_TOKENINFO_URL",
        "HOLONOMY_IDENTITY_PROVIDER",
        "HOLONOMY_AUTH_PROVIDER",
        "HOLONOMY_ISSUER",
        "HOLONOMY_JWKS_URL",
        "HOLONOMY_AUDIENCE",
        "HOLONOMY_CLIENT_ID",
        "HOLONOMY_CLIENT_SECRET",
        "HOLONOMY_AUTH_SCOPE",
        "HOLONOMY_CREDENTIAL_FILE",
        "HOLONOMY_JWT",
        "AWS_PROFILE",
        "AWS_SESSION_TOKEN",
        "GOOGLE_APPLICATION_CREDENTIALS",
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


def test_python_aws_iam_read_scan_write_without_oidc(tmp_path):
    _plant_stale_oidc_credentials(tmp_path)
    policy_uri, policy_pk = _write_local_redaction_policy(tmp_path, "DataScientistRole")

    with _mock_cloud_iam_server() as (server, state):
        base = f"http://127.0.0.1:{server.server_port}"
        p_aws = (tmp_path / "users_aws.parquet").resolve().as_uri()
        p_writer = (tmp_path / "users_aws_writer.parquet").resolve().as_uri()
        code = f"""
            import warnings
            import polars as pl
            import pyarrow as pa
            import pyarrow.compute as pc
            import holonomy

            holonomy.init(
                kms_provider="mock",
                policy_bucket={policy_uri!r},
                public_key={policy_pk!r},
                identity_provider="aws_iam",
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
                    target={p_aws!r},
                    purpose="analytics",
                    contract_json=contract_json,
                )
            assert not caught, [str(w.message) for w in caught]

            arrow_data = holonomy.read(
                target={p_aws!r},
                columns_to_read=["email"],
                purpose="analytics",
            )
            emails = arrow_data.to_pylist()
            assert len(emails) == 2
            assert all(v not in ("user@test.com", "admin@test.com") for v in emails), emails

            with holonomy.Writer(
                target={p_writer!r},
                purpose="analytics",
                contract_json=contract_json,
            ) as writer:
                writer.write_batch(batch)

            writer_emails = holonomy.read(
                target={p_writer!r},
                columns_to_read=["email"],
                purpose="analytics",
            ).to_pylist()
            assert len(writer_emails) == 2
            assert all(v not in ("user@test.com", "admin@test.com") for v in writer_emails), writer_emails

            stream = holonomy.scan(
                target={p_aws!r},
                columns_to_read=["id", "email"],
                purpose="analytics",
                filters=pc.field("id") == 1,
            )
            df = pl.from_arrow(stream).filter(pl.col("id") == 1)
            assert df.height == 1
            assert df["id"].to_list() == [1]
            assert df["email"].to_list()[0] != "user@test.com"
        """
        _run_isolated(
            code,
            {
                "HOME": str(tmp_path),
                "HOLONOMY_STS_ENDPOINT": base,
                "AWS_ACCESS_KEY_ID": "AKIATEST",
                "AWS_SECRET_ACCESS_KEY": "secret",
                "AWS_REGION": "us-east-1",
            },
            cwd=str(tmp_path),
        )
        assert state["sts_calls"] >= 1


def test_python_gcp_iam_read_scan_write_without_oidc(tmp_path):
    _plant_stale_oidc_credentials(tmp_path)
    policy_uri, policy_pk = _write_local_redaction_policy(tmp_path, "etl@my-proj.iam.gserviceaccount.com")

    with _mock_cloud_iam_server() as (server, state):
        tokeninfo_url = f"http://127.0.0.1:{server.server_port}/tokeninfo"
        p_gcp = (tmp_path / "users_gcp.parquet").resolve().as_uri()
        p_writer = (tmp_path / "users_gcp_writer.parquet").resolve().as_uri()
        code = f"""
            import warnings
            import polars as pl
            import pyarrow as pa
            import pyarrow.compute as pc
            import holonomy

            holonomy.init(
                kms_provider="mock",
                policy_bucket={policy_uri!r},
                public_key={policy_pk!r},
                identity_provider="gcp_iam",
                kms_credential="gcp-e2e-token",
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
                    target={p_gcp!r},
                    purpose="analytics",
                    contract_json=contract_json,
                )
            assert not caught, [str(w.message) for w in caught]

            arrow_data = holonomy.read(
                target={p_gcp!r},
                columns_to_read=["email"],
                purpose="analytics",
            )
            emails = arrow_data.to_pylist()
            assert len(emails) == 2
            assert all(v not in ("user@test.com", "admin@test.com") for v in emails), emails

            assert holonomy._holonomy._resolve_cloud_iam_identity() == "etl@my-proj.iam.gserviceaccount.com"

            with holonomy.Writer(
                target={p_writer!r},
                purpose="analytics",
                contract_json=contract_json,
            ) as writer:
                writer.write_batch(batch)

            writer_emails = holonomy.read(
                target={p_writer!r},
                columns_to_read=["email"],
                purpose="analytics",
            ).to_pylist()
            assert len(writer_emails) == 2
            assert all(v not in ("user@test.com", "admin@test.com") for v in writer_emails), writer_emails

            stream = holonomy.scan(
                target={p_gcp!r},
                columns_to_read=["id", "email"],
                purpose="analytics",
                filters=pc.field("id") == 2,
            )
            df = pl.from_arrow(stream).filter(pl.col("id") == 2)
            assert df.height == 1
            assert df["id"].to_list() == [2]
            assert df["email"].to_list()[0] != "admin@test.com"
        """
        _run_isolated(
            code,
            {
                "HOME": str(tmp_path),
                "HOLONOMY_GCP_TOKENINFO_URL": tokeninfo_url,
            },
            cwd=str(tmp_path),
        )
        assert state["gcp_calls"] >= 1


@pytest.mark.parametrize("provider", ["aws_iam", "gcp_iam"])
def test_python_cloud_iam_fails_closed_on_rejected_credentials(tmp_path, provider):
    _plant_stale_oidc_credentials(tmp_path)
    policy_uri, policy_pk = _write_local_redaction_policy(tmp_path, "DataScientistRole")

    with _mock_cloud_iam_server(sts_status=403, gcp_status=401) as (server, _state):
        base = f"http://127.0.0.1:{server.server_port}"
        if provider == "aws_iam":
            init_call = f'holonomy.init(kms_provider="mock", policy_bucket={policy_uri!r}, public_key={policy_pk!r}, identity_provider="aws_iam")'
            expected_err_sub = "AWS IAM identity resolution failed"
            env_extra = {
                "HOLONOMY_STS_ENDPOINT": base,
                "AWS_ACCESS_KEY_ID": "AKIAINVALID",
                "AWS_SECRET_ACCESS_KEY": "badsecret",
                "AWS_REGION": "us-east-1",
            }
        else:
            init_call = f'holonomy.init(kms_provider="mock", policy_bucket={policy_uri!r}, public_key={policy_pk!r}, identity_provider="gcp_iam", kms_credential="bad-gcp-token")'
            expected_err_sub = "GCP IAM tokeninfo rejected credentials"
            env_extra = {
                "HOLONOMY_GCP_TOKENINFO_URL": f"{base}/tokeninfo",
            }

        code = f"""
            import holonomy

            {init_call}
            try:
                holonomy.read(
                    target="file://users_aws.parquet",
                    columns_to_read=["email"],
                    purpose="analytics",
                )
            except RuntimeError as exc:
                msg = str(exc)
                assert {expected_err_sub!r} in msg, msg
                assert "ExpiredSignature" not in msg, msg
            else:
                raise AssertionError("Expected fail-closed RuntimeError on rejected Cloud IAM credentials")
        """
        _run_isolated(
            code,
            {"HOME": str(tmp_path), **env_extra},
            cwd=str(tmp_path),
        )


def test_python_invalid_identity_provider_fails_fast(tmp_path):
    code = """
        import holonomy

        holonomy.init(
            kms_provider="mock",
            policy_bucket="local",
            identity_provider="aws",
        )
        try:
            holonomy.read(
                target="file://missing.parquet",
                columns_to_read=["email"],
                purpose="analytics",
            )
        except ValueError as exc:
            assert "Unsupported identity_provider 'aws'" in str(exc), exc
        else:
            raise AssertionError("Expected ValueError for invalid identity_provider typo")
    """
    _run_isolated(code, {"HOME": str(tmp_path)}, cwd=str(tmp_path))


def test_python_iceberg_write_and_scan_under_aws_iam(tmp_path):
    _plant_stale_oidc_credentials(tmp_path)
    policy_uri, policy_pk = _write_local_redaction_policy(tmp_path, "DataScientistRole")

    with _mock_cloud_iam_server() as (server, state):
        base = f"http://127.0.0.1:{server.server_port}"
        warehouse_dir = (tmp_path / "warehouse").resolve()
        warehouse_dir.mkdir(parents=True, exist_ok=True)
        catalog_db = (tmp_path / "catalog.db").resolve()
        code = f"""
            import pyarrow as pa
            from pyiceberg.catalog.sql import SqlCatalog
            import holonomy

            holonomy.init(
                kms_provider="mock",
                policy_bucket={policy_uri!r},
                public_key={policy_pk!r},
                identity_provider="aws_iam",
            )

            catalog = SqlCatalog(
                "local_sql",
                **{{
                    "uri": "sqlite:///{catalog_db}",
                    "warehouse": "{warehouse_dir.as_uri()}",
                }},
            )
            catalog.create_namespace("analytics")
            pa_schema = pa.schema([
                pa.field("id", pa.int64(), nullable=False),
                pa.field("email", pa.string(), nullable=True),
            ])
            table = catalog.create_table("analytics.users", schema=pa_schema)

            contract_json = '{{"name": "analytics.users", "version": "1.0", "columns": [{{"name": "id", "type": "int64", "required": true}}, {{"name": "email", "type": "string", "required": false}}]}}'
            batch = pa.RecordBatch.from_arrays(
                [pa.array([1, 2]), pa.array(["alice@example.com", "bob@example.com"])],
                schema=pa_schema,
            )

            holonomy.write_iceberg(
                table,
                data=batch,
                mode="append",
                purpose="analytics",
                contract_json=contract_json,
                master_key_id="mock-iceberg-aws-iam",
            )

            out = holonomy.read_iceberg(
                table,
                columns=["id", "email"],
                purpose="analytics",
            )
            emails = out.column("email").to_pylist()
            assert emails == ["***", "***"], emails

            rows = holonomy.scan_iceberg(
                table,
                columns=["id", "email"],
                purpose="analytics",
            ).read_all()
            assert rows.column("email").to_pylist() == ["***", "***"]
        """
        _run_isolated(
            code,
            {
                "HOME": str(tmp_path),
                "HOLONOMY_STS_ENDPOINT": base,
                "AWS_ACCESS_KEY_ID": "AKIATEST",
                "AWS_SECRET_ACCESS_KEY": "secret",
                "AWS_REGION": "us-east-1",
            },
            cwd=str(tmp_path),
        )
        assert state["sts_calls"] >= 1
