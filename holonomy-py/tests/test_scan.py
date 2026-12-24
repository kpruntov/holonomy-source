# @trace TASK-052
import os
from pathlib import Path
import subprocess
import sys
import textwrap
import pytest
from _policy_helpers import make_ed25519_keypair, write_signed_policy

FIXTURE_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), "../../test_fixtures"))
TEST_DIR = os.path.dirname(os.path.abspath(__file__))
SAMPLE_PATH = os.path.abspath(os.path.join(TEST_DIR, "../../holonomy-core/tests/sample.parquet"))
VALID_JWT = (
    "eyJhbGciOiJSUzI1NiIsImtpZCI6InRlc3Qta2V5LWlkIiwidHlwIjoiSldUIn0."
    "eyJzdWIiOiJ0ZXN0X3VzZXIiLCJncm91cHMiOltdLCJpc3MiOiJob2xvbm9teS10ZXN0LWlzc3VlciIsImF1ZCI6ImhvbG9ub215LXRlc3QtYXVkaWVuY2UiLCJleHAiOjI1MzQwMjMwMDc5OX0."
    "MmCKgnm8epv4yGXQR6xD7FVBoa3O7dV6hpy62qLKUVC4gY7ev-xVtsBwn6zeZTuJxnnAcNwtCfI7P_hOUQ8p-oOUuNfdWMefWoU6KyAcYIk1_oLW86yvfmuTksg7cZnO9M6YGl_I7yaMGcJMZKEWvSviigS_CBPl6OTLfKid0GzeK4wxPjacdfQ7HGrQUowySyb0C5Q3ZOE80O5n6OlVjpUhbc8RuWlOs6PwWjCYosQgQpMVKB2swpJdo0x7TnIwvxoFooLT71f4jCvEfPGj3m0tVMBVBomKAGQWJgveWvbPJkLPE86NgBt8T40RT7xbZnroWhZdT33192wNahz3WA"
)


def _setup_scan_policy(tmp_path: Path) -> tuple[str, str]:
    policy_dir = tmp_path / "policies"
    sk, pk = make_ed25519_keypair(bytes([52]) * 32)
    write_signed_policy(
        policy_dir,
        sk,
        {
            "version": "1.0",
            "principals": {"test_user": {"column_masks": {"id": "PLAINTEXT"}}},
            "encryption": {"mode": "guardrail_only"},
        },
    )
    return policy_dir.as_uri(), pk


def _run_scan_isolated(code: str, tmp_path: Path):
    policy_uri, pk = _setup_scan_policy(tmp_path)
    env = os.environ.copy()
    env.update(
        {
            "HOLONOMY_PUBLIC_KEY": pk,
            "HOLONOMY_POLICY_BUCKET": policy_uri,
            "HOLONOMY_KMS_PROVIDER": "none",
            "HOLONOMY_IDENTITY_PROVIDER": "oidc",
            "HOLONOMY_JWKS_URL": f"file://{FIXTURE_DIR}/dummy_jwks.json",
            "HOLONOMY_ISSUER": "holonomy-test-issuer",
            "HOLONOMY_AUDIENCE": "holonomy-test-audience",
        }
    )
    proc = subprocess.run(
        [sys.executable, "-c", textwrap.dedent(code)],
        env=env,
        cwd=str(tmp_path),
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, f"STDOUT:\n{proc.stdout}\nSTDERR:\n{proc.stderr}"


def test_lazy_scan_returns_valid_reader(tmp_path):
    _run_scan_isolated(
        f"""
        import holonomy
        reader = holonomy.scan({Path(SAMPLE_PATH).as_uri()!r}, columns_to_read=["id"], user_context={VALID_JWT!r}, purpose="test")
        assert hasattr(reader, "schema")
        table = reader.read_all()
        assert table.num_rows == 3
        assert table.num_columns == 1
        """,
        tmp_path,
    )


def test_lazy_scan_polars_integration(tmp_path):
    _run_scan_isolated(
        f"""
        import polars as pl
        import holonomy
        reader = holonomy.scan({Path(SAMPLE_PATH).as_uri()!r}, columns_to_read=["id"], user_context={VALID_JWT!r}, purpose="test")
        df = pl.from_arrow(reader)
        assert df.height == 3
        assert df.width == 1
        """,
        tmp_path,
    )


def test_lazy_scan_multi_target_list(tmp_path):
    _run_scan_isolated(
        f"""
        import holonomy
        uri = {Path(SAMPLE_PATH).as_uri()!r}
        reader = holonomy.scan([uri, uri], columns_to_read=["id"], user_context={VALID_JWT!r}, purpose="multi_target_test")
        table = reader.read_all()
        assert table.num_rows == 6
        assert table.num_columns == 1
        try:
            holonomy.scan([], columns_to_read=["id"], user_context={VALID_JWT!r}, purpose="multi_target_test")
            raise AssertionError("expected ValueError for empty targets")
        except ValueError as exc:
            assert "cannot be empty" in str(exc)
        """,
        tmp_path,
    )
