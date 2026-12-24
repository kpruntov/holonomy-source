# @trace TASK-029
# @trace TASK-030
# @trace TASK-075
import os
import subprocess
import sys
import textwrap
import pytest
from _policy_helpers import make_ed25519_keypair, write_signed_policy

FIXTURE_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), "../../test_fixtures"))


def run_isolated_python_code(code_str, cwd=None):
    """Run python code in a fully isolated subprocess to prevent Rust OnceLock contamination."""
    try:
        subprocess.run(
            [sys.executable, "-c", textwrap.dedent(code_str)],
            check=True,
            capture_output=True,
            text=True,
            cwd=cwd,
        )
    except subprocess.CalledProcessError as e:
        pytest.fail(f"Isolated test failed.\nSTDOUT:\n{e.stdout}\nSTDERR:\n{e.stderr}")


def test_init_programmatic_overrides(tmp_path):
    """Test that holonomy.init() correctly sets programmatic overrides."""
    policy_dir = tmp_path / "policies"
    sk, pk = make_ed25519_keypair(bytes([53]) * 32)
    write_signed_policy(
        policy_dir,
        sk,
        {"version": "1.0", "principals": {}, "encryption": {"mode": "guardrail_only"}},
    )
    code = f"""
        import holonomy
        import os
        os.environ["HOLONOMY_PUBLIC_KEY"] = {pk!r}
        os.environ["HOLONOMY_KMS_PROVIDER"] = "mock"
        os.environ["HOLONOMY_JWKS_URL"] = "file://{FIXTURE_DIR}/dummy_jwks.json"
        os.environ["HOLONOMY_ISSUER"] = "holonomy-test-issuer"
        os.environ["HOLONOMY_AUDIENCE"] = "holonomy-test-audience"
        os.environ["HOLONOMY_KMS_PROVIDER"] = "mock"
        holonomy.init(
            kms_endpoint="https://custom.kms.local",
            kms_region="us-east-1",
            policy_bucket={policy_dir.as_uri()!r},
            cache_ttl_hours=42,
        )

        endpoint, region, bucket, ttl = holonomy._get_active_config()
        assert endpoint == "https://custom.kms.local"
        assert region == "us-east-1"
        assert bucket == {policy_dir.as_uri()!r}
        assert ttl == 42

        try:
            token = open("{FIXTURE_DIR}/dummy_token.txt").read().strip()
            holonomy.read("dummy_target", user_context=token, columns_to_read=["dummy"])
        except RuntimeError as e:
            assert "Missing purpose metadata" in str(e) or "Ingestion error: Http" in str(e) or "relative URL without a base" in str(e), e
    """
    run_isolated_python_code(code, cwd=tmp_path)


def test_read_without_init_implicitly_resolves(tmp_path):
    """Test that read() works even if init() wasn't called explicitly."""
    policy_dir = tmp_path / "policies"
    sk, pk = make_ed25519_keypair(bytes([54]) * 32)
    write_signed_policy(
        policy_dir,
        sk,
        {"version": "1.0", "principals": {}, "encryption": {"mode": "guardrail_only"}},
    )
    code = f"""
        import holonomy
        import os
        os.environ["HOLONOMY_PUBLIC_KEY"] = {pk!r}
        os.environ["HOLONOMY_KMS_PROVIDER"] = "mock"
        os.environ["HOLONOMY_JWKS_URL"] = "file://{FIXTURE_DIR}/dummy_jwks.json"
        os.environ["HOLONOMY_ISSUER"] = "holonomy-test-issuer"
        os.environ["HOLONOMY_AUDIENCE"] = "holonomy-test-audience"
        os.environ["HOLONOMY_POLICY_BUCKET"] = {policy_dir.as_uri()!r}
        os.environ["HOLONOMY_CACHE_TTL_HOURS"] = "99"

        try:
            token = open("{FIXTURE_DIR}/dummy_token.txt").read().strip()
            holonomy.read("another_target", user_context=token, columns_to_read=["dummy"])
        except RuntimeError as e:
            assert "Missing purpose metadata" in str(e) or "Ingestion error: Http" in str(e) or "relative URL without a base" in str(e), e

        endpoint, region, bucket, ttl = holonomy._get_active_config()
        assert ttl == 99
    """
    run_isolated_python_code(code, cwd=tmp_path)


def test_reinitialization_fails():
    """Test that calling init() multiple times fails explicitly."""
    code = """
        import holonomy

        holonomy.init(cache_ttl_hours=10)

        try:
            holonomy.init(cache_ttl_hours=20)
        except RuntimeError as e:
            assert "already initialized" in str(e)
        else:
            raise AssertionError("Expected RuntimeError when initializing twice")
    """
    run_isolated_python_code(code)


def test_missing_jwks_url_fails(tmp_path):
    policy_dir = tmp_path / "policies"
    sk, pk = make_ed25519_keypair(bytes([55]) * 32)
    write_signed_policy(
        policy_dir,
        sk,
        {"version": "1.0", "principals": {}, "encryption": {"mode": "guardrail_only"}},
    )
    code = f"""
        import holonomy
        import os
        os.environ["HOLONOMY_PUBLIC_KEY"] = {pk!r}
        os.environ["HOLONOMY_KMS_PROVIDER"] = "mock"
        os.environ["HOLONOMY_POLICY_BUCKET"] = {policy_dir.as_uri()!r}
        os.environ["HOLONOMY_IDENTITY_PROVIDER"] = "oidc"
        os.environ.pop("HOLONOMY_JWKS_URL", None)
        os.environ.pop("HOLONOMY_ISSUER", None)
        try:
            holonomy.read("dummy", user_context='{{"sub": "test", "groups": []}}', columns_to_read=["dummy"])
        except RuntimeError as e:
            assert "environment variable is required" in str(e) or "MissingIdentityConfigurationError" in str(e), e
        else:
            raise AssertionError("Expected error")
    """
    run_isolated_python_code(code, cwd="/tmp")
