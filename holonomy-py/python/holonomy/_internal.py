import base64
import json
import os
from pathlib import Path
import time
import warnings

from ._holonomy import (
    _active_identity_provider,
    _fetch_client_credentials_token,
    _is_mock_identity,
    _refresh_credentials_file,
    _resolve_cloud_iam_identity,
)


def _jwt_is_expiring_soon(token: str, expires_at=None, leeway_secs: int = 60) -> bool:
    exp = expires_at
    if exp is None:
        try:
            parts = str(token).split(".")
            if len(parts) == 3:
                payload_b64 = parts[1]
                payload_b64 += "=" * ((4 - len(payload_b64) % 4) % 4)
                payload = json.loads(base64.urlsafe_b64decode(payload_b64))
                exp = payload.get("exp")
        except Exception:
            exp = None
    if exp is None:
        return False
    try:
        return (time.time() + leeway_secs) >= float(exp)
    except Exception:
        return False


def _read_credential_file(path: Path):
    if not path.is_file():
        return None
    try:
        raw = path.read_text().strip()
    except Exception:
        return None
    if not raw:
        return None

    if raw.startswith("{"):
        try:
            data = json.loads(raw)
        except Exception:
            return raw
        access_token = data.get("access_token")
        if not access_token:
            return None
        refresh_token = data.get("refresh_token")
        expires_at = data.get("expires_at")
        if refresh_token and _jwt_is_expiring_soon(access_token, expires_at):
            try:
                return _refresh_credentials_file(str(path))
            except Exception as exc:
                warnings.warn(f"Failed to refresh Holonomy OIDC token: {exc}")
        return access_token

    return raw


def _resolve_credentials():
    provider = _active_identity_provider()
    # 0. Mock and Cloud IAM modes: never read OIDC/CLI credential files or HOLONOMY_JWT
    if provider == "mock":
        return "mock-user"
    if provider in ("aws_iam", "gcp_iam"):
        return f"cloud_iam:{provider}"

    # 1. Explicit override: HOLONOMY_CREDENTIAL_FILE
    cred_file_path = os.environ.get("HOLONOMY_CREDENTIAL_FILE")
    if cred_file_path:
        token = _read_credential_file(Path(os.path.expandvars(cred_file_path)).expanduser())
        if token:
            return token

    # 2. Explicit override: HOLONOMY_JWT
    jwt = os.environ.get("HOLONOMY_JWT")
    if jwt:
        return jwt

    # 3. Native headless OAuth2 client_credentials (when HOLONOMY_CLIENT_SECRET / client_secret is configured)
    try:
        m2m_token = _fetch_client_credentials_token()
        if m2m_token:
            return m2m_token
    except Exception as exc:
        warnings.warn(f"Failed to fetch OAuth2 client_credentials token: {exc}")

    # 4. Standard Cloud Providers: AWS EKS / IAM OIDC
    aws_token_file = os.environ.get("AWS_WEB_IDENTITY_TOKEN_FILE")
    if aws_token_file:
        token = _read_credential_file(Path(aws_token_file))
        if token:
            return token

    # 5. Standard Cloud Providers: Azure AKS / Workload Identity
    azure_token_file = os.environ.get("AZURE_FEDERATED_TOKEN_FILE")
    if azure_token_file:
        token = _read_credential_file(Path(azure_token_file))
        if token:
            return token

    # 6. Zero-Config Kubernetes Default Path
    token = _read_credential_file(Path("/var/run/secrets/kubernetes.io/serviceaccount/token"))
    if token:
        return token

    # 7. Local Developer DX (holonomy auth login)
    token = _read_credential_file(Path.home() / ".holonomy" / "credentials")
    if token:
        return token

    return None


def _extract_op(expr):
    op = getattr(expr, "op", None)
    if callable(op):
        return op()
    return op


def _extract_args(expr):
    args = getattr(expr, "args", None)
    if callable(args):
        return args()
    return args


def _extract_scalar_value(arg):
    if hasattr(arg, "as_py"):
        return arg.as_py()
    return arg


def _traverse(expr):
    if expr is None:
        return []

    op = _extract_op(expr)
    args = _extract_args(expr)

    if op is None or args is None:
        return []

    if op in ("and", "and_kleene"):
        left_preds = _traverse(args[0])
        right_preds = _traverse(args[1])
        return left_preds + right_preds

    op_map = {
        "equal": "Eq",
        "not_equal": "Neq",
        "greater": "Gt",
        "less": "Lt",
        "==": "Eq",
        "!=": "Neq",
        ">": "Gt",
        "<": "Lt",
    }

    rust_op = op_map.get(op)
    if rust_op:
        left_arg = args[0]
        right_arg = args[1]

        col_name = None
        left_op = _extract_op(left_arg)
        left_args = _extract_args(left_arg)

        if left_op == "field_ref" and left_args:
            col_name = left_args[0]
        elif hasattr(left_arg, "_name"):
            col_name = left_arg._name
        elif isinstance(left_arg, str):
            col_name = left_arg

        if not col_name:
            return []

        val_py = _extract_scalar_value(right_arg)

        if isinstance(val_py, str):
            val_obj = {"String": val_py}
        elif isinstance(val_py, int) and not isinstance(val_py, bool):
            val_obj = {"Int64": val_py}
        else:
            return []

        return [{
            "op": rust_op,
            "column": col_name,
            "value": val_obj,
        }]

    return []


def serialize_filters(expr):
    """
    Translates a boolean expression into a JSON string of Predicates
    expected by the holonomy rust core.
    """
    if expr is None:
        return None

    predicates = _traverse(expr)
    return json.dumps(predicates)


def _extract_identity_from_jwt(token):
    try:
        parts = str(token).split(".")
        if len(parts) == 3:
            payload_b64 = parts[1]
            payload_b64 += "=" * ((4 - len(payload_b64) % 4) % 4)
            payload = json.loads(base64.urlsafe_b64decode(payload_b64))

            if "sub" in payload:
                return payload["sub"], True
            if "client_id" in payload:
                return payload["client_id"], False
            if "azp" in payload:
                return payload["azp"], False
    except Exception:
        pass
    return None, False


def _resolve_write_identity(user_context):
    provider = _active_identity_provider()
    if provider == "mock":
        return str(user_context) if user_context is not None else "mock-user"
    if provider in ("aws_iam", "gcp_iam"):
        return _resolve_cloud_iam_identity()

    env_token = _resolve_credentials()

    if user_context is not None:
        provided_ident, _ = _extract_identity_from_jwt(user_context)
        if provided_ident is not None:
            user_context = provided_ident

        if env_token:
            env_ident, env_is_id = _extract_identity_from_jwt(env_token)
            if env_is_id and env_ident:
                warnings.warn(
                    f"Explicit user_context overridden by active ID token sub: '{env_ident}'"
                )
                user_context = env_ident
    else:
        if env_token:
            env_ident, env_is_id = _extract_identity_from_jwt(env_token)
            if env_ident:
                user_context = env_ident
                if not env_is_id:
                    warnings.warn(
                        f"Access token used for write. Simulating identity with client claim: '{env_ident}'"
                    )
            else:
                warnings.warn("Active token lacks identity claims. Defaulting to 'undefined'.")
                user_context = "undefined"
        else:
            user_context = "undefined"

    return user_context
