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
            return None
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
    # 0. Mock, Declared, and Cloud IAM modes: never read OIDC credential files
    if provider == "mock":
        return "mock-user"
    if provider == "declared":
        return None
    if provider in ("aws_iam", "gcp_iam"):
        return f"cloud_iam:{provider}"
    if provider == "signed_token":
        jwt = os.environ.get("HOLONOMY_JWT")
        if jwt and jwt.strip():
            return jwt.strip()
        cred_file_path = os.environ.get("HOLONOMY_CREDENTIAL_FILE")
        if cred_file_path:
            token = _read_credential_file(Path(os.path.expandvars(cred_file_path)).expanduser())
            if token:
                return token
        return _read_credential_file(Path.home() / ".holonomy" / "credentials")

    # 1. Explicit override: HOLONOMY_CREDENTIAL_FILE
    cred_file_path = os.environ.get("HOLONOMY_CREDENTIAL_FILE")
    if cred_file_path:
        token = _read_credential_file(Path(os.path.expandvars(cred_file_path)).expanduser())
        if token:
            return token

    # 2. Explicit override: HOLONOMY_JWT
    jwt = os.environ.get("HOLONOMY_JWT")
    if jwt and jwt.strip():
        return jwt.strip()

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


_PA_I64_MIN = -(1 << 63)
_PA_I64_MAX = (1 << 63) - 1


def _parse_pa_string_literal(text: str, pos: int) -> tuple[str, int]:
    if pos >= len(text) or text[pos] != '"':
        raise NotImplementedError(f"Expected string literal at position {pos} in '{text}'")
    pos += 1
    chars: list[str] = []
    escapes = {'"': '"', "\\": "\\", "n": "\n", "r": "\r", "t": "\t"}
    while pos < len(text):
        ch = text[pos]
        if ch == "\\":
            pos += 1
            if pos >= len(text) or text[pos] not in escapes:
                raise NotImplementedError(f"Unsupported escape sequence in filter expression '{text}'")
            chars.append(escapes[text[pos]])
            pos += 1
        elif ch == '"':
            return "".join(chars), pos + 1
        else:
            chars.append(ch)
            pos += 1
    raise NotImplementedError(f"Unterminated string literal in filter expression '{text}'")


class _PaExprParser:
    """Strict recursive-descent parser for PyArrow compute.Expression strings.

    Supports only conjunctions of `column <op> literal` where <op> is one of
    ==, !=, >, < and literal is a double-quoted string or signed 64-bit integer.
    Any unsupported operator, literal, nested field reference, or syntax fails closed
    with NotImplementedError.
    """

    _OP_MAP = {
        "==": "Eq",
        "!=": "Neq",
        ">": "Gt",
        "<": "Lt",
    }

    def __init__(self, text: str):
        self.text = text.strip()
        self.pos = 0

    def _skip_ws(self) -> None:
        while self.pos < len(self.text) and self.text[self.pos].isspace():
            self.pos += 1

    def _peek(self) -> str:
        return self.text[self.pos] if self.pos < len(self.text) else ""

    def _parse_ident(self) -> str:
        self._skip_ws()
        start = self.pos
        while self.pos < len(self.text) and (self.text[self.pos].isalnum() or self.text[self.pos] in ("_", ".")):
            self.pos += 1
        ident = self.text[start:self.pos]
        if not ident or ident.startswith("FieldRef.") or ident in ("true", "false", "null"):
            raise NotImplementedError(
                f"Unsupported identifier or field reference '{ident}' in filter expression '{self.text}'"
            )
        return ident

    def _parse_op(self) -> str:
        self._skip_ws()
        for two in ("==", "!=", ">=", "<="):
            if self.text.startswith(two, self.pos):
                if two in self._OP_MAP:
                    self.pos += 2
                    return self._OP_MAP[two]
                raise NotImplementedError(
                    f"Unsupported comparison operator '{two}' in filter expression '{self.text}'"
                )
        ch = self._peek()
        if ch in self._OP_MAP:
            self.pos += 1
            return self._OP_MAP[ch]
        raise NotImplementedError(
            f"Unsupported operator at position {self.pos} in filter expression '{self.text}'"
        )

    def _parse_literal(self) -> dict:
        self._skip_ws()
        ch = self._peek()
        if ch == '"':
            val, self.pos = _parse_pa_string_literal(self.text, self.pos)
            return {"String": val}
        start = self.pos
        if ch == "-":
            self.pos += 1
        digits_start = self.pos
        while self.pos < len(self.text) and self.text[self.pos].isdigit():
            self.pos += 1
        if self.pos == digits_start:
            raise NotImplementedError(
                f"Unsupported literal at position {start} in filter expression '{self.text}'"
            )
        # Reject floats / scientific notation / trailing identifier suffixes
        nxt = self._peek()
        if nxt in (".", "e", "E") or nxt.isalpha() or nxt == "_":
            raise NotImplementedError(
                f"Unsupported non-integer literal at position {start} in filter expression '{self.text}'"
            )
        num = int(self.text[start:self.pos])
        if not (_PA_I64_MIN <= num <= _PA_I64_MAX):
            raise NotImplementedError(
                f"Integer literal {num} out of Int64 range in filter expression '{self.text}'"
            )
        return {"Int64": num}

    def _parse_primary(self) -> list[dict]:
        self._skip_ws()
        if self._peek() == "(":
            self.pos += 1
            # Peek whether this is a parenthesized compound expr or comparison
            preds = self._parse_conjunction()
            self._skip_ws()
            if self._peek() != ")":
                raise NotImplementedError(
                    f"Expected ')' at position {self.pos} in filter expression '{self.text}'"
                )
            self.pos += 1
            return preds
        # Simple comparison: <col> <op> <literal>
        col_name = self._parse_ident()
        rust_op = self._parse_op()
        val_obj = self._parse_literal()
        return [{
            "op": rust_op,
            "column": col_name,
            "value": val_obj,
        }]

    def _consume_conjunction(self) -> bool:
        self._skip_ws()
        for kw in ("and_kleene", "and"):
            if self.text.startswith(kw, self.pos):
                end = self.pos + len(kw)
                if end == len(self.text) or self.text[end].isspace() or self.text[end] == "(":
                    self.pos = end
                    return True
        return False

    def _parse_conjunction(self) -> list[dict]:
        preds = self._parse_primary()
        while self._consume_conjunction():
            preds.extend(self._parse_primary())
        return preds

    def parse(self) -> list[dict]:
        if not self.text:
            raise NotImplementedError("Empty filter expression")
        preds = self._parse_conjunction()
        self._skip_ws()
        if self.pos != len(self.text):
            raise NotImplementedError(
                f"Unsupported syntax at position {self.pos} in filter expression '{self.text}'"
            )
        return preds


def _parse_pyarrow_expression(expr) -> list[dict]:
    return _PaExprParser(str(expr)).parse()


def serialize_filters(expr):
    """
    Translates a boolean expression into a JSON string of Predicates
    expected by the holonomy rust core.
    """
    if expr is None:
        return None

    if hasattr(expr, "op") and hasattr(expr, "args"):
        predicates = _traverse(expr)
        return json.dumps(predicates)

    try:
        import pyarrow.compute as pc
        is_pa_expr = isinstance(expr, pc.Expression)
    except Exception:
        is_pa_expr = False

    if is_pa_expr:
        predicates = _parse_pyarrow_expression(expr)
        return json.dumps(predicates)

    raise NotImplementedError(
        f"Unsupported filter expression type '{type(expr).__name__}': "
        "expected a pyarrow.compute.Expression with ==, !=, >, <, or 'and'"
    )


def _resolve_write_identity(user_context):
    provider = _active_identity_provider()
    if provider == "mock":
        return str(user_context) if user_context is not None else "mock-user"
    if provider == "declared":
        if user_context is None:
            return None
        trimmed = str(user_context).strip()
        return trimmed if trimmed else None
    if provider in ("aws_iam", "gcp_iam"):
        # Let Rust resolve_caller_context verify live STS/tokeninfo once and preserve CloudIam trust_level
        return None
    if provider in ("signed_token", "oidc"):
        # Forward raw JWT / passport string unmodified so Rust verifies cryptographic signatures on write
        if user_context is not None:
            return str(user_context)
        return _resolve_credentials()
    return str(user_context) if user_context is not None else _resolve_credentials()
