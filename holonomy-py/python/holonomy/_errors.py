"""Typed exception hierarchy for Holonomy.

All Holonomy-specific exceptions subclass ``RuntimeError`` for backwards
compatibility with callers catching ``RuntimeError``.
"""

from __future__ import annotations

from typing import NoReturn


class HolonomyError(RuntimeError):
    """Base exception for all Holonomy runtime errors."""


class HolonomyAuthError(HolonomyError):
    """Raised when caller authentication, JWT/JWKS validation, or identity setup fails."""


class HolonomyAccessDeniedError(HolonomyError):
    """Raised when governance, RBAC, purpose, TTL cap, or filter-oracle checks deny access."""


class HolonomyKmsError(HolonomyError):
    """Raised when KMS initialization, key wrapping/unwrapping, or decryption fails."""


class HolonomyPolicyError(HolonomyError):
    """Raised when policy discovery, verification, merging, or contract enforcement fails."""


_ACCESS_DENIED_MARKERS = (
    "access denied",
    "accessdenied",
    "data leak prevented",
    "dataleakprevented",
    "max_credential_ttl_secs",
    "caller filter on protected column",
    "does not possess",
    "multiple roles matching",
    "no roles that match",
    "purpose",
    "forbidden",
)

_AUTH_MARKERS = (
    "jwt",
    "jwks",
    "oidc",
    "offline passport",
    "offline_signed",
    "identity",
    "missingidentityconfigurationerror",
    "domain separation",
    "issuer mismatch",
    "audience mismatch",
    "not found in jwks",
    "expired",
    "cloud iam",
    "credential",
)

_KMS_MARKERS = (
    "kms",
    "decryption",
    "decrypt",
    "wrap_key",
    "master_key_id",
    "ciphertext",
    "aad context",
    "keyfile",
    "age://",
    "vault://",
)

_POLICY_MARKERS = (
    "policy",
    "signature",
    "manifest",
    "envelope",
    "unsigned local",
    "guardrail_only",
    "guardrail-only",
)


def classify_runtime_error(message: str) -> type[HolonomyError]:
    """Maps a Rust ``RuntimeError`` message to the most specific ``HolonomyError`` subclass."""
    lower = message.lower()
    if any(m in lower for m in _ACCESS_DENIED_MARKERS):
        return HolonomyAccessDeniedError
    if any(m in lower for m in _AUTH_MARKERS):
        return HolonomyAuthError
    if any(m in lower for m in _KMS_MARKERS):
        return HolonomyKmsError
    if any(m in lower for m in _POLICY_MARKERS):
        return HolonomyPolicyError
    return HolonomyError


def _raise_typed_runtime_error(exc: RuntimeError) -> NoReturn:
    if isinstance(exc, HolonomyError):
        raise exc
    msg = str(exc)
    exc_cls = classify_runtime_error(msg)
    raise exc_cls(msg) from exc
