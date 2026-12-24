"""Shared stdlib-only test helpers for Wave 5 progressive zero-infrastructure Python E2E tests."""
from __future__ import annotations

import base64
import hashlib
import json
import os
from pathlib import Path
import time

_BECH32_CHARSET = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"

# --- Minimal RFC 8032 Ed25519 (stdlib only) ---
_ED_B = 256
_ED_Q = 2**255 - 19
_ED_L = 2**252 + 27742317777372353535851937790883648493


def _ed_inv(x: int) -> int:
    return pow(x, _ED_Q - 2, _ED_Q)


_ED_D = -121665 * _ed_inv(121666) % _ED_Q
_ED_I = pow(2, (_ED_Q - 1) // 4, _ED_Q)


def _ed_xrecover(y: int) -> int:
    xx = (y * y - 1) * _ed_inv(_ED_D * y * y + 1) % _ED_Q
    x = pow(xx, (_ED_Q + 3) // 8, _ED_Q)
    if (x * x - xx) % _ED_Q != 0:
        x = (x * _ED_I) % _ED_Q
    if x % 2 != 0:
        x = _ED_Q - x
    return x


_ED_BY = 4 * _ed_inv(5) % _ED_Q
_ED_BX = _ed_xrecover(_ED_BY)
_ED_BASE = (_ED_BX, _ED_BY, 1, (_ED_BX * _ED_BY) % _ED_Q)


def _ed_add(p: tuple[int, int, int, int], q: tuple[int, int, int, int]) -> tuple[int, int, int, int]:
    x1, y1, z1, t1 = p
    x2, y2, z2, t2 = q
    a = ((y1 - x1) * (y2 - x2)) % _ED_Q
    b = ((y1 + x1) * (y2 + x2)) % _ED_Q
    c = (2 * _ED_D * t1 * t2) % _ED_Q
    d = (2 * z1 * z2) % _ED_Q
    e = (b - a) % _ED_Q
    f = (d - c) % _ED_Q
    g = (d + c) % _ED_Q
    h = (b + a) % _ED_Q
    return ((e * f) % _ED_Q, (g * h) % _ED_Q, (f * g) % _ED_Q, (e * h) % _ED_Q)


def _ed_scalarmult(p: tuple[int, int, int, int], e: int) -> tuple[int, int, int, int]:
    q = (0, 1, 1, 0)
    while e > 0:
        if e & 1:
            q = _ed_add(q, p)
        p = _ed_add(p, p)
        e >>= 1
    return q


def _ed_encodepoint(p: tuple[int, int, int, int]) -> bytes:
    x, y, z, _ = p
    zi = _ed_inv(z)
    xp = (x * zi) % _ED_Q
    yp = (y * zi) % _ED_Q
    return (yp | ((xp & 1) << 255)).to_bytes(32, "little")


def _ed_expand_seed(seed: bytes) -> tuple[int, bytes]:
    h = hashlib.sha512(seed).digest()
    a = int.from_bytes(h[:32], "little")
    a &= (1 << 254) - 8
    a |= 1 << 254
    return a, h[32:]


def _ed_pubkey(seed: bytes) -> bytes:
    a, _ = _ed_expand_seed(seed)
    return _ed_encodepoint(_ed_scalarmult(_ED_BASE, a))


def _ed_sign(seed: bytes, msg: bytes) -> bytes:
    a, prefix = _ed_expand_seed(seed)
    pk = _ed_encodepoint(_ed_scalarmult(_ED_BASE, a))
    r = int.from_bytes(hashlib.sha512(prefix + msg).digest(), "little") % _ED_L
    r_bytes = _ed_encodepoint(_ed_scalarmult(_ED_BASE, r))
    k = int.from_bytes(hashlib.sha512(r_bytes + pk + msg).digest(), "little") % _ED_L
    s = (r + k * a) % _ED_L
    return r_bytes + s.to_bytes(32, "little")


# --- Minimal RFC 7748 X25519 (stdlib only) ---
_X_P = 2**255 - 19
_X_A24 = 121665


def _x25519_scalarmult(scalar_bytes: bytes, u_bytes: bytes) -> bytes:
    k = int.from_bytes(scalar_bytes, "little")
    k &= (1 << 255) - 8
    k |= 1 << 254
    u = int.from_bytes(u_bytes, "little") & ((1 << 255) - 1)
    x_1 = u
    x_2, z_2 = 1, 0
    x_3, z_3 = u, 1
    swap = 0
    for t in range(254, -1, -1):
        k_t = (k >> t) & 1
        swap ^= k_t
        if swap:
            x_2, x_3 = x_3, x_2
            z_2, z_3 = z_3, z_2
        swap = k_t
        a = (x_2 + z_2) % _X_P
        aa = (a * a) % _X_P
        b = (x_2 - z_2) % _X_P
        bb = (b * b) % _X_P
        e = (aa - bb) % _X_P
        c = (x_3 + z_3) % _X_P
        d = (x_3 - z_3) % _X_P
        da = (d * a) % _X_P
        cb = (c * b) % _X_P
        x_3 = pow(da + cb, 2, _X_P)
        z_3 = (x_1 * pow(da - cb, 2, _X_P)) % _X_P
        x_2 = (aa * bb) % _X_P
        z_2 = (e * (aa + _X_A24 * e)) % _X_P
    if swap:
        x_2, x_3 = x_3, x_2
        z_2, z_3 = z_3, z_2
    return ((x_2 * pow(z_2, _X_P - 2, _X_P)) % _X_P).to_bytes(32, "little")


# --- Bech32 encoding for age keys ---
def _bech32_polymod(values: list[int]) -> int:
    gen = [0x3B6A57B2, 0x26508E6D, 0x1EA119FA, 0x3D4233DD, 0x2A1462B3]
    chk = 1
    for v in values:
        b = chk >> 25
        chk = ((chk & 0x1FFFFFF) << 5) ^ v
        for i in range(5):
            chk ^= gen[i] if ((b >> i) & 1) else 0
    return chk


def _bech32_hrp_expand(hrp: str) -> list[int]:
    return [ord(x) >> 5 for x in hrp] + [0] + [ord(x) & 31 for x in hrp]


def _convertbits(data: bytes, frombits: int, tobits: int, pad: bool = True) -> list[int]:
    acc = 0
    bits = 0
    ret: list[int] = []
    maxv = (1 << tobits) - 1
    for value in data:
        acc = (acc << frombits) | value
        bits += frombits
        while bits >= tobits:
            bits -= tobits
            ret.append((acc >> bits) & maxv)
    if pad and bits:
        ret.append((acc << (tobits - bits)) & maxv)
    return ret


def _bech32_encode(hrp: str, data: bytes) -> str:
    five = _convertbits(data, 8, 5, pad=True)
    values = _bech32_hrp_expand(hrp) + five
    polymod = _bech32_polymod(values + [0, 0, 0, 0, 0, 0]) ^ 1
    checksum = [(polymod >> 5 * (5 - i)) & 31 for i in range(6)]
    return hrp + "1" + "".join(_BECH32_CHARSET[d] for d in five + checksum)


def make_ed25519_keypair(seed: bytes | None = None) -> tuple[bytes, str]:
    """Returns (32-byte raw secret seed, 64-char hex public key)."""
    sk_raw = seed if seed is not None else os.urandom(32)
    assert len(sk_raw) == 32
    return sk_raw, _ed_pubkey(sk_raw).hex()


def sign_policy_envelope(sk_seed: bytes, payload_dict: dict) -> str:
    """Signs a policy manifest dict into a Holonomy PolicyEnvelope JSON string."""
    payload_str = json.dumps(payload_dict)
    sig_hex = _ed_sign(sk_seed, payload_str.encode("utf-8")).hex()
    return json.dumps({"signature": sig_hex, "payload": payload_str})


def write_signed_policy(
    policy_dir: Path,
    sk_seed: bytes,
    payload_dict: dict,
    rel_path: str = "holonomy_master_policy.json",
) -> Path:
    dest = policy_dir / rel_path
    dest.parent.mkdir(parents=True, exist_ok=True)
    dest.write_text(sign_policy_envelope(sk_seed, payload_dict), encoding="utf-8")
    return dest


def write_keyfile(path: Path, key_hex: str, mode: int = 0o600) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(key_hex + "\n", encoding="utf-8")
    if os.name == "posix":
        os.chmod(path, mode)
    return path


def make_age_keypair() -> tuple[str, str]:
    """Generates a real X25519 age keypair: returns (AGE-SECRET-KEY-1..., age1...)."""
    sk_raw = os.urandom(32)
    pk_raw = _x25519_scalarmult(sk_raw, (9).to_bytes(32, "little"))
    identity = _bech32_encode("age-secret-key-", sk_raw).upper()
    recipient = _bech32_encode("age", pk_raw)
    return identity, recipient


def _b64u(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def issue_offline_passport(
    sk_seed: bytes,
    sub: str,
    roles: list[str],
    *,
    allowed_purposes: list[str] | None = None,
    ttl_secs: int = 3600,
    iat_offset: int = -5,
) -> str:
    """Issues a compact EdDSA holonomy-passport+jwt matching holonomy_core::auth::offline_token."""
    now = int(time.time())
    header = {"alg": "EdDSA", "typ": "holonomy-passport+jwt"}
    claims: dict = {
        "sub": sub,
        "roles": roles,
        "iat": now + iat_offset,
        "exp": now + iat_offset + ttl_secs,
    }
    if allowed_purposes is not None:
        claims["allowed_purposes"] = allowed_purposes
    signing_input = f"{_b64u(json.dumps(header, separators=(',', ':')).encode())}.{_b64u(json.dumps(claims, separators=(',', ':')).encode())}"
    sig = _ed_sign(sk_seed, signing_input.encode("ascii"))
    return f"{signing_input}.{_b64u(sig)}"
