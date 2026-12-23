from __future__ import annotations

import base64
import hashlib
import secrets

# ---------------------------------------------------------------------------
# Pure-Python RFC 8032 Ed25519 Signature & Verification (Zero external deps)
# Kept stdlib-only so the pre-launch desktop updater binary never depends on
# platform-specific C extensions or OpenSSL DLLs on Windows or Linux.
# ---------------------------------------------------------------------------

_P = (1 << 255) - 19
_L = (1 << 252) + 27742317777372353535851937790883648493
_D = (-121665 * pow(121666, _P - 2, _P)) % _P
_SQRT_M1 = pow(2, (_P - 1) // 4, _P)

ExtPoint = tuple[int, int, int, int]
_NEUTRAL: ExtPoint = (0, 1, 1, 0)


def _recover_x(y: int, sign: int) -> int | None:
    if y >= _P:
        return None
    y2 = (y * y) % _P
    x2 = ((y2 - 1) * pow(_D * y2 + 1, _P - 2, _P)) % _P
    if x2 == 0:
        return None if sign else 0
    x = pow(x2, (_P + 3) // 8, _P)
    if (x * x - x2) % _P != 0:
        x = (x * _SQRT_M1) % _P
    if (x * x - x2) % _P != 0:
        return None
    if (x & 1) != sign:
        x = _P - x
    return x


_BY = (4 * pow(5, _P - 2, _P)) % _P
_BX = _recover_x(_BY, 0)
assert _BX is not None
_BASE_POINT: ExtPoint = (_BX, _BY, 1, (_BX * _BY) % _P)


def _point_add(p1: ExtPoint, p2: ExtPoint) -> ExtPoint:
    x1, y1, z1, t1 = p1
    x2, y2, z2, t2 = p2
    a = ((y1 - x1) * (y2 - x2)) % _P
    b = ((y1 + x1) * (y2 + x2)) % _P
    c = (t1 * 2 * _D * t2) % _P
    dv = (z1 * 2 * z2) % _P
    e = (b - a) % _P
    f = (dv - c) % _P
    g = (dv + c) % _P
    h = (b + a) % _P
    return ((e * f) % _P, (g * h) % _P, (f * g) % _P, (e * h) % _P)


def _point_mul(scalar: int, pt: ExtPoint) -> ExtPoint:
    acc = _NEUTRAL
    addend = pt
    s = scalar
    while s > 0:
        if s & 1:
            acc = _point_add(acc, addend)
        addend = _point_add(addend, addend)
        s >>= 1
    return acc


def _point_equal(p1: ExtPoint, p2: ExtPoint) -> bool:
    x1, y1, z1, _ = p1
    x2, y2, z2, _ = p2
    if (x1 * z2 - x2 * z1) % _P != 0:
        return False
    if (y1 * z2 - y2 * z1) % _P != 0:
        return False
    return True


def _point_compress(pt: ExtPoint) -> bytes:
    x, y, z, _ = pt
    zi = pow(z, _P - 2, _P)
    ax = (x * zi) % _P
    ay = (y * zi) % _P
    encoded = ay | ((ax & 1) << 255)
    return encoded.to_bytes(32, "little")


def _point_decompress(raw: bytes) -> ExtPoint | None:
    if len(raw) != 32:
        return None
    val = int.from_bytes(raw, "little")
    y = val & ((1 << 255) - 1)
    sign = (val >> 255) & 1
    x = _recover_x(y, sign)
    if x is None:
        return None
    return (x, y, 1, (x * y) % _P)


def generate_ed25519_keypair() -> tuple[bytes, bytes]:
    """Return `(private_seed_32, public_key_32)`."""
    seed = secrets.token_bytes(32)
    return seed, ed25519_public_key_from_seed(seed)


def ed25519_public_key_from_seed(seed: bytes) -> bytes:
    if len(seed) != 32:
        raise ValueError("Ed25519 private seed must be exactly 32 bytes.")
    digest = hashlib.sha512(seed).digest()
    a = int.from_bytes(digest[:32], "little")
    a &= (1 << 254) - 8
    a |= 1 << 254
    return _point_compress(_point_mul(a, _BASE_POINT))


def ed25519_sign(seed: bytes, message: bytes) -> bytes:
    """Sign `message` using 32-byte Ed25519 `seed` per RFC 8032 §5.1.6."""
    if len(seed) != 32:
        raise ValueError("Ed25519 private seed must be exactly 32 bytes.")
    digest = hashlib.sha512(seed).digest()
    a = int.from_bytes(digest[:32], "little")
    a &= (1 << 254) - 8
    a |= 1 << 254
    prefix = digest[32:]
    pub = _point_compress(_point_mul(a, _BASE_POINT))
    r = int.from_bytes(hashlib.sha512(prefix + message).digest(), "little") % _L
    r_bytes = _point_compress(_point_mul(r, _BASE_POINT))
    k = int.from_bytes(hashlib.sha512(r_bytes + pub + message).digest(), "little") % _L
    s = (r + k * a) % _L
    return r_bytes + s.to_bytes(32, "little")


def ed25519_verify(public_key: bytes, message: bytes, signature: bytes) -> bool:
    """Verify 64-byte Ed25519 `signature` against 32-byte `public_key` per RFC 8032 §5.1.7."""
    if len(public_key) != 32 or len(signature) != 64:
        return False
    r_bytes = signature[:32]
    s = int.from_bytes(signature[32:], "little")
    if s >= _L:
        return False
    a_pt = _point_decompress(public_key)
    r_pt = _point_decompress(r_bytes)
    if a_pt is None or r_pt is None:
        return False
    # Reject small-order / torsion public keys
    if _point_equal(_point_mul(8, a_pt), _NEUTRAL):
        return False
    k = int.from_bytes(hashlib.sha512(r_bytes + public_key + message).digest(), "little") % _L
    lhs = _point_mul(8, _point_mul(s, _BASE_POINT))
    rhs = _point_mul(8, _point_add(r_pt, _point_mul(k, a_pt)))
    return _point_equal(lhs, rhs)


def decode_binary_token(raw: str, expected_len: int) -> bytes:
    """Decode hex or standard/urlsafe base64 string into fixed-length bytes."""
    cleaned = raw.strip()
    if len(cleaned) == expected_len * 2:
        try:
            out = bytes.fromhex(cleaned)
            if len(out) == expected_len:
                return out
        except ValueError:
            pass
    padded = cleaned + ("=" * ((4 - len(cleaned) % 4) % 4))
    for decoder in (base64.b64decode, base64.urlsafe_b64decode):
        try:
            out = decoder(padded.encode("ascii"))
            if len(out) == expected_len:
                return out
        except Exception:
            continue
    raise ValueError(f"Expected {expected_len}-byte hex or base64 value.")
