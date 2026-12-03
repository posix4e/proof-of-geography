"""Zero-dependency pure-Python NIST FIPS 204 ML-DSA-65 signature verification.

Implements FIPS 204 Algorithm 3 (`ML-DSA.Verify`) & Algorithm 8 (`ML-DSA.Verify_internal`)
for ML-DSA-65 using only Python's standard library (`hashlib.shake_128`, `hashlib.shake_256`,
`hmac.compare_digest`), matching `pog-proto` (`fips204 0.5.0`, context `POG-ML-DSA-65-V1`)
byte-for-byte.
"""

from __future__ import annotations

import hashlib
import hmac

POG_ML_DSA_65_CONTEXT = b"POG-ML-DSA-65-V1"
ML_DSA_65_PK_LEN = 1952
ML_DSA_65_SIG_LEN = 3309

_Q = 8380417
_N = 256
_D = 13
_TAU = 49
_GAMMA1 = 1 << 19  # 524288
_GAMMA2 = (_Q - 1) // 32  # 261888
_TWO_GAMMA2 = 2 * _GAMMA2  # 523776
_K = 6
_L = 5
_ETA = 4
_BETA = _TAU * _ETA  # 196
_OMEGA = 55
_CTILDE_LEN = 48
_INV_256_MOD_Q = 8347681  # 256 * 8347681 % 8380417 == 1


def _bit_rev8(x: int) -> int:
    r = 0
    for i in range(8):
        r = (r << 1) | ((x >> i) & 1)
    return r


_ZETAS = [pow(1753, _bit_rev8(i), _Q) for i in range(_N)]


def _ntt(poly: list[int]) -> list[int]:
    w = list(poly)
    q = _Q
    zetas = _ZETAS
    m = 0
    length = 128
    while length >= 1:
        start = 0
        while start < _N:
            m += 1
            z = zetas[m]
            for j in range(start, start + length):
                t = (z * w[j + length]) % q
                w[j + length] = (w[j] - t) % q
                w[j] = (w[j] + t) % q
            start += 2 * length
        length //= 2
    return w


def _inv_ntt(poly: list[int]) -> list[int]:
    w = list(poly)
    q = _Q
    zetas = _ZETAS
    m = _N
    length = 1
    while length < _N:
        start = 0
        while start < _N:
            m -= 1
            z = (-zetas[m]) % q
            for j in range(start, start + length):
                t = w[j]
                w[j] = (t + w[j + length]) % q
                w[j + length] = (z * (t - w[j + length])) % q
            start += 2 * length
        length *= 2
    f = _INV_256_MOD_Q
    return [(x * f) % q for x in w]


def _unpack_t1(buf: bytes, offset: int) -> list[int]:
    poly = [0] * _N
    for i in range(64):
        b0 = buf[offset + 5 * i]
        b1 = buf[offset + 5 * i + 1]
        b2 = buf[offset + 5 * i + 2]
        b3 = buf[offset + 5 * i + 3]
        b4 = buf[offset + 5 * i + 4]
        poly[4 * i] = (b0 | (b1 << 8)) & 0x3FF
        poly[4 * i + 1] = ((b1 >> 2) | (b2 << 6)) & 0x3FF
        poly[4 * i + 2] = ((b2 >> 4) | (b3 << 4)) & 0x3FF
        poly[4 * i + 3] = ((b3 >> 6) | (b4 << 2)) & 0x3FF
    return poly


def _unpack_z(buf: bytes, offset: int) -> tuple[list[int], int]:
    poly = [0] * _N
    max_abs = 0
    g1 = _GAMMA1
    q = _Q
    for i in range(128):
        b0 = buf[offset + 5 * i]
        b1 = buf[offset + 5 * i + 1]
        b2 = buf[offset + 5 * i + 2]
        b3 = buf[offset + 5 * i + 3]
        b4 = buf[offset + 5 * i + 4]
        t0 = b0 | (b1 << 8) | ((b2 & 0x0F) << 16)
        t1 = (b2 >> 4) | (b3 << 4) | (b4 << 12)
        c0 = g1 - t0
        c1 = g1 - t1
        a0 = abs(c0)
        a1 = abs(c1)
        if a0 > max_abs:
            max_abs = a0
        if a1 > max_abs:
            max_abs = a1
        poly[2 * i] = c0 % q
        poly[2 * i + 1] = c1 % q
    return poly, max_abs


def _unpack_hints(buf: bytes, offset: int) -> list[list[int]] | None:
    hints: list[list[int]] = []
    index = 0
    for i in range(_K):
        poly = [0] * _N
        limit = buf[offset + _OMEGA + i]
        if limit < index or limit > _OMEGA:
            return None
        first = index
        while index < limit:
            pos = buf[offset + index]
            if index > first and buf[offset + index - 1] >= pos:
                return None
            poly[pos] = 1
            index += 1
        hints.append(poly)
    for i in range(index, _OMEGA):
        if buf[offset + i] != 0:
            return None
    return hints


def _sample_in_ball(c_tilde: bytes) -> list[int]:
    stream = hashlib.shake_256(c_tilde).digest(512)
    signs = int.from_bytes(stream[:8], "little")
    c = [0] * _N
    pos = 8
    for i in range(_N - _TAU, _N):
        while True:
            j = stream[pos]
            pos += 1
            if j <= i:
                break
        c[i] = c[j]
        c[j] = (_Q - 1) if (signs & 1) else 1
        signs >>= 1
    return c


def _rej_ntt_poly(rho: bytes, s: int, r: int) -> list[int]:
    seed = rho + bytes([s, r])
    out_len = 1008
    q = _Q
    while True:
        stream = hashlib.shake_128(seed).digest(out_len)
        poly = [0] * _N
        j = 0
        lim = len(stream) - 2
        off = 0
        while off < lim and j < _N:
            z = stream[off] | (stream[off + 1] << 8) | ((stream[off + 2] & 0x7F) << 16)
            off += 3
            if z < q:
                poly[j] = z
                j += 1
        if j == _N:
            return poly
        out_len += 504


def _use_hint(h: int, r: int) -> int:
    r_plus = r % _Q
    r0 = r_plus % _TWO_GAMMA2
    if r0 > _GAMMA2:
        r0 -= _TWO_GAMMA2
    if r_plus - r0 == _Q - 1:
        r1 = 0
        r0 -= 1
    else:
        r1 = (r_plus - r0) // _TWO_GAMMA2
    if h == 1:
        return (r1 + 1) & 15 if r0 > 0 else (r1 - 1) & 15
    return r1 & 15


def _encode_w1(w1: list[list[int]]) -> bytes:
    out = bytearray(_K * 128)
    off = 0
    for poly in w1:
        for j in range(128):
            out[off] = (poly[2 * j] & 0x0F) | ((poly[2 * j + 1] & 0x0F) << 4)
            off += 1
    return bytes(out)


def verify_ml_dsa_65(
    public_key_hex: str,
    message: bytes,
    signature_hex: str,
    context: bytes = POG_ML_DSA_65_CONTEXT,
) -> bool:
    """Verify a NIST FIPS 204 ML-DSA-65 signature (pure Python stdlib, zero external deps)."""
    if len(context) > 255:
        return False
    try:
        pk = bytes.fromhex(public_key_hex.strip())
        sig = bytes.fromhex(signature_hex.strip())
    except ValueError:
        return False
    if len(pk) != ML_DSA_65_PK_LEN or len(sig) != ML_DSA_65_SIG_LEN:
        return False

    rho = pk[:32]
    t1 = [_unpack_t1(pk, 32 + i * 320) for i in range(_K)]

    c_tilde = sig[:_CTILDE_LEN]
    z_ntt: list[list[int]] = []
    for i in range(_L):
        poly, max_abs = _unpack_z(sig, _CTILDE_LEN + i * 640)
        if max_abs >= _GAMMA1 - _BETA:
            return False
        z_ntt.append(_ntt(poly))

    hints = _unpack_hints(sig, _CTILDE_LEN + _L * 640)
    if hints is None:
        return False

    tr = hashlib.shake_256(pk).digest(64)
    m_prime = bytes([0x00, len(context)]) + context + message
    mu = hashlib.shake_256(tr + m_prime).digest(64)
    c_hat = _ntt(_sample_in_ball(c_tilde))

    q = _Q
    w1: list[list[int]] = []
    for r in range(_K):
        acc = [0] * _N
        for s in range(_L):
            a_hat = _rej_ntt_poly(rho, s, r)
            zs = z_ntt[s]
            for j in range(_N):
                acc[j] = (acc[j] + a_hat[j] * zs[j]) % q
        t1_hat = _ntt([(x << _D) % q for x in t1[r]])
        for j in range(_N):
            acc[j] = (acc[j] - c_hat[j] * t1_hat[j]) % q
        w_approx = _inv_ntt(acc)
        hr = hints[r]
        w1.append([_use_hint(hr[j], w_approx[j]) for j in range(_N)])

    c_tilde_prime = hashlib.shake_256(mu + _encode_w1(w1)).digest(_CTILDE_LEN)
    return hmac.compare_digest(c_tilde, c_tilde_prime)
