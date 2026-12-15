"""AES-128-CBC with PKCS7 padding in pure Python (the first-run wizard encrypts the new admin password with it), plus
the wizard's `newPwd` / `newPwd256` forms. Standard library only; not for anything but this one use (small inputs,
no constant-time guarantees)."""

from __future__ import annotations

import base64
import hashlib

_SBOX = None
_RCON = (0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1B, 0x36)


def _sbox() -> list:
    global _SBOX
    if _SBOX is None:
        box, p, q = [0] * 256, 1, 1
        while True:  # multiplicative inverse in GF(2^8) plus the affine transform
            p = p ^ ((p << 1) & 0xFF) ^ (0x1B if p & 0x80 else 0)
            q ^= q << 1
            q ^= q << 2
            q ^= q << 4
            q &= 0xFF
            if q & 0x80:
                q ^= 0x09
            x = q ^ (q << 1 | q >> 7) & 0xFF ^ (q << 2 | q >> 6) & 0xFF ^ (q << 3 | q >> 5) & 0xFF ^ \
                (q << 4 | q >> 4) & 0xFF
            box[p] = (x ^ 0x63) & 0xFF
            if p == 1:
                break
        box[0] = 0x63
        _SBOX = box
    return _SBOX


def _xtime(a: int) -> int:
    return ((a << 1) ^ 0x1B) & 0xFF if a & 0x80 else a << 1


def _expand(key: bytes) -> list:
    if len(key) != 16:
        raise ValueError("AES-128 needs a 16-byte key")
    sb = _sbox()
    w = [list(key[i:i + 4]) for i in range(0, 16, 4)]
    for i in range(4, 44):
        t = list(w[i - 1])
        if i % 4 == 0:
            t = t[1:] + t[:1]
            t = [sb[b] for b in t]
            t[0] ^= _RCON[i // 4 - 1]
        w.append([w[i - 4][j] ^ t[j] for j in range(4)])
    return [sum(w[r * 4:r * 4 + 4], []) for r in range(11)]


def _encrypt_block(block: bytes, rk: list) -> bytes:
    sb = _sbox()
    s = [b ^ k for b, k in zip(block, rk[0])]
    for rnd in range(1, 11):
        s = [sb[b] for b in s]
        s = [s[(i + 4 * (i % 4)) % 16] for i in range(16)]  # ShiftRows (column-major state)
        if rnd != 10:
            out = []
            for c in range(4):
                a = s[4 * c:4 * c + 4]
                t = a[0] ^ a[1] ^ a[2] ^ a[3]
                out += [a[i] ^ t ^ _xtime(a[i] ^ a[(i + 1) % 4]) for i in range(4)]
            s = out
        s = [b ^ k for b, k in zip(s, rk[rnd])]
    return bytes(s)


def aes128_cbc_pkcs7(key: bytes, iv: bytes, data: bytes) -> bytes:
    if len(iv) != 16:
        raise ValueError("the IV must be 16 bytes")
    rk = _expand(key)
    pad = 16 - len(data) % 16
    data += bytes([pad]) * pad
    prev, out = iv, b""
    for i in range(0, len(data), 16):
        prev = _encrypt_block(bytes(a ^ b for a, b in zip(data[i:i + 16], prev)), rk)
        out += prev
    return out


def new_pwd(old: str, new: str, key: str, iv_hex: str, sha256: bool = False) -> str:
    """The wizard's `newPwd` (sha1) / `newPwd256`: base64 of AES-CBC(hex(H(new + key))), the AES key being the first
    32 hex characters of H(old + key) taken as 16 bytes, the IV the page's hex IV."""
    h = hashlib.sha256 if sha256 else hashlib.sha1
    aes_key = bytes.fromhex(h((old + key).encode("utf-8")).hexdigest()[:32])
    plain = h((new + key).encode("utf-8")).hexdigest().encode("ascii")
    return base64.b64encode(aes128_cbc_pkcs7(aes_key, bytes.fromhex(iv_hex), plain)).decode("ascii")
