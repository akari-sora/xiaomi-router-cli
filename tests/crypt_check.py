"""The pure-Python AES-128-CBC / PKCS7 behind the wizard's newPwd / newPwd256: NIST known-answer vectors, and a
comparison with `openssl enc` (skipped cleanly when openssl is missing). A wrong newPwd would leave the router with an
unknown admin password, so this is checked against an independent implementation."""
import base64
import hashlib
import os
import shutil
import subprocess
import sys

import _env  # noqa: F401  (sys.path)

from xiaomi_router import crypt

# FIPS-197 C.1 (AES-128 single block) and NIST SP 800-38A F.2.1 (CBC, four blocks)
rk = crypt._expand(bytes.fromhex("000102030405060708090a0b0c0d0e0f"))
assert crypt._encrypt_block(bytes.fromhex("00112233445566778899aabbccddeeff"), rk).hex() == \
    "69c4e0d86a7b0430d8cdb78070b4c55a"
key = bytes.fromhex("2b7e151628aed2a6abf7158809cf4f3c")
iv = bytes.fromhex("000102030405060708090a0b0c0d0e0f")
plain = bytes.fromhex("6bc1bee22e409f96e93d7e117393172a" "ae2d8a571e03ac9c9eb76fac45af8e51"
                      "30c81c46a35ce411e5fbc1191a0a52ef" "f69f2445df4f9b17ad2b417be66c3710")
want = "7649abac8119b246cee98e9b12e9197d" "5086cb9b507219ee95db113a917678b2" \
       "73bed6b8e3c1743b7116e69e22229516" "3ff1caa1681fac09120eca307586e1a7"
got = crypt.aes128_cbc_pkcs7(key, iv, plain)
assert got[:64].hex() == want and len(got) == 80, got.hex()  # plus one block of padding
# FIPS-197 appendix B
assert crypt._encrypt_block(bytes.fromhex("3243f6a8885a308d313198a2e0370734"),
                            crypt._expand(bytes.fromhex("2b7e151628aed2a6abf7158809cf4f3c"))).hex() == \
    "3925841d02dc09fbdc118597196a0b32"

openssl = shutil.which("openssl")
if not openssl:
    print("crypt checks ok, openssl comparison skipped (python %s)" % sys.version.split()[0])
    sys.exit(0)


def ssl_cbc(k: bytes, i: bytes, data: bytes) -> bytes:
    p = subprocess.run([openssl, "enc", "-aes-128-cbc", "-K", k.hex(), "-iv", i.hex(), "-nosalt"], input=data,
                       capture_output=True, timeout=30)
    assert p.returncode == 0, p.stderr
    return p.stdout


# lengths around the padding boundaries and the two lengths the wizard encrypts (a 40 and a 64 character hex digest)
for n in (0, 1, 15, 16, 17, 31, 32, 33, 40, 64, 100):
    for seed in (1, 2, 3):
        k = hashlib.sha256(b"k%d" % seed).digest()[:16]
        i = hashlib.sha256(b"i%d" % seed).digest()[:16]
        data = (hashlib.sha512(b"d%d" % (n + seed)).hexdigest() * 2).encode()[:n]
        assert crypt.aes128_cbc_pkcs7(k, i, data) == ssl_cbc(k, i, data), (n, seed)
        assert base64.b64encode(ssl_cbc(k, i, data)).decode()  # what `openssl ... -base64` prints, up to line wrapping

# newPwd / newPwd256 end to end: the key and plaintext derived with hashlib, the encryption by openssl
page_key, page_iv = "a" * 32, "0123456789abcdef0123456789abcdef"
for sha256 in (False, True):
    h = hashlib.sha256 if sha256 else hashlib.sha1
    for new in ("Abc!1234", "p@ss w0rd Longer-Than-Sixteen", "x"):
        aes_key = bytes.fromhex(h(("admin" + page_key).encode()).hexdigest()[:32])
        plain = h((new + page_key).encode()).hexdigest().encode()
        expect = base64.b64encode(ssl_cbc(aes_key, bytes.fromhex(page_iv), plain)).decode()
        assert crypt.new_pwd("admin", new, page_key, page_iv, sha256) == expect, (sha256, new)
print("crypt checks ok, compared with %s (python %s)" % (subprocess.run([openssl, "version"], capture_output=True,
                                                                         text=True).stdout.strip(),
                                                          sys.version.split()[0]))
