"""Cryptographic primitives: HKDF, AEAD, Shamir over GF(256), Ed25519,
and a Rivest-Shamir-Wagner time-lock puzzle."""
from __future__ import annotations
import hashlib
import hmac
import os
import secrets
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives import serialization
from cryptography.exceptions import InvalidSignature


# ---------------------------------------------------------------- KDF / MAC
def hkdf(ikm: bytes, info: bytes = b"", salt: bytes = b"", length: int = 32) -> bytes:
    prk = hmac.new(salt or b"\x00" * 32, ikm, hashlib.sha256).digest()
    out, t, i = b"", b"", 1
    while len(out) < length:
        t = hmac.new(prk, t + info + bytes([i]), hashlib.sha256).digest()
        out += t
        i += 1
    return out[:length]


def mac(key: bytes, *parts: bytes, n: int = 8) -> bytes:
    return hmac.new(key, b"|".join(parts), hashlib.sha256).digest()[:n]


def H(*parts: bytes) -> bytes:
    h = hashlib.sha256()
    for p in parts:
        h.update(len(p).to_bytes(4, "big"))
        h.update(p)
    return h.digest()


# --------------------------------------------------------------------- AEAD
def seal(key: bytes, plaintext: bytes, aad: bytes) -> bytes:
    nonce = os.urandom(12)
    return nonce + AESGCM(key).encrypt(nonce, plaintext, aad)


def unseal(key: bytes, blob: bytes, aad: bytes) -> bytes:
    return AESGCM(key).decrypt(blob[:12], blob[12:], aad)   # raises InvalidTag


def key_commitment(key: bytes) -> bytes:
    """AES-GCM is not key-committing; this binds the ciphertext to one key."""
    return hmac.new(key, b"ghostpaper-key-commit", hashlib.sha256).digest()[:16]


# --------------------------------------------------- Shamir over GF(2^8), AES poly
def _gf_mul(a: int, b: int) -> int:
    r = 0
    while b:
        if b & 1:
            r ^= a
        a <<= 1
        if a & 0x100:
            a ^= 0x11B
        b >>= 1
    return r


_EXP, _LOG = [0] * 512, [0] * 256
_x = 1
for _i in range(255):
    _EXP[_i] = _x
    _LOG[_x] = _i
    _x = _gf_mul(_x, 3)
for _i in range(255, 512):
    _EXP[_i] = _EXP[_i - 255]


def _mul(a, b):
    return 0 if a == 0 or b == 0 else _EXP[_LOG[a] + _LOG[b]]


def _inv(a):
    return _EXP[255 - _LOG[a]]


def shamir_split(secret: bytes, k: int, n: int) -> dict[int, bytes]:
    """(k, n) threshold sharing, byte-wise. Share i is evaluated at x=i (1..n)."""
    coeffs = [[b] + list(secrets.token_bytes(k - 1)) for b in secret]
    shares = {}
    for x in range(1, n + 1):
        ys = bytearray()
        for poly in coeffs:
            y = 0
            for c in reversed(poly):
                y = _mul(y, x) ^ c
            ys.append(y)
        shares[x] = bytes(ys)
    return shares


def shamir_combine(shares: dict[int, bytes]) -> bytes:
    xs = list(shares)
    length = len(next(iter(shares.values())))
    out = bytearray()
    for pos in range(length):
        acc = 0
        for i in xs:
            num, den = 1, 1
            for j in xs:
                if i != j:
                    num = _mul(num, j)
                    den = _mul(den, i ^ j)
            acc ^= _mul(shares[i][pos], _mul(num, _inv(den)))
        out.append(acc)
    return bytes(out)


# ------------------------------------------------------------------ Ed25519
def new_signer():
    sk = Ed25519PrivateKey.generate()
    pk = sk.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    return sk, pk


def sign(sk, msg: bytes) -> bytes:
    return sk.sign(msg)


def verify(pk: bytes, sig: bytes, msg: bytes) -> bool:
    try:
        Ed25519PublicKey.from_public_bytes(pk).verify(sig, msg)
        return True
    except (InvalidSignature, ValueError):
        return False


# ------------------------------------------------- RSW time-lock puzzle
class TimeLockPuzzle:
    """x -> x^(2^t) mod n needs t *sequential* squarings unless phi(n) is known.
    The ceremony creates it with the trapdoor, then destroys the trapdoor.
    puzzle = (n, a, t, masked); solving yields the 16-byte value U."""

    def __init__(self, n: int, a: int, t: int, masked: bytes):
        self.n, self.a, self.t, self.masked = n, a, t, masked

    @staticmethod
    def create(secret16: bytes, t: int, bits: int = 2048) -> "TimeLockPuzzle":
        key = rsa.generate_private_key(65537, bits)
        nums = key.private_numbers()
        p, q = nums.p, nums.q
        n, phi = p * q, (p - 1) * (q - 1)
        a = 2
        b = pow(a, pow(2, t, phi), n)           # fast path via trapdoor
        mask = hashlib.sha256(b.to_bytes((n.bit_length() + 7) // 8, "big")).digest()[:16]
        masked = bytes(x ^ y for x, y in zip(secret16, mask))
        del p, q, phi, key, nums                 # trapdoor destroyed
        return TimeLockPuzzle(n, a, t, masked)

    def solve(self, progress=None) -> bytes:
        b = self.a
        n = self.n
        for i in range(self.t):
            b = b * b % n
        mask = hashlib.sha256(b.to_bytes((n.bit_length() + 7) // 8, "big")).digest()[:16]
        return bytes(x ^ y for x, y in zip(self.masked, mask))

    @staticmethod
    def squarings_per_second(bits: int = 2048, probe: int = 20000) -> float:
        import time
        n = secrets.randbits(bits) | (1 << (bits - 1)) | 1
        b = 2
        t0 = time.perf_counter()
        for _ in range(probe):
            b = b * b % n
        return probe / (time.perf_counter() - t0)
