#!/usr/bin/env python3
"""
crypto_from_scratch.py - the algorithms behind cryptool, implemented by hand.

FOR LEARNING ONLY. Pure-Python crypto is slow and not hardened.
In real projects, use hashlib / hmac / secrets (see cryptool.py).

Contains:
  1. generate_salt        - secure randomness from the OS
  2. sha256 / sha512      - the SHA-2 family (one shared implementation)
  3. hmac_digest          - HMAC built on any hash
  4. constant_time_equal  - timing-safe comparison
  5. pbkdf2_hmac          - slow password-based key derivation

Run this file to self-test every function against Python's standard library.
"""

import hashlib
import hmac as std_hmac
import math
import os


# ==========================================================================
# 1. SALT GENERATION
# ==========================================================================
def generate_salt(num_bytes: int = 16) -> bytes:
    """Ask the operating system's CSPRNG for random bytes.

    os.urandom reads from the kernel (/dev/urandom, CryptGenRandom, ...),
    which is seeded from hardware noise. Python's `random` module is NOT
    suitable: its output is predictable once you know a little of its state.
    """
    return os.urandom(num_bytes)


# ==========================================================================
# 2. SHA-2 (SHA-256 and SHA-512)
# ==========================================================================
# SHA-256 works on 32-bit words, SHA-512 on 64-bit words. The structure is
# identical, so one function handles both; only the parameters differ.
#
# The "magic numbers" are not magic. They are "nothing up my sleeve" numbers:
#   initial hash values = fractional parts of square roots of the first primes
#   round constants     = fractional parts of cube roots of the first primes
# We compute them instead of pasting tables, so you can see where they come from.

def _first_primes(n):
    primes, candidate = [], 2
    while len(primes) < n:
        if all(candidate % p for p in primes if p * p <= candidate):
            primes.append(candidate)
        candidate += 1
    return primes


def _icbrt(x):
    """Integer cube root (floor) by binary search."""
    lo, hi = 0, 1 << ((x.bit_length() // 3) + 2)
    while lo < hi:
        mid = (lo + hi + 1) // 2
        if mid ** 3 <= x:
            lo = mid
        else:
            hi = mid - 1
    return lo


def _make_params(word_bits, rounds, block_bytes, len_bytes, sigmas):
    mask = (1 << word_bits) - 1
    primes = _first_primes(rounds)
    # floor(frac(sqrt(p)) * 2^w)  ==  isqrt(p << 2w) & mask
    h0 = [math.isqrt(p << (2 * word_bits)) & mask for p in primes[:8]]
    # floor(frac(cbrt(p)) * 2^w)  ==  icbrt(p << 3w) & mask
    k = [_icbrt(p << (3 * word_bits)) & mask for p in primes]
    return dict(w=word_bits, mask=mask, rounds=rounds, block=block_bytes,
                lenbytes=len_bytes, H0=h0, K=k, **sigmas)


_SHA256 = _make_params(32, 64, 64, 8, dict(
    S0=(2, 13, 22), S1=(6, 11, 25),            # big sigmas: three rotations
    s0=(7, 18, 3), s1=(17, 19, 10)))           # small sigmas: 2 rotations + 1 shift

_SHA512 = _make_params(64, 80, 128, 16, dict(
    S0=(28, 34, 39), S1=(14, 18, 41),
    s0=(1, 8, 7), s1=(19, 61, 6)))


def _sha2(data: bytes, p: dict) -> bytes:
    w, mask, block = p["w"], p["mask"], p["block"]

    def rotr(x, n):
        return ((x >> n) | (x << (w - n))) & mask

    def big(x, r):      # Sigma: XOR of three rotations
        return rotr(x, r[0]) ^ rotr(x, r[1]) ^ rotr(x, r[2])

    def small(x, r):    # sigma: two rotations XOR one plain shift
        return rotr(x, r[0]) ^ rotr(x, r[1]) ^ (x >> r[2])

    # --- Step 1: PADDING --------------------------------------------------
    # Append a 1 bit (0x80), then zeros, then the original length in bits,
    # so the total is an exact multiple of the block size.
    bit_length = len(data) * 8
    msg = data + b"\x80"
    msg += b"\x00" * ((-(len(msg) + p["lenbytes"])) % block)
    msg += bit_length.to_bytes(p["lenbytes"], "big")

    # --- Step 2: process each block ---------------------------------------
    H = list(p["H0"])
    word_bytes = w // 8
    for i in range(0, len(msg), block):
        chunk = msg[i:i + block]

        # 2a. MESSAGE SCHEDULE: 16 words from the block, expanded to `rounds`
        W = [int.from_bytes(chunk[j:j + word_bytes], "big")
             for j in range(0, block, word_bytes)]
        for t in range(16, p["rounds"]):
            W.append((small(W[t - 2], p["s1"]) + W[t - 7]
                      + small(W[t - 15], p["s0"]) + W[t - 16]) & mask)

        # 2b. COMPRESSION: mix the schedule into 8 working variables
        a, b, c, d, e, f, g, h = H
        for t in range(p["rounds"]):
            ch = (e & f) ^ (~e & mask & g)          # "choose": e picks f or g
            maj = (a & b) ^ (a & c) ^ (b & c)       # "majority" of a, b, c
            t1 = (h + big(e, p["S1"]) + ch + p["K"][t] + W[t]) & mask
            t2 = (big(a, p["S0"]) + maj) & mask
            h, g, f, e = g, f, e, (d + t1) & mask
            d, c, b, a = c, b, a, (t1 + t2) & mask

        # 2c. Add this block's result into the running hash
        H = [(x + y) & mask for x, y in zip(H, [a, b, c, d, e, f, g, h])]

    # --- Step 3: output the final state as bytes --------------------------
    return b"".join(x.to_bytes(word_bytes, "big") for x in H)


def sha256(data: bytes) -> bytes:
    return _sha2(data, _SHA256)


def sha512(data: bytes) -> bytes:
    return _sha2(data, _SHA512)


# ==========================================================================
# 3. HMAC  (RFC 2104)
# ==========================================================================
#   HMAC(K, m) = H( (K' xor opad) || H( (K' xor ipad) || m ) )
# K' is the key padded with zeros to the hash's block size
# (or hashed first if it is longer than one block).

def hmac_digest(key: bytes, message: bytes, hash_fn=sha256, block_size=64) -> bytes:
    if len(key) > block_size:
        key = hash_fn(key)                       # long keys are shortened
    key = key.ljust(block_size, b"\x00")         # short keys are zero-padded
    ipad = bytes(b ^ 0x36 for b in key)
    opad = bytes(b ^ 0x5C for b in key)
    inner = hash_fn(ipad + message)
    return hash_fn(opad + inner)


# ==========================================================================
# 4. CONSTANT-TIME COMPARISON
# ==========================================================================
def constant_time_equal(a: bytes, b: bytes) -> bool:
    """Compare without exiting early.

    A normal == can stop at the first mismatch, so the time taken reveals how
    many leading bytes were right. Here we always look at every byte and
    accumulate differences with OR, so timing doesn't depend on where they differ.
    (The length check can leak length; that is acceptable for fixed-size MACs.)
    """
    if len(a) != len(b):
        return False
    diff = 0
    for x, y in zip(a, b):
        diff |= x ^ y
    return diff == 0


# ==========================================================================
# 5. PBKDF2  (RFC 8018)
# ==========================================================================
#   For each output block i:
#       U1 = HMAC(password, salt || i)        (i as 4 big-endian bytes)
#       U2 = HMAC(password, U1) ... Uc = HMAC(password, U(c-1))
#       T_i = U1 xor U2 xor ... xor Uc
#   derived key = T_1 || T_2 || ... trimmed to the requested length.

def pbkdf2_hmac(password: bytes, salt: bytes, iterations: int, dklen: int,
                hash_fn=sha256, block_size=64, hash_len=32) -> bytes:
    def prf(data):
        return hmac_digest(password, data, hash_fn, block_size)

    blocks = -(-dklen // hash_len)               # ceiling division
    out = b""
    for i in range(1, blocks + 1):
        u = prf(salt + i.to_bytes(4, "big"))
        t = int.from_bytes(u, "big")
        for _ in range(iterations - 1):
            u = prf(u)
            t ^= int.from_bytes(u, "big")        # XOR all the U values together
        out += t.to_bytes(hash_len, "big")
    return out[:dklen]


# ==========================================================================
# SELF-TESTS: compare every function against Python's standard library
# ==========================================================================
def _self_test():
    # Known NIST vector: SHA-256("abc")
    assert sha256(b"abc").hex() == \
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"

    # Lengths around the padding boundaries are where bugs hide
    for n in (0, 1, 3, 55, 56, 63, 64, 65, 111, 112, 119, 120, 127, 128, 129, 1000):
        data = os.urandom(n)
        assert sha256(data) == hashlib.sha256(data).digest(), f"sha256 len={n}"
        assert sha512(data) == hashlib.sha512(data).digest(), f"sha512 len={n}"
    print("PASS  SHA-256 / SHA-512 match hashlib (incl. padding edge cases)")

    for key_len in (0, 5, 64, 65, 200):          # short, exact, and over-long keys
        key, msg = os.urandom(key_len), os.urandom(77)
        assert hmac_digest(key, msg) == std_hmac.new(key, msg, hashlib.sha256).digest()
        assert hmac_digest(key, msg, sha512, 128) == \
            std_hmac.new(key, msg, hashlib.sha512).digest()
    # RFC 4231 test case 2
    assert hmac_digest(b"Jefe", b"what do ya want for nothing?").hex() == \
        "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
    print("PASS  HMAC matches hmac module and RFC 4231 vector")

    assert constant_time_equal(b"abc", b"abc")
    assert not constant_time_equal(b"abc", b"abd")
    assert not constant_time_equal(b"abc", b"abcd")
    print("PASS  constant_time_equal")

    salt = os.urandom(16)
    for dklen in (16, 32, 50):                   # 50 forces a 2nd output block
        mine = pbkdf2_hmac(b"password", salt, 500, dklen)
        assert mine == hashlib.pbkdf2_hmac("sha256", b"password", salt, 500, dklen)
    print("PASS  PBKDF2 matches hashlib.pbkdf2_hmac")

    assert len(generate_salt()) == 16 and generate_salt() != generate_salt()
    print("PASS  salt generation")
    print("\nAll algorithms verified.")


if __name__ == "__main__":
    _self_test()
 
