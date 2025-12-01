# Lightweight Logistic-Map Stream Cipher (fixed-point Q31)
# Usage: call encrypt(plaintext_bytes, passphrase) and decrypt(ciphertext_bytes, passphrase)

import hashlib
from typing import Iterator

Q = 1 << 31  # Q31 scaling

def sha256_bytes(s: str) -> bytes:
    return hashlib.sha256(s.encode('utf-8')).digest()

def derive_parameters(passphrase: str):
    """Derive x0 (Q31) and r (Q31 fractional representation of range [3.57, 3.99]) from passphrase."""
    h = sha256_bytes(passphrase)
    # x0 from first 4 bytes -> map to (0, 1) but avoid 0 and 1 extremes
    a = int.from_bytes(h[0:4], 'big')
    x0 = (a % (Q - 2)) + 1  # in [1, Q-2]

    # r parameter: map next 4 bytes into [3.57, 3.99] (chaotic region)
    b = int.from_bytes(h[4:8], 'big')
    r_float = 3.57 + ( (b / (2**32)) * (3.99 - 3.57) )
    r_fp = int(r_float * Q)
    return x0, r_fp

def q31_mul(a: int, b: int) -> int:
    """Multiply two Q31 fixed-point numbers, return Q31 result."""
    return (a * b) >> 31

def logistic_next(x: int, r_fp: int) -> int:
    """Compute next x in Q31: x_{n+1} = r * x * (1 - x)  (all in Q31)"""
    one_minus_x = (Q - 1) - x  # Q31
    t = q31_mul(x, one_minus_x)  # Q31
    return q31_mul(r_fp, t)

def keystream_bytes(x0: int, r_fp: int) -> Iterator[int]:
    """Yield a deterministic infinite stream of keystream bytes from logistic map state (Q31)."""
    x = x0
    while True:
        x = logistic_next(x, r_fp)
        # Extract MSB 8 bits from Q31 representation as keystream byte
        byte = (x >> (31 - 8)) & 0xFF
        yield byte

def encrypt(plaintext: bytes, passphrase: str) -> bytes:
    x0, r_fp = derive_parameters(passphrase)
    ks = keystream_bytes(x0, r_fp)
    return bytes(next(ks) ^ p for p in plaintext)

def decrypt(ciphertext: bytes, passphrase: str) -> bytes:
    # symmetric XOR stream; regenerate keystream with same parameters
    return encrypt(ciphertext, passphrase)  # identical operation

# Example usage:
if __name__ == "__main__":
    pt = b"hi hello by by from here"
    key = "testkey123"
    ct = encrypt(pt, key)
    rec = decrypt(ct, key)
    print("Plaintext :", pt)
    print("Ciphertext (hex):", ct.hex())
    print("Recovered  :", rec)
