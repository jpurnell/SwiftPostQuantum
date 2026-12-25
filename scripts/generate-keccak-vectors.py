#!/usr/bin/env python3 -I
"""Writes Tests/PQKeccakTests/Vectors/keccak.json from Python's hashlib (OpenSSL's SHA-3).

An oracle independent of the Swift code under test. Message lengths straddle every rate
boundary (SHA3-512 72, ML-DSA/ML-KEM's SHAKE256 136 and SHA3-256 136, SHAKE128 168) and their
multiples, where padding and block handling break first. Outputs longer than one rate exercise
squeezing more than one block.

Run from the repository root:  python3 -I scripts/generate-keccak-vectors.py
"""
import hashlib
import json

LENGTHS = sorted({0, 1, 2, 3, 7, 8, 9, 31, 32, 33, 64,
                  *[m * r + d for r in (72, 104, 136, 168) for m in (1, 2, 3) for d in (-1, 0, 1)],
                  500, 1000})

def message(length):
    return bytes((i * 7 + length) & 0xFF for i in range(length))

cases = []
for n in LENGTHS:
    m = message(n)
    cases.append({"function": "sha3_256", "length": n, "output": 32, "digest": hashlib.sha3_256(m).hexdigest()})
    cases.append({"function": "sha3_512", "length": n, "output": 64, "digest": hashlib.sha3_512(m).hexdigest()})
    for out in (32, 168, 169, 504, 1000):
        cases.append({"function": "shake128", "length": n, "output": out, "digest": hashlib.shake_128(m).hexdigest(out)})
    for out in (32, 64, 136, 137, 640):
        cases.append({"function": "shake256", "length": n, "output": out, "digest": hashlib.shake_256(m).hexdigest(out)})

with open("Tests/PQKeccakTests/Vectors/keccak.json", "w") as f:
    json.dump({"source": "Python hashlib (OpenSSL)", "message": "byte i = (i * 7 + length) mod 256", "cases": cases}, f, indent=0)
print(len(cases), "cases")
