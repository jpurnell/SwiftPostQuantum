# ``PQKeccak``

SHA-3 and SHAKE (FIPS 202) in pure Swift, on every platform the package supports.

## Overview

ML-KEM and ML-DSA are built on Keccak: SHA3-256 and SHA3-512 as hashes, SHAKE128 and SHAKE256 as
extendable-output functions that expand seeds into matrices and samples. CryptoKit offers SHA-3
only from macOS 26 and offers no SHAKE at all, so this module provides both for macOS 14 and later.

```swift
let digest = SHA3.sha256(Array("abc".utf8))

let seed = [UInt8](repeating: 0, count: 32)
var shake = SHAKE128()
shake.absorb(seed)
var reader = shake.finalize()
let first = reader.squeeze(168)
let next = reader.squeeze(168)     // continues the same stream
```

A SHAKE is in one of two states, and the types say which: ``SHAKE128`` and ``SHAKE256`` absorb,
and `finalize()` turns them into a ``KeccakReader``, which squeezes. Absorbing after squeezing
cannot be written.

### Side channels

The permutation's indices are all constants of the round structure; nothing branches on, or
indexes memory by, a value derived from the input. Lengths are not secret in either algorithm.

### Verification

Tested against the FIPS 202 example digests, 588 cases from OpenSSL (through Python's hashlib)
at every rate boundary for messages and outputs, absorb splits and squeeze chunks, and 500 seeded
messages against CryptoKit's SHA-3 where the OS has it.

## Topics

### Hashes

- ``SHA3``

### Extendable output

- ``SHAKE128``
- ``SHAKE256``
- ``KeccakReader``
