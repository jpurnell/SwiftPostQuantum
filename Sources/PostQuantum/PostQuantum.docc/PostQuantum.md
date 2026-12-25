# ``PostQuantum``

ML-KEM (FIPS 203) in pure Swift for macOS 14 and later, interoperable with CryptoKit's.

## Overview

CryptoKit's `MLKEM768` and `MLKEM1024` need macOS 26. These types implement the same standard
with the same encodings, so a key generated here decapsulates what CryptoKit encapsulates and the
reverse, and a seed gives the same public key in both.

```swift
let privateKey = try _MLKEM768.PrivateKey()
let result = try privateKey.publicKey.encapsulate()
let secret = try privateKey.decapsulate(result.encapsulated)   // == result.sharedSecret
```

The names are the ones proposed for swift-crypto's `_CryptoExtras` (apple/swift-crypto#512). If
swift-crypto ships them, change `import PostQuantum` to `import _CryptoExtras`.

### Side channels

Decapsulation runs without branches, divisions or memory indices that depend on secret values:
Barrett reduction, masked conditional subtraction, Compress by multiply and shift rather than
division by q, and implicit rejection chosen by a mask over a full-length comparison. Swift
promises nothing about constant time, so this is a property of the code as written and reviewed,
not one the compiler guarantees.

### Key material in memory

Seeds and expanded keys are Swift arrays, which the language may copy and does not clear when
released. Keep private keys no longer than needed.

### Verification

- BoringSSL's 100 key-generation answers for each parameter set: public key and expanded key.
- Wycheproof's 403 decapsulation cases, valid and invalid, including implicit rejection.
- Against CryptoKit on macOS 26 and later: the same public key from 25 seeded seeds for each
  parameter set, and each side decapsulating what the other encapsulated.
- Every Compress and Decompress input against exact rounding, NTT multiplication against
  schoolbook multiplication in Z_q[X]/(X^256 + 1), and Barrett reduction against `%`.

### The types

`_MLKEM768` (NIST category 3: 1184-byte public keys, 1088-byte encapsulations) and `_MLKEM1024`
(category 5: 1568 and 1568 bytes). Each has a `PublicKey` (`rawRepresentation`, `encapsulate()`)
and a `PrivateKey` (`init()`, `init(seedRepresentation:)`, `init(seedRepresentation:publicKey:)`,
`seedRepresentation`, `publicKey`, `decapsulate(_:)`). DocC leaves symbols whose names begin with
an underscore out of the generated pages, so they are listed here by hand.
