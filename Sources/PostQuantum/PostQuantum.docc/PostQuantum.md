# ``PostQuantum``

ML-KEM (FIPS 203) and ML-DSA (FIPS 204) in pure Swift for macOS 14 and later, interoperable with CryptoKit's.

## Overview

CryptoKit's `MLKEM768`, `MLKEM1024`, `MLDSA65` and `MLDSA87` need macOS 26. These types implement
the same standards with the same encodings: a seed gives the same public key in both, each
decapsulates what the other encapsulates, and each verifies the other's signatures.

```swift
let privateKey = try _MLKEM768.PrivateKey()
let result = try privateKey.publicKey.encapsulate()
let secret = try privateKey.decapsulate(result.encapsulated)   // == result.sharedSecret
```

```swift
let signingKey = try _MLDSA65.PrivateKey()
let message = Data("hello".utf8)
let signature = try signingKey.signature(for: message)            // hedged
let valid = signingKey.publicKey.isValidSignature(signature, for: message)
```

X-Wing combines ML-KEM-768 with X25519, so a secret stays secret while either holds, and HPKE
with it seals messages to a public key:

```swift
let recipientKey = try _XWingMLKEM768X25519.PrivateKey()
let info = Data("example".utf8)
var sender = try _XWingHPKE.Sender(recipientKey: recipientKey.publicKey, info: info)
let sealed = try sender.seal(Data("hello".utf8))
var recipient = try _XWingHPKE.Recipient(
    privateKey: recipientKey, info: info, encapsulatedKey: sender.encapsulatedKey)
let opened = try recipient.open(sealed)
```

The names are the ones proposed for swift-crypto's `_CryptoExtras` (apple/swift-crypto#512). If
swift-crypto ships them, change `import PostQuantum` to `import _CryptoExtras`.

### Side channels

Decapsulation runs without branches, divisions or memory indices that depend on secret values:
Barrett reduction, masked conditional subtraction, Compress by multiply and shift rather than
division by q, and implicit rejection chosen by a mask over a full-length comparison. Swift
promises nothing about constant time, so this is a property of the code as written and reviewed,
not one the compiler guarantees.

Signing follows the same rules for its arithmetic. Two things in ML-DSA depend on secrets by
design and are left as the standard and the reference implementation have them: rejection
sampling of the secret vectors at key generation, and the number of signing attempts. Signing is
hedged (fresh randomness mixed with the key) unless the deterministic variant is asked for.

### Key material in memory

Seeds and expanded keys are Swift arrays, which the language may copy and does not clear when
released. Keep private keys no longer than needed.

### Verification

- BoringSSL's 100 key-generation answers for each parameter set: public key and expanded key.
- Wycheproof's 403 decapsulation cases, valid and invalid, including implicit rejection.
- Against CryptoKit on macOS 26 and later: the same public key from 25 seeded seeds for each
  parameter set, and each side decapsulating what the other encapsulated.
- ML-DSA: BoringSSL's 25 key-generation answers for each set; 192 exact signatures from OpenSSL
  4.1 (deterministic and hedged with fixed randomness, under empty, short and 255-byte contexts);
  Wycheproof's 159 verification cases; CryptoKit verifying ours and ours verifying CryptoKit's;
  Power2Round and Decompose for every element of Z_q against the definitions; and verification
  refusing a signature that is genuine but for an out-of-bound z.
- X-Wing: the three answers of draft-connolly-cfrg-xwing-kem-10 Appendix C (keys, encapsulation,
  shared secret); CryptoKit's `XWingMLKEM768X25519` on 20 seeded seeds, both ways and on changed
  encapsulations; and HPKE sealed here opened by CryptoKit's X-Wing suite and the other way, over
  several messages in sequence, with every wrong info, additional data, key or order refused.
- Every Compress and Decompress input against exact rounding, NTT multiplication against
  schoolbook multiplication in Z_q[X]/(X^256 + 1), and Barrett reduction against `%`.

### The types

`_MLKEM768` (NIST category 3: 1184-byte public keys, 1088-byte encapsulations) and `_MLKEM1024`
(category 5: 1568 and 1568 bytes). Each has a `PublicKey` (`rawRepresentation`, `encapsulate()`)
and a `PrivateKey` (`init()`, `init(seedRepresentation:)`, `init(seedRepresentation:publicKey:)`,
`seedRepresentation`, `publicKey`, `decapsulate(_:)`). DocC leaves symbols whose names begin with
an underscore out of the generated pages, so they are listed here by hand.

`_MLDSA65` (category 3: 1952-byte public keys, 3309-byte signatures) and `_MLDSA87` (category 5:
2592 and 4627 bytes). Each has a `PrivateKey` (`init()`, `init(seedRepresentation:)`,
`init(seedRepresentation:publicKey:)`, `seedRepresentation`, `publicKey`, `signature(for:)`,
`signature(for:context:)`) and a `PublicKey` (`rawRepresentation`, `isValidSignature(_:for:)`,
`isValidSignature(_:for:context:)`).

`_XWingMLKEM768X25519` (1216-byte public keys, 1120-byte encapsulations, 32-byte seeds), with the
same `PublicKey` and `PrivateKey` members as `_MLKEM768`. `_XWingHPKE.Sender`
(`init(recipientKey:info:)`, `encapsulatedKey`, `seal(_:)`, `seal(_:authenticating:)`) and
`_XWingHPKE.Recipient` (`init(privateKey:info:encapsulatedKey:)`, `open(_:)`,
`open(_:authenticating:)`): RFC 9180 base mode with X-Wing, HKDF-SHA256 and AES-256-GCM.
