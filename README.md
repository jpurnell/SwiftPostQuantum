# SwiftPostQuantum

Post-quantum cryptography in pure Swift for **macOS 14 and later** (iOS 17, watchOS 10, tvOS 17,
visionOS 1), where CryptoKit's `MLKEM768` and `MLDSA65` need macOS 26. No C and no vendored
BoringSSL, so it sits beside apple/swift-crypto, or anything else, without a clash.

## Status

| Module | What | State |
|---|---|---|
| `PQKeccak` | SHA3-256, SHA3-512, SHAKE128, SHAKE256 (FIPS 202) | done |
| `PostQuantum` | `_MLKEM768`, `_MLKEM1024` (FIPS 203) | done |
| `PostQuantum` | `_MLDSA65`, `_MLDSA87` (FIPS 204) | done |

The ML-KEM and ML-DSA types are named `_MLKEM768`, `_MLKEM1024`, `_MLDSA65` and `_MLDSA87`, the
names proposed for swift-crypto's `_CryptoExtras` in
[apple/swift-crypto#512](https://github.com/apple/swift-crypto/issues/512). If that lands, a
consumer swaps `import` lines and drops this package.

## Use

```swift
import PostQuantum

let privateKey = try _MLKEM768.PrivateKey()
let result = try privateKey.publicKey.encapsulate()
let secret = try privateKey.decapsulate(result.encapsulated)   // == result.sharedSecret
```

The package depends on apple/swift-crypto for the KEM protocols, `SymmetricKey` and `CryptoKitError`
only, so these types fit wherever swift-crypto's do.

## Verification

Each algorithm is checked against three independent sources: the published known-answer and
Wycheproof vectors, OpenSSL (Python's hashlib for Keccak; the OpenSSL 4.1 command line for exact
ML-DSA signatures), and CryptoKit's own implementations on macOS 26 and later, on the same inputs.

## Tests

```bash
swift test
python3 -I scripts/generate-keccak-vectors.py   # regenerates Tests/PQKeccakTests/Vectors/keccak.json
python3 -I scripts/generate-mldsa-vectors.py /opt/homebrew/bin/openssl   # mldsa_openssl.json (OpenSSL 4.1+)
```

## License

MIT; see [LICENSE](LICENSE). Test vectors from other projects keep their own licenses, listed in [NOTICE.md](NOTICE.md).
