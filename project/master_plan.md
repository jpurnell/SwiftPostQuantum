# SwiftPostQuantum — Master Plan

**Last Updated:** 2026-12-27 (Linux run recorded: 62 tests pass on Starscream). Earlier, 2026-12-25 (0.1.0 tagged: steps 1-4; CHANGELOG, README and this plan reconciled)

## Vision

ML-KEM and ML-DSA in pure Swift for portfolio code that must run below macOS 26: Teletran 2 stays
on macOS 15. A stopgap with a planned end, when apple/swift-crypto ships the same types for earlier
Apple platforms (apple/swift-crypto#512).

## Decisions

- **Pure Swift, not vendored BoringSSL** (owner, 2026-12-24). The fork's BoringSSL types worked,
  renamed to link beside apple/swift-crypto, but brought ~1,800 lines of upstream Swift and 59
  vendored C warnings under the gate. A Swift implementation has neither, and no symbol prefix to
  keep in step.
- **ML-DSA stays in scope** (owner, 2026-12-24): it is the macOS 15 path to post-quantum signatures.
- **Side channels:** secret-dependent branches, divisions and memory indices are not allowed in
  decapsulation or signing; reduction by masks and Barrett/Montgomery arithmetic. Swift gives no
  constant-time guarantee, so this is reviewed by hand at each step.

## Current Status

- [x] Step 1: `PQKeccak` (SHA3-256/512, SHAKE128/256), 11 tests, three oracles
- [x] Step 2: ML-KEM-768/1024 (FIPS 203), 20 tests: KAT, Wycheproof, CryptoKit both ways
- [x] Step 3: ML-DSA-65/87 (FIPS 204), 24 tests: KAT, OpenSSL exact signatures, Wycheproof, CryptoKit both ways
- [x] Step 4: X-Wing (`_XWingMLKEM768X25519`) and HPKE with it (`_XWingHPKE`), 8 tests: the draft's
  vectors, CryptoKit both ways for the KEM and for HPKE; 8 planted bugs caught
- [ ] First consumer: VaultMCP restricted tier, hybrid passkey wrap (slice 6d, X-Wing HPKE)

## Open

- An outside review of the side-channel properties before any use that signs or decapsulates
  on a machine others share. VaultMCP's restricted tier decapsulates on the owner's own host,
  inside a hybrid with X25519.
- ~~Linux run (Starscream): the vector and arithmetic tests; CryptoKit's comparisons become
  swift-crypto's there. Starscream was offline on 2026-12-25.~~ Done 2026-12-27: tag 0.1.0 on
  Starscream (x86_64, Swift 6.4.3), 62 tests in 11 suites pass. The 63rd,
  `sha3AgreesWithCryptoKit`, is compiled only where CryptoKit is (`#if canImport(CryptoKit)`), so
  Keccak runs 10 tests there; its three other oracles run.
- ~~A remote (GitHub) for the repository, which the first consumer needs: the owner's call.~~
  Public at github.com/jpurnell/SwiftPostQuantum, MIT (owner, 2026-12-25).
- ~~A tag (0.1.0) for VaultMCP to depend on: the owner's call.~~ Tagged 2026-12-25 (owner).
- 1.0 when a consumer has used it.

## Performance

Release build on the development Mac, 2026-12-25: ML-KEM-768 about 0.15 ms per key generation,
encapsulation or decapsulation; ML-DSA-65 0.43 ms key generation, 0.68 ms signing and 0.48 ms
verification of 1 KB.

## Reference

The BoringSSL-backed build assembled on 2026-12-24 (fork tag 5.2.100, renamed) passed its 23 KAT,
Wycheproof and coexistence tests; it is kept outside the repository as a further reference while
steps 2 and 3 are built. Its vector files (BoringSSL KAT, Wycheproof) come into the tests here.
