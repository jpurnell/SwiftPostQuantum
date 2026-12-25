# Changelog

## [Unreleased]

## [0.1.0] - 2026-12-25

### Added
- MIT license.
- `_XWingMLKEM768X25519` (draft-connolly-cfrg-xwing-kem-10): ML-KEM-768 and X25519 combined, matching CryptoKit's `XWingMLKEM768X25519` byte for byte; and `_XWingHPKE`, RFC 9180 base mode with X-Wing, HKDF-SHA256 and AES-256-GCM, matching CryptoKit's `XWingMLKEM768X25519_SHA256_AES_GCM_256`. Tests (8): the draft's three answers, CryptoKit both ways for the KEM (including changed encapsulations) and for HPKE over several messages, and every refusal by its exact error. Eight planted bugs caught.
- `_MLDSA65` and `_MLDSA87` (FIPS 204) in pure Swift: key generation from a 32-byte seed, hedged signing (and the deterministic variant internally), contexts up to 255 bytes, and verification, with the API proposed in apple/swift-crypto#512. Arithmetic is branch-free and division-free (64-bit Barrett, the reference implementation's Power2Round and Decompose); the signing loop is bounded at FIPS 204 Appendix C's 814 attempts.
- Tests (24): BoringSSL's 25 key-generation answers for each set, 192 exact signatures from OpenSSL 4.1.1 (`scripts/generate-mldsa-vectors.py`; deterministic and hedged with fixed rnd; contexts of 0, 2 and 255 bytes), Wycheproof's 159 verification cases, CryptoKit agreement both ways, Power2Round and Decompose exhaustively over Z_q, UseHint against MakeHint, packing round trips, and verification refusing an out-of-bound z. Six planted bugs caught; one (verification without the z norm check) survived the published vectors and got its own test.

### Changed
- Keccak-p allocates nothing per call and the sponge absorbs and squeezes a lane at a time: the ML-DSA tests went from 160 s to under 50 s in a debug build.
- `_MLKEM768` and `_MLKEM1024` (FIPS 203) in pure Swift: key generation from a 64-byte seed, encapsulation, decapsulation with implicit rejection, and the FIPS 203 §7.2 modulus check on public keys; the API of the BoringSSL-backed types proposed in apple/swift-crypto#512, on swift-crypto's `KEMPublicKey` / `KEMPrivateKey`. Secret-dependent arithmetic is branch-free and division-free (Barrett, masks, Compress by multiply and shift).
- Tests (20): BoringSSL's 100 key-generation answers for each set (public and expanded key), Wycheproof's 403 decapsulation cases, CryptoKit agreement in both directions on 25 seeded seeds each, implicit rejection against J(z || c), malformed inputs, and the arithmetic against independent formulations (exhaustive Compress/Decompress, schoolbook multiplication for the NTT, `%` for Barrett). Mutations to Compress, implicit rejection, G's domain byte, the modulus check and the re-encryption comparison were each caught.
- `PQKeccak`: Keccak-p[1600, 24], the sponge construction, `SHA3.sha256`, `SHA3.sha512`, `SHAKE128`, `SHAKE256` and `KeccakReader` (FIPS 202), in pure Swift for macOS 14 and later. A SHAKE absorbs until `finalize()`, then reads; the two states are two types.
- Tests (11, with 588 + 196 parameterised cases): the FIPS 202 example digests; 588 cases from OpenSSL through Python's hashlib (`scripts/generate-keccak-vectors.py`), with message and output lengths at every rate boundary; the same SHAKE cases with absorbs split and squeezes chunked; 500 seeded messages against CryptoKit's SHA-3 on macOS 26 and later. Mutations to a rho offset, the squeeze's permutation and the padding bit were each caught.

[Unreleased]: https://github.com/jpurnell/SwiftPostQuantum/compare/0.1.0...HEAD
[0.1.0]: https://github.com/jpurnell/SwiftPostQuantum/releases/tag/0.1.0
