# Changelog

## [Unreleased]

### Added
- `_MLKEM768` and `_MLKEM1024` (FIPS 203) in pure Swift: key generation from a 64-byte seed, encapsulation, decapsulation with implicit rejection, and the FIPS 203 §7.2 modulus check on public keys; the API of the BoringSSL-backed types proposed in apple/swift-crypto#512, on swift-crypto's `KEMPublicKey` / `KEMPrivateKey`. Secret-dependent arithmetic is branch-free and division-free (Barrett, masks, Compress by multiply and shift).
- Tests (20): BoringSSL's 100 key-generation answers for each set (public and expanded key), Wycheproof's 403 decapsulation cases, CryptoKit agreement in both directions on 25 seeded seeds each, implicit rejection against J(z || c), malformed inputs, and the arithmetic against independent formulations (exhaustive Compress/Decompress, schoolbook multiplication for the NTT, `%` for Barrett). Mutations to Compress, implicit rejection, G's domain byte, the modulus check and the re-encryption comparison were each caught.
- `PQKeccak`: Keccak-p[1600, 24], the sponge construction, `SHA3.sha256`, `SHA3.sha512`, `SHAKE128`, `SHAKE256` and `KeccakReader` (FIPS 202), in pure Swift for macOS 14 and later. A SHAKE absorbs until `finalize()`, then reads; the two states are two types.
- Tests (11, with 588 + 196 parameterised cases): the FIPS 202 example digests; 588 cases from OpenSSL through Python's hashlib (`scripts/generate-keccak-vectors.py`), with message and output lengths at every rate boundary; the same SHAKE cases with absorbs split and squeezes chunked; 500 seeded messages against CryptoKit's SHA-3 on macOS 26 and later. Mutations to a rho offset, the squeeze's permutation and the padding bit were each caught.
