# Changelog

## [Unreleased]

### Added
- `PQKeccak`: Keccak-p[1600, 24], the sponge construction, `SHA3.sha256`, `SHA3.sha512`, `SHAKE128`, `SHAKE256` and `KeccakReader` (FIPS 202), in pure Swift for macOS 14 and later. A SHAKE absorbs until `finalize()`, then reads; the two states are two types.
- Tests (11, with 588 + 196 parameterised cases): the FIPS 202 example digests; 588 cases from OpenSSL through Python's hashlib (`scripts/generate-keccak-vectors.py`), with message and output lengths at every rate boundary; the same SHAKE cases with absorbs split and squeezes chunked; 500 seeded messages against CryptoKit's SHA-3 on macOS 26 and later. Mutations to a rho offset, the squeeze's permutation and the padding bit were each caught.
