import Crypto
import Foundation

/// An ML-DSA public key, for either parameter set. Any bytes of the right length are a key.
struct MLDSAPublicKeyStorage: Sendable {
    let scheme: MLDSAScheme
    let encoded: [UInt8]

    init(encoded: [UInt8], parameters: MLDSAParameters) throws {
        guard encoded.count == parameters.publicKeyBytes else { throw CryptoKitError.incorrectKeySize }
        self.scheme = MLDSAScheme(parameters: parameters)
        self.encoded = encoded
    }

    init(generated encoded: [UInt8], scheme: MLDSAScheme) {
        self.scheme = scheme
        self.encoded = encoded
    }

    func verify(_ signature: [UInt8], _ message: [UInt8], context: [UInt8]) -> Bool {
        guard context.count <= 255 else { return false }
        return scheme.verify(
            publicKey: encoded, formattedMessage: MLDSAScheme.formattedMessage(message, context: context), signature: signature)
    }
}

/// An ML-DSA private key held as its 32-byte seed, its encoding, and its expansion for signing.
struct MLDSAPrivateKeyStorage: Sendable {
    let scheme: MLDSAScheme
    let seed: [UInt8]
    let expanded: [UInt8]
    let signing: MLDSASigningKey
    let publicKey: MLDSAPublicKeyStorage

    init(seed: [UInt8], parameters: MLDSAParameters) throws {
        guard seed.count == 32 else { throw CryptoKitError.incorrectKeySize }
        let scheme = MLDSAScheme(parameters: parameters)
        let (publicKey, privateKey, signing) = scheme.keyGen(seed: seed)
        self.scheme = scheme
        self.seed = seed
        self.expanded = privateKey
        self.signing = signing
        self.publicKey = MLDSAPublicKeyStorage(generated: publicKey, scheme: scheme)
    }

    /// As `init(seed:parameters:)`, and refuses a seed whose public key is not `expected`.
    /// Both sides are public keys, so the comparison need not be constant-time.
    init(seed: [UInt8], parameters: MLDSAParameters, expected: [UInt8]?) throws {
        try self.init(seed: seed, parameters: parameters)
        if let expected, expected != publicKey.encoded {
            throw CryptoKitError.unwrapFailure
        }
    }

    func sign(_ message: [UInt8], context: [UInt8], randomness: [UInt8]) throws -> Data {
        guard context.count <= 255 else { throw CryptoKitError.incorrectParameterSize }
        guard randomness.count == 32 else { throw CryptoKitError.incorrectParameterSize }
        let formatted = MLDSAScheme.formattedMessage(message, context: context)
        guard let signature = scheme.sign(signing, formattedMessage: formatted, randomness: randomness) else {
            throw CryptoKitError.invalidParameter
        }
        return Data(signature)
    }
}

/// ML-DSA-65 (FIPS 204): a post-quantum signature scheme at NIST security category 3.
///
/// Pure Swift, for macOS 14 and later; keys and signatures interoperate with CryptoKit's and
/// swift-crypto's `MLDSA65`.
///
/// ```swift
/// let privateKey = try _MLDSA65.PrivateKey()
/// let message = Data("hello".utf8)
/// let signature = try privateKey.signature(for: message)
/// let valid = privateKey.publicKey.isValidSignature(signature, for: message)   // true
/// ```
public enum _MLDSA65: Sendable {}

extension _MLDSA65 {
    /// An ML-DSA-65 private key, held as its 32-byte seed.
    public struct PrivateKey: Sendable {
        let storage: MLDSAPrivateKeyStorage

        /// A new random private key.
        public init() throws {
            storage = try MLDSAPrivateKeyStorage(seed: SecureRandom.secretBytes(32), parameters: .mldsa65)
        }

        /// A new random private key.
        public static func generate() throws -> _MLDSA65.PrivateKey {
            try .init()
        }

        /// Rebuilds a private key from its 32-byte seed (xi, FIPS 204 Algorithm 6).
        ///
        /// - Throws: `CryptoKitError.incorrectKeySize` if the seed is not 32 bytes.
        public init<D: DataProtocol>(seedRepresentation: D) throws {
            storage = try MLDSAPrivateKeyStorage(seed: [UInt8](seedRepresentation), parameters: .mldsa65)
        }

        /// Rebuilds a private key from its seed, checking it against a public key if one is given.
        ///
        /// - Throws: `CryptoKitError.incorrectKeySize` if the seed is not 32 bytes, and
        ///   `CryptoKitError.unwrapFailure` if the seed's public key is not `publicKey`.
        public init<D: DataProtocol>(seedRepresentation: D, publicKey: _MLDSA65.PublicKey?) throws {
            storage = try MLDSAPrivateKeyStorage(
                seed: [UInt8](seedRepresentation), parameters: .mldsa65, expected: publicKey?.storage.encoded)
        }

        /// The 32-byte seed. Secret: anyone holding it holds the key.
        public var seedRepresentation: Data { Data(storage.seed) }

        /// The matching public key.
        public var publicKey: PublicKey { PublicKey(storage: storage.publicKey) }

        /// The encoded private key (FIPS 204 Algorithm 24's sk), for known-answer tests.
        var expandedKey: [UInt8] { storage.expanded }

        /// A hedged signature of `data`, with an empty context: 3309 bytes.
        ///
        /// - Throws: `CryptoKitError.invalidParameter` in the case FIPS 204 allows for, with odds
        ///   below 2^-128, that every signing attempt is rejected.
        public func signature<D: DataProtocol>(for data: D) throws -> Data {
            try storage.sign([UInt8](data), context: [], randomness: SecureRandom.secretBytes(32))
        }

        /// A hedged signature of `data` bound to `context`, which verification must present too.
        ///
        /// - Throws: `CryptoKitError.incorrectParameterSize` if the context is over 255 bytes.
        public func signature<D: DataProtocol, C: DataProtocol>(for data: D, context: C) throws -> Data {
            try storage.sign([UInt8](data), context: [UInt8](context), randomness: SecureRandom.secretBytes(32))
        }

        /// A signature with the 32-byte rnd supplied (all zeros is FIPS 204's deterministic variant),
        /// for known-answer tests.
        func signature<D: DataProtocol, C: DataProtocol>(for data: D, context: C, randomness: [UInt8]) throws -> Data {
            try storage.sign([UInt8](data), context: [UInt8](context), randomness: randomness)
        }
    }

    /// An ML-DSA-65 public key: 1952 bytes.
    public struct PublicKey: Sendable {
        let storage: MLDSAPublicKeyStorage

        init(storage: MLDSAPublicKeyStorage) {
            self.storage = storage
        }

        /// Parses a public key from its 1952-byte standard encoding.
        ///
        /// - Throws: `CryptoKitError.incorrectKeySize` if the encoding is the wrong length.
        public init<D: DataProtocol>(rawRepresentation: D) throws {
            storage = try MLDSAPublicKeyStorage(encoded: [UInt8](rawRepresentation), parameters: .mldsa65)
        }

        /// The 1952-byte standard encoding.
        public var rawRepresentation: Data { Data(storage.encoded) }

        /// Whether `signature` is this key's signature of `data` with an empty context.
        public func isValidSignature<S: DataProtocol, D: DataProtocol>(_ signature: S, for data: D) -> Bool {
            storage.verify([UInt8](signature), [UInt8](data), context: [])
        }

        /// Whether `signature` is this key's signature of `data` under `context`. False for a context
        /// over 255 bytes, which no signature can have.
        public func isValidSignature<S: DataProtocol, D: DataProtocol, C: DataProtocol>(
            _ signature: S, for data: D, context: C
        ) -> Bool {
            storage.verify([UInt8](signature), [UInt8](data), context: [UInt8](context))
        }
    }
}

/// ML-DSA-87 (FIPS 204): a post-quantum signature scheme at NIST security category 5.
///
/// Pure Swift, for macOS 14 and later; keys and signatures interoperate with CryptoKit's and
/// swift-crypto's `MLDSA87`.
///
/// ```swift
/// let privateKey = try _MLDSA87.PrivateKey()
/// let message = Data("hello".utf8)
/// let signature = try privateKey.signature(for: message)
/// let valid = privateKey.publicKey.isValidSignature(signature, for: message)   // true
/// ```
public enum _MLDSA87: Sendable {}

extension _MLDSA87 {
    /// An ML-DSA-87 private key, held as its 32-byte seed.
    public struct PrivateKey: Sendable {
        let storage: MLDSAPrivateKeyStorage

        /// A new random private key.
        public init() throws {
            storage = try MLDSAPrivateKeyStorage(seed: SecureRandom.secretBytes(32), parameters: .mldsa87)
        }

        /// A new random private key.
        public static func generate() throws -> _MLDSA87.PrivateKey {
            try .init()
        }

        /// Rebuilds a private key from its 32-byte seed (xi, FIPS 204 Algorithm 6).
        ///
        /// - Throws: `CryptoKitError.incorrectKeySize` if the seed is not 32 bytes.
        public init<D: DataProtocol>(seedRepresentation: D) throws {
            storage = try MLDSAPrivateKeyStorage(seed: [UInt8](seedRepresentation), parameters: .mldsa87)
        }

        /// Rebuilds a private key from its seed, checking it against a public key if one is given.
        ///
        /// - Throws: `CryptoKitError.incorrectKeySize` if the seed is not 32 bytes, and
        ///   `CryptoKitError.unwrapFailure` if the seed's public key is not `publicKey`.
        public init<D: DataProtocol>(seedRepresentation: D, publicKey: _MLDSA87.PublicKey?) throws {
            storage = try MLDSAPrivateKeyStorage(
                seed: [UInt8](seedRepresentation), parameters: .mldsa87, expected: publicKey?.storage.encoded)
        }

        /// The 32-byte seed. Secret: anyone holding it holds the key.
        public var seedRepresentation: Data { Data(storage.seed) }

        /// The matching public key.
        public var publicKey: PublicKey { PublicKey(storage: storage.publicKey) }

        /// The encoded private key (FIPS 204 Algorithm 24's sk), for known-answer tests.
        var expandedKey: [UInt8] { storage.expanded }

        /// A hedged signature of `data`, with an empty context: 4627 bytes.
        ///
        /// - Throws: `CryptoKitError.invalidParameter` in the case FIPS 204 allows for, with odds
        ///   below 2^-128, that every signing attempt is rejected.
        public func signature<D: DataProtocol>(for data: D) throws -> Data {
            try storage.sign([UInt8](data), context: [], randomness: SecureRandom.secretBytes(32))
        }

        /// A hedged signature of `data` bound to `context`, which verification must present too.
        ///
        /// - Throws: `CryptoKitError.incorrectParameterSize` if the context is over 255 bytes.
        public func signature<D: DataProtocol, C: DataProtocol>(for data: D, context: C) throws -> Data {
            try storage.sign([UInt8](data), context: [UInt8](context), randomness: SecureRandom.secretBytes(32))
        }

        /// A signature with the 32-byte rnd supplied (all zeros is FIPS 204's deterministic variant),
        /// for known-answer tests.
        func signature<D: DataProtocol, C: DataProtocol>(for data: D, context: C, randomness: [UInt8]) throws -> Data {
            try storage.sign([UInt8](data), context: [UInt8](context), randomness: randomness)
        }
    }

    /// An ML-DSA-87 public key: 2592 bytes.
    public struct PublicKey: Sendable {
        let storage: MLDSAPublicKeyStorage

        init(storage: MLDSAPublicKeyStorage) {
            self.storage = storage
        }

        /// Parses a public key from its 2592-byte standard encoding.
        ///
        /// - Throws: `CryptoKitError.incorrectKeySize` if the encoding is the wrong length.
        public init<D: DataProtocol>(rawRepresentation: D) throws {
            storage = try MLDSAPublicKeyStorage(encoded: [UInt8](rawRepresentation), parameters: .mldsa87)
        }

        /// The 2592-byte standard encoding.
        public var rawRepresentation: Data { Data(storage.encoded) }

        /// Whether `signature` is this key's signature of `data` with an empty context.
        public func isValidSignature<S: DataProtocol, D: DataProtocol>(_ signature: S, for data: D) -> Bool {
            storage.verify([UInt8](signature), [UInt8](data), context: [])
        }

        /// Whether `signature` is this key's signature of `data` under `context`. False for a context
        /// over 255 bytes, which no signature can have.
        public func isValidSignature<S: DataProtocol, D: DataProtocol, C: DataProtocol>(
            _ signature: S, for data: D, context: C
        ) -> Bool {
            storage.verify([UInt8](signature), [UInt8](data), context: [UInt8](context))
        }
    }
}
