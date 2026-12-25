import Crypto
import Foundation

/// A checked ML-KEM encapsulation key, for either parameter set.
struct MLKEMPublicKeyStorage: Sendable {
    let scheme: MLKEMScheme
    let encoded: [UInt8]

    /// Refuses a key of the wrong length or with a coefficient of q or more (FIPS 203 §7.2).
    init(encoded: [UInt8], parameters: MLKEMParameters) throws {
        let scheme = MLKEMScheme(parameters: parameters)
        guard encoded.count == parameters.publicKeyBytes, scheme.passesModulusCheck(encoded) else {
            throw CryptoKitError.incorrectKeySize
        }
        self.scheme = scheme
        self.encoded = encoded
    }

    /// From key generation, which produces a well-formed key by construction.
    init(generated encoded: [UInt8], scheme: MLKEMScheme) {
        self.scheme = scheme
        self.encoded = encoded
    }

    func encapsulate() -> KEM.EncapsulationResult {
        let (secret, ciphertext) = scheme.encapsulate(encoded, message: SecureRandom.secretBytes(32))
        return KEM.EncapsulationResult(sharedSecret: SymmetricKey(data: secret), encapsulated: Data(ciphertext))
    }
}

/// An ML-KEM decapsulation key held as its 64-byte seed and the expanded key derived from it.
struct MLKEMPrivateKeyStorage: Sendable {
    let scheme: MLKEMScheme
    let seed: [UInt8]
    let expanded: [UInt8]
    let publicKey: MLKEMPublicKeyStorage

    init(seed: [UInt8], parameters: MLKEMParameters) throws {
        guard seed.count == 64 else { throw CryptoKitError.incorrectKeySize }
        let scheme = MLKEMScheme(parameters: parameters)
        let (encapsulationKey, decapsulationKey) = scheme.keyGen(seed: seed)
        self.scheme = scheme
        self.seed = seed
        self.expanded = decapsulationKey
        self.publicKey = MLKEMPublicKeyStorage(generated: encapsulationKey, scheme: scheme)
    }

    /// As `init(seed:parameters:)`, and refuses a seed whose public key is not `expected`.
    /// Both sides are public keys, so the comparison need not be constant-time.
    init(seed: [UInt8], parameters: MLKEMParameters, expected: [UInt8]?) throws {
        try self.init(seed: seed, parameters: parameters)
        if let expected, expected != publicKey.encoded {
            throw CryptoKitError.unwrapFailure
        }
    }

    func decapsulate(_ ciphertext: [UInt8]) throws -> SymmetricKey {
        guard ciphertext.count == scheme.parameters.ciphertextBytes else {
            throw CryptoKitError.incorrectParameterSize
        }
        return SymmetricKey(data: scheme.decapsulate(expanded, ciphertext: ciphertext))
    }
}

/// ML-KEM-768 (FIPS 203): a post-quantum key-encapsulation mechanism at NIST security category 3.
///
/// Pure Swift, for macOS 14 and later; keys, encapsulations and secrets interoperate with
/// CryptoKit's and swift-crypto's `MLKEM768`.
///
/// ```swift
/// let privateKey = try _MLKEM768.PrivateKey()
/// let result = try privateKey.publicKey.encapsulate()
/// let secret = try privateKey.decapsulate(result.encapsulated)   // == result.sharedSecret
/// ```
public enum _MLKEM768: Sendable {}

extension _MLKEM768 {
    /// An ML-KEM-768 encapsulation key: 1184 bytes.
    public struct PublicKey: KEMPublicKey, Sendable {
        let storage: MLKEMPublicKeyStorage

        init(storage: MLKEMPublicKeyStorage) {
            self.storage = storage
        }

        /// Parses a public key from its 1184-byte standard encoding.
        ///
        /// - Throws: `CryptoKitError.incorrectKeySize` if the encoding is the wrong length or fails
        ///   the FIPS 203 modulus check.
        public init<D: DataProtocol>(rawRepresentation: D) throws {
            storage = try MLKEMPublicKeyStorage(encoded: [UInt8](rawRepresentation), parameters: .mlkem768)
        }

        /// The 1184-byte standard encoding.
        public var rawRepresentation: Data { Data(storage.encoded) }

        /// A fresh 32-byte shared secret and its 1088-byte encapsulation for this key's holder.
        public func encapsulate() throws -> KEM.EncapsulationResult {
            storage.encapsulate()
        }
    }

    /// An ML-KEM-768 decapsulation key, held as its 64-byte seed.
    public struct PrivateKey: KEMPrivateKey, Sendable {
        let storage: MLKEMPrivateKeyStorage

        /// A new random private key.
        public init() throws {
            storage = try MLKEMPrivateKeyStorage(seed: SecureRandom.secretBytes(64), parameters: .mlkem768)
        }

        /// A new random private key.
        public static func generate() throws -> _MLKEM768.PrivateKey {
            try .init()
        }

        /// Rebuilds a private key from its 64-byte seed (d || z, FIPS 203 Algorithm 16).
        ///
        /// - Throws: `CryptoKitError.incorrectKeySize` if the seed is not 64 bytes.
        public init<D: DataProtocol>(seedRepresentation: D) throws {
            storage = try MLKEMPrivateKeyStorage(seed: [UInt8](seedRepresentation), parameters: .mlkem768)
        }

        /// Rebuilds a private key from its seed, checking it against a public key if one is given.
        ///
        /// - Throws: `CryptoKitError.incorrectKeySize` if the seed is not 64 bytes, and
        ///   `CryptoKitError.unwrapFailure` if the seed's public key is not `publicKey`.
        public init<D: DataProtocol>(seedRepresentation: D, publicKey: _MLKEM768.PublicKey?) throws {
            storage = try MLKEMPrivateKeyStorage(
                seed: [UInt8](seedRepresentation), parameters: .mlkem768, expected: publicKey?.storage.encoded)
        }

        /// The 64-byte seed. Secret: anyone holding it holds the key.
        public var seedRepresentation: Data { Data(storage.seed) }

        /// The matching public key.
        public var publicKey: PublicKey { PublicKey(storage: storage.publicKey) }

        /// The expanded decapsulation key (FIPS 203 Algorithm 16's dk), for known-answer tests.
        var expandedKey: [UInt8] { storage.expanded }

        /// The shared secret in a 1088-byte encapsulation. A modified encapsulation yields an
        /// unrelated secret, not an error (implicit rejection, FIPS 203 Algorithm 18).
        ///
        /// - Throws: `CryptoKitError.incorrectParameterSize` if the encapsulation is not 1088 bytes.
        public func decapsulate(_ encapsulated: Data) throws -> SymmetricKey {
            try storage.decapsulate([UInt8](encapsulated))
        }

        /// The shared secret in a 1088-byte encapsulation; see ``decapsulate(_:)-(Data)``.
        public func decapsulate<D: DataProtocol>(_ encapsulated: D) throws -> SymmetricKey {
            try storage.decapsulate([UInt8](encapsulated))
        }
    }
}

/// ML-KEM-1024 (FIPS 203): a post-quantum key-encapsulation mechanism at NIST security category 5.
///
/// Pure Swift, for macOS 14 and later; keys, encapsulations and secrets interoperate with
/// CryptoKit's and swift-crypto's `MLKEM1024`.
public enum _MLKEM1024: Sendable {}

extension _MLKEM1024 {
    /// An ML-KEM-1024 encapsulation key: 1568 bytes.
    public struct PublicKey: KEMPublicKey, Sendable {
        let storage: MLKEMPublicKeyStorage

        init(storage: MLKEMPublicKeyStorage) {
            self.storage = storage
        }

        /// Parses a public key from its 1568-byte standard encoding.
        ///
        /// - Throws: `CryptoKitError.incorrectKeySize` if the encoding is the wrong length or fails
        ///   the FIPS 203 modulus check.
        public init<D: DataProtocol>(rawRepresentation: D) throws {
            storage = try MLKEMPublicKeyStorage(encoded: [UInt8](rawRepresentation), parameters: .mlkem1024)
        }

        /// The 1568-byte standard encoding.
        public var rawRepresentation: Data { Data(storage.encoded) }

        /// A fresh 32-byte shared secret and its 1568-byte encapsulation for this key's holder.
        public func encapsulate() throws -> KEM.EncapsulationResult {
            storage.encapsulate()
        }
    }

    /// An ML-KEM-1024 decapsulation key, held as its 64-byte seed.
    public struct PrivateKey: KEMPrivateKey, Sendable {
        let storage: MLKEMPrivateKeyStorage

        /// A new random private key.
        public init() throws {
            storage = try MLKEMPrivateKeyStorage(seed: SecureRandom.secretBytes(64), parameters: .mlkem1024)
        }

        /// A new random private key.
        public static func generate() throws -> _MLKEM1024.PrivateKey {
            try .init()
        }

        /// Rebuilds a private key from its 64-byte seed (d || z, FIPS 203 Algorithm 16).
        ///
        /// - Throws: `CryptoKitError.incorrectKeySize` if the seed is not 64 bytes.
        public init<D: DataProtocol>(seedRepresentation: D) throws {
            storage = try MLKEMPrivateKeyStorage(seed: [UInt8](seedRepresentation), parameters: .mlkem1024)
        }

        /// Rebuilds a private key from its seed, checking it against a public key if one is given.
        ///
        /// - Throws: `CryptoKitError.incorrectKeySize` if the seed is not 64 bytes, and
        ///   `CryptoKitError.unwrapFailure` if the seed's public key is not `publicKey`.
        public init<D: DataProtocol>(seedRepresentation: D, publicKey: _MLKEM1024.PublicKey?) throws {
            storage = try MLKEMPrivateKeyStorage(
                seed: [UInt8](seedRepresentation), parameters: .mlkem1024, expected: publicKey?.storage.encoded)
        }

        /// The 64-byte seed. Secret: anyone holding it holds the key.
        public var seedRepresentation: Data { Data(storage.seed) }

        /// The matching public key.
        public var publicKey: PublicKey { PublicKey(storage: storage.publicKey) }

        /// The expanded decapsulation key (FIPS 203 Algorithm 16's dk), for known-answer tests.
        var expandedKey: [UInt8] { storage.expanded }

        /// The shared secret in a 1568-byte encapsulation. A modified encapsulation yields an
        /// unrelated secret, not an error (implicit rejection, FIPS 203 Algorithm 18).
        ///
        /// - Throws: `CryptoKitError.incorrectParameterSize` if the encapsulation is not 1568 bytes.
        public func decapsulate(_ encapsulated: Data) throws -> SymmetricKey {
            try storage.decapsulate([UInt8](encapsulated))
        }

        /// The shared secret in a 1568-byte encapsulation; see ``decapsulate(_:)-(Data)``.
        public func decapsulate<D: DataProtocol>(_ encapsulated: D) throws -> SymmetricKey {
            try storage.decapsulate([UInt8](encapsulated))
        }
    }
}
