import Crypto
import Foundation
import PQKeccak

/// The arithmetic of X-Wing (draft-connolly-cfrg-xwing-kem-10, section 5) shared by its key types.
enum XWing {
    static let seedBytes = 32
    static let encapsulationSeedBytes = 64
    static let publicKeyBytes = 1216
    static let ciphertextBytes = 1120
    static let mlkemPublicKeyBytes = 1184
    static let mlkemCiphertextBytes = 1088

    /// `\./` followed by `/^\`, 5c2e2f2f5e5c.
    static let label: [UInt8] = [0x5C, 0x2E, 0x2F, 0x2F, 0x5E, 0x5C]

    /// SHA3-256(ss_M || ss_X || ct_X || pk_X || label), section 5.3.
    static func combine(mlkem: [UInt8], x25519: [UInt8], x25519Ciphertext: [UInt8], x25519PublicKey: [UInt8]) -> [UInt8] {
        SHA3.sha256(mlkem + x25519 + x25519Ciphertext + x25519PublicKey + label)
    }

    /// The X25519 shared secret as bytes, copied out element by element: the combiner hashes it.
    static func agree(_ privateKey: Curve25519.KeyAgreement.PrivateKey, _ publicKey: [UInt8]) throws -> [UInt8] {
        let peer = try Curve25519.KeyAgreement.PublicKey(rawRepresentation: publicKey)
        let shared = try privateKey.sharedSecretFromKeyAgreement(with: peer)
        return shared.withUnsafeBytes { buffer in buffer.map { $0 } }
    }
}

/// A checked X-Wing encapsulation key: the ML-KEM-768 key (1184 bytes) then the X25519 key (32).
struct XWingPublicKeyStorage: Sendable {
    let mlkem: MLKEMPublicKeyStorage
    let x25519: [UInt8]

    /// Refuses a key of the wrong length, or whose ML-KEM part fails the FIPS 203 modulus check.
    init(encoded: [UInt8]) throws {
        guard encoded.count == XWing.publicKeyBytes else { throw CryptoKitError.incorrectKeySize }
        mlkem = try MLKEMPublicKeyStorage(encoded: Array(encoded[0..<XWing.mlkemPublicKeyBytes]), parameters: .mlkem768)
        x25519 = Array(encoded[XWing.mlkemPublicKeyBytes...])
    }

    init(mlkem: MLKEMPublicKeyStorage, x25519: [UInt8]) {
        self.mlkem = mlkem
        self.x25519 = x25519
    }

    var encoded: [UInt8] { mlkem.encoded + x25519 }

    /// EncapsulateDerand (section 5.4.1): ML-KEM's message is `eseed[0..<32]`, the X25519
    /// ephemeral key `eseed[32..<64]`.
    func encapsulate(encapsulationSeed eseed: [UInt8]) throws -> KEM.EncapsulationResult {
        guard eseed.count == XWing.encapsulationSeedBytes else { throw CryptoKitError.incorrectParameterSize }
        let ephemeral = try Curve25519.KeyAgreement.PrivateKey(rawRepresentation: eseed[32..<64])
        let x25519Ciphertext = [UInt8](ephemeral.publicKey.rawRepresentation)
        let x25519Secret = try XWing.agree(ephemeral, x25519)
        let (mlkemSecret, mlkemCiphertext) = mlkem.scheme.encapsulate(mlkem.encoded, message: Array(eseed[0..<32]))
        let secret = XWing.combine(
            mlkem: mlkemSecret, x25519: x25519Secret, x25519Ciphertext: x25519Ciphertext, x25519PublicKey: x25519)
        return KEM.EncapsulationResult(sharedSecret: SymmetricKey(data: secret), encapsulated: Data(mlkemCiphertext + x25519Ciphertext))
    }
}

/// An X-Wing decapsulation key: the 32-byte seed, and the ML-KEM-768 and X25519 keys it expands to.
struct XWingPrivateKeyStorage: Sendable {
    let seed: [UInt8]
    let mlkem: MLKEMPrivateKeyStorage
    let x25519: Curve25519.KeyAgreement.PrivateKey
    let publicKey: XWingPublicKeyStorage

    /// expandDecapsulationKey (section 5.2): SHAKE256(seed) to 96 bytes, the first 64 the ML-KEM
    /// seed d || z, the last 32 the X25519 private key.
    init(seed: [UInt8]) throws {
        guard seed.count == XWing.seedBytes else { throw CryptoKitError.incorrectKeySize }
        let expanded = SHAKE256.hash(seed, count: 96)
        let mlkem = try MLKEMPrivateKeyStorage(seed: Array(expanded[0..<64]), parameters: .mlkem768)
        let x25519 = try Curve25519.KeyAgreement.PrivateKey(rawRepresentation: expanded[64..<96])
        self.seed = seed
        self.mlkem = mlkem
        self.x25519 = x25519
        self.publicKey = XWingPublicKeyStorage(mlkem: mlkem.publicKey, x25519: [UInt8](x25519.publicKey.rawRepresentation))
    }

    /// As `init(seed:)`, and refuses a seed whose public key is not `expected`. Both are public.
    init(seed: [UInt8], expected: [UInt8]?) throws {
        try self.init(seed: seed)
        if let expected, expected != publicKey.encoded {
            throw CryptoKitError.unwrapFailure
        }
    }

    /// Decapsulate (section 5.5). A changed ML-KEM part gives ML-KEM's implicit-rejection secret,
    /// so the combined secret is unrelated, not an error.
    func decapsulate(_ ciphertext: [UInt8]) throws -> SymmetricKey {
        guard ciphertext.count == XWing.ciphertextBytes else { throw CryptoKitError.incorrectParameterSize }
        let mlkemSecret = mlkem.scheme.decapsulate(mlkem.expanded, ciphertext: Array(ciphertext[0..<XWing.mlkemCiphertextBytes]))
        let x25519Ciphertext = Array(ciphertext[XWing.mlkemCiphertextBytes...])
        let x25519Secret = try XWing.agree(x25519, x25519Ciphertext)
        return SymmetricKey(data: XWing.combine(
            mlkem: mlkemSecret, x25519: x25519Secret, x25519Ciphertext: x25519Ciphertext, x25519PublicKey: publicKey.x25519))
    }
}

/// X-Wing (draft-connolly-cfrg-xwing-kem-10): ML-KEM-768 and X25519 combined into one KEM whose
/// shared secret stays secret while either of the two holds.
///
/// Pure Swift on macOS 14 and later; keys, encapsulations and secrets interoperate with
/// CryptoKit's `XWingMLKEM768X25519` (macOS 26 and later).
///
/// ```swift
/// let privateKey = try _XWingMLKEM768X25519.PrivateKey()
/// let result = try privateKey.publicKey.encapsulate()
/// let secret = try privateKey.decapsulate(result.encapsulated)   // == result.sharedSecret
/// ```
public enum _XWingMLKEM768X25519: Sendable {}

extension _XWingMLKEM768X25519 {
    /// An X-Wing encapsulation key: 1216 bytes, ML-KEM-768's key followed by X25519's.
    public struct PublicKey: KEMPublicKey, Sendable {
        let storage: XWingPublicKeyStorage

        init(storage: XWingPublicKeyStorage) {
            self.storage = storage
        }

        /// Parses a public key from its 1216-byte encoding.
        ///
        /// - Throws: `CryptoKitError.incorrectKeySize` if the encoding is the wrong length or its
        ///   ML-KEM part fails the FIPS 203 modulus check.
        public init<D: DataProtocol>(rawRepresentation: D) throws {
            storage = try XWingPublicKeyStorage(encoded: [UInt8](rawRepresentation))
        }

        /// The 1216-byte encoding.
        public var rawRepresentation: Data { Data(storage.encoded) }

        /// A fresh 32-byte shared secret and its 1120-byte encapsulation for this key's holder.
        public func encapsulate() throws -> KEM.EncapsulationResult {
            try storage.encapsulate(encapsulationSeed: SecureRandom.secretBytes(XWing.encapsulationSeedBytes))
        }

        /// Encapsulation with its 64 bytes of randomness supplied, for known-answer tests.
        func encapsulate(encapsulationSeed: [UInt8]) throws -> KEM.EncapsulationResult {
            try storage.encapsulate(encapsulationSeed: encapsulationSeed)
        }
    }

    /// An X-Wing decapsulation key, held as its 32-byte seed.
    public struct PrivateKey: KEMPrivateKey, Sendable {
        let storage: XWingPrivateKeyStorage

        /// A new random private key.
        public init() throws {
            storage = try XWingPrivateKeyStorage(seed: SecureRandom.secretBytes(XWing.seedBytes))
        }

        /// A new random private key.
        public static func generate() throws -> _XWingMLKEM768X25519.PrivateKey {
            try .init()
        }

        /// Rebuilds a private key from its 32-byte seed.
        ///
        /// - Throws: `CryptoKitError.incorrectKeySize` if the seed is not 32 bytes.
        public init<D: DataProtocol>(seedRepresentation: D) throws {
            storage = try XWingPrivateKeyStorage(seed: [UInt8](seedRepresentation))
        }

        /// Rebuilds a private key from its seed, checking it against a public key if one is given.
        ///
        /// - Throws: `CryptoKitError.incorrectKeySize` if the seed is not 32 bytes, and
        ///   `CryptoKitError.unwrapFailure` if the seed's public key is not `publicKey`.
        public init<D: DataProtocol>(seedRepresentation: D, publicKey: _XWingMLKEM768X25519.PublicKey?) throws {
            storage = try XWingPrivateKeyStorage(seed: [UInt8](seedRepresentation), expected: publicKey?.storage.encoded)
        }

        /// The 32-byte seed. Secret: anyone holding it holds the key.
        public var seedRepresentation: Data { Data(storage.seed) }

        /// The matching public key.
        public var publicKey: PublicKey { PublicKey(storage: storage.publicKey) }

        /// The shared secret in a 1120-byte encapsulation. A modified ML-KEM part yields an
        /// unrelated secret, not an error (implicit rejection).
        ///
        /// - Throws: `CryptoKitError.incorrectParameterSize` if the encapsulation is not 1120 bytes.
        public func decapsulate(_ encapsulated: Data) throws -> SymmetricKey {
            try storage.decapsulate([UInt8](encapsulated))
        }

        /// The shared secret in a 1120-byte encapsulation; see ``decapsulate(_:)-(Data)``.
        public func decapsulate<D: DataProtocol>(_ encapsulated: D) throws -> SymmetricKey {
            try storage.decapsulate([UInt8](encapsulated))
        }
    }
}
