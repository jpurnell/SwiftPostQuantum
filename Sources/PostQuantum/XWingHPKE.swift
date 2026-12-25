import Crypto
import Foundation

/// RFC 9180 base mode for one suite: X-Wing (KEM 0x647a), HKDF-SHA256 (KDF 0x0001) and
/// AES-256-GCM (AEAD 0x0002), the suite CryptoKit calls `XWingMLKEM768X25519_SHA256_AES_GCM_256`.
struct XWingHPKEContext: Sendable {
    static let suiteID: [UInt8] = Array("HPKE".utf8) + [0x64, 0x7A, 0x00, 0x01, 0x00, 0x02]
    static let version: [UInt8] = Array("HPKE-v1".utf8)
    static let keyBytes = 32
    static let nonceBytes = 12
    static let tagBytes = 16

    private let key: SymmetricKey
    private let baseNonce: [UInt8]
    private var sequence: UInt64 = 0

    /// KeySchedule (RFC 9180 section 5.1) in mode_base, with no PSK.
    /// The shared secret is used only as an HMAC key, so it never leaves its `SymmetricKey`.
    init(sharedSecret: SymmetricKey, info: [UInt8]) {
        let empty = SymmetricKey(data: [UInt8]())
        let pskIDHash = Self.labeledExtract(salt: empty, label: "psk_id_hash", ikm: [])
        let infoHash = Self.labeledExtract(salt: empty, label: "info_hash", ikm: info)
        let context = [0x00] + pskIDHash + infoHash
        let secret = SymmetricKey(data: Self.labeledExtract(salt: sharedSecret, label: "secret", ikm: []))
        key = SymmetricKey(data: Self.labeledExpand(secret, label: "key", info: context, count: Self.keyBytes))
        baseNonce = Self.labeledExpand(secret, label: "base_nonce", info: context, count: Self.nonceBytes)
    }

    /// Seals the next message (ContextS.Seal, section 5.2).
    mutating func seal(_ message: [UInt8], authenticating aad: [UInt8]) throws -> Data {
        let box = try AES.GCM.seal(message, using: key, nonce: nonce(), authenticating: aad)
        sequence += 1
        return box.ciphertext + box.tag
    }

    /// Opens the next message (ContextR.Open, section 5.2). The sequence advances only on success.
    mutating func open(_ ciphertext: [UInt8], authenticating aad: [UInt8]) throws -> Data {
        guard ciphertext.count >= Self.tagBytes else { throw CryptoKitError.authenticationFailure }
        let split = ciphertext.count - Self.tagBytes
        let box = try AES.GCM.SealedBox(nonce: nonce(), ciphertext: ciphertext[..<split], tag: ciphertext[split...])
        let opened = try AES.GCM.open(box, using: key, authenticating: aad)
        sequence += 1
        return opened
    }

    /// ComputeNonce: the base nonce XOR the sequence number, big-endian in the low bytes. Refuses
    /// the last sequence number rather than let it wrap.
    private func nonce() throws -> AES.GCM.Nonce {
        guard sequence < UInt64.max else { throw CryptoKitError.invalidParameter }
        var bytes = baseNonce
        for index in 0..<8 {
            bytes[Self.nonceBytes - 1 - index] ^= UInt8(truncatingIfNeeded: sequence &>> UInt64(8 * index))
        }
        return try AES.GCM.Nonce(data: bytes)
    }

    static func labeledExtract(salt: SymmetricKey, label: String, ikm: [UInt8]) -> [UInt8] {
        hmac(key: salt, version + suiteID + Array(label.utf8) + ikm)
    }

    static func labeledExpand(_ prk: SymmetricKey, label: String, info: [UInt8], count: Int) -> [UInt8] {
        let labeledInfo = [UInt8(truncatingIfNeeded: count >> 8), UInt8(truncatingIfNeeded: count)]
            + version + suiteID + Array(label.utf8) + info
        // HKDF-Expand (RFC 5869 section 2.3); count is at most 32 here, so one or two blocks.
        var output = [UInt8]()
        var block = [UInt8]()
        var counter: UInt8 = 1
        while output.count < count {
            block = hmac(key: prk, block + labeledInfo + [counter])
            output += block
            counter &+= 1
        }
        return Array(output.prefix(count))
    }

    private static func hmac(key: SymmetricKey, _ data: [UInt8]) -> [UInt8] {
        Array(HMAC<SHA256>.authenticationCode(for: data, using: key))
    }
}

/// HPKE (RFC 9180, base mode) with X-Wing, HKDF-SHA256 and AES-256-GCM: a sender seals messages to
/// a recipient's X-Wing public key, in order.
///
/// What it seals, CryptoKit's `HPKE` with `XWingMLKEM768X25519_SHA256_AES_GCM_256` opens, and the
/// other way round; this runs on macOS 14 and later.
///
/// ```swift
/// let recipientKey = try _XWingMLKEM768X25519.PrivateKey()
/// let info = Data("example".utf8)
/// var sender = try _XWingHPKE.Sender(recipientKey: recipientKey.publicKey, info: info)
/// let sealed = try sender.seal(Data("hello".utf8))
/// var recipient = try _XWingHPKE.Recipient(
///     privateKey: recipientKey, info: info, encapsulatedKey: sender.encapsulatedKey)
/// let opened = try recipient.open(sealed)   // "hello"
/// ```
public enum _XWingHPKE: Sendable {}

extension _XWingHPKE {
    /// The sending side: an encapsulated key for the recipient, then messages sealed in order.
    public struct Sender: Sendable {
        /// The 1120-byte X-Wing encapsulation the recipient needs to open what this sender seals.
        public let encapsulatedKey: Data
        private var context: XWingHPKEContext

        /// A sender to `recipientKey`, bound to `info`.
        public init(recipientKey: _XWingMLKEM768X25519.PublicKey, info: Data) throws {
            try self.init(
                recipientKey: recipientKey, info: info,
                encapsulationSeed: SecureRandom.secretBytes(XWing.encapsulationSeedBytes))
        }

        /// A sender with its encapsulation randomness supplied, for tests.
        init(recipientKey: _XWingMLKEM768X25519.PublicKey, info: Data, encapsulationSeed: [UInt8]) throws {
            let result = try recipientKey.encapsulate(encapsulationSeed: encapsulationSeed)
            encapsulatedKey = result.encapsulated
            context = XWingHPKEContext(sharedSecret: result.sharedSecret, info: [UInt8](info))
        }

        /// Seals the next message, with no additional data.
        public mutating func seal<M: DataProtocol>(_ message: M) throws -> Data {
            try context.seal([UInt8](message), authenticating: [])
        }

        /// Seals the next message, authenticating `aad` with it.
        public mutating func seal<M: DataProtocol, A: DataProtocol>(_ message: M, authenticating aad: A) throws -> Data {
            try context.seal([UInt8](message), authenticating: [UInt8](aad))
        }
    }

    /// The receiving side: opens, in order, what one sender sealed.
    public struct Recipient: Sendable {
        private var context: XWingHPKEContext

        /// A recipient for the sender whose `encapsulatedKey` this is, bound to `info`.
        ///
        /// - Throws: `CryptoKitError.incorrectParameterSize` if the encapsulated key is not 1120 bytes.
        public init(privateKey: _XWingMLKEM768X25519.PrivateKey, info: Data, encapsulatedKey: Data) throws {
            context = try XWingHPKEContext(sharedSecret: privateKey.decapsulate(encapsulatedKey), info: [UInt8](info))
        }

        /// Opens the next message, sealed with no additional data.
        ///
        /// - Throws: `CryptoKitError.authenticationFailure` if it does not open.
        public mutating func open<C: DataProtocol>(_ ciphertext: C) throws -> Data {
            try context.open([UInt8](ciphertext), authenticating: [])
        }

        /// Opens the next message, sealed with `aad`.
        ///
        /// - Throws: `CryptoKitError.authenticationFailure` if it does not open.
        public mutating func open<C: DataProtocol, A: DataProtocol>(_ ciphertext: C, authenticating aad: A) throws -> Data {
            try context.open([UInt8](ciphertext), authenticating: [UInt8](aad))
        }
    }
}
