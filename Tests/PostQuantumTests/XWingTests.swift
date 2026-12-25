import Crypto
import Foundation
import Testing
@testable import PostQuantum

/// draft-connolly-cfrg-xwing-kem-10, Appendix C: a seed, its keys, an encapsulation seed, and the
/// ciphertext and shared secret that encapsulation gives.
struct XWingVector: Decodable, Sendable {
    let seed: String
    let sk: String
    let pk: String
    let eseed: String
    let ct: String
    let ss: String
}

@Suite("X-Wing (ML-KEM-768 + X25519)")
struct XWingTests {
    @Test func draftVectors() throws {
        let vectors = try #require(loadVectors("xwing_draft10", as: [XWingVector].self))
        #expect(vectors.count == 3)
        for vector in vectors {
            let key = try _XWingMLKEM768X25519.PrivateKey(seedRepresentation: TestHex.data(vector.seed))
            let secret = SymmetricKey(data: TestHex.data(vector.ss))
            #expect(key.seedRepresentation == TestHex.data(vector.sk))
            #expect(key.publicKey.rawRepresentation == TestHex.data(vector.pk))
            let result = try key.publicKey.encapsulate(encapsulationSeed: TestHex.bytes(vector.eseed))
            #expect(result.encapsulated == TestHex.data(vector.ct))
            #expect(result.sharedSecret == secret)
            #expect(try key.decapsulate(TestHex.data(vector.ct)) == secret)
        }
    }

    /// Against CryptoKit's own X-Wing (macOS 26 and later), on 20 seeded seeds: the same public key
    /// from the same seed, each side decapsulating what the other encapsulated, and the same
    /// answer for an encapsulation changed in its ML-KEM part or its X25519 part.
    @Test func agreesWithCryptoKit() throws {
        guard #available(macOS 26, iOS 26, watchOS 26, tvOS 26, visionOS 26, *) else {
            withKnownIssue("CryptoKit's X-Wing needs macOS 26; the vectors still ran") {
                Issue.record("no XWingMLKEM768X25519 on this OS")
            }
            return
        }
        var random = SplitMix64(state: 0x0084_1A6E)
        for _ in 0..<20 {
            let seed = Data(random.bytes(32))
            let ours = try _XWingMLKEM768X25519.PrivateKey(seedRepresentation: seed)
            let theirs = try XWingMLKEM768X25519.PrivateKey(seedRepresentation: seed, publicKey: nil)
            #expect(ours.publicKey.rawRepresentation == theirs.publicKey.rawRepresentation)
            let toUs = try theirs.publicKey.encapsulate()
            #expect(try ours.decapsulate(toUs.encapsulated) == toUs.sharedSecret)
            let toThem = try ours.publicKey.encapsulate()
            #expect(try theirs.decapsulate(toThem.encapsulated) == toThem.sharedSecret)
            for position in [5, 1100] {
                var changed = [UInt8](toThem.encapsulated)
                changed[position] ^= 0x01
                let ourAnswer = try ours.decapsulate(Data(changed))
                #expect(ourAnswer == (try theirs.decapsulate(Data(changed))))
                #expect(ourAnswer != toThem.sharedSecret)
            }
        }
    }

    @Test func keysRoundTrip() throws {
        var random = SplitMix64(state: 0x5EED_0001)
        let key = try _XWingMLKEM768X25519.PrivateKey(seedRepresentation: Data(random.bytes(32)))
        let parsed = try _XWingMLKEM768X25519.PublicKey(rawRepresentation: key.publicKey.rawRepresentation)
        #expect(parsed.rawRepresentation == key.publicKey.rawRepresentation)
        let rebuilt = try _XWingMLKEM768X25519.PrivateKey(seedRepresentation: key.seedRepresentation, publicKey: parsed)
        #expect(rebuilt.publicKey.rawRepresentation == key.publicKey.rawRepresentation)
        let other = try _XWingMLKEM768X25519.PrivateKey(seedRepresentation: Data(random.bytes(32)))
        #expect(thrownCase {
            try _XWingMLKEM768X25519.PrivateKey(seedRepresentation: key.seedRepresentation, publicKey: other.publicKey)
        } == "unwrapFailure")
    }

    @Test func freshKeysAndEncapsulationsDiffer() throws {
        let first = try _XWingMLKEM768X25519.PrivateKey()
        let second = try _XWingMLKEM768X25519.PrivateKey.generate()
        #expect(first.seedRepresentation != second.seedRepresentation)
        let one = try first.publicKey.encapsulate()
        let two = try first.publicKey.encapsulate()
        #expect(one.encapsulated != two.encapsulated)
        #expect(one.sharedSecret != two.sharedSecret)
        #expect(one.encapsulated.count == 1120)
        #expect(first.publicKey.rawRepresentation.count == 1216)
    }

    @Test func refusals() throws {
        #expect(thrownCase { try _XWingMLKEM768X25519.PrivateKey(seedRepresentation: Data(count: 31)) } == "incorrectKeySize")
        #expect(thrownCase { try _XWingMLKEM768X25519.PrivateKey(seedRepresentation: Data(count: 33)) } == "incorrectKeySize")
        var random = SplitMix64(state: 0x5EED_0002)
        let key = try _XWingMLKEM768X25519.PrivateKey(seedRepresentation: Data(random.bytes(32)))
        let encoded = [UInt8](key.publicKey.rawRepresentation)
        #expect(thrownCase { try _XWingMLKEM768X25519.PublicKey(rawRepresentation: encoded.dropLast()) } == "incorrectKeySize")
        // The first 12-bit coefficient set to 0xFFF, which is not below q: the ML-KEM modulus check.
        var outOfRange = encoded
        outOfRange[0] = 0xFF
        outOfRange[1] |= 0x0F
        #expect(thrownCase { try _XWingMLKEM768X25519.PublicKey(rawRepresentation: outOfRange) } == "incorrectKeySize")
        let result = try key.publicKey.encapsulate()
        #expect(thrownCase { try key.decapsulate(result.encapsulated.dropLast()) } == "incorrectParameterSize")
        #expect(thrownCase {
            try key.publicKey.encapsulate(encapsulationSeed: [UInt8](repeating: 0, count: 63))
        } == "incorrectParameterSize")
    }
}

@Suite("HPKE with X-Wing (RFC 9180 base mode, HKDF-SHA256, AES-256-GCM)")
struct XWingHPKETests {
    static let messages = [Data("first".utf8), Data(), Data(repeating: 0xA5, count: 1000)]

    /// What SwiftPostQuantum seals, CryptoKit's X-Wing suite opens, message by message.
    @Test func cryptoKitOpensOurs() throws {
        guard #available(macOS 26, iOS 26, watchOS 26, tvOS 26, visionOS 26, *) else {
            withKnownIssue("CryptoKit's X-Wing HPKE needs macOS 26") { Issue.record("no X-Wing suite on this OS") }
            return
        }
        var random = SplitMix64(state: 0x4E9E_0001)
        for round in 0..<8 {
            let seed = Data(random.bytes(32))
            let info = Data("info \(round)".utf8)
            let aad = Data(random.bytes(round))
            let ours = try _XWingMLKEM768X25519.PrivateKey(seedRepresentation: seed)
            var sender = try _XWingHPKE.Sender(recipientKey: ours.publicKey, info: info)
            #expect(sender.encapsulatedKey.count == 1120)
            let theirs = try XWingMLKEM768X25519.PrivateKey(seedRepresentation: seed, publicKey: nil)
            var recipient = try HPKE.Recipient(
                privateKey: theirs, ciphersuite: .XWingMLKEM768X25519_SHA256_AES_GCM_256, info: info,
                encapsulatedKey: sender.encapsulatedKey)
            for message in Self.messages {
                let sealed = try sender.seal(message, authenticating: aad)
                #expect(try recipient.open(sealed, authenticating: aad) == message)
            }
        }
    }

    /// What CryptoKit's X-Wing suite seals, SwiftPostQuantum opens, message by message.
    @Test func weOpenCryptoKits() throws {
        guard #available(macOS 26, iOS 26, watchOS 26, tvOS 26, visionOS 26, *) else {
            withKnownIssue("CryptoKit's X-Wing HPKE needs macOS 26") { Issue.record("no X-Wing suite on this OS") }
            return
        }
        var random = SplitMix64(state: 0x4E9E_0002)
        for round in 0..<8 {
            let seed = Data(random.bytes(32))
            let info = Data(random.bytes(round * 3))
            let theirs = try XWingMLKEM768X25519.PrivateKey(seedRepresentation: seed, publicKey: nil)
            var sender = try HPKE.Sender(
                recipientKey: theirs.publicKey, ciphersuite: .XWingMLKEM768X25519_SHA256_AES_GCM_256, info: info)
            let ours = try _XWingMLKEM768X25519.PrivateKey(seedRepresentation: seed)
            var recipient = try _XWingHPKE.Recipient(privateKey: ours, info: info, encapsulatedKey: sender.encapsulatedKey)
            for message in Self.messages {
                let sealed = try sender.seal(message)
                #expect(try recipient.open(sealed) == message)
            }
        }
    }

    @Test func refusals() throws {
        var random = SplitMix64(state: 0x4E9E_0003)
        let key = try _XWingMLKEM768X25519.PrivateKey(seedRepresentation: Data(random.bytes(32)))
        let info = Data("vault".utf8)
        var sender = try _XWingHPKE.Sender(recipientKey: key.publicKey, info: info)
        let first = try sender.seal(Data("one".utf8), authenticating: Data("aad".utf8))
        let second = try sender.seal(Data("two".utf8))
        let encapsulated = sender.encapsulatedKey

        func opens(info: Data = info, key: _XWingMLKEM768X25519.PrivateKey = key, encapsulated: Data = encapsulated,
                   _ ciphertext: Data, aad: Data = Data("aad".utf8)) -> Bool {
            do {
                var recipient = try _XWingHPKE.Recipient(privateKey: key, info: info, encapsulatedKey: encapsulated)
                _ = try recipient.open(ciphertext, authenticating: aad)
                return true
            } catch {
                return false
            }
        }
        var changed = [UInt8](first)
        changed[0] ^= 0x01
        var changedEncapsulation = [UInt8](encapsulated)
        changedEncapsulation[1110] ^= 0x01
        let other = try _XWingMLKEM768X25519.PrivateKey(seedRepresentation: Data(random.bytes(32)))
        #expect(opens(first))
        #expect(!opens(info: Data("other".utf8), first))
        #expect(!opens(first, aad: Data("AAD".utf8)))
        #expect(!opens(Data(changed)))
        #expect(!opens(key: other, first))
        #expect(!opens(encapsulated: Data(changedEncapsulation), first))
        #expect(!opens(second, aad: Data()))   // the second message under the first sequence number
        #expect(thrownCase {
            try _XWingHPKE.Recipient(privateKey: key, info: info, encapsulatedKey: encapsulated.dropLast())
        } == "incorrectParameterSize")
    }
}
