import Crypto
import Foundation
import PQKeccak
import Testing
@testable import PostQuantum

/// BoringSSL's key-generation answers: a 64-byte seed d || z, its public key and expanded secret key.
struct MLKEMKeyGenVector: Decodable, Sendable {
    let dz: String
    let pk: String
    let sk: String
}

/// Wycheproof's `mlkem_test_schema.json`: decapsulation from a seed, with the expected secret.
struct MLKEMWycheproofFile: Decodable, Sendable {
    let testGroups: [Group]

    struct Group: Decodable, Sendable {
        let parameterSet: String
        let tests: [Case]
    }

    struct Case: Decodable, Sendable {
        let tcId: Int
        let seed: String
        let ek: String?
        let c: String
        let K: String
        let result: String
    }
}

@Suite("ML-KEM-768")
struct MLKEM768Tests {
    @Test func sizes() throws {
        let key = try _MLKEM768.PrivateKey()
        #expect(key.publicKey.rawRepresentation.count == 1184)
        #expect(key.seedRepresentation.count == 64)
        #expect(key.expandedKey.count == 2400)
        let result = try key.publicKey.encapsulate()
        #expect(result.encapsulated.count == 1088)
        #expect(result.sharedSecret.bitCount == 256)
    }

    @Test func keyGenerationMatchesBoringSSL() throws {
        let vectors = try #require(loadVectors("MLKEM768_BSSLKAT", as: [MLKEMKeyGenVector].self))
        #expect(vectors.count == 100)
        for vector in vectors {
            let key = try _MLKEM768.PrivateKey(seedRepresentation: TestHex.data(vector.dz))
            #expect(key.publicKey.rawRepresentation == TestHex.data(vector.pk))
            #expect(key.expandedKey == TestHex.bytes(vector.sk))
        }
    }

    @Test func wycheproofDecapsulation() throws {
        let file = try #require(loadVectors("mlkem_768_test", as: MLKEMWycheproofFile.self))
        var valid = 0
        var invalid = 0
        for group in file.testGroups {
            #expect(group.parameterSet == "ML-KEM-768")
            for test in group.tests {
                let seed = TestHex.data(test.seed)
                let ciphertext = TestHex.data(test.c)
                if test.result == "valid" {
                    let key = try _MLKEM768.PrivateKey(seedRepresentation: seed)
                    if let ek = test.ek {
                        #expect(key.publicKey.rawRepresentation == TestHex.data(ek), "tcId \(test.tcId)")
                    }
                    let secret = try key.decapsulate(ciphertext)
                    #expect(secret == SymmetricKey(data: TestHex.data(test.K)), "tcId \(test.tcId)")
                    valid += 1
                } else {
                    #expect(throws: CryptoKitError.self, "tcId \(test.tcId)") {
                        try _MLKEM768.PrivateKey(seedRepresentation: seed).decapsulate(ciphertext)
                    }
                    invalid += 1
                }
            }
        }
        #expect(valid == 161)
        #expect(invalid == 40)
    }

    @Test func roundTrip() throws {
        let key = try _MLKEM768.PrivateKey.generate()
        let result = try key.publicKey.encapsulate()
        #expect(try key.decapsulate(result.encapsulated) == result.sharedSecret)
        let other = try _MLKEM768.PrivateKey()
        #expect(other.seedRepresentation != key.seedRepresentation)
    }

    /// A changed ciphertext decapsulates to J(z || c) (FIPS 203 Algorithm 18, line 9): implicit
    /// rejection, never an error and never the real secret.
    @Test func implicitRejection() throws {
        var random = SplitMix64(state: 0x1E7EC7)
        let seed = random.bytes(64)
        let key = try _MLKEM768.PrivateKey(seedRepresentation: seed)
        let result = try key.publicKey.encapsulate()
        for position in [0, 1, 500, 959, 960, 1087] {
            var tampered = [UInt8](result.encapsulated)
            tampered[position] ^= 0x01
            let rejected = try key.decapsulate(Data(tampered))
            let expected = SHAKE256.hash(seed[32..<64] + tampered, count: 32)
            #expect(rejected == SymmetricKey(data: expected), "byte \(position)")
            #expect(rejected != result.sharedSecret)
        }
    }

    @Test func seedRoundTrips() throws {
        let key = try _MLKEM768.PrivateKey()
        let again = try _MLKEM768.PrivateKey(seedRepresentation: key.seedRepresentation, publicKey: key.publicKey)
        #expect(again.publicKey.rawRepresentation == key.publicKey.rawRepresentation)
        let other = try _MLKEM768.PrivateKey()
        #expect(throws: CryptoKitError.self) {
            try _MLKEM768.PrivateKey(seedRepresentation: key.seedRepresentation, publicKey: other.publicKey)
        }
    }

    @Test func malformedInputsAreRefused() throws {
        #expect(throws: CryptoKitError.self) { try _MLKEM768.PrivateKey(seedRepresentation: Data(count: 63)) }
        #expect(throws: CryptoKitError.self) { try _MLKEM768.PublicKey(rawRepresentation: Data(count: 1183)) }
        let key = try _MLKEM768.PrivateKey()
        #expect(throws: CryptoKitError.self) { try key.decapsulate(Data(count: 1087)) }
        // FIPS 203 §7.2 modulus check: a coefficient of 0xFFF (>= q) is not a public key.
        var encoded = [UInt8](key.publicKey.rawRepresentation)
        encoded[0] = 0xFF
        encoded[1] |= 0x0F
        #expect(throws: CryptoKitError.self) { try _MLKEM768.PublicKey(rawRepresentation: Data(encoded)) }
    }

    /// Against CryptoKit's own ML-KEM-768 (macOS 26 and later), on 25 seeded seeds: the same public
    /// key from the same seed, and each side decapsulating what the other encapsulated.
    @Test func agreesWithCryptoKit() throws {
        guard #available(macOS 26, iOS 26, watchOS 26, tvOS 26, visionOS 26, *) else {
            withKnownIssue("CryptoKit's MLKEM768 needs macOS 26; the vectors still ran") {
                Issue.record("no MLKEM768 on this OS")
            }
            return
        }
        var random = SplitMix64(state: 0xC4F7_0768)
        for _ in 0..<25 {
            let seed = Data(random.bytes(64))
            let ours = try _MLKEM768.PrivateKey(seedRepresentation: seed)
            let theirs = try MLKEM768.PrivateKey(seedRepresentation: seed, publicKey: nil)
            #expect(ours.publicKey.rawRepresentation == theirs.publicKey.rawRepresentation)
            let toUs = try theirs.publicKey.encapsulate()
            #expect(try ours.decapsulate(toUs.encapsulated) == toUs.sharedSecret)
            let toThem = try ours.publicKey.encapsulate()
            #expect(try theirs.decapsulate(toThem.encapsulated) == toThem.sharedSecret)
        }
    }
}

@Suite("ML-KEM-1024")
struct MLKEM1024Tests {
    @Test func sizes() throws {
        let key = try _MLKEM1024.PrivateKey()
        #expect(key.publicKey.rawRepresentation.count == 1568)
        #expect(key.expandedKey.count == 3168)
        #expect(try key.publicKey.encapsulate().encapsulated.count == 1568)
    }

    @Test func keyGenerationMatchesBoringSSL() throws {
        let vectors = try #require(loadVectors("MLKEM1024_BSSLKAT", as: [MLKEMKeyGenVector].self))
        #expect(vectors.count == 100)
        for vector in vectors {
            let key = try _MLKEM1024.PrivateKey(seedRepresentation: TestHex.data(vector.dz))
            #expect(key.publicKey.rawRepresentation == TestHex.data(vector.pk))
            #expect(key.expandedKey == TestHex.bytes(vector.sk))
        }
    }

    @Test func wycheproofDecapsulation() throws {
        let file = try #require(loadVectors("mlkem_1024_test", as: MLKEMWycheproofFile.self))
        var valid = 0
        var invalid = 0
        for group in file.testGroups {
            #expect(group.parameterSet == "ML-KEM-1024")
            for test in group.tests {
                let seed = TestHex.data(test.seed)
                let ciphertext = TestHex.data(test.c)
                if test.result == "valid" {
                    let key = try _MLKEM1024.PrivateKey(seedRepresentation: seed)
                    if let ek = test.ek {
                        #expect(key.publicKey.rawRepresentation == TestHex.data(ek), "tcId \(test.tcId)")
                    }
                    let secret = try key.decapsulate(ciphertext)
                    #expect(secret == SymmetricKey(data: TestHex.data(test.K)), "tcId \(test.tcId)")
                    valid += 1
                } else {
                    #expect(throws: CryptoKitError.self, "tcId \(test.tcId)") {
                        try _MLKEM1024.PrivateKey(seedRepresentation: seed).decapsulate(ciphertext)
                    }
                    invalid += 1
                }
            }
        }
        #expect(valid == 162)
        #expect(invalid == 40)
    }

    @Test func agreesWithCryptoKit() throws {
        guard #available(macOS 26, iOS 26, watchOS 26, tvOS 26, visionOS 26, *) else {
            withKnownIssue("CryptoKit's MLKEM1024 needs macOS 26; the vectors still ran") {
                Issue.record("no MLKEM1024 on this OS")
            }
            return
        }
        var random = SplitMix64(state: 0xC4F7_1024)
        for _ in 0..<25 {
            let seed = Data(random.bytes(64))
            let ours = try _MLKEM1024.PrivateKey(seedRepresentation: seed)
            let theirs = try MLKEM1024.PrivateKey(seedRepresentation: seed, publicKey: nil)
            #expect(ours.publicKey.rawRepresentation == theirs.publicKey.rawRepresentation)
            let toUs = try theirs.publicKey.encapsulate()
            #expect(try ours.decapsulate(toUs.encapsulated) == toUs.sharedSecret)
            let toThem = try ours.publicKey.encapsulate()
            #expect(try theirs.decapsulate(toThem.encapsulated) == toThem.sharedSecret)
        }
    }
}
