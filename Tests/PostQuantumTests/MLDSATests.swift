import Crypto
import Foundation
import Testing
@testable import PostQuantum

/// BoringSSL's key-generation answers: a 32-byte seed, its public key and expanded secret key.
struct MLDSAKeyGenVector: Decodable, Sendable {
    let seed: String
    let pk: String
    let sk: String
}

/// One exact signature from OpenSSL 4.1 (`scripts/generate-mldsa-vectors.py`); `rnd` is nil for
/// deterministic signing (rnd = 0^32).
struct MLDSASignatureVector: Decodable, Sendable {
    let parameterSet: String
    let seed: String
    let publicKey: String
    let message: String
    let context: String
    let rnd: String?
    let signature: String
}

struct MLDSASignatureFile: Decodable, Sendable {
    let cases: [MLDSASignatureVector]
}

/// Wycheproof's ML-DSA verification vectors.
struct MLDSAWycheproofFile: Decodable, Sendable {
    let testGroups: [Group]

    struct Group: Decodable, Sendable {
        let publicKey: String
        let tests: [Case]
    }

    struct Case: Decodable, Sendable {
        let tcId: Int
        let msg: String
        let ctx: String?
        let sig: String
        let result: String
    }
}

/// The checks both parameter sets share, written once against the two types' common shape.
protocol MLDSAUnderTest {
    associatedtype Key
    static var name: String { get }
    static var sizes: (publicKey: Int, secretKey: Int, signature: Int) { get }
    static func key(seed: Data) throws -> Key
    static func publicKey(_ key: Key) -> Data
    static func expanded(_ key: Key) -> [UInt8]
    static func sign(_ key: Key, _ message: Data, context: Data, randomness: [UInt8]) throws -> Data
    static func sign(_ key: Key, _ message: Data, context: Data) throws -> Data
    static func verify(publicKey: Data, _ signature: Data, _ message: Data, context: Data) throws -> Bool
}

enum MLDSA65UnderTest: MLDSAUnderTest {
    static let name = "ML-DSA-65"
    static let sizes = (publicKey: 1952, secretKey: 4032, signature: 3309)
    static func key(seed: Data) throws -> _MLDSA65.PrivateKey { try _MLDSA65.PrivateKey(seedRepresentation: seed) }
    static func publicKey(_ key: _MLDSA65.PrivateKey) -> Data { key.publicKey.rawRepresentation }
    static func expanded(_ key: _MLDSA65.PrivateKey) -> [UInt8] { key.expandedKey }
    static func sign(_ key: _MLDSA65.PrivateKey, _ message: Data, context: Data, randomness: [UInt8]) throws -> Data {
        try key.signature(for: message, context: context, randomness: randomness)
    }
    static func sign(_ key: _MLDSA65.PrivateKey, _ message: Data, context: Data) throws -> Data {
        try key.signature(for: message, context: context)
    }
    static func verify(publicKey: Data, _ signature: Data, _ message: Data, context: Data) throws -> Bool {
        try _MLDSA65.PublicKey(rawRepresentation: publicKey).isValidSignature(signature, for: message, context: context)
    }
}

enum MLDSA87UnderTest: MLDSAUnderTest {
    static let name = "ML-DSA-87"
    static let sizes = (publicKey: 2592, secretKey: 4896, signature: 4627)
    static func key(seed: Data) throws -> _MLDSA87.PrivateKey { try _MLDSA87.PrivateKey(seedRepresentation: seed) }
    static func publicKey(_ key: _MLDSA87.PrivateKey) -> Data { key.publicKey.rawRepresentation }
    static func expanded(_ key: _MLDSA87.PrivateKey) -> [UInt8] { key.expandedKey }
    static func sign(_ key: _MLDSA87.PrivateKey, _ message: Data, context: Data, randomness: [UInt8]) throws -> Data {
        try key.signature(for: message, context: context, randomness: randomness)
    }
    static func sign(_ key: _MLDSA87.PrivateKey, _ message: Data, context: Data) throws -> Data {
        try key.signature(for: message, context: context)
    }
    static func verify(publicKey: Data, _ signature: Data, _ message: Data, context: Data) throws -> Bool {
        try _MLDSA87.PublicKey(rawRepresentation: publicKey).isValidSignature(signature, for: message, context: context)
    }
}

/// The checks both parameter sets share. Each returns what went wrong, one line a problem, so a
/// test asserts that the list is empty and a failure names every case that failed.
enum MLDSAChecks {
    static func keyGeneration<T: MLDSAUnderTest>(_: T.Type, file: String) throws -> [String] {
        guard let vectors = loadVectors(file, as: [MLDSAKeyGenVector].self) else { return ["\(file) did not load"] }
        var problems = vectors.count == 25 ? [] : ["\(vectors.count) vectors, want 25"]
        for (index, vector) in vectors.enumerated() {
            let key = try T.key(seed: TestHex.data(vector.seed))
            if T.publicKey(key) != TestHex.data(vector.pk) { problems.append("vector \(index): public key") }
            if T.expanded(key) != TestHex.bytes(vector.sk) { problems.append("vector \(index): private key") }
        }
        return problems
    }

    static func openSSLSignatures<T: MLDSAUnderTest>(_: T.Type) throws -> [String] {
        guard let file = loadVectors("mldsa_openssl", as: MLDSASignatureFile.self) else { return ["mldsa_openssl did not load"] }
        let cases = file.cases.filter { $0.parameterSet == T.name }
        var problems = cases.count == 96 ? [] : ["\(cases.count) cases, want 96"]
        // Four seeds per set, so each key is generated once and signs its 24 cases.
        var keys = [String: T.Key]()
        for (index, vector) in cases.enumerated() {
            let key: T.Key
            if let known = keys[vector.seed] {
                key = known
            } else {
                key = try T.key(seed: TestHex.data(vector.seed))
                keys[vector.seed] = key
                if T.publicKey(key) != TestHex.data(vector.publicKey) { problems.append("case \(index): public key") }
            }
            let message = TestHex.data(vector.message)
            let context = TestHex.data(vector.context)
            let randomness = vector.rnd.map(TestHex.bytes) ?? [UInt8](repeating: 0, count: 32)
            let expected = TestHex.data(vector.signature)
            if try T.sign(key, message, context: context, randomness: randomness) != expected {
                problems.append("case \(index): signature (message \(message.count), context \(context.count), hedged \(vector.rnd != nil))")
            }
            if try !T.verify(publicKey: T.publicKey(key), expected, message, context: context) {
                problems.append("case \(index): OpenSSL's signature does not verify")
            }
        }
        return problems
    }

    static func wycheproof<T: MLDSAUnderTest>(_: T.Type, file: String, valid expectedValid: Int, invalid expectedInvalid: Int) -> [String] {
        guard let vectors = loadVectors(file, as: MLDSAWycheproofFile.self) else { return ["\(file) did not load"] }
        var problems = [String]()
        var valid = 0
        var invalid = 0
        for group in vectors.testGroups {
            for test in group.tests {
                let outcome: Bool
                do {
                    outcome = try T.verify(
                        publicKey: TestHex.data(group.publicKey), TestHex.data(test.sig), TestHex.data(test.msg),
                        context: TestHex.data(test.ctx ?? ""))
                } catch {
                    outcome = false   // A public key of the wrong length is refused when parsed.
                }
                if test.result == "valid" {
                    if !outcome { problems.append("tcId \(test.tcId): valid, refused") }
                    valid += 1
                } else {
                    if outcome { problems.append("tcId \(test.tcId): invalid, accepted") }
                    invalid += 1
                }
            }
        }
        if valid != expectedValid { problems.append("\(valid) valid cases, want \(expectedValid)") }
        if invalid != expectedInvalid { problems.append("\(invalid) invalid cases, want \(expectedInvalid)") }
        return problems
    }

    static func hedgedSigning<T: MLDSAUnderTest>(_: T.Type) throws -> [String] {
        var random = SplitMix64(state: 0x4ED6E)
        let key = try T.key(seed: Data(random.bytes(32)))
        let message = Data("hedged".utf8)
        let first = try T.sign(key, message, context: Data())
        let second = try T.sign(key, message, context: Data())
        var problems = [String]()
        if first.count != T.sizes.signature { problems.append("signature is \(first.count) bytes") }
        if first == second { problems.append("two hedged signatures are the same") }
        if try !T.verify(publicKey: T.publicKey(key), first, message, context: Data()) { problems.append("first does not verify") }
        if try !T.verify(publicKey: T.publicKey(key), second, message, context: Data()) { problems.append("second does not verify") }
        return problems
    }

    static func refusals<T: MLDSAUnderTest>(_: T.Type) throws -> [String] {
        var problems = [String]()
        func refuses(_ label: String, _ body: () throws -> Any) {
            do {
                _ = try body()
                problems.append("\(label): accepted")
            } catch is CryptoKitError {
                return
            } catch {
                problems.append("\(label): \(error)")
            }
        }
        refuses("31-byte seed") { try T.key(seed: Data(count: 31)) }
        refuses("short public key") { try T.verify(publicKey: Data(count: T.sizes.publicKey - 1), Data(), Data(), context: Data()) }
        var random = SplitMix64(state: 0x5EF05E)
        let key = try T.key(seed: Data(random.bytes(32)))
        let message = Data("message".utf8)
        let longContext = Data(count: 256)
        refuses("256-byte context") { try T.sign(key, message, context: longContext) }
        let signature = try T.sign(key, message, context: Data([7]))
        let publicKey = T.publicKey(key)
        var tampered = [UInt8](signature)
        tampered[100] ^= 0x10
        let outcomes: [(String, Bool, Bool)] = [
            ("as signed", try T.verify(publicKey: publicKey, signature, message, context: Data([7])), true),
            ("other context", try T.verify(publicKey: publicKey, signature, message, context: Data([8])), false),
            ("256-byte context", try T.verify(publicKey: publicKey, signature, message, context: longContext), false),
            ("other message", try T.verify(publicKey: publicKey, signature, Data("massage".utf8), context: Data([7])), false),
            ("short signature", try T.verify(publicKey: publicKey, signature.dropLast(), message, context: Data([7])), false),
            ("changed signature", try T.verify(publicKey: publicKey, Data(tampered), message, context: Data([7])), false),
        ]
        for (label, outcome, expected) in outcomes where outcome != expected {
            problems.append("\(label): verified \(outcome)")
        }
        return problems
    }
}

@Suite("ML-DSA-65")
struct MLDSA65Tests {
    @Test func sizes() throws {
        let key = try _MLDSA65.PrivateKey()
        #expect(key.publicKey.rawRepresentation.count == 1952)
        #expect(key.seedRepresentation.count == 32)
        #expect(key.expandedKey.count == 4032)
        #expect(try key.signature(for: Data([1])).count == 3309)
    }

    @Test func keyGenerationMatchesBoringSSL() throws { #expect(try MLDSAChecks.keyGeneration(MLDSA65UnderTest.self, file: "MLDSA65_KeyGen_KAT") == []) }
    @Test func signaturesMatchOpenSSL() throws { #expect(try MLDSAChecks.openSSLSignatures(MLDSA65UnderTest.self) == []) }
    @Test func wycheproofVerification() {
        #expect(MLDSAChecks.wycheproof(MLDSA65UnderTest.self, file: "mldsa_65_verify_test", valid: 65, invalid: 18) == [])
    }
    @Test func hedgedSigning() throws { #expect(try MLDSAChecks.hedgedSigning(MLDSA65UnderTest.self) == []) }
    @Test func refusals() throws { #expect(try MLDSAChecks.refusals(MLDSA65UnderTest.self) == []) }

    @Test func seedRoundTrips() throws {
        let key = try _MLDSA65.PrivateKey.generate()
        let again = try _MLDSA65.PrivateKey(seedRepresentation: key.seedRepresentation, publicKey: key.publicKey)
        #expect(again.publicKey.rawRepresentation == key.publicKey.rawRepresentation)
        #expect(throws: CryptoKitError.self) {
            try _MLDSA65.PrivateKey(seedRepresentation: key.seedRepresentation, publicKey: _MLDSA65.PrivateKey().publicKey)
        }
    }

    /// Against CryptoKit's ML-DSA-65 (macOS 26 and later): the same public key from 10 seeded seeds,
    /// and each side's signatures, with and without a context, verifying under the other.
    @Test func agreesWithCryptoKit() throws {
        guard #available(macOS 26, iOS 26, watchOS 26, tvOS 26, visionOS 26, *) else {
            withKnownIssue("CryptoKit's MLDSA65 needs macOS 26; the vectors still ran") { Issue.record("no MLDSA65") }
            return
        }
        var random = SplitMix64(state: 0xC4F7_0065)
        for round in 0..<10 {
            let seed = Data(random.bytes(32))
            let ours = try _MLDSA65.PrivateKey(seedRepresentation: seed)
            let theirs = try MLDSA65.PrivateKey(seedRepresentation: seed, publicKey: nil)
            #expect(ours.publicKey.rawRepresentation == theirs.publicKey.rawRepresentation)
            let message = Data(random.bytes(round * 37))
            let context = Data(random.bytes(round * 25))
            #expect(theirs.publicKey.isValidSignature(try ours.signature(for: message), for: message))
            #expect(theirs.publicKey.isValidSignature(try ours.signature(for: message, context: context), for: message, context: context))
            #expect(ours.publicKey.isValidSignature(try theirs.signature(for: message), for: message))
            #expect(ours.publicKey.isValidSignature(try theirs.signature(for: message, context: context), for: message, context: context))
        }
    }
}

/// Verification's norm check on z (FIPS 204 Algorithm 8, line 13). Every 20-bit z field decodes
/// into [-(gamma1 - 1), gamma1], so only this check refuses z in [gamma1 - beta, gamma1]; no
/// published vector exercises it. Signing with that one bound relaxed gives signatures that are
/// genuine but for z: the first with an out-of-bound coefficient must not verify.
@Suite("ML-DSA: z norm on verification")
struct MLDSAZNormTests {
    @Test func outOfBoundZIsRefused() throws {
        let scheme = MLDSAScheme(parameters: .mldsa65)
        var random = SplitMix64(state: 0x2B0)
        let (publicKey, _, signing) = scheme.keyGen(seed: random.bytes(32))
        let message = MLDSAScheme.formattedMessage(Array("bound".utf8), context: [])
        let limit = MLDSAParameters.gamma1 - MLDSAParameters.mldsa65.beta
        var found = false
        for _ in 0..<40 where !found {
            let signature = try #require(
                scheme.sign(signing, formattedMessage: message, randomness: random.bytes(32), zBound: MLDSAParameters.gamma1))
            let z = (0..<5).map { i -> [UInt32] in
                let start = 48 + 640 * i
                return MLDSAField.bitUnpack(signature[start..<(start + 640)], a: UInt32(MLDSAParameters.gamma1 - 1), b: UInt32(MLDSAParameters.gamma1))
            }
            guard z.contains(where: { MLDSAField.exceedsNorm($0, limit) }) else { continue }
            found = true
            #expect(!scheme.verify(publicKey: publicKey, formattedMessage: message, signature: signature))
        }
        #expect(found, "no signature in 40 had a z coefficient at or past gamma1 - beta")
    }
}

@Suite("ML-DSA-87")
struct MLDSA87Tests {
    @Test func sizes() throws {
        let key = try _MLDSA87.PrivateKey()
        #expect(key.publicKey.rawRepresentation.count == 2592)
        #expect(key.expandedKey.count == 4896)
        #expect(try key.signature(for: Data([1])).count == 4627)
    }

    @Test func keyGenerationMatchesBoringSSL() throws { #expect(try MLDSAChecks.keyGeneration(MLDSA87UnderTest.self, file: "MLDSA87_KeyGen_KAT") == []) }
    @Test func signaturesMatchOpenSSL() throws { #expect(try MLDSAChecks.openSSLSignatures(MLDSA87UnderTest.self) == []) }
    @Test func wycheproofVerification() {
        #expect(MLDSAChecks.wycheproof(MLDSA87UnderTest.self, file: "mldsa_87_verify_test", valid: 56, invalid: 20) == [])
    }
    @Test func hedgedSigning() throws { #expect(try MLDSAChecks.hedgedSigning(MLDSA87UnderTest.self) == []) }
    @Test func refusals() throws { #expect(try MLDSAChecks.refusals(MLDSA87UnderTest.self) == []) }

    @Test func agreesWithCryptoKit() throws {
        guard #available(macOS 26, iOS 26, watchOS 26, tvOS 26, visionOS 26, *) else {
            withKnownIssue("CryptoKit's MLDSA87 needs macOS 26; the vectors still ran") { Issue.record("no MLDSA87") }
            return
        }
        var random = SplitMix64(state: 0xC4F7_0087)
        for round in 0..<10 {
            let seed = Data(random.bytes(32))
            let ours = try _MLDSA87.PrivateKey(seedRepresentation: seed)
            let theirs = try MLDSA87.PrivateKey(seedRepresentation: seed, publicKey: nil)
            #expect(ours.publicKey.rawRepresentation == theirs.publicKey.rawRepresentation)
            let message = Data(random.bytes(round * 37))
            let context = Data(random.bytes(round * 25))
            #expect(theirs.publicKey.isValidSignature(try ours.signature(for: message, context: context), for: message, context: context))
            #expect(ours.publicKey.isValidSignature(try theirs.signature(for: message, context: context), for: message, context: context))
        }
    }
}
