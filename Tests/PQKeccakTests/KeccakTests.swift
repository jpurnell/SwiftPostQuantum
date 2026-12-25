import Foundation
import Testing
@testable import PQKeccak

#if canImport(CryptoKit)
import CryptoKit
#endif

/// One generated case: Python's hashlib (OpenSSL) output for a known message.
struct KeccakVector: Decodable, Sendable, CustomTestStringConvertible {
    let function: String
    let length: Int
    let output: Int
    let digest: String

    var testDescription: String { "\(function) len \(length) out \(output)" }

    /// The message the generator hashed: byte i is (i * 7 + length) mod 256.
    var message: [UInt8] { (0..<length).map { UInt8(truncatingIfNeeded: $0 * 7 + length) } }
}

enum Vectors {
    static let all: [KeccakVector] = load()

    private struct File: Decodable { let cases: [KeccakVector] }

    private static func load() -> [KeccakVector] {
        guard let url = Bundle.module.url(forResource: "keccak", withExtension: "json") else { return [] }
        do {
            return try JSONDecoder().decode(File.self, from: Data(contentsOf: url)).cases
        } catch {
            Issue.record("keccak.json does not decode: \(error)")
            return []
        }
    }
}

func hex(_ bytes: [UInt8]) -> String {
    let digits = Array("0123456789abcdef")
    var text = ""
    for byte in bytes {
        text.append(digits[Int(byte >> 4)])
        text.append(digits[Int(byte & 0x0F)])
    }
    return text
}

/// The function a vector names, run one-shot.
func oneShot(_ vector: KeccakVector) -> [UInt8] {
    switch vector.function {
    case "sha3_256": return SHA3.sha256(vector.message)
    case "sha3_512": return SHA3.sha512(vector.message)
    case "shake128": return SHAKE128.hash(vector.message, count: vector.output)
    case "shake256": return SHAKE256.hash(vector.message, count: vector.output)
    default:
        Issue.record("unknown function \(vector.function)")
        return []
    }
}

@Suite("Keccak: FIPS 202 examples")
struct FIPS202ExampleTests {
    @Test func sha3_256Empty() {
        #expect(hex(SHA3.sha256([])) == "a7ffc6f8bf1ed76651c14756a061d662f580ff4de43b49fa82d80a4b80f8434a")
    }

    @Test func sha3_256ABC() {
        #expect(hex(SHA3.sha256(Array("abc".utf8))) == "3a985da74fe225b2045c172d6bd390bd855f086e3e9d525b46bfe24511431532")
    }

    @Test func sha3_512ABC() {
        #expect(hex(SHA3.sha512(Array("abc".utf8)))
            == "b751850b1a57168a5693cd924b6b096e08f621827444f70d884f5d0240d2712e10e116e9192af3c91a7ec57647e3934057340b4cf408d5a56592f8274eec53f0")
    }

    @Test func shake128Empty() {
        #expect(hex(SHAKE128.hash([], count: 32)) == "7f9c2ba4e88f827d616045507605853ed73b8093f6efbc88eb1a6eacfa66ef26")
    }

    @Test func shake256Empty() {
        #expect(hex(SHAKE256.hash([], count: 64))
            == "46b9dd2b0ba88d13233b3feb743eeb243fcd52ea62b81b82b50c27646ed5762fd75dc4ddd8c0f200cb05019d67b592f6fc821c49479ab48640292eacb3b7c4be")
    }
}

@Suite("Keccak: hashlib vectors")
struct KeccakVectorTests {
    @Test func vectorsLoaded() {
        #expect(Vectors.all.count == 588)
    }

    @Test(arguments: Vectors.all)
    func oneShotMatches(_ vector: KeccakVector) {
        #expect(hex(oneShot(vector)) == vector.digest)
    }

    /// The same answer however the message is split across absorbs and the output across squeezes:
    /// splits at 0, 1, the middle and the end, and squeezes of 1 byte, 7 bytes and the rest.
    @Test(arguments: Vectors.all.filter { $0.function.hasPrefix("shake") })
    func streamingMatches(_ vector: KeccakVector) {
        let message = vector.message
        let splits = Set([0, min(1, message.count), message.count / 2, message.count])
        for split in splits.sorted() {
            var reader: KeccakReader
            if vector.function == "shake128" {
                var sponge = SHAKE128()
                sponge.absorb(message[..<split])
                sponge.absorb(message[split...])
                reader = sponge.finalize()
            } else {
                var sponge = SHAKE256()
                sponge.absorb(message[..<split])
                sponge.absorb(message[split...])
                reader = sponge.finalize()
            }
            var output = reader.squeeze(min(1, vector.output))
            output += reader.squeeze(min(7, vector.output - output.count))
            output += reader.squeeze(vector.output - output.count)
            #expect(hex(output) == vector.digest, "split at \(split)")
        }
    }

    @Test func squeezingNothingReturnsNothing() {
        var reader = SHAKE128().finalize()
        #expect(reader.squeeze(0).isEmpty)
        #expect(hex(reader.squeeze(32)) == "7f9c2ba4e88f827d616045507605853ed73b8093f6efbc88eb1a6eacfa66ef26")
    }

    @Test func negativeCountSqueezesNothing() {
        var reader = SHAKE256().finalize()
        #expect(reader.squeeze(-5).isEmpty)
        #expect(SHAKE256.hash([], count: -1).isEmpty)
    }
}

/// SplitMix64: a seeded generator, so a failure here can be reproduced.
struct SplitMix64: RandomNumberGenerator {
    var state: UInt64
    mutating func next() -> UInt64 {
        state &+= 0x9E37_79B9_7F4A_7C15
        var z = state
        z = (z ^ (z >> 30)) &* 0xBF58_476D_1CE4_E5B9
        z = (z ^ (z >> 27)) &* 0x94D0_49BB_1331_11EB
        return z ^ (z >> 31)
    }
}

#if canImport(CryptoKit)
@Suite("Keccak: against CryptoKit")
struct CryptoKitCrossCheckTests {
    /// 500 seeded random messages of 0 to 600 bytes, through CryptoKit's SHA-3 where the OS has it
    /// (macOS 26 and later). On earlier systems this has nothing to compare with and says so.
    @Test func sha3AgreesWithCryptoKit() throws {
        guard #available(macOS 26, iOS 26, watchOS 26, tvOS 26, visionOS 26, *) else {
            withKnownIssue("CryptoKit's SHA-3 needs macOS 26; the hashlib vectors still ran") {
                Issue.record("no CryptoKit SHA-3 on this OS")
            }
            return
        }
        var random = SplitMix64(state: 0x5EED_2026_1224)
        for _ in 0..<500 {
            let length = Int(random.next() % 601)
            let message = (0..<length).map { _ in UInt8(truncatingIfNeeded: random.next()) }
            #expect(SHA3.sha256(message) == Array(SHA3_256.hash(data: message)), "length \(length)")
            #expect(SHA3.sha512(message) == Array(SHA3_512.hash(data: message)), "length \(length)")
        }
    }
}
#endif
