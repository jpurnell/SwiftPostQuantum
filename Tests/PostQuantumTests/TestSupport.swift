import Crypto
import Foundation
import Testing

enum TestHex {
    /// Bytes from hex; records an issue and answers empty for anything that is not hex.
    static func bytes(_ text: String) -> [UInt8] {
        var bytes = [UInt8]()
        bytes.reserveCapacity(text.utf8.count / 2)
        var high: UInt8?
        for character in text.utf8 {
            guard let nibble = nibble(character) else {
                Issue.record("not hex: \(text.prefix(16))")
                return []
            }
            if let first = high {
                bytes.append(first << 4 | nibble)
                high = nil
            } else {
                high = nibble
            }
        }
        if high != nil { Issue.record("odd-length hex") }
        return bytes
    }

    static func data(_ text: String) -> Data { Data(bytes(text)) }

    private static func nibble(_ character: UInt8) -> UInt8? {
        switch character {
        case UInt8(ascii: "0")...UInt8(ascii: "9"): return character - UInt8(ascii: "0")
        case UInt8(ascii: "a")...UInt8(ascii: "f"): return character - UInt8(ascii: "a") + 10
        case UInt8(ascii: "A")...UInt8(ascii: "F"): return character - UInt8(ascii: "A") + 10
        default: return nil
        }
    }
}

/// Decodes a JSON file from this target's bundle, recording an issue (and answering nil) on failure.
func loadVectors<T: Decodable>(_ name: String, as type: T.Type) -> T? {
    guard let url = Bundle.module.url(forResource: name, withExtension: "json") else {
        Issue.record("\(name).json is not in the bundle")
        return nil
    }
    do {
        return try JSONDecoder().decode(T.self, from: Data(contentsOf: url))
    } catch {
        Issue.record("\(name).json does not decode: \(error)")
        return nil
    }
}

/// SplitMix64: a seeded generator, so a failure can be reproduced.
struct SplitMix64: RandomNumberGenerator {
    var state: UInt64
    mutating func next() -> UInt64 {
        state &+= 0x9E37_79B9_7F4A_7C15
        var z = state
        z = (z ^ (z >> 30)) &* 0xBF58_476D_1CE4_E5B9
        z = (z ^ (z >> 27)) &* 0x94D0_49BB_1331_11EB
        return z ^ (z >> 31)
    }

    mutating func bytes(_ count: Int) -> [UInt8] {
        (0..<count).map { _ in UInt8(truncatingIfNeeded: next()) }
    }
}

/// The `CryptoKitError` case a body threw, by name, so a test can say which refusal it expects
/// (`CryptoKitError` is Equatable only from macOS 14.4). Anything else is named as such.
func thrownCase(_ body: () throws -> Any) -> String {
    do {
        _ = try body()
        return "no error"
    } catch let error as CryptoKitError {
        return "\(error)"
    } catch {
        return "not a CryptoKitError: \(error)"
    }
}
