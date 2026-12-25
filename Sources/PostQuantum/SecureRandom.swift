/// Secret bytes from the system's cryptographically secure generator.
///
/// `SystemRandomNumberGenerator` is documented as cryptographically secure on every platform Swift
/// supports (arc4random_buf on Apple platforms, getrandom on Linux). Key seeds and encapsulation
/// messages come from it, and from nowhere else: a generator a caller could supply is a generator
/// a caller could make predictable, so no public API here accepts one.
enum SecureRandom {
    /// `count` secret bytes.
    static func secretBytes(_ count: Int) -> [UInt8] {
        var secretSource = SystemRandomNumberGenerator()
        var secret = [UInt8]()
        secret.reserveCapacity(count)
        while secret.count < count {
            let word = secretSource.next()
            for shift in stride(from: 0, to: 64, by: 8) where secret.count < count {
                secret.append(UInt8(truncatingIfNeeded: word &>> UInt64(shift)))
            }
        }
        return secret
    }
}
