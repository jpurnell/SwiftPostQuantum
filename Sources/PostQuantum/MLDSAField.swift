import PQKeccak

/// Arithmetic in Z_q and its polynomial ring for ML-DSA (FIPS 204 §7), q = 8380417.
///
/// Coefficients are held as `UInt32` in `0..<q`; a signed quantity v in (-q/2, q/2] is held as
/// v mod q and recovered with ``centered(_:)``. Reduction is Barrett's with a 64-by-64-bit high
/// multiply, conditional subtraction is a mask, and Power2Round and Decompose use the
/// multiply-and-shift forms of the reference implementation, so none of them branches on or
/// divides a secret value. The samplers reject on their input, as the standard specifies; see
/// the notes on each.
enum MLDSAField {
    static let q: UInt32 = 8_380_417

    /// floor(2^64 / q), for Barrett reduction.
    private static let barrett: UInt64 = 2_201_172_575_745

    /// 256^-1 mod q, which scales the inverse NTT (FIPS 204 Algorithm 42, line 21).
    private static let inverseOf256: UInt32 = 8_347_681

    /// gamma2 = (q - 1) / 32, for both ML-DSA-65 and ML-DSA-87 (FIPS 204 Table 1).
    static let gamma2: Int32 = 261_888

    /// `a` reduced from `0..<2q` to `0..<q`, without a branch.
    @inline(__always)
    static func subtractQIfNeeded(_ a: UInt32) -> UInt32 {
        let lowered = a &- q
        let mask = 0 &- (lowered &>> 31)
        return lowered &+ (q & mask)
    }

    /// `x mod q` for any 64-bit `x`. The Barrett quotient is floor(x/q) or one less.
    @inline(__always)
    static func reduce(_ x: UInt64) -> UInt32 {
        let quotient = x.multipliedFullWidth(by: barrett).high
        return subtractQIfNeeded(UInt32(truncatingIfNeeded: x &- quotient &* UInt64(q)))
    }

    @inline(__always)
    static func add(_ a: UInt32, _ b: UInt32) -> UInt32 { subtractQIfNeeded(a &+ b) }

    @inline(__always)
    static func subtract(_ a: UInt32, _ b: UInt32) -> UInt32 { subtractQIfNeeded(a &+ q &- b) }

    @inline(__always)
    static func multiply(_ a: UInt32, _ b: UInt32) -> UInt32 { reduce(UInt64(a) &* UInt64(b)) }

    /// The representative of `a` in (-(q-1)/2, (q-1)/2], without a branch.
    @inline(__always)
    static func centered(_ a: UInt32) -> Int32 {
        let value = Int32(bitPattern: a)
        // All ones when value > (q - 1)/2: the difference is negative and the shift is arithmetic.
        let mask = (Int32(bitPattern: (q - 1) / 2) &- value) &>> 31
        return value &- (Int32(bitPattern: q) & mask)
    }

    /// The element of Z_q holding the signed `value`, for |value| < q.
    @inline(__always)
    static func fromCentered(_ value: Int32) -> UInt32 {
        UInt32(bitPattern: value &+ (Int32(bitPattern: q) & (value &>> 31)))
    }

    private static func bitReversed8(_ i: Int) -> Int {
        var reversed = 0
        for bit in 0..<8 {
            reversed |= ((i >> bit) & 1) << (7 - bit)
        }
        return reversed
    }

    private static func power(_ base: UInt32, _ exponent: Int) -> UInt32 {
        var result: UInt32 = 1
        for _ in 0..<exponent {
            result = multiply(result, base)
        }
        return result
    }

    /// zetas[k] = 1753^BitRev8(k) mod q (FIPS 204 Appendix B).
    static let zetas: [UInt32] = (0..<256).map { power(1753, bitReversed8($0)) }

    /// NTT (FIPS 204 Algorithm 41), in place on 256 coefficients.
    static func ntt(_ w: inout [UInt32]) {
        var m = 0
        var length = 128
        while length >= 1 {
            var start = 0
            while start < 256 {
                m += 1
                let zeta = zetas[m]
                for j in start..<(start + length) {
                    let t = multiply(zeta, w[j + length])
                    w[j + length] = subtract(w[j], t)
                    w[j] = add(w[j], t)
                }
                start += 2 * length
            }
            length >>= 1
        }
    }

    /// NTT^-1 (FIPS 204 Algorithm 42), in place on 256 coefficients.
    static func inverseNTT(_ w: inout [UInt32]) {
        var m = 256
        var length = 1
        while length < 256 {
            var start = 0
            while start < 256 {
                m -= 1
                let zeta = q &- zetas[m]
                for j in start..<(start + length) {
                    let t = w[j]
                    w[j] = add(t, w[j + length])
                    w[j + length] = multiply(zeta, subtract(t, w[j + length]))
                }
                start += 2 * length
            }
            length <<= 1
        }
        for j in 0..<256 {
            w[j] = multiply(w[j], inverseOf256)
        }
    }

    /// MultiplyNTT (FIPS 204 Algorithm 45): the coefficient-wise product in the NTT domain.
    static func pointwise(_ a: [UInt32], _ b: [UInt32]) -> [UInt32] {
        var c = a
        for i in 0..<256 {
            c[i] = multiply(a[i], b[i])
        }
        return c
    }

    static func add(_ a: [UInt32], _ b: [UInt32]) -> [UInt32] {
        var c = a
        for i in 0..<256 {
            c[i] = add(a[i], b[i])
        }
        return c
    }

    static func subtract(_ a: [UInt32], _ b: [UInt32]) -> [UInt32] {
        var c = a
        for i in 0..<256 {
            c[i] = subtract(a[i], b[i])
        }
        return c
    }

    /// Power2Round (FIPS 204 Algorithm 35) with d = 13: (r1, r0) with r = r1 2^13 + r0 and
    /// r0 in (-2^12, 2^12].
    @inline(__always)
    static func power2Round(_ r: UInt32) -> (high: UInt32, low: Int32) {
        let high = (r &+ (1 << 12) &- 1) &>> 13
        return (high, Int32(bitPattern: r) &- Int32(bitPattern: high &<< 13))
    }

    /// Decompose (FIPS 204 Algorithm 36) for gamma2 = (q - 1)/32: (r1, r0) with
    /// r = r1 (2 gamma2) + r0 mod q, r0 in (-gamma2, gamma2], and the special case at q - 1.
    /// The multiply-and-shift form of the reference implementation: no division, no branch.
    @inline(__always)
    static func decompose(_ r: UInt32) -> (high: UInt32, low: Int32) {
        let a = Int32(bitPattern: r)
        var high = (a &+ 127) &>> 7
        high = (high &* 1025 &+ (1 << 21)) &>> 22
        high &= 15
        var low = a &- high &* 2 &* gamma2
        low &-= ((Int32(bitPattern: (q - 1) / 2) &- low) &>> 31) & Int32(bitPattern: q)
        return (UInt32(bitPattern: high), low)
    }

    /// MakeHint (FIPS 204 Algorithm 39): 1 when adding `z` to `r` changes r's high bits.
    @inline(__always)
    static func makeHint(_ z: UInt32, _ r: UInt32) -> UInt32 {
        let difference = decompose(r).high ^ decompose(add(r, z)).high
        return (difference | (0 &- difference)) &>> 31
    }

    /// UseHint (FIPS 204 Algorithm 40) for m = (q - 1)/(2 gamma2) = 16. Verification only: its
    /// inputs are public, so it may branch.
    static func useHint(_ hint: UInt32, _ r: UInt32) -> UInt32 {
        let (high, low) = decompose(r)
        guard hint == 1 else { return high }
        return (low > 0 ? high &+ 1 : high &- 1) & 15
    }

    /// SimpleBitPack (FIPS 204 Algorithm 16): coefficients in 0...(2^bits - 1).
    static func simpleBitPack(_ w: [UInt32], bits: Int) -> [UInt8] {
        var output = [UInt8]()
        output.reserveCapacity(32 * bits)
        var buffer: UInt64 = 0
        var held = 0
        for coefficient in w {
            buffer |= UInt64(coefficient) &<< UInt64(held)
            held += bits
            while held >= 8 {
                output.append(UInt8(truncatingIfNeeded: buffer))
                buffer &>>= 8
                held -= 8
            }
        }
        return output
    }

    /// SimpleBitUnpack (FIPS 204 Algorithm 18): 256 coefficients of `bits` bits from 32 bits bytes.
    static func simpleBitUnpack(_ bytes: ArraySlice<UInt8>, bits: Int) -> [UInt32] {
        var output = [UInt32]()
        output.reserveCapacity(256)
        let mask = (UInt64(1) &<< UInt64(bits)) &- 1
        var buffer: UInt64 = 0
        var held = 0
        for byte in bytes {
            buffer |= UInt64(byte) &<< UInt64(held)
            held += 8
            while held >= bits, output.count < 256 {
                output.append(UInt32(truncatingIfNeeded: buffer & mask))
                buffer &>>= UInt64(bits)
                held -= bits
            }
        }
        return output
    }

    /// bitlen(n), the length of n in binary (FIPS 204 §2.3).
    static func bitLength(_ n: UInt32) -> Int { UInt32.bitWidth - n.leadingZeroBitCount }

    /// BitPack (FIPS 204 Algorithm 17): coefficients in [-a, b], stored as b - w.
    static func bitPack(_ w: [UInt32], a: UInt32, b: UInt32) -> [UInt8] {
        simpleBitPack(w.map { UInt32(bitPattern: Int32(bitPattern: b) &- centered($0)) }, bits: bitLength(a + b))
    }

    /// BitUnpack (FIPS 204 Algorithm 19): the inverse of BitPack. A field of bitlen(a + b) bits can
    /// hold more than a + b; such a value decodes outside [-a, b] and the callers' norm checks
    /// refuse it.
    static func bitUnpack(_ bytes: ArraySlice<UInt8>, a: UInt32, b: UInt32) -> [UInt32] {
        simpleBitUnpack(bytes, bits: bitLength(a + b)).map { fromCentered(Int32(bitPattern: b) &- Int32(bitPattern: $0)) }
    }

    /// RejNTTPoly (FIPS 204 Algorithm 30): a uniform NTT-domain polynomial from SHAKE128 of a
    /// 34-byte public seed. Rejects on its (public) input.
    static func rejectionSampledNTT(_ seed: [UInt8]) -> [UInt32] {
        var shake = SHAKE128()
        shake.absorb(seed)
        var reader = shake.finalize()
        var a = [UInt32]()
        a.reserveCapacity(256)
        while a.count < 256 {
            let block = reader.squeeze(168)
            var position = 0
            while position + 3 <= block.count, a.count < 256 {
                let value = UInt32(block[position]) | UInt32(block[position + 1]) << 8 | UInt32(block[position + 2] & 0x7F) << 16
                if value < q { a.append(value) }
                position += 3
            }
        }
        return a
    }

    /// RejBoundedPoly (FIPS 204 Algorithm 31): coefficients in [-eta, eta] from SHAKE256 of a
    /// 66-byte seed. The seed is secret and the standard rejects half-bytes out of range; which
    /// half-bytes were rejected is independent of the coefficients kept, as in the reference
    /// implementation. Reducing mod 5 is a multiply and a shift, not a division.
    static func rejectionSampledBounded(_ seed: [UInt8], eta: Int) -> [UInt32] {
        var shake = SHAKE256()
        shake.absorb(seed)
        var reader = shake.finalize()
        var a = [UInt32]()
        a.reserveCapacity(256)
        while a.count < 256 {
            for byte in reader.squeeze(136) {
                for half in [UInt32(byte & 0x0F), UInt32(byte >> 4)] where a.count < 256 {
                    if eta == 2, half < 15 {
                        let remainder = half &- 5 &* ((half &* 205) &>> 10)
                        a.append(fromCentered(2 &- Int32(bitPattern: remainder)))
                    } else if eta == 4, half < 9 {
                        a.append(fromCentered(4 &- Int32(bitPattern: half)))
                    }
                }
            }
        }
        return a
    }

    /// SampleInBall (FIPS 204 Algorithm 29): tau coefficients of +-1, the rest 0, from the
    /// commitment hash c-tilde.
    static func sampleInBall(_ commitment: [UInt8], tau: Int) -> [UInt32] {
        var shake = SHAKE256()
        shake.absorb(commitment)
        var reader = shake.finalize()
        var signs: UInt64 = 0
        for (index, byte) in reader.squeeze(8).enumerated() {
            signs |= UInt64(byte) << UInt64(8 * index)
        }
        var c = [UInt32](repeating: 0, count: 256)
        for i in (256 - tau)..<256 {
            var j = Int(reader.squeeze(1).first ?? 0)
            while j > i {
                j = Int(reader.squeeze(1).first ?? 0)
            }
            c[i] = c[j]
            c[j] = (signs >> UInt64(i + tau - 256)) & 1 == 1 ? q - 1 : 1
        }
        return c
    }

    /// Whether any coefficient's centered absolute value is `bound` or more (FIPS 204 §2.3's
    /// infinity norm). Reads every coefficient, and builds the answer from masks.
    static func exceedsNorm(_ w: [UInt32], _ bound: Int32) -> Bool {
        var violation: Int32 = 0
        for coefficient in w {
            let value = centered(coefficient)
            let sign = value &>> 31
            let magnitude = (value ^ sign) &- sign
            violation |= (bound &- 1 &- magnitude)
        }
        return violation < 0
    }

    /// As ``exceedsNorm(_:_:)`` for values already centered.
    static func exceedsNorm(centered values: [Int32], _ bound: Int32) -> Bool {
        var violation: Int32 = 0
        for value in values {
            let sign = value &>> 31
            let magnitude = (value ^ sign) &- sign
            violation |= (bound &- 1 &- magnitude)
        }
        return violation < 0
    }
}
