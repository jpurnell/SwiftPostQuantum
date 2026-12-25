import PQKeccak

/// Arithmetic in Z_q and its polynomial ring for ML-KEM (FIPS 203 §4), q = 3329.
///
/// Coefficients are held as `UInt16` in `0..<q`. Nothing here branches on, divides by, or indexes
/// memory with a value derived from a coefficient: reduction is Barrett's (a multiply and a
/// shift), a conditional subtraction is a mask, and Compress divides by q with a multiply and a
/// shift rather than `/`, whose timing can depend on its operands (the KyberSlash attacks). Loops
/// and indices follow only the public structure of the algorithms. `SampleNTT` branches on its
/// input, which FIPS 203 derives from the public seed rho.
enum MLKEMField {
    static let q: UInt32 = 3329

    /// floor(2^32 / q), for Barrett reduction.
    private static let barrett: UInt64 = 1_290_167

    /// 128^-1 mod q, which scales the inverse NTT (FIPS 203 Algorithm 10, line 14).
    private static let inverseOf128: UInt32 = 3303

    /// `a` reduced from `0..<2q` to `0..<q`, without a branch.
    @inline(__always)
    static func subtractQIfNeeded(_ a: UInt32) -> UInt32 {
        let lowered = a &- q
        // The top bit is set when a < q (the subtraction wrapped); the mask is then all ones.
        let mask = 0 &- (lowered &>> 31)
        return lowered &+ (q & mask)
    }

    /// `x mod q` for any 32-bit `x`. The Barrett quotient is floor(x/q) or one less, so the
    /// remainder is below 2q before the final conditional subtraction.
    @inline(__always)
    static func reduce(_ x: UInt32) -> UInt16 {
        let quotient = UInt32(truncatingIfNeeded: (UInt64(x) &* barrett) &>> 32)
        return UInt16(truncatingIfNeeded: subtractQIfNeeded(x &- quotient &* q))
    }

    @inline(__always)
    static func add(_ a: UInt16, _ b: UInt16) -> UInt16 {
        UInt16(truncatingIfNeeded: subtractQIfNeeded(UInt32(a) &+ UInt32(b)))
    }

    @inline(__always)
    static func subtract(_ a: UInt16, _ b: UInt16) -> UInt16 {
        UInt16(truncatingIfNeeded: subtractQIfNeeded(UInt32(a) &+ q &- UInt32(b)))
    }

    @inline(__always)
    static func multiply(_ a: UInt16, _ b: UInt16) -> UInt16 {
        reduce(UInt32(a) &* UInt32(b))
    }

    /// Compress_d(x) = round((2^d / q) x) mod 2^d (FIPS 203 eq. 4.7), for x in Z_q and d <= 11.
    /// That is floor((2^d x + 1664) / q); the quotient comes from Barrett and one masked correction.
    @inline(__always)
    static func compress(_ x: UInt16, bits d: Int) -> UInt16 {
        let numerator = (UInt32(x) &<< UInt32(d)) &+ 1664
        var quotient = UInt32(truncatingIfNeeded: (UInt64(numerator) &* barrett) &>> 32)
        let remainder = numerator &- quotient &* q
        // Add one exactly when remainder >= q: then remainder - q does not wrap and its top bit is 0.
        quotient &+= 1 &- ((remainder &- q) &>> 31)
        return UInt16(truncatingIfNeeded: quotient & ((1 &<< UInt32(d)) &- 1))
    }

    /// Decompress_d(y) = round((q / 2^d) y) (FIPS 203 eq. 4.8), for y < 2^d: a shift, not a division.
    @inline(__always)
    static func decompress(_ y: UInt16, bits d: Int) -> UInt16 {
        UInt16(truncatingIfNeeded: (UInt32(y) &* q &+ (1 &<< UInt32(d - 1))) &>> UInt32(d))
    }

    /// BitRev7(i): the 7-bit reversal of i.
    private static func bitReversed7(_ i: Int) -> Int {
        var reversed = 0
        for bit in 0..<7 {
            reversed |= ((i >> bit) & 1) << (6 - bit)
        }
        return reversed
    }

    /// 17^e mod q, by repeated multiplication (public constants only).
    private static func powerOf17(_ exponent: Int) -> UInt16 {
        var result: UInt16 = 1
        for _ in 0..<exponent {
            result = multiply(result, 17)
        }
        return result
    }

    /// zeta^BitRev7(i) for i in 0..<128, zeta = 17 (FIPS 203 Appendix A).
    static let zetas: [UInt16] = (0..<128).map { powerOf17(bitReversed7($0)) }

    /// zeta^(2 BitRev7(i) + 1) for i in 0..<128 (FIPS 203 Appendix A), for MultiplyNTTs.
    static let gammas: [UInt16] = (0..<128).map { powerOf17(2 * bitReversed7($0) + 1) }

    /// NTT (FIPS 203 Algorithm 9), in place on 256 coefficients.
    static func ntt(_ f: inout [UInt16]) {
        var k = 1
        var length = 128
        while length >= 2 {
            var start = 0
            while start < 256 {
                let zeta = zetas[k]
                k += 1
                for j in start..<(start + length) {
                    let t = multiply(zeta, f[j + length])
                    f[j + length] = subtract(f[j], t)
                    f[j] = add(f[j], t)
                }
                start += 2 * length
            }
            length >>= 1
        }
    }

    /// NTT^-1 (FIPS 203 Algorithm 10), in place on 256 coefficients.
    static func inverseNTT(_ f: inout [UInt16]) {
        var k = 127
        var length = 2
        while length <= 128 {
            var start = 0
            while start < 256 {
                let zeta = zetas[k]
                k -= 1
                for j in start..<(start + length) {
                    let t = f[j]
                    f[j] = add(t, f[j + length])
                    f[j + length] = multiply(zeta, subtract(f[j + length], t))
                }
                start += 2 * length
            }
            length <<= 1
        }
        for i in 0..<256 {
            f[i] = multiply(f[i], UInt16(inverseOf128))
        }
    }

    /// MultiplyNTTs (FIPS 203 Algorithms 11 and 12): the product of two NTT-domain polynomials.
    static func multiplyNTTs(_ f: [UInt16], _ g: [UInt16]) -> [UInt16] {
        var h = [UInt16](repeating: 0, count: 256)
        for i in 0..<128 {
            let a0 = f[2 * i], a1 = f[2 * i + 1]
            let b0 = g[2 * i], b1 = g[2 * i + 1]
            h[2 * i] = add(multiply(a0, b0), multiply(multiply(a1, b1), gammas[i]))
            h[2 * i + 1] = add(multiply(a0, b1), multiply(a1, b0))
        }
        return h
    }

    /// Coefficient-wise sum.
    static func add(_ f: [UInt16], _ g: [UInt16]) -> [UInt16] {
        var h = f
        for i in 0..<256 {
            h[i] = add(f[i], g[i])
        }
        return h
    }

    /// Coefficient-wise difference.
    static func subtract(_ f: [UInt16], _ g: [UInt16]) -> [UInt16] {
        var h = f
        for i in 0..<256 {
            h[i] = subtract(f[i], g[i])
        }
        return h
    }

    /// ByteEncode_d (FIPS 203 Algorithm 5): 256 coefficients of d bits each, little-endian bit order.
    static func byteEncode(_ f: [UInt16], bits d: Int) -> [UInt8] {
        var output = [UInt8]()
        output.reserveCapacity(32 * d)
        var buffer: UInt64 = 0
        var held = 0
        for coefficient in f {
            buffer |= UInt64(coefficient) &<< UInt64(held)
            held += d
            while held >= 8 {
                output.append(UInt8(truncatingIfNeeded: buffer))
                buffer &>>= 8
                held -= 8
            }
        }
        return output
    }

    /// ByteDecode_d (FIPS 203 Algorithm 6): 256 coefficients from 32d bytes. For d = 12 each is
    /// taken mod q, as the standard requires (a value of at most 4095 needs one subtraction).
    static func byteDecode(_ bytes: ArraySlice<UInt8>, bits d: Int) -> [UInt16] {
        var output = [UInt16]()
        output.reserveCapacity(256)
        let mask = (UInt64(1) &<< UInt64(d)) &- 1
        var buffer: UInt64 = 0
        var held = 0
        for byte in bytes {
            buffer |= UInt64(byte) &<< UInt64(held)
            held += 8
            while held >= d, output.count < 256 {
                let value = UInt32(truncatingIfNeeded: buffer & mask)
                output.append(UInt16(truncatingIfNeeded: d == 12 ? subtractQIfNeeded(value) : value))
                buffer &>>= UInt64(d)
                held -= d
            }
        }
        return output
    }

    /// SampleNTT (FIPS 203 Algorithm 7): a uniform NTT-domain polynomial from SHAKE128(rho || j || i).
    /// Rejection sampling branches on the XOF output, which is a function of public rho only.
    static func sampleNTT(rho: ArraySlice<UInt8>, j: UInt8, i: UInt8) -> [UInt16] {
        var shake = SHAKE128()
        shake.absorb(rho)
        shake.absorb([j, i])
        var reader = shake.finalize()
        var a = [UInt16]()
        a.reserveCapacity(256)
        while a.count < 256 {
            // 168 bytes is one SHAKE128 block: 56 of the algorithm's 3-byte squeezes.
            let block = reader.squeeze(168)
            var position = 0
            while position + 3 <= block.count, a.count < 256 {
                let c0 = UInt16(block[position])
                let c1 = UInt16(block[position + 1])
                let c2 = UInt16(block[position + 2])
                let d1 = c0 | ((c1 & 0x0F) << 8)
                let d2 = (c1 >> 4) | (c2 << 4)
                if d1 < 3329 { a.append(d1) }
                if d2 < 3329, a.count < 256 { a.append(d2) }
                position += 3
            }
        }
        return a
    }

    /// SamplePolyCBD_eta (FIPS 203 Algorithm 8) from 64 eta bytes: each coefficient is a difference
    /// of two sums of eta bits. Counts bits; never branches on them.
    static func sampleCBD(_ bytes: [UInt8], eta: Int) -> [UInt16] {
        var f = [UInt16](repeating: 0, count: 256)
        for i in 0..<256 {
            var x: UInt32 = 0
            var y: UInt32 = 0
            for j in 0..<eta {
                x &+= bit(bytes, 2 * i * eta + j)
                y &+= bit(bytes, 2 * i * eta + eta + j)
            }
            f[i] = UInt16(truncatingIfNeeded: subtractQIfNeeded(x &+ q &- y))
        }
        return f
    }

    @inline(__always)
    private static func bit(_ bytes: [UInt8], _ index: Int) -> UInt32 {
        UInt32((bytes[index >> 3] &>> UInt8(index & 7)) & 1)
    }
}
