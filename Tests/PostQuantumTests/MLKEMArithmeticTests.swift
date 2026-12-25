import Testing
@testable import PostQuantum

/// The arithmetic under ML-KEM, each against an independent formulation.
@Suite("ML-KEM arithmetic")
struct MLKEMArithmeticTests {
    static let q = 3329

    /// Compress_d (FIPS 203 eq. 4.7) for every x in Z_q and every d ML-KEM uses, against exact
    /// rounding of the rational (2^d / q) x, computed here as floor((2^(d+1) x + q) / 2q).
    @Test(arguments: [1, 4, 5, 10, 11])
    func compressMatchesExactRounding(d: Int) {
        for x in 0..<Self.q {
            let expected = (((x << (d + 1)) + Self.q) / (2 * Self.q)) & ((1 << d) - 1)
            #expect(Int(MLKEMField.compress(UInt16(x), bits: d)) == expected, "x \(x)")
        }
    }

    /// Decompress_d (FIPS 203 eq. 4.8) for every y in Z_(2^d): round((q / 2^d) y).
    @Test(arguments: [1, 4, 5, 10, 11])
    func decompressMatchesExactRounding(d: Int) {
        for y in 0..<(1 << d) {
            let expected = (2 * Self.q * y + (1 << d)) / (2 << d)
            #expect(Int(MLKEMField.decompress(UInt16(y), bits: d)) == expected, "y \(y)")
        }
    }

    /// Barrett reduction for edge values and a million seeded ones, against `%`.
    @Test func reduceMatchesRemainder() {
        let edges: [UInt32] = [0, 1, 3328, 3329, 3330, 6657, 6658, 3328 * 3328, 1 << 24, (1 << 26) - 1, UInt32.max]
        for x in edges {
            #expect(Int(MLKEMField.reduce(x)) == Int(x % 3329), "x \(x)")
        }
        var random = SplitMix64(state: 0xBA77_E77)
        for _ in 0..<1_000_000 {
            let x = UInt32(truncatingIfNeeded: random.next())
            if MLKEMField.reduce(x) != UInt16(x % 3329) {
                Issue.record("reduce(\(x))")
                return
            }
        }
    }

    @Test func zetasAreSeventeenToTheBitReversedPowers() {
        // FIPS 203 Appendix A: the first values of 17^BitRev7(i) mod q.
        #expect(MLKEMField.zetas.prefix(8) == [1, 1729, 2580, 3289, 2642, 630, 1897, 848])
        #expect(MLKEMField.zetas.count == 128)
        #expect(MLKEMField.gammas.prefix(4) == [17, 3312, 2761, 568])
        #expect(MLKEMField.gammas.count == 128)
    }

    /// Multiplying in the NTT domain equals schoolbook multiplication in Z_q[X]/(X^256 + 1).
    @Test func nttMultiplicationMatchesSchoolbook() {
        var random = SplitMix64(state: 0x0217_2026)
        for _ in 0..<20 {
            let f = (0..<256).map { _ in UInt16(random.next() % 3329) }
            let g = (0..<256).map { _ in UInt16(random.next() % 3329) }
            var expected = [Int](repeating: 0, count: 256)
            for i in 0..<256 {
                for j in 0..<256 {
                    let product = Int(f[i]) * Int(g[j])
                    if i + j < 256 {
                        expected[i + j] += product
                    } else {
                        expected[i + j - 256] -= product
                    }
                }
            }
            let reduced = expected.map { UInt16((($0 % 3329) + 3329) % 3329) }
            var fHat = f
            var gHat = g
            MLKEMField.ntt(&fHat)
            MLKEMField.ntt(&gHat)
            var product = MLKEMField.multiplyNTTs(fHat, gHat)
            MLKEMField.inverseNTT(&product)
            #expect(product == reduced)
        }
    }

    @Test func inverseNTTUndoesNTT() {
        var random = SplitMix64(state: 7)
        for _ in 0..<50 {
            let f = (0..<256).map { _ in UInt16(random.next() % 3329) }
            var g = f
            MLKEMField.ntt(&g)
            MLKEMField.inverseNTT(&g)
            #expect(g == f)
        }
    }

    /// ByteEncode_d then ByteDecode_d is the identity (FIPS 203 §4.2.1), and ByteDecode_12 reduces mod q.
    @Test(arguments: [1, 4, 5, 10, 11, 12])
    func byteEncodingRoundTrips(d: Int) {
        var random = SplitMix64(state: UInt64(d))
        let limit = d == 12 ? 3329 : 1 << d
        let f = (0..<256).map { _ in UInt16(random.next() % UInt64(limit)) }
        let encoded = MLKEMField.byteEncode(f, bits: d)
        #expect(encoded.count == 32 * d)
        #expect(MLKEMField.byteDecode(encoded[...], bits: d) == f)
    }

    @Test func byteEncodingIsLittleEndianBits() {
        // FIPS 203 Algorithm 5 with d = 12: coefficients 0x123, 0x456 pack into bytes 23 61 45.
        var f = [UInt16](repeating: 0, count: 256)
        f[0] = 0x123
        f[1] = 0x456
        #expect(Array(MLKEMField.byteEncode(f, bits: 12).prefix(3)) == [0x23, 0x61, 0x45])
    }
}
