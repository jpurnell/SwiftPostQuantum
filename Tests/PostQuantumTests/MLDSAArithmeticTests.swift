import Testing
@testable import PostQuantum

/// The arithmetic under ML-DSA, each against an independent formulation of FIPS 204.
@Suite("ML-DSA arithmetic")
struct MLDSAArithmeticTests {
    static let q: Int64 = 8_380_417

    /// r mod± alpha: the representative in (-alpha/2, alpha/2] (FIPS 204 §2.3), written plainly.
    static func centeredModulo(_ r: Int64, _ alpha: Int64) -> Int64 {
        var value = r % alpha
        if value < 0 { value += alpha }
        if value > alpha / 2 { value -= alpha }
        return value
    }

    @Test func reduceMatchesRemainder() {
        let edges: [UInt64] = [0, 1, 8_380_416, 8_380_417, 8_380_418, 8_380_416 * 8_380_416, 1 << 47, UInt64.max]
        for x in edges {
            #expect(UInt64(MLDSAField.reduce(x)) == x % 8_380_417, "x \(x)")
        }
        var random = SplitMix64(state: 0xD5A)
        var firstMismatch: UInt64?
        for _ in 0..<1_000_000 where firstMismatch == nil {
            let x = random.next()
            if UInt64(MLDSAField.reduce(x)) != x % 8_380_417 {
                firstMismatch = x
            }
        }
        #expect(firstMismatch == nil)
    }

    @Test func zetasAre1753ToTheBitReversedPowers() {
        // FIPS 204 Appendix B: zetas[k] = 1753^BitRev8(k) mod q.
        #expect(MLDSAField.zetas.prefix(6) == [1, 4_808_194, 3_765_607, 3_761_513, 5_178_923, 5_496_691])
        #expect(MLDSAField.zetas.count == 256)
    }

    /// Pointwise multiplication in the NTT domain equals schoolbook multiplication in
    /// Z_q[X]/(X^256 + 1).
    @Test func nttMultiplicationMatchesSchoolbook() {
        var random = SplitMix64(state: 0x204)
        for _ in 0..<10 {
            let f = (0..<256).map { _ in UInt32(random.next() % 8_380_417) }
            let g = (0..<256).map { _ in UInt32(random.next() % 8_380_417) }
            var expected = [Int64](repeating: 0, count: 256)
            for i in 0..<256 {
                for j in 0..<256 {
                    let product = (Int64(f[i]) * Int64(g[j])) % Self.q
                    if i + j < 256 {
                        expected[i + j] = (expected[i + j] + product) % Self.q
                    } else {
                        expected[i + j - 256] = (expected[i + j - 256] - product + Self.q) % Self.q
                    }
                }
            }
            var fHat = f
            var gHat = g
            MLDSAField.ntt(&fHat)
            MLDSAField.ntt(&gHat)
            var product = MLDSAField.pointwise(fHat, gHat)
            MLDSAField.inverseNTT(&product)
            #expect(product == expected.map { UInt32($0) })
        }
    }

    @Test func inverseNTTUndoesNTT() {
        var random = SplitMix64(state: 41)
        for _ in 0..<50 {
            let f = (0..<256).map { _ in UInt32(random.next() % 8_380_417) }
            var g = f
            MLDSAField.ntt(&g)
            MLDSAField.inverseNTT(&g)
            #expect(g == f)
        }
    }

    /// Power2Round (FIPS 204 Algorithm 35) for every r in Z_q, against the definition.
    @Test func power2RoundMatchesDefinition() {
        var firstMismatch: Int64?
        for r in 0..<Self.q where firstMismatch == nil {
            let r0 = Self.centeredModulo(r, 1 << 13)
            let (high, low) = MLDSAField.power2Round(UInt32(r))
            if Int64(high) != (r - r0) >> 13 || Int64(low) != r0 {
                firstMismatch = r
            }
        }
        #expect(firstMismatch == nil)
    }

    /// Decompose (FIPS 204 Algorithm 36) with gamma2 = (q - 1)/32 for every r in Z_q, against the
    /// definition, including its special case at r+ - r0 = q - 1.
    @Test func decomposeMatchesDefinition() {
        let alpha: Int64 = 2 * ((Self.q - 1) / 32)
        var firstMismatch: Int64?
        for r in 0..<Self.q {
            var r0 = Self.centeredModulo(r, alpha)
            var r1: Int64
            if r - r0 == Self.q - 1 {
                r1 = 0
                r0 -= 1
            } else {
                r1 = (r - r0) / alpha
            }
            let (high, low) = MLDSAField.decompose(UInt32(r))
            if firstMismatch == nil, Int64(high) != r1 || Int64(low) != r0 {
                firstMismatch = r
            }
        }
        #expect(firstMismatch == nil)
    }

    /// FIPS 204 §7.4's property: for ||z|| <= gamma2, UseHint(MakeHint(z, r), r) = HighBits(r + z).
    @Test func useHintRecoversHighBits() {
        let gamma2 = Int64((8_380_417 - 1) / 32)
        var random = SplitMix64(state: 0x417)
        for _ in 0..<200_000 {
            let r = UInt32(random.next() % 8_380_417)
            let offset = Int64(random.next() % UInt64(2 * gamma2 + 1)) - gamma2
            let z = UInt32((offset + Self.q) % Self.q)
            let hint = MLDSAField.makeHint(z, r)
            let sum = MLDSAField.add(r, z)
            #expect(MLDSAField.useHint(hint, r) == MLDSAField.decompose(sum).high, "r \(r) z \(offset)")
        }
    }

    @Test(arguments: [(2, 2), (4, 4), (4095, 4096), (524_287, 524_288)])
    func bitPackRoundTrips(bounds: (Int, Int)) {
        let (a, b) = bounds
        var random = SplitMix64(state: UInt64(a))
        let values = (0..<256).map { _ in Int64(random.next() % UInt64(a + b + 1)) - Int64(a) }
        let f = values.map { UInt32(($0 + Self.q) % Self.q) }
        let packed = MLDSAField.bitPack(f, a: UInt32(a), b: UInt32(b))
        #expect(packed.count == 32 * (a + b).bitWidthNeeded)
        #expect(MLDSAField.bitUnpack(packed[...], a: UInt32(a), b: UInt32(b)) == f)
    }
}

extension Int {
    /// bitlen(self): the number of bits in self's binary representation (FIPS 204 §2.3).
    var bitWidthNeeded: Int { Int.bitWidth - leadingZeroBitCount }
}
