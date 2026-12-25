import PQKeccak

/// One ML-DSA parameter set (FIPS 204 Table 1). Both sets here have gamma1 = 2^19 and
/// gamma2 = (q - 1)/32, which ``MLDSAField`` assumes.
struct MLDSAParameters: Sendable {
    let k: Int
    let l: Int
    let eta: Int
    let tau: Int
    let beta: Int32
    let omega: Int
    /// The collision strength lambda; c-tilde is lambda / 4 bytes.
    let lambda: Int

    static let mldsa65 = MLDSAParameters(k: 6, l: 5, eta: 4, tau: 49, beta: 196, omega: 55, lambda: 192)
    static let mldsa87 = MLDSAParameters(k: 8, l: 7, eta: 2, tau: 60, beta: 120, omega: 75, lambda: 256)

    static let gamma1: Int32 = 1 << 19

    var commitmentBytes: Int { lambda / 4 }
    var publicKeyBytes: Int { 32 + 320 * k }
    var signatureBytes: Int { commitmentBytes + 640 * l + omega + k }
}

/// A private key expanded for signing: the parts of FIPS 204's sk, with the NTTs signing needs.
struct MLDSASigningKey: Sendable {
    let key: [UInt8]
    let tr: [UInt8]
    let matrix: [[[UInt32]]]
    let s1: [[UInt32]]
    let s2: [[UInt32]]
    let t0: [[UInt32]]
}

/// ML-DSA's key generation, signing and verification (FIPS 204 §5 and §6).
struct MLDSAScheme: Sendable {
    let parameters: MLDSAParameters

    private typealias Poly = [UInt32]

    /// The most signing attempts before giving up: FIPS 204 Appendix C's 814, past which the
    /// chance of needing another attempt is below 2^-128.
    private static let signingAttempts = 814

    private static func h(_ parts: [UInt8]..., count: Int) -> [UInt8] {
        var shake = SHAKE256()
        for part in parts {
            shake.absorb(part)
        }
        var reader = shake.finalize()
        return reader.squeeze(count)
    }

    /// ExpandA (FIPS 204 Algorithm 32): entry [r][s] from rho || s || r.
    private func expandA(_ rho: [UInt8]) -> [[Poly]] {
        (0..<parameters.k).map { r in
            (0..<parameters.l).map { s in MLDSAField.rejectionSampledNTT(rho + [UInt8(s), UInt8(r)]) }
        }
    }

    /// ExpandS (FIPS 204 Algorithm 33).
    private func expandS(_ rhoPrime: [UInt8]) -> (s1: [Poly], s2: [Poly]) {
        let l = parameters.l
        let all = (0..<(l + parameters.k)).map { r in
            MLDSAField.rejectionSampledBounded(rhoPrime + [UInt8(r & 0xFF), UInt8(r >> 8)], eta: parameters.eta)
        }
        return (Array(all[0..<l]), Array(all[l...]))
    }

    /// ExpandMask (FIPS 204 Algorithm 34) for gamma1 = 2^19: 20 bits a coefficient.
    private func expandMask(_ rho: [UInt8], kappa: Int) -> [Poly] {
        (0..<parameters.l).map { r in
            let counter = kappa + r
            let bytes = Self.h(rho, [UInt8(counter & 0xFF), UInt8(counter >> 8)], count: 640)
            return MLDSAField.bitUnpack(bytes[...], a: UInt32(MLDSAParameters.gamma1 - 1), b: UInt32(MLDSAParameters.gamma1))
        }
    }

    /// A-hat times a vector of NTT-domain polynomials, back out of the NTT domain.
    private static func multiply(_ matrix: [[Poly]], _ vector: [Poly]) -> [Poly] {
        matrix.map { row in
            var sum = Poly(repeating: 0, count: 256)
            for (entry, element) in zip(row, vector) {
                sum = MLDSAField.add(sum, MLDSAField.pointwise(entry, element))
            }
            MLDSAField.inverseNTT(&sum)
            return sum
        }
    }

    private static func ntt(_ vector: [Poly]) -> [Poly] {
        vector.map { polynomial in
            var copy = polynomial
            MLDSAField.ntt(&copy)
            return copy
        }
    }

    /// w1Encode (FIPS 204 Algorithm 28): 4 bits a coefficient for gamma2 = (q - 1)/32.
    private static func w1Encode(_ w1: [Poly]) -> [UInt8] {
        w1.flatMap { MLDSAField.simpleBitPack($0, bits: 4) }
    }

    /// ML-DSA.KeyGen_internal (FIPS 204 Algorithm 6): the public key, the encoded private key, and
    /// the private key expanded for signing.
    func keyGen(seed xi: [UInt8]) -> (publicKey: [UInt8], privateKey: [UInt8], signing: MLDSASigningKey) {
        let k = parameters.k
        let expanded = Self.h(xi, [UInt8(k), UInt8(parameters.l)], count: 128)
        let rho = Array(expanded[0..<32])
        let rhoPrime = Array(expanded[32..<96])
        let key = Array(expanded[96..<128])
        let matrix = expandA(rho)
        let (s1, s2) = expandS(rhoPrime)
        let s1Hat = Self.ntt(s1)
        let t = zip(Self.multiply(matrix, s1Hat), s2).map { MLDSAField.add($0, $1) }
        var t1 = [Poly]()
        var t0 = [Poly]()
        for polynomial in t {
            let rounded = polynomial.map(MLDSAField.power2Round)
            t1.append(rounded.map(\.high))
            t0.append(rounded.map { MLDSAField.fromCentered($0.low) })
        }
        // pkEncode (Algorithm 22): rho, then t1 at bitlen(q - 1) - d = 10 bits a coefficient.
        let publicKey = rho + t1.flatMap { MLDSAField.simpleBitPack($0, bits: 10) }
        let tr = Self.h(publicKey, count: 64)
        // skEncode (Algorithm 24).
        let eta = UInt32(parameters.eta)
        var privateKey = rho + key + tr
        privateKey += s1.flatMap { MLDSAField.bitPack($0, a: eta, b: eta) }
        privateKey += s2.flatMap { MLDSAField.bitPack($0, a: eta, b: eta) }
        privateKey += t0.flatMap { MLDSAField.bitPack($0, a: (1 << 12) - 1, b: 1 << 12) }
        let signing = MLDSASigningKey(key: key, tr: tr, matrix: matrix, s1: s1Hat, s2: Self.ntt(s2), t0: Self.ntt(t0))
        return (publicKey, privateKey, signing)
    }

    /// M' for pure ML-DSA (FIPS 204 Algorithm 2, line 10): 0, |ctx|, ctx, M.
    static func formattedMessage(_ message: [UInt8], context: [UInt8]) -> [UInt8] {
        [0, UInt8(truncatingIfNeeded: context.count)] + context + message
    }

    /// ML-DSA.Sign_internal (FIPS 204 Algorithm 7), with the 32-byte rnd supplied. Nil only if
    /// every one of the 814 attempts was rejected.
    ///
    /// `zBound` replaces gamma1 - beta in the rejection of z (line 23) and exists for one test: a
    /// signature that is genuine but for an out-of-bound z, which verification must refuse.
    func sign(
        _ signing: MLDSASigningKey, formattedMessage: [UInt8], randomness: [UInt8], zBound: Int32? = nil
    ) -> [UInt8]? {
        let mu = Self.h(signing.tr, formattedMessage, count: 64)
        let rhoDoublePrime = Self.h(signing.key, randomness, mu, count: 64)
        let gamma1 = MLDSAParameters.gamma1
        let gamma2 = MLDSAField.gamma2
        let beta = parameters.beta
        var kappa = 0
        for _ in 0..<Self.signingAttempts {
            defer { kappa += parameters.l }
            let y = expandMask(rhoDoublePrime, kappa: kappa)
            let w = Self.multiply(signing.matrix, Self.ntt(y))
            let w1 = w.map { $0.map { MLDSAField.decompose($0).high } }
            let commitment = Self.h(mu, Self.w1Encode(w1), count: parameters.commitmentBytes)
            var c = MLDSAField.sampleInBall(commitment, tau: parameters.tau)
            MLDSAField.ntt(&c)
            let cs1 = Self.inverse(signing.s1.map { MLDSAField.pointwise(c, $0) })
            let cs2 = Self.inverse(signing.s2.map { MLDSAField.pointwise(c, $0) })
            let z = zip(y, cs1).map { MLDSAField.add($0, $1) }
            let wMinusCs2 = zip(w, cs2).map { MLDSAField.subtract($0, $1) }
            let r0 = wMinusCs2.map { $0.map { MLDSAField.decompose($0).low } }
            // Rejection (lines 23-24): which attempt succeeds depends on secrets by design.
            if z.contains(where: { MLDSAField.exceedsNorm($0, zBound ?? gamma1 - beta) })
                || r0.contains(where: { MLDSAField.exceedsNorm(centered: $0, gamma2 - beta) }) {
                continue
            }
            let ct0 = Self.inverse(signing.t0.map { MLDSAField.pointwise(c, $0) })
            var hint = [Poly]()
            var ones = 0
            for i in 0..<parameters.k {
                let negated = ct0[i].map { MLDSAField.subtract(0, $0) }
                let target = MLDSAField.add(wMinusCs2[i], ct0[i])
                let row = (0..<256).map { MLDSAField.makeHint(negated[$0], target[$0]) }
                ones += row.reduce(0) { $0 + Int($1) }
                hint.append(row)
            }
            if ct0.contains(where: { MLDSAField.exceedsNorm($0, gamma2) }) || ones > parameters.omega {
                continue
            }
            return sigEncode(commitment, z, hint)
        }
        return nil
    }

    private static func inverse(_ vector: [Poly]) -> [Poly] {
        vector.map { polynomial in
            var copy = polynomial
            MLDSAField.inverseNTT(&copy)
            return copy
        }
    }

    /// sigEncode (FIPS 204 Algorithm 26) with HintBitPack (Algorithm 20).
    private func sigEncode(_ commitment: [UInt8], _ z: [Poly], _ hint: [Poly]) -> [UInt8] {
        var signature = commitment
        for polynomial in z {
            signature += MLDSAField.bitPack(polynomial, a: UInt32(MLDSAParameters.gamma1 - 1), b: UInt32(MLDSAParameters.gamma1))
        }
        var hints = [UInt8](repeating: 0, count: parameters.omega + parameters.k)
        var index = 0
        for (row, polynomial) in hint.enumerated() {
            for (position, value) in polynomial.enumerated() where value != 0 {
                hints[index] = UInt8(position)
                index += 1
            }
            hints[parameters.omega + row] = UInt8(index)
        }
        return signature + hints
    }

    /// HintBitUnpack (FIPS 204 Algorithm 21): nil for a malformed encoding: counts that fall or
    /// pass omega, positions not strictly increasing within a row, or non-zero padding.
    private func hintBitUnpack(_ bytes: ArraySlice<UInt8>) -> [Poly]? {
        let omega = parameters.omega
        let base = bytes.startIndex
        var hint = [Poly](repeating: Poly(repeating: 0, count: 256), count: parameters.k)
        var index = 0
        for row in 0..<parameters.k {
            let end = Int(bytes[base + omega + row])
            guard end >= index, end <= omega else { return nil }
            let first = index
            while index < end {
                if index > first, bytes[base + index - 1] >= bytes[base + index] { return nil }
                hint[row][Int(bytes[base + index])] = 1
                index += 1
            }
        }
        for padding in index..<omega where bytes[base + padding] != 0 {
            return nil
        }
        return hint
    }

    /// ML-DSA.Verify_internal (FIPS 204 Algorithm 8). Everything here is public.
    func verify(publicKey: [UInt8], formattedMessage: [UInt8], signature: [UInt8]) -> Bool {
        let k = parameters.k
        let l = parameters.l
        guard publicKey.count == parameters.publicKeyBytes, signature.count == parameters.signatureBytes else { return false }
        let rho = Array(publicKey[0..<32])
        let t1 = (0..<k).map { MLDSAField.simpleBitUnpack(publicKey[(32 + 320 * $0)..<(32 + 320 * ($0 + 1))], bits: 10) }
        let commitment = Array(signature[0..<parameters.commitmentBytes])
        let gamma1 = MLDSAParameters.gamma1
        let z = (0..<l).map { i -> Poly in
            let start = parameters.commitmentBytes + 640 * i
            return MLDSAField.bitUnpack(signature[start..<(start + 640)], a: UInt32(gamma1 - 1), b: UInt32(gamma1))
        }
        guard let hint = hintBitUnpack(signature[(parameters.commitmentBytes + 640 * l)...]) else { return false }
        guard !z.contains(where: { MLDSAField.exceedsNorm($0, gamma1 - parameters.beta) }) else { return false }

        let matrix = expandA(rho)
        let tr = Self.h(publicKey, count: 64)
        let mu = Self.h(tr, formattedMessage, count: 64)
        var c = MLDSAField.sampleInBall(commitment, tau: parameters.tau)
        MLDSAField.ntt(&c)
        let az = Self.multiply(matrix, Self.ntt(z))
        let ct1 = Self.inverse(t1.map { polynomial in
            var scaled = polynomial.map { $0 << 13 }
            MLDSAField.ntt(&scaled)
            return MLDSAField.pointwise(c, scaled)
        })
        let approximation = zip(az, ct1).map { MLDSAField.subtract($0, $1) }
        let w1 = (0..<k).map { i in (0..<256).map { MLDSAField.useHint(hint[i][$0], approximation[i][$0]) } }
        return Self.h(mu, Self.w1Encode(w1), count: parameters.commitmentBytes) == commitment
    }
}
