import PQKeccak

/// One ML-KEM parameter set (FIPS 203 §8, Table 2).
struct MLKEMParameters: Sendable {
    let k: Int
    let eta1: Int
    let eta2: Int
    let du: Int
    let dv: Int

    static let mlkem768 = MLKEMParameters(k: 3, eta1: 2, eta2: 2, du: 10, dv: 4)
    static let mlkem1024 = MLKEMParameters(k: 4, eta1: 2, eta2: 2, du: 11, dv: 5)

    var publicKeyBytes: Int { 384 * k + 32 }
    var ciphertextBytes: Int { 32 * (du * k + dv) }
}

/// K-PKE and ML-KEM's internal algorithms (FIPS 203 §5 and §6), for one parameter set.
struct MLKEMScheme: Sendable {
    let parameters: MLKEMParameters

    private typealias Poly = [UInt16]

    /// G (FIPS 203 §4.1): SHA3-512, split into two 32-byte halves.
    private static func g(_ input: [UInt8]) -> (ArraySlice<UInt8>, ArraySlice<UInt8>) {
        let digest = SHA3.sha512(input)
        return (digest[0..<32], digest[32..<64])
    }

    /// PRF_eta(s, b) = SHAKE256(s || b, 64 eta) (FIPS 203 §4.1).
    private static func prf(_ seed: ArraySlice<UInt8>, _ counter: UInt8, eta: Int) -> [UInt8] {
        var shake = SHAKE256()
        shake.absorb(seed)
        shake.absorb([counter])
        var reader = shake.finalize()
        return reader.squeeze(64 * eta)
    }

    /// The matrix A-hat from rho: entry [i][j] is SampleNTT(rho || j || i).
    private func matrix(_ rho: ArraySlice<UInt8>) -> [[Poly]] {
        let k = parameters.k
        return (0..<k).map { i in
            (0..<k).map { j in MLKEMField.sampleNTT(rho: rho, j: UInt8(j), i: UInt8(i)) }
        }
    }

    /// The sum over j of f[j] * g[j] in the NTT domain.
    private static func innerProduct(_ f: [Poly], _ g: [Poly]) -> Poly {
        var sum = Poly(repeating: 0, count: 256)
        for index in f.indices {
            sum = MLKEMField.add(sum, MLKEMField.multiplyNTTs(f[index], g[index]))
        }
        return sum
    }

    /// K-PKE.KeyGen (FIPS 203 Algorithm 13).
    private func pkeKeyGen(_ d: ArraySlice<UInt8>) -> (encryptionKey: [UInt8], decryptionKey: [UInt8]) {
        let k = parameters.k
        let (rho, sigma) = Self.g(Array(d) + [UInt8(k)])
        let a = matrix(rho)
        var counter: UInt8 = 0
        var s = [Poly]()
        for _ in 0..<k {
            s.append(MLKEMField.sampleCBD(Self.prf(sigma, counter, eta: parameters.eta1), eta: parameters.eta1))
            counter += 1
        }
        var e = [Poly]()
        for _ in 0..<k {
            e.append(MLKEMField.sampleCBD(Self.prf(sigma, counter, eta: parameters.eta1), eta: parameters.eta1))
            counter += 1
        }
        for i in 0..<k {
            MLKEMField.ntt(&s[i])
            MLKEMField.ntt(&e[i])
        }
        var encryptionKey = [UInt8]()
        var decryptionKey = [UInt8]()
        for i in 0..<k {
            let t = MLKEMField.add(Self.innerProduct(a[i], s), e[i])
            encryptionKey += MLKEMField.byteEncode(t, bits: 12)
            decryptionKey += MLKEMField.byteEncode(s[i], bits: 12)
        }
        return (encryptionKey + rho, decryptionKey)
    }

    /// K-PKE.Encrypt (FIPS 203 Algorithm 14). `encryptionKey` has passed the modulus check.
    private func pkeEncrypt(_ encryptionKey: ArraySlice<UInt8>, message: ArraySlice<UInt8>, randomness r: ArraySlice<UInt8>) -> [UInt8] {
        let k = parameters.k
        let base = encryptionKey.startIndex
        let t: [Poly] = (0..<k).map { i in
            MLKEMField.byteDecode(encryptionKey[(base + 384 * i)..<(base + 384 * (i + 1))], bits: 12)
        }
        let rho = encryptionKey[(base + 384 * k)..<(base + 384 * k + 32)]
        let a = matrix(rho)
        var counter: UInt8 = 0
        var y = [Poly]()
        for _ in 0..<k {
            y.append(MLKEMField.sampleCBD(Self.prf(r, counter, eta: parameters.eta1), eta: parameters.eta1))
            counter += 1
        }
        var e1 = [Poly]()
        for _ in 0..<k {
            e1.append(MLKEMField.sampleCBD(Self.prf(r, counter, eta: parameters.eta2), eta: parameters.eta2))
            counter += 1
        }
        let e2 = MLKEMField.sampleCBD(Self.prf(r, counter, eta: parameters.eta2), eta: parameters.eta2)
        for i in 0..<k {
            MLKEMField.ntt(&y[i])
        }
        var ciphertext = [UInt8]()
        ciphertext.reserveCapacity(parameters.ciphertextBytes)
        for i in 0..<k {
            // u[i] = NTT^-1(sum_j A-hat[j][i] * y-hat[j]) + e1[i]: the transpose of A-hat.
            var u = Self.innerProduct((0..<k).map { j in a[j][i] }, y)
            MLKEMField.inverseNTT(&u)
            u = MLKEMField.add(u, e1[i])
            ciphertext += MLKEMField.byteEncode(u.map { MLKEMField.compress($0, bits: parameters.du) }, bits: parameters.du)
        }
        let mu = MLKEMField.byteDecode(message, bits: 1).map { MLKEMField.decompress($0, bits: 1) }
        var v = Self.innerProduct(t, y)
        MLKEMField.inverseNTT(&v)
        v = MLKEMField.add(MLKEMField.add(v, e2), mu)
        ciphertext += MLKEMField.byteEncode(v.map { MLKEMField.compress($0, bits: parameters.dv) }, bits: parameters.dv)
        return ciphertext
    }

    /// K-PKE.Decrypt (FIPS 203 Algorithm 15).
    private func pkeDecrypt(_ decryptionKey: ArraySlice<UInt8>, ciphertext c: [UInt8]) -> [UInt8] {
        let k = parameters.k
        let du = parameters.du
        let dv = parameters.dv
        let base = decryptionKey.startIndex
        var product = Poly(repeating: 0, count: 256)
        for i in 0..<k {
            var u = MLKEMField.byteDecode(c[(32 * du * i)..<(32 * du * (i + 1))], bits: du).map { MLKEMField.decompress($0, bits: du) }
            MLKEMField.ntt(&u)
            let s = MLKEMField.byteDecode(decryptionKey[(base + 384 * i)..<(base + 384 * (i + 1))], bits: 12)
            product = MLKEMField.add(product, MLKEMField.multiplyNTTs(s, u))
        }
        MLKEMField.inverseNTT(&product)
        let v = MLKEMField.byteDecode(c[(32 * du * k)...], bits: dv).map { MLKEMField.decompress($0, bits: dv) }
        let w = MLKEMField.subtract(v, product)
        return MLKEMField.byteEncode(w.map { MLKEMField.compress($0, bits: 1) }, bits: 1)
    }

    /// ML-KEM.KeyGen_internal (FIPS 203 Algorithm 16): the encapsulation key and the expanded
    /// decapsulation key dk_PKE || ek || H(ek) || z, from the seed d || z.
    func keyGen(seed: [UInt8]) -> (encapsulationKey: [UInt8], decapsulationKey: [UInt8]) {
        let (encryptionKey, decryptionKey) = pkeKeyGen(seed[0..<32])
        let decapsulationKey = decryptionKey + encryptionKey + SHA3.sha256(encryptionKey) + seed[32..<64]
        return (encryptionKey, decapsulationKey)
    }

    /// The modulus check of FIPS 203 §7.2: every 12-bit coefficient of ek is below q, which holds
    /// exactly when decoding (which reduces mod q) and re-encoding returns the same bytes.
    /// Public-key bytes only; nothing secret is compared.
    func passesModulusCheck(_ encapsulationKey: [UInt8]) -> Bool {
        let k = parameters.k
        for i in 0..<k {
            let slice = encapsulationKey[(384 * i)..<(384 * (i + 1))]
            if MLKEMField.byteEncode(MLKEMField.byteDecode(slice, bits: 12), bits: 12) != Array(slice) {
                return false
            }
        }
        return true
    }

    /// ML-KEM.Encaps_internal (FIPS 203 Algorithm 17), with the 32-byte message m supplied.
    func encapsulate(_ encapsulationKey: [UInt8], message: [UInt8]) -> (sharedSecret: [UInt8], ciphertext: [UInt8]) {
        let (secret, r) = Self.g(message + SHA3.sha256(encapsulationKey))
        let ciphertext = pkeEncrypt(encapsulationKey[...], message: message[...], randomness: r)
        return (Array(secret), ciphertext)
    }

    /// ML-KEM.Decaps_internal (FIPS 203 Algorithm 18). On a ciphertext that does not re-encrypt
    /// to itself the answer is J(z || c), chosen by a mask, not a branch (implicit rejection).
    func decapsulate(_ decapsulationKey: [UInt8], ciphertext: [UInt8]) -> [UInt8] {
        let k = parameters.k
        let decryptionKey = decapsulationKey[0..<(384 * k)]
        let encryptionKey = decapsulationKey[(384 * k)..<(768 * k + 32)]
        let hash = decapsulationKey[(768 * k + 32)..<(768 * k + 64)]
        let z = decapsulationKey[(768 * k + 64)..<(768 * k + 96)]

        let message = pkeDecrypt(decryptionKey, ciphertext: ciphertext)
        let (candidate, r) = Self.g(message + hash)
        let rejection = SHAKE256.hash(Array(z) + ciphertext, count: 32)
        let reencrypted = pkeEncrypt(encryptionKey, message: message[...], randomness: r)

        let keep = ConstantTime.equalMask(reencrypted, ciphertext)
        return ConstantTime.select(Array(candidate), otherwise: rejection, mask: keep)
    }
}

/// Comparisons and choices whose time does not depend on the values compared.
enum ConstantTime {
    /// 0xFF when `a` and `b` are equal (and of equal length), 0x00 otherwise. Every byte is read.
    static func equalMask(_ a: [UInt8], _ b: [UInt8]) -> UInt8 {
        guard a.count == b.count else { return 0 }
        var difference: UInt8 = 0
        for index in a.indices {
            difference |= a[index] ^ b[index]
        }
        // difference - 1 wraps to all ones only when difference is 0.
        return UInt8(truncatingIfNeeded: (UInt32(difference) &- 1) &>> 8)
    }

    /// `chosen` where `mask` is 0xFF, `otherwise` where it is 0x00, byte by byte.
    static func select(_ chosen: [UInt8], otherwise: [UInt8], mask: UInt8) -> [UInt8] {
        var output = otherwise
        for index in output.indices {
            output[index] ^= (chosen[index] ^ otherwise[index]) & mask
        }
        return output
    }
}
