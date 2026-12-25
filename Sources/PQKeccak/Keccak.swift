/// The sponge construction (FIPS 202 §4) over Keccak-p[1600, 24], absorbing and squeezing bytes.
struct KeccakSponge: Sendable {
    /// Bytes absorbed or squeezed per permutation: 200 minus twice the security strength in bytes.
    let rate: Int
    /// The domain-separation bits and the first padding bit, as one byte (FIPS 202 §6, §B.2).
    let domain: UInt8
    private var state = [UInt64](repeating: 0, count: 25)
    /// The next byte of the current block to absorb into or squeeze from.
    private var position = 0

    init(rate: Int, domain: UInt8) {
        self.rate = rate
        self.domain = domain
    }

    /// XORs one byte into the state at byte offset `offset` (lanes are little-endian).
    private mutating func xorByte(_ byte: UInt8, at offset: Int) {
        state[offset >> 3] ^= UInt64(byte) &<< UInt64((offset & 7) << 3)
    }

    mutating func absorb(_ data: some Sequence<UInt8>) {
        var lane: UInt64 = 0
        for byte in data {
            // Gather a whole lane before touching the state; flush it at each lane boundary.
            lane |= UInt64(byte) &<< UInt64((position & 7) << 3)
            position += 1
            if position & 7 == 0 {
                state[(position - 1) >> 3] ^= lane
                lane = 0
                if position == rate {
                    KeccakP1600.permute(&state)
                    position = 0
                }
            }
        }
        if position & 7 != 0 {
            state[position >> 3] ^= lane
        }
    }

    /// Applies pad10*1 with the domain bits, then permutes: the sponge is ready to squeeze.
    mutating func pad() {
        xorByte(domain, at: position)
        xorByte(0x80, at: rate - 1)
        KeccakP1600.permute(&state)
        position = 0
    }

    mutating func squeeze(_ count: Int) -> [UInt8] {
        guard count > 0 else { return [] }
        var output = [UInt8]()
        output.reserveCapacity(count)
        while output.count < count {
            if position == rate {
                KeccakP1600.permute(&state)
                position = 0
            }
            // Copy the rest of the current lane, or as much of it as is wanted.
            let lane = state[position >> 3] &>> UInt64((position & 7) << 3)
            let available = min(8 - (position & 7), count - output.count)
            for offset in 0..<available {
                output.append(UInt8(truncatingIfNeeded: lane &>> UInt64(offset << 3)))
            }
            position += available
        }
        return output
    }
}

/// SHA3-256 and SHA3-512 (FIPS 202 §6.1).
///
/// ```swift
/// let digest = SHA3.sha256(Array("abc".utf8))   // 32 bytes
/// ```
public enum SHA3 {
    /// SHA3-256 of `data`: 32 bytes.
    public static func sha256(_ data: some Sequence<UInt8>) -> [UInt8] {
        digest(data, rate: 136, count: 32)
    }

    /// SHA3-512 of `data`: 64 bytes.
    public static func sha512(_ data: some Sequence<UInt8>) -> [UInt8] {
        digest(data, rate: 72, count: 64)
    }

    private static func digest(_ data: some Sequence<UInt8>, rate: Int, count: Int) -> [UInt8] {
        // SHA-3's domain suffix is the bits 01, then pad10*1's first 1: 0b110 = 0x06.
        var sponge = KeccakSponge(rate: rate, domain: 0x06)
        sponge.absorb(data)
        sponge.pad()
        return sponge.squeeze(count)
    }
}

/// The output side of a finalized SHAKE: squeeze as many bytes as you need, in as many calls as
/// you like. Successive squeezes continue one stream, so `squeeze(10) + squeeze(22)` equals one
/// `squeeze(32)`.
public struct KeccakReader: Sendable {
    private var sponge: KeccakSponge

    init(finishing sponge: KeccakSponge) {
        var sponge = sponge
        sponge.pad()
        self.sponge = sponge
    }

    /// The next `count` bytes of output; none for a `count` of zero or less.
    public mutating func squeeze(_ count: Int) -> [UInt8] {
        sponge.squeeze(count)
    }
}

/// SHAKE128 (FIPS 202 §6.2): an extendable-output function at 128-bit security.
///
/// ```swift
/// let seed = [UInt8](repeating: 0, count: 32)
/// var shake = SHAKE128()
/// shake.absorb(seed)
/// shake.absorb([0, 1])          // more input, after the seed
/// var reader = shake.finalize()
/// let block = reader.squeeze(168)
/// ```
public struct SHAKE128: Sendable {
    private var sponge = KeccakSponge(rate: 168, domain: 0x1F)

    /// A SHAKE128 with nothing absorbed.
    public init() {}

    /// Absorbs `data`, after anything absorbed before.
    public mutating func absorb(_ data: some Sequence<UInt8>) {
        sponge.absorb(data)
    }

    /// Ends the input and returns the reader for the output.
    public consuming func finalize() -> KeccakReader {
        KeccakReader(finishing: sponge)
    }

    /// The first `count` bytes of SHAKE128 of `data`.
    public static func hash(_ data: some Sequence<UInt8>, count: Int) -> [UInt8] {
        var shake = SHAKE128()
        shake.absorb(data)
        var reader = shake.finalize()
        return reader.squeeze(count)
    }
}

/// SHAKE256 (FIPS 202 §6.2): an extendable-output function at 256-bit security.
public struct SHAKE256: Sendable {
    // SHAKE's domain suffix is the bits 1111, then pad10*1's first 1: 0b11111 = 0x1F.
    private var sponge = KeccakSponge(rate: 136, domain: 0x1F)

    /// A SHAKE256 with nothing absorbed.
    public init() {}

    /// Absorbs `data`, after anything absorbed before.
    public mutating func absorb(_ data: some Sequence<UInt8>) {
        sponge.absorb(data)
    }

    /// Ends the input and returns the reader for the output.
    public consuming func finalize() -> KeccakReader {
        KeccakReader(finishing: sponge)
    }

    /// The first `count` bytes of SHAKE256 of `data`.
    public static func hash(_ data: some Sequence<UInt8>, count: Int) -> [UInt8] {
        var shake = SHAKE256()
        shake.absorb(data)
        var reader = shake.finalize()
        return reader.squeeze(count)
    }
}
