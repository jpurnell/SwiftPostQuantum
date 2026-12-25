/// The Keccak-p[1600, 24] permutation (FIPS 202 §3), on a state of 25 lanes of 64 bits.
///
/// Lane `x + 5y` holds the state's lane at column `x`, row `y`, with bytes little-endian
/// (FIPS 202 §B.1). The permutation has no data-dependent branches or memory indexing: every
/// index below is a constant of the round structure, never a value derived from the state.
enum KeccakP1600 {
    /// Iota's round constants, RC[i] for i in 0..<24 (FIPS 202 §3.2.5, Algorithm 5).
    static let roundConstants: [UInt64] = [
        0x0000_0000_0000_0001, 0x0000_0000_0000_8082, 0x8000_0000_0000_808A, 0x8000_0000_8000_8000,
        0x0000_0000_0000_808B, 0x0000_0000_8000_0001, 0x8000_0000_8000_8081, 0x8000_0000_0000_8009,
        0x0000_0000_0000_008A, 0x0000_0000_0000_0088, 0x0000_0000_8000_8009, 0x0000_0000_8000_000A,
        0x0000_0000_8000_808B, 0x8000_0000_0000_008B, 0x8000_0000_0000_8089, 0x8000_0000_0000_8003,
        0x8000_0000_0000_8002, 0x8000_0000_0000_0080, 0x0000_0000_0000_800A, 0x8000_0000_8000_000A,
        0x8000_0000_8000_8081, 0x8000_0000_0000_8080, 0x0000_0000_8000_0001, 0x8000_0000_8000_8008,
    ]

    /// Rho's rotation offsets, taken in the order pi visits the lanes (FIPS 202 §3.2.2, Table 2).
    static let rotations: [UInt64] = [1, 3, 6, 10, 15, 21, 28, 36, 45, 55, 2, 14, 27, 41, 56, 8, 25, 43, 62, 18, 39, 61, 20, 44]

    /// The lane pi moves into each step's position, starting from lane 1 (FIPS 202 §3.2.3).
    static let piLanes: [Int] = [10, 7, 11, 17, 18, 3, 5, 16, 8, 21, 24, 4, 15, 23, 19, 13, 12, 2, 20, 14, 22, 9, 6, 1]

    /// Rotates a lane left by `count` bits, 1 through 63.
    @inline(__always)
    static func rotateLeft(_ lane: UInt64, by count: UInt64) -> UInt64 {
        (lane &<< count) | (lane &>> (64 &- count))
    }

    /// Applies the 24 rounds to `state`, which must hold 25 lanes. The column parities live in
    /// five locals, so a call allocates nothing.
    static func permute(_ state: inout [UInt64]) {
        guard state.count == 25 else { return }
        state.withUnsafeMutableBufferPointer { a in
            for round in 0..<24 {
                // Theta: XOR each lane with the parities of the two neighbouring columns.
                let c0 = a[0] ^ a[5] ^ a[10] ^ a[15] ^ a[20]
                let c1 = a[1] ^ a[6] ^ a[11] ^ a[16] ^ a[21]
                let c2 = a[2] ^ a[7] ^ a[12] ^ a[17] ^ a[22]
                let c3 = a[3] ^ a[8] ^ a[13] ^ a[18] ^ a[23]
                let c4 = a[4] ^ a[9] ^ a[14] ^ a[19] ^ a[24]
                let d0 = c4 ^ rotateLeft(c1, by: 1)
                let d1 = c0 ^ rotateLeft(c2, by: 1)
                let d2 = c1 ^ rotateLeft(c3, by: 1)
                let d3 = c2 ^ rotateLeft(c4, by: 1)
                let d4 = c3 ^ rotateLeft(c0, by: 1)
                for y in stride(from: 0, to: 25, by: 5) {
                    a[y] ^= d0
                    a[y + 1] ^= d1
                    a[y + 2] ^= d2
                    a[y + 3] ^= d3
                    a[y + 4] ^= d4
                }
                // Rho and pi together: walk pi's cycle, rotating each lane as it moves.
                var carried = a[1]
                for step in 0..<24 {
                    let lane = piLanes[step]
                    let displaced = a[lane]
                    a[lane] = rotateLeft(carried, by: rotations[step])
                    carried = displaced
                }
                // Chi: the only non-linear step, row by row.
                for y in stride(from: 0, to: 25, by: 5) {
                    let e0 = a[y], e1 = a[y + 1], e2 = a[y + 2], e3 = a[y + 3], e4 = a[y + 4]
                    a[y] = e0 ^ (~e1 & e2)
                    a[y + 1] = e1 ^ (~e2 & e3)
                    a[y + 2] = e2 ^ (~e3 & e4)
                    a[y + 3] = e3 ^ (~e4 & e0)
                    a[y + 4] = e4 ^ (~e0 & e1)
                }
                // Iota.
                a[0] ^= roundConstants[round]
            }
        }
    }
}
