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

    /// The column to each side of column `x`, so theta and chi need no modular arithmetic.
    static let previousColumn: [Int] = [4, 0, 1, 2, 3]
    static let nextColumn: [Int] = [1, 2, 3, 4, 0]
    static let secondNextColumn: [Int] = [2, 3, 4, 0, 1]

    /// Rotates a lane left by `count` bits, 1 through 63.
    @inline(__always)
    static func rotateLeft(_ lane: UInt64, by count: UInt64) -> UInt64 {
        (lane &<< count) | (lane &>> (64 &- count))
    }

    /// Applies the 24 rounds to `state`, which must hold 25 lanes.
    static func permute(_ state: inout [UInt64]) {
        guard state.count == 25 else { return }
        var columns = [UInt64](repeating: 0, count: 5)
        for round in 0..<24 {
            // Theta: XOR each lane with the parities of the two neighbouring columns.
            for x in 0..<5 {
                columns[x] = state[x] ^ state[x + 5] ^ state[x + 10] ^ state[x + 15] ^ state[x + 20]
            }
            for x in 0..<5 {
                let mix = columns[previousColumn[x]] ^ rotateLeft(columns[nextColumn[x]], by: 1)
                for y in stride(from: 0, to: 25, by: 5) {
                    state[y + x] ^= mix
                }
            }
            // Rho and pi together: walk pi's cycle, rotating each lane as it moves.
            var carried = state[1]
            for step in 0..<24 {
                let lane = piLanes[step]
                let displaced = state[lane]
                state[lane] = rotateLeft(carried, by: rotations[step])
                carried = displaced
            }
            // Chi: the only non-linear step, row by row.
            for y in stride(from: 0, to: 25, by: 5) {
                for x in 0..<5 {
                    columns[x] = state[y + x]
                }
                for x in 0..<5 {
                    state[y + x] ^= ~columns[nextColumn[x]] & columns[secondNextColumn[x]]
                }
            }
            // Iota.
            state[0] ^= roundConstants[round]
        }
    }
}
