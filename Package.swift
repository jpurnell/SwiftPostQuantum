// swift-tools-version: 6.2
//
// SwiftPostQuantum: ML-KEM (FIPS 203) and ML-DSA (FIPS 204) in pure Swift, for Apple platforms from
// macOS 14, where CryptoKit's MLKEM768 and MLDSA65 need macOS 26. No C, no vendored BoringSSL.

import PackageDescription

let package = Package(
    name: "SwiftPostQuantum",
    platforms: [.macOS(.v14), .iOS(.v17), .watchOS(.v10), .tvOS(.v17), .visionOS(.v1)],
    products: [
        .library(name: "PostQuantum", targets: ["PostQuantum"]),
        .library(name: "PQKeccak", targets: ["PQKeccak"]),
    ],
    dependencies: [
        // Documentation only: `swift package generate-documentation`. Nothing links it.
        .package(url: "https://github.com/swiftlang/swift-docc-plugin", from: "1.4.3"),
        // For the KEM protocols, SymmetricKey and CryptoKitError only, so that these types drop in where
        // swift-crypto's would. On Apple platforms Crypto is CryptoKit; nothing here calls its algorithms.
        .package(url: "https://github.com/apple/swift-crypto.git", from: "5.2.0"),
    ],
    targets: [
        .target(name: "PQKeccak"),
        .target(
            name: "PostQuantum",
            dependencies: ["PQKeccak", .product(name: "Crypto", package: "swift-crypto")]
        ),
        .testTarget(
            name: "PostQuantumTests",
            dependencies: ["PostQuantum", "PQKeccak", .product(name: "Crypto", package: "swift-crypto")],
            resources: [.process("Vectors")]
        ),
        .testTarget(
            name: "PQKeccakTests",
            dependencies: ["PQKeccak"],
            resources: [.process("Vectors")]
        ),
    ]
)
