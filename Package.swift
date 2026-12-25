// swift-tools-version: 6.2
//
// SwiftPostQuantum: ML-KEM (FIPS 203) and ML-DSA (FIPS 204) in pure Swift, for Apple platforms from
// macOS 14, where CryptoKit's MLKEM768 and MLDSA65 need macOS 26. No C, no vendored BoringSSL.

import PackageDescription

let package = Package(
    name: "SwiftPostQuantum",
    platforms: [.macOS(.v14), .iOS(.v17), .watchOS(.v10), .tvOS(.v17), .visionOS(.v1)],
    products: [
        .library(name: "PQKeccak", targets: ["PQKeccak"]),
    ],
    dependencies: [
        // Documentation only: `swift package generate-documentation`. Nothing links it.
        .package(url: "https://github.com/swiftlang/swift-docc-plugin", from: "1.4.3"),
    ],
    targets: [
        .target(name: "PQKeccak"),
        .testTarget(
            name: "PQKeccakTests",
            dependencies: ["PQKeccak"],
            resources: [.process("Vectors")]
        ),
    ]
)
