// swift-tools-version: 6.0
import PackageDescription

let package = Package(
    name: "SstpCore",
    platforms: [
        .macOS(.v12)
    ],
    products: [
        .library(name: "SstpCore", targets: ["SstpCore"])
    ],
    targets: [
        .target(
            name: "SstpCore",
            path: "Sources/SstpCore"
        ),
        .testTarget(
            name: "SstpCoreTests",
            dependencies: ["SstpCore"],
            path: "Tests/SstpCoreTests"
        )
    ]
)
