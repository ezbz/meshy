// swift-tools-version:5.9
import PackageDescription

let package = Package(
    name: "MeshyClient",
    platforms: [.iOS(.v15), .macOS(.v12), .tvOS(.v15), .visionOS(.v1)],
    products: [
        .library(name: "MeshyClient", targets: ["MeshyClient"]),
        .executable(name: "meshy-swift-smoke", targets: ["MeshySmoke"]),
    ],
    targets: [
        .target(name: "MeshyClient"),
        .executableTarget(name: "MeshySmoke", dependencies: ["MeshyClient"]),
        // The tests read the vectors every SDK shares from ../fixtures.
        .testTarget(name: "MeshyClientTests", dependencies: ["MeshyClient"]),
    ]
)
