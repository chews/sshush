// swift-tools-version: 5.10
// Build with ../scripts/build-app.sh, which builds the Rust core first and
// assembles + ad-hoc signs SSHush.app.
import PackageDescription

let package = Package(
    name: "SSHush",
    platforms: [.macOS(.v14)],
    targets: [
        .systemLibrary(name: "CSSHush", path: "Sources/CSSHush"),
        .executableTarget(
            name: "SSHush",
            dependencies: ["CSSHush"],
            linkerSettings: [
                .unsafeFlags(["-L", "../core/target/release"]),
                .linkedFramework("Security"),
                .linkedFramework("LocalAuthentication"),
                // YubiKey PIV, spoken by the Rust core.
                .linkedFramework("PCSC"),
            ]
        ),
    ]
)
