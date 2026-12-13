// swift-tools-version: 5.10
import PackageDescription

/// Test de contrat : le code de l'app iPhone (`SessionCentrale`, client TCP, cadrage) contre la VRAIE centrale
/// (`CentraleMacCore`), en TCP sur le bouclage du Mac. Les fichiers de l'iPhone sont des liens vers `IOSBluetoothTracker/` :
/// c'est bien le même code qui est testé, compilé pour macOS. Lancer : `cd Contrat && swift test`.
/// Ne remplace pas un test sur un vrai iPhone (caméra, réseau local, Secure Enclave).
let package = Package(
    name: "Contrat",
    platforms: [.macOS(.v14)],
    dependencies: [
        .package(path: "../Partage"),
        .package(path: "../CentraleMac")
    ],
    targets: [
        .target(
            name: "IOSBluetoothTracker",
            dependencies: [.product(name: "AntiTraceurPartage", package: "Partage")]
        ),
        .testTarget(
            name: "ContratTests",
            dependencies: [
                "IOSBluetoothTracker",
                .product(name: "AntiTraceurPartage", package: "Partage"),
                .product(name: "CentraleMacCore", package: "CentraleMac")
            ]
        )
    ]
)
