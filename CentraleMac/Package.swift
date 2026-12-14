// swift-tools-version: 5.10
import PackageDescription

let package = Package(
    name: "CentraleMac",
    platforms: [
        .macOS(.v14),
        .iOS(.v17)
    ],
    products: [
        // Bibliothèque principale contenant le module crypto isolé, les modèles, services et vues.
        .library(
            name: "CentraleMacCore",
            targets: ["CentraleMacCore"]
        ),
        // Exécutable macOS ouvrant la fenêtre SwiftUI de la centrale.
        .executable(
            name: "CentraleMacApp",
            targets: ["CentraleMacApp"]
        ),
        // Simulateur d'iPhone pour la démonstration (client TCP, données fictives).
        .executable(
            name: "SimulateurIPhone",
            targets: ["SimulateurIPhone"]
        )
    ],
    dependencies: [
        // Crypto, modèles et trames partagés avec l'iPhone (déplacés sans changement de contenu).
        .package(path: "../Partage")
    ],
    targets: [
        .target(
            name: "CentraleMacCore",
            dependencies: [.product(name: "AntiTraceurPartage", package: "Partage")],
            path: ".",
            exclude: [
                "App",
                "Tests",
                "Simulateur",
                "SimulateurKit",
                "Package.swift"
            ],
            sources: [
                "Services",
                "ViewModels",
                "Views"
            ]
        ),
        .executableTarget(
            name: "CentraleMacApp",
            dependencies: ["CentraleMacCore"],
            path: "App"
        ),
        // Bibliothèque du simulateur d'iPhone, SÉPARÉE de la centrale : l'app de la centrale n'embarque pas ce code
        // (revue d'Aida, PR E). Seuls l'exécutable du simulateur et les tests en dépendent.
        .target(
            name: "SimulateurKit",
            dependencies: ["CentraleMacCore"],
            path: "SimulateurKit"
        ),
        .executableTarget(
            name: "SimulateurIPhone",
            dependencies: ["CentraleMacCore", "SimulateurKit"],
            path: "Simulateur"
        ),
        .testTarget(
            name: "CentraleMacTests",
            dependencies: [
                "CentraleMacCore", "SimulateurKit",
                .product(name: "AntiTraceurPartage", package: "Partage")
            ],
            path: "Tests"
        )
    ]
)
