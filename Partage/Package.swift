// swift-tools-version: 5.10
import PackageDescription

/// Bibliothèque partagée entre la centrale Mac et l'app iPhone : modèles, trames, QR et crypto.
/// Un seul code pour les deux côtés du protocole (décision d'Aida, option B), au lieu de deux copies qui divergent.
/// Cibles minimales : macOS 14 (centrale) et iOS 15 (iPhone 7). CryptoKit uniquement, aucune dépendance tierce.
let package = Package(
    name: "AntiTraceurPartage",
    platforms: [
        .macOS(.v14),
        .iOS(.v15)
    ],
    products: [
        .library(name: "AntiTraceurPartage", targets: ["AntiTraceurPartage"])
    ],
    targets: [
        .target(name: "AntiTraceurPartage", path: "Sources/AntiTraceurPartage")
    ]
)
