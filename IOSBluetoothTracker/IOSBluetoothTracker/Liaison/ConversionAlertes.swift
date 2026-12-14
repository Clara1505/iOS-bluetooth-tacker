//
//  ConversionAlertes.swift
//  IOSBluetoothTracker
//

import AntiTraceurPartage
import Foundation

/// Transforme l'évaluation d'un contrôle en alertes à envoyer à la centrale.
///
/// Fonction pure, sans réseau ni Keychain : elle ne contient que les règles de ce qui part vers la centrale.
/// Ce qui part : un niveau, l'identifiant **haché** (HMAC-SHA256, I5) et la référence du contrôle.
/// Ce qui ne part **jamais** : l'identifiant Bluetooth brut, le nom de l'appareil, le signal, la position (IOS-7).
enum ConversionAlertes {
    /// Nombre maximal d'alertes envoyées pour un contrôle. Proposition de Claude, à valider par l'équipe :
    /// évite d'inonder la centrale (limite de 10 trames par seconde par connexion) dans un lieu très fréquenté.
    static let nombreMaxParControle = 20

    /// Niveau de la bibliothèque partagée correspondant à un niveau de l'app.
    /// Le niveau `critique` n'existe pas côté iPhone : seule la centrale peut le produire.
    static func niveauPartage(_ niveau: NiveauAlerte) -> AntiTraceurPartage.NiveauAlerte {
        switch niveau {
        case .info: return .info
        case .alerte: return .alerte
        }
    }

    /// Construit les alertes d'un contrôle.
    /// - Parameters:
    ///   - evaluations: appareils évalués d'un contrôle **complet**.
    ///   - idHache: calcule l'identifiant haché d'un appareil (32 octets).
    ///   - controleId: identifiant propre à ce contrôle (`balayagesRefs`), tiré à chaque contrôle.
    /// - Returns: au plus `nombreMaxParControle` alertes, les plus graves d'abord, puis le signal le plus fort.
    ///   Les appareils de confiance (niveau `nil`) ne donnent jamais d'alerte. Un hachage de taille inattendue est ignoré.
    static func alertes(
        depuis evaluations: [AppareilEvalue],
        idHache: (AppareilDetecte) -> Data,
        controleId: UUID
    ) -> [Alerte] {
        evaluations
            .compactMap { evaluation -> (niveau: NiveauAlerte, rssi: Int, hache: Data)? in
                guard let niveau = evaluation.niveau else { return nil }
                let hache = idHache(evaluation.appareil)
                guard hache.count == Alerte.tailleAttendueIdHache else { return nil }
                return (niveau, evaluation.appareil.rssi, hache)
            }
            .sorted { gauche, droite in
                if gauche.niveau != droite.niveau { return gauche.niveau > droite.niveau }
                return gauche.rssi > droite.rssi
            }
            .prefix(nombreMaxParControle)
            .map { Alerte(niveau: niveauPartage($0.niveau), idHache: $0.hache, balayagesRefs: [controleId]) }
    }
}
