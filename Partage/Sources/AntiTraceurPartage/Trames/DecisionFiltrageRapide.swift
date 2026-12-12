import Foundation

/// Décision du contrôleur de rejet rapide et de limitation de débit (`MAC-6`).
///
/// Menaces STRIDE couvertes (`docs/securite/STRIDE.md`) :
/// - `D2` : Flood de messages vers la centrale (rejet en `O(1)` avant toute opération CryptoKit coûteuse).
/// - `E2` : Envoi de messages par un client alors qu'aucun pair n'est appairé ou que le canal chiffré est fermé.
/// - `D3` : Rafale de trames non authentifiées ou corrompues entraînant la coupure immédiate du client.
public enum DecisionFiltrageRapide: Equatable, Sendable {
    /// Le message respecte les prérequis d'état, de taille et de débit : il peut passer à CryptoKit.
    case autorise
    /// Rejet immédiat : aucun iPhone n'est appairé et confirmé (`MAC-2`, menace `E2`).
    case rejetePairNonAppaire
    /// Rejet immédiat : le canal chiffré (`MAC-3`) n'est pas ouvert (`E2`, `D2`).
    case rejeteCanalNonOuvert
    /// Rejet immédiat : la taille du bloc est inférieure au minimum d'un bloc AES-GCM (29 octets) ou dépasse 64 Ko (`D2`, `D3`).
    case rejeteTailleInvalide(Int)
    /// Rejet immédiat : le client dépasse le plafond de messages autorisés dans la fenêtre de temps (`D2`).
    case rejeteDebitDepasse(messagesDansFenetre: Int, plafond: Int)
    /// Rejet immédiat : trop de messages falsifiés consécutifs (échec `AES-GCM` ou signature `ECDSA`). Tous les messages
    /// sont rejetés en `O(1)` pendant une durée limitée, puis le service reprend tout seul (`D2`).
    /// Aucune clé n'est détruite : le blocage ne peut donc pas servir à couper la session légitime (revue d'Aida, PR #81).
    case rejeteBlocageTemporaire(echecsConsecutifs: Int)
}
