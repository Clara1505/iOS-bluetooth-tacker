import Foundation

// MARK: - Modèles et erreurs de limitation de débit et de rejet rapide (MAC-6)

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

// MARK: - Protocole du service de limitation de débit et rejet rapide (`CLAUDE.md` §7)

/// Contrat abstrait du contrôleur de rejet rapide et de limitation de débit côté centrale Mac (`MAC-6`).
public protocol ServiceLimitationDebitProtocol: AnyObject {
    /// Nombre maximal de messages autorisés par fenêtre glissante (`10` messages par seconde par défaut).
    var nombreMaxMessagesParFenetre: Int { get }
    /// Durée de la fenêtre glissante en secondes (`1.0` seconde par défaut).
    var dureeFenetreSecondes: TimeInterval { get }
    /// Seuil d'échecs d'authentification consécutifs déclenchant le blocage temporaire (`3` par défaut).
    var seuilEchecsAuthentificationConsecutifs: Int { get }
    /// Durée du blocage temporaire en secondes (`5.0` par défaut).
    var dureeBlocageSecondes: TimeInterval { get }
    /// Nombre actuel d'échecs d'authentification consécutifs relevés.
    var echecsAuthentificationConsecutifs: Int { get }
    /// Compteur total de messages rejetés par le filtre rapide ou le limiteur de débit depuis le début de la séance.
    var nombreRejetsRapides: Int { get }

    /// Évalue en `O(1)` (avant tout appel à CryptoKit) si un message entrant peut être traité ou doit être rejeté immédiatement (`MAC-6`).
    ///
    /// - Parameters:
    ///   - tailleOctets: Taille en octets de la trame entrante.
    ///   - estPairAppaire: Indique si un iPhone est actuellement appairé et confirmé (`MAC-2`).
    ///   - estCanalOuvert: Indique si le canal chiffré `AES-256-GCM` est ouvert (`MAC-3`).
    ///   - dateReception: Horodatage de réception (`Date()` par défaut ; injectable pour les tests unitaires).
    /// - Returns: `.autorise` si le message peut être déchiffré et vérifié, ou la raison exacte du rejet rapide.
    func evaluerMessageEntrant(
        tailleOctets: Int,
        estPairAppaire: Bool,
        estCanalOuvert: Bool,
        dateReception: Date
    ) -> DecisionFiltrageRapide

    /// Signale au contrôleur qu'un message a été **falsifié** : l'authentification `AES-GCM` ou la signature `ECDSA` a échoué.
    /// Au seuil d'échecs consécutifs, le blocage temporaire démarre à `dateEchec` (`D2`).
    ///
    /// À ne PAS appeler pour un rejeu (compteur, nonce, horodatage) : un rejeu est un vrai message, déchiffré sans erreur,
    /// et un espion du réseau pourrait sinon bloquer la session légitime en rejouant une trame capturée (revue d'Aida).
    func signalerEchecAuthentification(dateEchec: Date)

    /// Signale au contrôleur qu'un message a été authentifié avec succès, ce qui remet à zéro les échecs consécutifs.
    func signalerSuccesAuthentification()

    /// Réinitialise tous les compteurs et la fenêtre glissante en mémoire vive (`MAC-7`, `I4`).
    func reinitialiserLimiteur()
}

// MARK: - Implémentation du limiteur de débit et rejet pré-cryptographique (MAC-6)

/// Implémentation du contrôleur de rejet rapide pré-cryptographique et de limitation de débit à fenêtre glissante (`MAC-6`).
///
/// Conforme à `docs/securite/STRIDE.md` (menaces `D2`, `D3`, `E2`) :
/// 1. **Court-circuit avant CryptoKit (*Fast-Fail*)** : si l'iPhone n'est pas appairé (`E2`), si le canal chiffré est fermé,
///    si le client a dépassé le seuil d'échecs d'authentification, ou si la taille du paquet ne correspond pas à un bloc
///    `AES-256-GCM` valide (`29 <= taille <= 65 536` octets), le message est rejeté instantanément sans consommer de CPU
///    sur `AES.GCM.open` ni sur la vérification de signature `P-256 ECDSA`.
/// 2. **Fenêtre glissante (*Sliding Window Rate Limiter*)** : conserve uniquement les horodatages de la dernière seconde
///    et rejette tout paquet au-delà de `nombreMaxMessagesParFenetre` (10 msg/s par défaut), garantissant que la centrale
///    reste fluide même sous un flood massif (`RT-4`, test STRIDE `D2`).
/// 3. **Blocage temporaire après des falsifications répétées** : au bout de `3` messages falsifiés consécutifs
///    (échec `AES-GCM` ou signature invalide), tous les paquets sont rejetés en `O(1)` pendant `5` secondes, puis le
///    service reprend seul. Le blocage ne détruit aucune clé et ne se lève pas par un nouvel échange de clés : seule la
///    purge, un refus ou une régénération de QR code remet le limiteur à zéro (revue d'Aida, PR #81).
///
/// Limite connue : la centrale ne sait pas encore distinguer les clients (une seule connexion logique). Le compteur et la
/// fenêtre sont donc globaux : un attaquant qui inonde la centrale peut retarder l'iPhone légitime tant qu'il continue,
/// mais il ne peut plus couper la session. Un compteur par connexion TCP est à prévoir dans MAC-8.
public final class ServiceLimitationDebit: ServiceLimitationDebitProtocol {
    /// Taille minimale d'un bloc combiné AES-256-GCM (12 octets de nonce + 16 octets de tag + >= 1 octet chiffré).
    public static let tailleMinBlocAuthentifie = 29
    /// Taille maximale autorisée d'une trame (64 Ko, `ARCH-2`).
    public static let tailleMaxBlocAuthentifie = 65_536

    public let nombreMaxMessagesParFenetre: Int
    public let dureeFenetreSecondes: TimeInterval
    public let seuilEchecsAuthentificationConsecutifs: Int
    public let dureeBlocageSecondes: TimeInterval

    public private(set) var echecsAuthentificationConsecutifs: Int = 0
    public private(set) var nombreRejetsRapides: Int = 0

    /// Horodatages des messages acceptés par le filtre de débit au cours de la fenêtre glissante courante (en RAM).
    private var horodatagesFenetreGlissante: [Date] = []

    /// Fin du blocage temporaire en cours (`nil` si aucun blocage).
    private var blocageJusqua: Date?

    /// Initialise le service de limitation de débit et de rejet rapide.
    ///
    /// - Parameters:
    ///   - nombreMaxMessagesParFenetre: Plafond de messages dans la fenêtre (`10` par défaut).
    ///   - dureeFenetreSecondes: Largeur de la fenêtre glissante en secondes (`1.0` s par défaut).
    ///   - seuilEchecsAuthentificationConsecutifs: Nombre de falsifications consécutives avant blocage (`3` par défaut).
    ///   - dureeBlocageSecondes: Durée du blocage temporaire en secondes (`5.0` par défaut, minimum `0.1`).
    public init(
        nombreMaxMessagesParFenetre: Int = 10,
        dureeFenetreSecondes: TimeInterval = 1.0,
        seuilEchecsAuthentificationConsecutifs: Int = 3,
        dureeBlocageSecondes: TimeInterval = 5.0
    ) {
        self.nombreMaxMessagesParFenetre = max(1, nombreMaxMessagesParFenetre)
        self.dureeFenetreSecondes = max(0.1, dureeFenetreSecondes)
        self.seuilEchecsAuthentificationConsecutifs = max(1, seuilEchecsAuthentificationConsecutifs)
        self.dureeBlocageSecondes = max(0.1, dureeBlocageSecondes)
    }

    public func evaluerMessageEntrant(
        tailleOctets: Int,
        estPairAppaire: Bool,
        estCanalOuvert: Bool,
        dateReception: Date = Date()
    ) -> DecisionFiltrageRapide {
        // 1. Rejet immédiat pendant un blocage temporaire (D2). Une fois la durée écoulée, le service reprend seul
        //    et le compteur repart de zéro : il n'y a pas de verrou définitif.
        if let fin = blocageJusqua {
            if dateReception < fin {
                nombreRejetsRapides += 1
                return .rejeteBlocageTemporaire(echecsConsecutifs: echecsAuthentificationConsecutifs)
            }
            blocageJusqua = nil
            echecsAuthentificationConsecutifs = 0
        }

        // 2. Rejet immédiat si aucun iPhone n'est appairé et confirmé (E2).
        guard estPairAppaire else {
            nombreRejetsRapides += 1
            return .rejetePairNonAppaire
        }

        // 3. Rejet immédiat si le canal chiffré ECDH / AES-256-GCM n'est pas ouvert (E2, D2).
        guard estCanalOuvert else {
            nombreRejetsRapides += 1
            return .rejeteCanalNonOuvert
        }

        // 4. Rejet immédiat si la taille ne peut pas correspondre à un bloc AES-GCM valide (D2, D3).
        guard tailleOctets >= Self.tailleMinBlocAuthentifie,
              tailleOctets <= Self.tailleMaxBlocAuthentifie else {
            nombreRejetsRapides += 1
            return .rejeteTailleInvalide(tailleOctets)
        }

        // 5. Nettoyage de la fenêtre glissante : suppression des horodatages plus anciens que `dureeFenetreSecondes`.
        let seuilAnciennete = dateReception.addingTimeInterval(-dureeFenetreSecondes)
        horodatagesFenetreGlissante.removeAll { $0 < seuilAnciennete }

        // 6. Vérification du plafond de débit dans la fenêtre courante (contre un flood D2).
        if horodatagesFenetreGlissante.count >= nombreMaxMessagesParFenetre {
            nombreRejetsRapides += 1
            return .rejeteDebitDepasse(
                messagesDansFenetre: horodatagesFenetreGlissante.count,
                plafond: nombreMaxMessagesParFenetre
            )
        }

        // 7. Message autorisé à passer aux vérifications CryptoKit (MAC-3 et MAC-4).
        horodatagesFenetreGlissante.append(dateReception)
        return .autorise
    }

    public func signalerEchecAuthentification(dateEchec: Date) {
        echecsAuthentificationConsecutifs += 1
        if echecsAuthentificationConsecutifs >= seuilEchecsAuthentificationConsecutifs {
            blocageJusqua = dateEchec.addingTimeInterval(dureeBlocageSecondes)
        }
    }

    public func signalerSuccesAuthentification() {
        echecsAuthentificationConsecutifs = 0
    }

    public func reinitialiserLimiteur() {
        echecsAuthentificationConsecutifs = 0
        nombreRejetsRapides = 0
        blocageJusqua = nil
        horodatagesFenetreGlissante.removeAll(keepingCapacity: false)
    }
}
