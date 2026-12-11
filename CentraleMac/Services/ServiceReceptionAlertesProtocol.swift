import Foundation

/// État courant du serveur de réception de la centrale Mac.
public enum EtatServeurCentrale: Equatable, Sendable {
    /// Le serveur n'est pas démarré.
    case arrete
    /// Le serveur est en cours d'initialisation.
    case demarrage
    /// Le serveur écoute sur le port TCP indiqué et annonce le service Bonjour.
    case enEcoute(port: UInt16)
    /// Un capteur iPhone est actuellement connecté au serveur TCP.
    case clientConnecte(port: UInt16)
    /// Le serveur a rencontré une erreur et s'est arrêté en sécurité.
    case erreur(description: String)
}

/// Erreurs liées au cadrage des trames TCP (*Length-Prefix Framing*) et au décodage des messages réseau.
///
/// Menaces STRIDE visées (`docs/architecture/transport.md`, ARCH-2) :
/// - `D2` : rejet immédiat des trames surdimensionnées avant toute allocation mémoire de taille `N`.
/// - `D3` : rejet sans plantage des trames vides, tronquées ou au format JSON invalide.
public enum ErreurTransportCentrale: Error, Equatable, Sendable {
    /// L'en-tête de taille ne contient pas exactement 4 octets.
    case enteteTailleIncomplet(Int)
    /// La taille annoncée est inférieure à 2 : il manque l'octet de type ou le corps (`PROTOCOLE.md` §3.1).
    case trameVide
    /// La taille annoncée dépasse le plafond de sécurité de 64 Ko (`65_536` octets).
    case trameTropGrande(UInt32)
    /// Le corps du message reçu ne correspond pas à la taille annoncée dans l'en-tête.
    case trameTronquee(attendu: Int, recu: Int)
    /// Un corps de trame est malformé ou ne correspond pas au schéma attendu (décodage fait après le cadrage).
    case decodageEchoue
    /// L'octet de type ne correspond à aucun type du protocole (`PROTOCOLE.md` §3.2).
    case typeInconnu(UInt8)
    /// Le type est du sens Mac → iPhone : le Mac ne reçoit jamais ce type (`PROTOCOLE.md` §3.3).
    case typeSensInterdit(TypeTrameTCP)
    /// Le type n'est pas accepté dans l'état courant de l'appairage ou du canal (`PROTOCOLE.md` §3.3 et §5).
    case typeHorsSequence(TypeTrameTCP)
    /// La taille du corps sort des bornes du type : refusée avant de lire le corps (`PROTOCOLE.md` §3.2, `D2`).
    case corpsHorsBornes(type: TypeTrameTCP, tailleCorps: Int)
    /// La connexion n'a pas envoyé de trame valide à temps, ou n'a pas été réarmée par une trame authentifiée
    /// (`PROTOCOLE.md` §9, `MAC-6`, `C2`, menace `D2`, correction de RT4-F4).
    case delaiInactiviteDepasse
    /// Le vue-modèle a refusé la trame (verdict `refusee`) : la connexion est coupée (`PROTOCOLE.md` §9).
    case trameRefusee
    /// Une même connexion a dépassé le nombre de trames autorisé par fenêtre de débit : elle est coupée (`D2`).
    case debitConnexionDepasse
    /// Le message a été rejeté par le filtre rapide ou le limiteur de débit (`MAC-6`, menaces `D2`, `E2`).
    case rejeteParLimiteurDebit(DecisionFiltrageRapide)
}

/// Types de trames TCP du protocole iPhone ↔ Mac (`docs/securite/PROTOCOLE.md` §3.2).
///
/// L'octet de type suit l'en-tête de taille. Le Mac n'accepte que les types de sens iPhone → Mac, et seulement
/// ceux que l'état courant autorise (§5) : tout autre type ferme la connexion sans appeler CryptoKit (`D2`, `E2`).
public enum TypeTrameTCP: UInt8, CaseIterable, Sendable {
    /// iPhone → Mac : JSON `DemandeAppairageIPhone`.
    case demandeAppairage = 0x01
    /// Mac → iPhone : JSON `ReponseAppairageMac` (jamais accepté en réception).
    case reponseAppairage = 0x02
    /// iPhone → Mac : JSON `MessageEchangeECDHIPhone`.
    case echangeECDHIPhone = 0x03
    /// Mac → iPhone : JSON `ReponseEchangeECDHMac` (jamais accepté en réception).
    case reponseECDHMac = 0x04
    /// iPhone → Mac : bloc AES-GCM combiné contenant un événement d'alerte signé.
    case blocChiffre = 0x05

    /// Vrai si le Mac peut recevoir ce type (sens iPhone → Mac).
    public var estRecevableParLeMac: Bool {
        switch self {
        case .demandeAppairage, .echangeECDHIPhone, .blocChiffre: return true
        case .reponseAppairage, .reponseECDHMac: return false
        }
    }

    /// Taille minimale du corps, en octets.
    public var tailleCorpsMin: Int {
        switch self {
        case .blocChiffre: return 29 // nonce (12) + au moins 1 octet chiffré + étiquette (16)
        default: return 1
        }
    }

    /// Taille maximale du corps, en octets : 1 024 pour un JSON de handshake, 65 535 pour un bloc chiffré.
    public var tailleCorpsMax: Int {
        switch self {
        case .blocChiffre: return Int(CadrageTrameTCP.tailleMaxMessage) - 1
        default: return 1_024
        }
    }

    /// Types que le Mac accepte selon l'état de l'appairage et du canal (`PROTOCOLE.md` §5, tableau d'états).
    ///
    /// - QR affiché : `0x01` seulement.
    /// - Attente de confirmation du code court : aucun (`0x03` refusé tant que l'utilisateur n'a pas confirmé).
    /// - Appairé, canal fermé ou verrouillé : `0x03`.
    /// - Appairé, canal ouvert : `0x05`, et `0x03` (nouvelle session).
    /// - Non appairé ou appairage rejeté : aucun (échec en sécurité).
    public static func typesAcceptes(appairage: EtatAppairageMac, canal: EtatCanalChiffreMac) -> Set<TypeTrameTCP> {
        switch appairage {
        case .qrCodeAffiche:
            return [.demandeAppairage]
        case .appaire:
            if case .ouvert = canal { return [.blocChiffre, .echangeECDHIPhone] }
            return [.echangeECDHIPhone]
        case .nonAppaire, .attenteConfirmationEmpreinte, .rejete:
            return []
        }
    }
}

/// Encodeur et décodeur sans état du cadrage TCP à préfixe de taille sur 4 octets (`UInt32` Big-Endian).
///
/// Conforme à `docs/architecture/transport.md` (§3.2, ARCH-2) :
/// ```
/// +------------------------------------+--------------------------------------------------+
/// | En-tête : Taille N (4 octets)      | Charge utile : type (1 octet) + corps (N − 1)    |
/// | UInt32 en Big-Endian (réseau)      | Type `TypeTrameTCP`, puis JSON ou bloc AES-GCM   |
/// +------------------------------------+--------------------------------------------------+
/// ```
/// `N` couvre le type et le corps : `2 ≤ N ≤ 65 536` (`docs/securite/PROTOCOLE.md` §3.1).
public enum CadrageTrameTCP {
    /// Taille exacte de l'en-tête de longueur (4 octets pour un `UInt32`).
    public static let tailleEntete = 4
    /// Plafond strict de sécurité par message : 64 Ko (`65_536` octets) contre la saturation mémoire (`D2`, `D3`).
    public static let tailleMaxMessage: UInt32 = 65_536
    /// Taille minimale annoncée : 1 octet de type + au moins 1 octet de corps.
    public static let tailleMinMessage: UInt32 = 2

    /// Encode une trame typée `[4 octets taille][1 octet type][corps]`, la taille couvrant type + corps.
    ///
    /// - Parameters:
    ///   - type: Le type de la trame.
    ///   - corps: Le corps de la trame (non vide).
    /// - Returns: La trame complète prête à être envoyée.
    /// - Throws: `ErreurTransportCentrale.trameVide` si le corps est vide,
    ///           `ErreurTransportCentrale.trameTropGrande` si type + corps dépasse 64 Ko.
    public static func encapsuler(type: TypeTrameTCP, corps: Data) throws -> Data {
        guard !corps.isEmpty else {
            throw ErreurTransportCentrale.trameVide
        }
        let taille = corps.count + 1
        guard taille <= Int(tailleMaxMessage) else {
            throw ErreurTransportCentrale.trameTropGrande(UInt32(clamping: taille))
        }

        var tailleBigEndian = UInt32(taille).bigEndian
        var trame = Data(bytes: &tailleBigEndian, count: tailleEntete)
        trame.append(type.rawValue)
        trame.append(corps)
        return trame
    }

    /// Lit et valide l'en-tête de 4 octets d'une trame TCP entrante.
    ///
    /// Cette fonction est appelée **avant** d'allouer ou de lire la charge utile sur la socket TCP,
    /// afin d'empêcher un attaquant sur le réseau local (`M2`) de provoquer un déni de service mémoire (`D2`).
    ///
    /// - Parameter entete: Les 4 premiers octets reçus sur la connexion TCP.
    /// - Returns: La taille validée `N` (comprise entre `2` et `65_536` octets, type + corps).
    /// - Throws: `ErreurTransportCentrale` si l'en-tête ne fait pas 4 octets, si `N < 2` ou si `N > 65_536`.
    public static func validerEnteteTaille(_ entete: Data) throws -> Int {
        guard entete.count == tailleEntete else {
            throw ErreurTransportCentrale.enteteTailleIncomplet(entete.count)
        }

        // Lecture sans alignement risqué ni force unwrap : assemblage explicite des 4 octets Big-Endian.
        let octets = [UInt8](entete)
        let taille: UInt32 =
            (UInt32(octets[0]) << 24) |
            (UInt32(octets[1]) << 16) |
            (UInt32(octets[2]) << 8)  |
            UInt32(octets[3])

        guard taille >= tailleMinMessage else {
            throw ErreurTransportCentrale.trameVide
        }
        guard taille <= tailleMaxMessage else {
            throw ErreurTransportCentrale.trameTropGrande(taille)
        }

        return Int(taille)
    }

    /// Valide l'octet de type d'une trame **avant** de lire son corps et avant toute opération CryptoKit (`PROTOCOLE.md` §3.3).
    ///
    /// Vérifie dans l'ordre : type connu, sens iPhone → Mac, type accepté dans l'état courant, taille du corps
    /// dans les bornes du type. Chaque échec ferme la connexion, sans réponse, et ne compte pas dans le limiteur.
    ///
    /// - Parameters:
    ///   - octetType: L'octet reçu juste après l'en-tête de taille.
    ///   - taille: La taille `N` validée par `validerEnteteTaille` (type + corps).
    ///   - typesAcceptes: Les types que l'état courant autorise (`TypeTrameTCP.typesAcceptes`).
    /// - Returns: Le type validé.
    /// - Throws: `ErreurTransportCentrale.typeInconnu`, `.typeSensInterdit`, `.typeHorsSequence` ou `.corpsHorsBornes`.
    public static func validerType(
        _ octetType: UInt8,
        taille: Int,
        typesAcceptes: Set<TypeTrameTCP>
    ) throws -> TypeTrameTCP {
        guard let type = TypeTrameTCP(rawValue: octetType) else {
            throw ErreurTransportCentrale.typeInconnu(octetType)
        }
        guard type.estRecevableParLeMac else {
            throw ErreurTransportCentrale.typeSensInterdit(type)
        }
        guard typesAcceptes.contains(type) else {
            throw ErreurTransportCentrale.typeHorsSequence(type)
        }
        let tailleCorps = taille - 1
        guard tailleCorps >= type.tailleCorpsMin, tailleCorps <= type.tailleCorpsMax else {
            throw ErreurTransportCentrale.corpsHorsBornes(type: type, tailleCorps: tailleCorps)
        }
        return type
    }
}

/// Verdict rendu par le vue-modèle au service réseau sur une trame reçue (`PROTOCOLE.md` §9).
///
/// Le service en tire l'état de chaque connexion : une trame de type `0x03` ou `0x05` **acceptée** authentifie la
/// connexion ; une trame **refusée** la coupe.
public enum VerdictTrame: Equatable, Sendable {
    /// La trame est valide (et authentifiée si elle est de type `0x03` ou `0x05`). Aucune réponse à envoyer.
    case acceptee
    /// La trame est valide et le Mac doit répondre sur la même connexion (`0x02` après `0x01`, `0x04` après `0x03`).
    /// Le service envoie la réponse avant de lire la trame suivante.
    case accepteeAvecReponse(type: TypeTrameTCP, corps: Data)
    /// La trame est refusée : la connexion est fermée.
    case refusee
}

/// Contrat abstrait du service de réception d'alertes côté Mac.
///
/// Conformément à `CLAUDE.md` (§7), chaque service est placé derrière un `protocol` afin de permettre
/// son remplacement par un bouchon (*mock*) dans les tests unitaires Swift Testing.
public protocol ServiceReceptionAlertesProtocol: AnyObject {
    /// Appelé à chaque changement d'état du serveur TCP.
    var surChangementEtat: ((EtatServeurCentrale) -> Void)? { get set }
    /// Appelé quand une trame a passé le cadrage : taille, type connu, sens, séquence et bornes du corps.
    /// Le corps n'est ni décodé ni authentifié à ce stade : c'est au vue-modèle et aux services crypto de le faire.
    ///
    /// Le récepteur **doit** appeler `verdict` une fois la trame traitée (depuis n'importe quel fil) : le service ne lit
    /// pas la trame suivante de cette connexion avant (`PROTOCOLE.md` §9). `acceptee` = trame valide ; `refusee` = la
    /// connexion est coupée. Sans récepteur, la trame est refusée (échec en sécurité).
    var surReceptionTrame: ((TypeTrameTCP, Data, @escaping (VerdictTrame) -> Void) -> Void)? { get set }
    /// Si vrai, seules les connexions venant du bouclage (`127.0.0.1`, `::1`) sont acceptées : mode local de la démo,
    /// où le QR porte `127.0.0.1` et où aucun appareil du hotspot ne doit pouvoir se connecter (`PROTOCOLE.md` §9).
    var accepterSeulementLeBouclage: Bool { get set }
    /// Types de trames que l'état courant autorise (`TypeTrameTCP.typesAcceptes`). Vide = tout est refusé.
    /// Le vue-modèle le met à jour à chaque changement d'état ; le service le lit sur sa file réseau.
    var typesAcceptes: Set<TypeTrameTCP> { get set }
    /// Appelé lorsqu'une trame invalide ou suspecte est rejetée en sécurité.
    var surRejetTrame: ((ErreurTransportCentrale) -> Void)? { get set }

    /// Démarre l'écoute réseau des alertes entrantes.
    func demarrerEcoute()
    /// Arrête l'écoute et ferme toutes les connexions actives.
    func arreterEcoute()
}
