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
