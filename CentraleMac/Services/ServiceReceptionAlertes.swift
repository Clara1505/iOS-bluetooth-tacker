#if canImport(Network)
import Foundation
import Network

/// Implémentation du serveur de réception de la centrale Mac utilisant `Network.framework` en TCP (`MAC-1`, `MAC-6`, `MAC-8`).
///
/// Conforme à `docs/securite/PROTOCOLE.md` (§3 et §9), `docs/architecture/transport.md` (ARCH-2) et aux décisions de `MAC-1`/`MAC-6` :
/// - Écoute TCP locale via `NWListener` et annonce Bonjour `_antitracker._tcp`.
/// - Cadrage `[taille][type][corps]` avec rejet par type, sens, état et taille du corps avant tout CryptoKit (`D2`, `D3`, `E2`).
/// - **État tenu par connexion** (correction de RT4-F4, `PROTOCOLE.md` §9) :
///   - au plus **2 connexions simultanées**, dont au plus **1 authentifiée** ;
///   - une connexion qui n'envoie pas de trame valide dans les **10 s** est fermée ;
///   - ensuite, le délai d'inactivité n'est réarmé **que par une trame authentifiée** (`0x03` ou `0x05` acceptée),
///     jamais par une trame non authentifiée ;
///   - compteur de trames et fenêtre de débit propres à chaque connexion ;
///   - le vue-modèle rend un verdict sur chaque trame : une trame refusée coupe la connexion.
/// - Interdiction de l'interface cellulaire pour confiner le trafic au réseau local / hotspot (`F3`).
/// - Aucun déballage forcé (`!`, `try!`, `fatalError`) ni journalisation de données personnelles (`I2`).
public final class ServiceReceptionAlertes: ServiceReceptionAlertesProtocol {
    /// Type du service Bonjour annoncé sur le réseau local (hotspot).
    public static let typeServiceBonjour = "_antitracker._tcp"
    /// Nom du service Bonjour annoncé par la centrale Mac.
    public static let nomServiceBonjour = "CentraleAntiTraceur"
    /// Au plus 2 connexions simultanées : une pour l'iPhone, une pour un second client en cours d'identification
    /// (`PROTOCOLE.md` §9). Toute connexion supplémentaire est refusée tout de suite (`C1`, `C2`, `D2`).
    public static let nombreMaxConnexionsSimultanees = 2
    /// Au plus 1 connexion authentifiée à la fois : une nouvelle connexion qui s'authentifie remplace l'ancienne.
    public static let nombreMaxConnexionsAuthentifiees = 1
    /// Délai par défaut, en secondes, pour envoyer une première trame valide, puis entre deux trames authentifiées.
    public static let delaiMaxInactiviteSecondes: TimeInterval = 10.0
    /// Nombre maximal de trames acceptées par fenêtre de débit et par connexion (aligné sur le limiteur de `MAC-6`).
    public static let nombreMaxTramesParFenetreParDefaut = 10
    /// Largeur par défaut de la fenêtre de débit par connexion, en secondes.
    public static let dureeFenetreDebitSecondesParDefaut: TimeInterval = 1.0

    public var surChangementEtat: ((EtatServeurCentrale) -> Void)?
    public var surReceptionTrame: ((TypeTrameTCP, Data, @escaping (VerdictTrame) -> Void) -> Void)?
    public var surRejetTrame: ((ErreurTransportCentrale) -> Void)?

    /// État propre à une connexion. Modifié uniquement sur `fileReseau`.
    private final class Connexion {
        let id = UUID()
        let reseau: NWConnection
        /// Vrai après une trame `0x03` ou `0x05` acceptée par le vue-modèle.
        var authentifiee = false
        /// Vrai après la première trame valide (`0x01` ou `0x03` acceptée) : elle seule arme le délai d'inactivité,
        /// les suivantes non authentifiées ne le réarment pas (RT4-F4).
        var premiereTrameValideVue = false
        /// Tâche qui coupe la connexion à l'échéance courante.
        var echeance: DispatchWorkItem?
        /// Horodatages des trames reçues dans la fenêtre de débit courante.
        var horodatagesTrames: [Date] = []
        /// Date d'ouverture : sert à évincer la plus ancienne connexion sans trame acceptée.
        let ouverteLe = Date()

        init(reseau: NWConnection) { self.reseau = reseau }
    }

    /// File série dédiée aux opérations réseau de la centrale.
    private let fileReseau = DispatchQueue(label: "fr.epita.antitracker.centrale.reseau")
    /// Écouteur TCP `Network.framework`.
    private var ecouteur: NWListener?
    /// Connexions actives, par identifiant interne.
    private var connexions: [UUID: Connexion] = [:]
    /// Verrou protégeant `typesAcceptesProtege` : le vue-modèle l'écrit depuis le fil principal, la file réseau le lit.
    private let verrouTypesAcceptes = NSLock()
    /// Types de trames acceptés dans l'état courant. Vide par défaut : sans consigne du vue-modèle, tout est refusé.
    private var typesAcceptesProtege: Set<TypeTrameTCP> = []
    /// Mode local (démo) : n'accepter que le bouclage. Protégé par `verrouTypesAcceptes`.
    private var bouclageSeulementProtege = false
    /// Port TCP actuellement attribué à l'écouteur.
    private var portActuel: UInt16 = 0
    /// Port TCP souhaité (`.any` par défaut pour laisser macOS attribuer un port libre).
    private let portSouhaite: NWEndpoint.Port
    /// Délai d'inactivité de cette instance (10 s en production ; réduit uniquement par les tests).
    private let delaiInactiviteSecondes: TimeInterval
    /// Plafond de trames par fenêtre et par connexion.
    private let nombreMaxTramesParFenetre: Int
    /// Largeur de la fenêtre de débit par connexion.
    private let dureeFenetreDebitSecondes: TimeInterval

    /// Crée un service de réception TCP.
    ///
    /// - Parameters:
    ///   - port: Port TCP d'écoute (`.any` par défaut).
    ///   - delaiInactiviteSecondes: Délai de la première trame valide et d'inactivité (10 s par défaut, minimum 0,1 s).
    ///   - nombreMaxTramesParFenetre: Trames autorisées par fenêtre et par connexion (10 par défaut, minimum 1).
    ///   - dureeFenetreDebitSecondes: Largeur de la fenêtre de débit (1 s par défaut, minimum 0,1 s).
    public init(
        port: NWEndpoint.Port = .any,
        delaiInactiviteSecondes: TimeInterval = ServiceReceptionAlertes.delaiMaxInactiviteSecondes,
        nombreMaxTramesParFenetre: Int = ServiceReceptionAlertes.nombreMaxTramesParFenetreParDefaut,
        dureeFenetreDebitSecondes: TimeInterval = ServiceReceptionAlertes.dureeFenetreDebitSecondesParDefaut
    ) {
        self.portSouhaite = port
        self.delaiInactiviteSecondes = max(0.1, delaiInactiviteSecondes)
        self.nombreMaxTramesParFenetre = max(1, nombreMaxTramesParFenetre)
        self.dureeFenetreDebitSecondes = max(0.1, dureeFenetreDebitSecondes)
    }

    public var typesAcceptes: Set<TypeTrameTCP> {
        get { verrouTypesAcceptes.lock(); defer { verrouTypesAcceptes.unlock() }; return typesAcceptesProtege }
        set { verrouTypesAcceptes.lock(); typesAcceptesProtege = newValue; verrouTypesAcceptes.unlock() }
    }

    public var accepterSeulementLeBouclage: Bool {
        get { verrouTypesAcceptes.lock(); defer { verrouTypesAcceptes.unlock() }; return bouclageSeulementProtege }
        set { verrouTypesAcceptes.lock(); bouclageSeulementProtege = newValue; verrouTypesAcceptes.unlock() }
    }

    /// Démarre le serveur TCP (`NWListener`) et publie l'annonce Bonjour `_antitracker._tcp`.
    public func demarrerEcoute() {
        fileReseau.async { [weak self] in
            guard let self = self else { return }
            guard self.ecouteur == nil else { return }

            self.notifierEtat(.demarrage)

            let parametres = NWParameters.tcp
            // Confinement au réseau local / hotspot Wi-Fi uniquement.
            parametres.prohibitedInterfaceTypes = [.cellular]
            parametres.acceptLocalOnly = true

            let nouvelEcouteur: NWListener
            do {
                nouvelEcouteur = try NWListener(using: parametres, on: self.portSouhaite)
            } catch {
                self.notifierEtat(.erreur(description: "Impossible d'initialiser l'écouteur TCP local."))
                return
            }

            // Publication du service Bonjour sur le réseau local (hotspot).
            nouvelEcouteur.service = NWListener.Service(
                name: Self.nomServiceBonjour,
                type: Self.typeServiceBonjour
            )

            nouvelEcouteur.stateUpdateHandler = { [weak self] nouvelEtat in
                self?.gererChangementEtatEcouteur(nouvelEtat)
            }

            nouvelEcouteur.newConnectionHandler = { [weak self] nouvelleConnexion in
                self?.gererNouvelleConnexion(nouvelleConnexion)
            }

            self.ecouteur = nouvelEcouteur
            nouvelEcouteur.start(queue: self.fileReseau)
        }
    }

    /// Arrête l'écouteur TCP et ferme proprement toutes les connexions clientes en cours.
    public func arreterEcoute() {
        fileReseau.async { [weak self] in
            guard let self = self else { return }
            self.fermerInterne()
            self.notifierEtat(.arrete)
        }
    }

    // MARK: - Gestion interne du cycle de vie réseau

    /// Libère l'écouteur, annule les échéances et ferme toutes les connexions actives (à appeler sur `fileReseau`).
    private func fermerInterne() {
        for (_, connexion) in connexions {
            connexion.echeance?.cancel()
            connexion.reseau.stateUpdateHandler = nil
            connexion.reseau.cancel()
        }
        connexions.removeAll()

        ecouteur?.stateUpdateHandler = nil
        ecouteur?.newConnectionHandler = nil
        ecouteur?.cancel()
        ecouteur = nil
        portActuel = 0
    }

    /// Traite les transitions d'état du `NWListener`.
    private func gererChangementEtatEcouteur(_ etat: NWListener.State) {
        switch etat {
        case .setup, .waiting:
            notifierEtat(.demarrage)
        case .ready:
            let port = ecouteur?.port?.rawValue ?? 0
            portActuel = port
            notifierEtat(.enEcoute(port: port))
        case .failed:
            fermerInterne()
            notifierEtat(.erreur(description: "L'écouteur réseau a échoué et a été fermé en sécurité."))
        case .cancelled:
            fermerInterne()
            notifierEtat(.arrete)
        @unknown default:
            break
        }
    }

    /// Accepte une nouvelle connexion si le plafond de 2 connexions simultanées n'est pas atteint, arme son échéance
    /// de première trame valide (10 s) et lance la lecture du premier en-tête.
    private func gererNouvelleConnexion(_ nouvelle: NWConnection) {
        // Mode local : refus de tout ce qui ne vient pas du bouclage (en cas de doute sur l'origine, refus).
        if accepterSeulementLeBouclage, !Self.vientDuBouclage(nouvelle) {
            nouvelle.cancel()
            return
        }

        // Garde-fou contre un flood de connexions TCP simultanées (menace D2, C1, C2).
        // Quand les 2 places sont prises, on évince la plus ancienne connexion qui n'a encore envoyé AUCUNE trame
        // acceptée (PROTOCOLE.md §9) : un attaquant qui ouvre des connexions en silence ne bloque plus l'iPhone, et une
        // connexion qui a déjà fait accepter une trame (0x01 valide, authentifiée) n'est jamais évincée par un inconnu.
        if connexions.count >= Self.nombreMaxConnexionsSimultanees {
            let aEvincer = connexions.values
                .filter { !$0.premiereTrameValideVue }
                .min { $0.ouverteLe < $1.ouverteLe }
            guard let victime = aEvincer else {
                nouvelle.cancel()
                return
            }
            retirerConnexion(identifiant: victime.id)
        }

        let connexion = Connexion(reseau: nouvelle)
        connexions[connexion.id] = connexion
        let identifiant = connexion.id

        nouvelle.stateUpdateHandler = { [weak self] etatConnexion in
            guard let self = self else { return }
            switch etatConnexion {
            case .ready:
                self.notifierEtat(.clientConnecte(port: self.portActuel))
                self.armerEcheance(de: connexion)
                self.lireProchainEntete(de: connexion)
            case .failed, .cancelled:
                self.retirerConnexion(identifiant: identifiant)
            default:
                break
            }
        }

        nouvelle.start(queue: fileReseau)
    }

    /// Vrai si la connexion entrante vient du bouclage (`127.0.0.0/8`, `::1`, ou IPv4 sur IPv6 vers le bouclage).
    /// Origine inconnue = faux (échec en sécurité).
    private static func vientDuBouclage(_ connexion: NWConnection) -> Bool {
        guard case let .hostPort(hote, _) = connexion.endpoint else { return false }
        switch hote {
        case .ipv4(let adresse):
            return adresse.isLoopback
        case .ipv6(let adresse):
            if adresse.isLoopback { return true }
            return adresse.asIPv4?.isLoopback ?? false
        default:
            return false
        }
    }

    // MARK: - Échéance par connexion (RT4-F4, PROTOCOLE §9)

    /// (Ré)arme l'unique échéance de la connexion : à son terme, la connexion est coupée (`delaiInactiviteDepasse`).
    ///
    /// Appelée à l'ouverture (délai de la première trame valide), à la première trame valide, puis à chaque trame
    /// authentifiée. Elle n'est **jamais** appelée par une trame non authentifiée supplémentaire : c'est ce qui empêche
    /// un client non authentifié de garder sa place en envoyant une trame toutes les quelques secondes.
    private func armerEcheance(de connexion: Connexion) {
        connexion.echeance?.cancel()
        let identifiant = connexion.id
        let tache = DispatchWorkItem { [weak self] in
            guard let self = self, self.connexions[identifiant] != nil else { return }
            self.notifierRejet(.delaiInactiviteDepasse)
            self.retirerConnexion(identifiant: identifiant)
        }
        connexion.echeance = tache
        fileReseau.asyncAfter(deadline: .now() + delaiInactiviteSecondes, execute: tache)
    }

    /// Retire une connexion fermée, annule son échéance et met à jour l'état du serveur.
    private func retirerConnexion(identifiant: UUID) {
        guard let connexion = connexions.removeValue(forKey: identifiant) else { return }
        connexion.echeance?.cancel()
        connexion.reseau.stateUpdateHandler = nil
        connexion.reseau.cancel()

        if connexions.isEmpty, ecouteur != nil, portActuel > 0 {
            notifierEtat(.enEcoute(port: portActuel))
        }
    }

    /// Applique un verdict `acceptee` à la connexion selon le type de la trame (à appeler sur `fileReseau`).
    ///
    /// - `0x01` : première trame valide seulement → arme l'échéance d'inactivité ; une `0x01` suivante ne la réarme pas.
    /// - `0x03` et `0x05` : trame authentifiée → la connexion devient authentifiée, l'échéance est réarmée, et toute
    ///   autre connexion authentifiée est fermée (au plus une, `PROTOCOLE.md` §9).
    private func appliquerTrameAcceptee(type: TypeTrameTCP, sur connexion: Connexion) {
        switch type {
        case .demandeAppairage:
            if !connexion.premiereTrameValideVue {
                connexion.premiereTrameValideVue = true
                armerEcheance(de: connexion)
            }
        case .echangeECDHIPhone, .blocChiffre:
            connexion.premiereTrameValideVue = true
            if !connexion.authentifiee {
                connexion.authentifiee = true
                // Une seule connexion authentifiée : la nouvelle remplace l'ancienne (reconnexion de l'iPhone).
                let anciennes = connexions.values.filter { $0.authentifiee && $0.id != connexion.id }
                for ancienne in anciennes {
                    retirerConnexion(identifiant: ancienne.id)
                }
            }
            armerEcheance(de: connexion)
        case .reponseAppairage, .reponseECDHMac:
            break // jamais acceptés en réception : refusés avant d'arriver ici.
        }
    }

    /// Vrai si la connexion a déjà reçu `nombreMaxTramesParFenetre` trames dans la fenêtre courante (`D2`).
    private func debitDepasse(pour connexion: Connexion, maintenant: Date) -> Bool {
        let debut = maintenant.addingTimeInterval(-dureeFenetreDebitSecondes)
        connexion.horodatagesTrames.removeAll { $0 < debut }
        if connexion.horodatagesTrames.count >= nombreMaxTramesParFenetre { return true }
        connexion.horodatagesTrames.append(maintenant)
        return false
    }

    // MARK: - Lecture par préfixe de taille (Length-Prefix Framing, ARCH-2 & MAC-6)

    /// Étape 1 : lit exactement les 4 octets de l'en-tête de taille (`UInt32` Big-Endian), puis valide la taille.
    /// Aucun délai par lecture : l'échéance de la connexion borne l'ensemble (un envoi au compte-gouttes ne la prolonge pas).
    private func lireProchainEntete(de connexion: Connexion) {
        let tailleEntete = CadrageTrameTCP.tailleEntete

        connexion.reseau.receive(minimumIncompleteLength: tailleEntete, maximumLength: tailleEntete) {
            [weak self] donnees, _, estComplet, erreur in
            guard let self = self, self.connexions[connexion.id] != nil else { return }

            if erreur != nil {
                self.retirerConnexion(identifiant: connexion.id)
                return
            }

            guard let entete = donnees, !entete.isEmpty else {
                if estComplet {
                    self.retirerConnexion(identifiant: connexion.id)
                }
                return
            }

            // Validation immédiate de la taille N (2 <= N <= 64 Ko) avant toute lecture du corps (contre D2 / D3).
            let tailleTotale: Int
            do {
                tailleTotale = try CadrageTrameTCP.validerEnteteTaille(entete)
            } catch let erreurCadrage as ErreurTransportCentrale {
                self.notifierRejet(erreurCadrage)
                self.retirerConnexion(identifiant: connexion.id)
                return
            } catch {
                self.notifierRejet(.decodageEchoue)
                self.retirerConnexion(identifiant: connexion.id)
                return
            }

            self.lireType(tailleTotale: tailleTotale, de: connexion)
        }
    }

    /// Étape 2 : lit l'octet de type, puis le valide **avant** de lire le corps : type connu, sens iPhone → Mac,
    /// accepté dans l'état courant, taille du corps dans les bornes du type (`PROTOCOLE.md` §3.3, `D2`).
    /// Tout échec ferme la connexion sans réponse et sans appeler CryptoKit.
    private func lireType(tailleTotale: Int, de connexion: Connexion) {
        connexion.reseau.receive(minimumIncompleteLength: 1, maximumLength: 1) {
            [weak self] donnees, _, _, erreur in
            guard let self = self, self.connexions[connexion.id] != nil else { return }

            if erreur != nil {
                self.retirerConnexion(identifiant: connexion.id)
                return
            }
            guard let octets = donnees, octets.count == 1, let octetType = octets.first else {
                self.notifierRejet(.trameTronquee(attendu: tailleTotale, recu: 0))
                self.retirerConnexion(identifiant: connexion.id)
                return
            }

            let type: TypeTrameTCP
            do {
                type = try CadrageTrameTCP.validerType(
                    octetType, taille: tailleTotale, typesAcceptes: self.typesAcceptes
                )
            } catch let erreurCadrage as ErreurTransportCentrale {
                self.notifierRejet(erreurCadrage)
                self.retirerConnexion(identifiant: connexion.id)
                return
            } catch {
                self.notifierRejet(.decodageEchoue)
                self.retirerConnexion(identifiant: connexion.id)
                return
            }

            self.lireCorps(type: type, tailleCorps: tailleTotale - 1, de: connexion)
        }
    }

    /// Étape 3 : lit exactement `tailleCorps` octets (déjà bornés par le type), contrôle le débit de la connexion,
    /// transmet la trame au vue-modèle et **attend son verdict** avant de lire la trame suivante.
    private func lireCorps(type: TypeTrameTCP, tailleCorps: Int, de connexion: Connexion) {
        connexion.reseau.receive(minimumIncompleteLength: tailleCorps, maximumLength: tailleCorps) {
            [weak self] donnees, _, estComplet, erreur in
            guard let self = self, self.connexions[connexion.id] != nil else { return }

            if erreur != nil {
                self.retirerConnexion(identifiant: connexion.id)
                return
            }

            guard let corps = donnees, corps.count == tailleCorps else {
                let recu = donnees?.count ?? 0
                self.notifierRejet(.trameTronquee(attendu: tailleCorps, recu: recu))
                self.retirerConnexion(identifiant: connexion.id)
                return
            }

            // Fenêtre de débit propre à la connexion : un flood sur une connexion n'affecte pas les autres.
            if self.debitDepasse(pour: connexion, maintenant: Date()) {
                self.notifierRejet(.debitConnexionDepasse)
                self.retirerConnexion(identifiant: connexion.id)
                return
            }

            self.transmettreTrame(type: type, corps: corps, depuisConnexion: connexion, flotTermine: estComplet)
        }
    }

    /// Transmet la trame au vue-modèle et applique son verdict : `acceptee` met à jour l'état de la connexion puis
    /// relance la lecture ; `refusee` (ou absence de récepteur) coupe la connexion.
    private func transmettreTrame(type: TypeTrameTCP, corps: Data, depuisConnexion connexion: Connexion, flotTermine: Bool) {
        guard let recepteur = surReceptionTrame else {
            notifierRejet(.trameRefusee)
            retirerConnexion(identifiant: connexion.id)
            return
        }

        // Le verdict peut arriver depuis n'importe quel fil ; une seule réponse est prise en compte.
        let verrou = NSLock()
        var dejaRepondu = false
        recepteur(type, corps) { [weak self] verdict in
            verrou.lock()
            let premiereReponse = !dejaRepondu
            dejaRepondu = true
            verrou.unlock()
            guard premiereReponse, let self = self else { return }

            self.fileReseau.async {
                guard self.connexions[connexion.id] != nil else { return }
                switch verdict {
                case .refusee:
                    self.notifierRejet(.trameRefusee)
                    self.retirerConnexion(identifiant: connexion.id)
                case .acceptee:
                    self.terminerTraitementAccepte(type: type, reponse: nil, connexion: connexion, flotTermine: flotTermine)
                case .accepteeAvecReponse(let typeReponse, let corpsReponse):
                    self.terminerTraitementAccepte(
                        type: type, reponse: (typeReponse, corpsReponse), connexion: connexion, flotTermine: flotTermine
                    )
                }
            }
        }
    }

    /// Suite d'un verdict `acceptee` : met à jour l'état de la connexion, envoie la réponse éventuelle (types `0x02` ou
    /// `0x04` uniquement, sens Mac → iPhone), puis relance la lecture. Une réponse impossible à envoyer coupe la connexion.
    private func terminerTraitementAccepte(
        type: TypeTrameTCP,
        reponse: (type: TypeTrameTCP, corps: Data)?,
        connexion: Connexion,
        flotTermine: Bool
    ) {
        appliquerTrameAcceptee(type: type, sur: connexion)
        guard connexions[connexion.id] != nil else { return }

        if let reponse = reponse {
            guard !reponse.type.estRecevableParLeMac,
                  let trame = try? CadrageTrameTCP.encapsuler(type: reponse.type, corps: reponse.corps) else {
                // Une réponse d'un type du sens iPhone → Mac, ou hors bornes, est une erreur interne : on coupe.
                notifierRejet(.trameRefusee)
                retirerConnexion(identifiant: connexion.id)
                return
            }
            connexion.reseau.send(content: trame, completion: .contentProcessed { [weak self] erreur in
                guard let self = self else { return }
                self.fileReseau.async {
                    guard self.connexions[connexion.id] != nil else { return }
                    if erreur != nil || flotTermine {
                        self.retirerConnexion(identifiant: connexion.id)
                    } else {
                        self.lireProchainEntete(de: connexion)
                    }
                }
            })
            return
        }

        if flotTermine {
            retirerConnexion(identifiant: connexion.id)
        } else {
            lireProchainEntete(de: connexion)
        }
    }

    // MARK: - Notifications vers la couche Vue-Modèle

    private func notifierEtat(_ etat: EtatServeurCentrale) {
        surChangementEtat?(etat)
    }

    private func notifierRejet(_ erreur: ErreurTransportCentrale) {
        surRejetTrame?(erreur)
    }
}
#endif
