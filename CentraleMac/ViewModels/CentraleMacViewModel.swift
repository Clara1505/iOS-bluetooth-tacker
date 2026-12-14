import Foundation
#if canImport(Observation)
import Observation
#endif

/// Motif ayant déclenché une purge complète de la centrale Mac (`MAC-7`).
public enum MotifPurgeCentrale: String, Equatable, Sendable {
    /// Purge déclenchée manuellement par l'utilisateur via le bouton de l'interface.
    case actionUtilisateur
    /// Purge déclenchée automatiquement lors de la fermeture de la fenêtre ou de l'application (`C3`).
    case fermetureApplication
}

/// Vue-Modèle de la centrale Mac (architecture MVVM, `MAC-1` à `MAC-7`).
///
/// Responsabilités :
/// - Piloter le service de réception réseau à travers `ServiceReceptionAlertesProtocol` (`MAC-1`).
/// - Piloter le service d'appairage par QR code et vérification d'empreinte à travers `ServiceAppairageCryptoProtocol` (`MAC-2`).
/// - Piloter le canal chiffré (ECDH éphémère, HKDF-SHA256 à 1 clé par sens, AES-256-GCM) à travers `ServiceCanalChiffreCryptoProtocol` (`MAC-3`).
/// - Piloter la vérification de signature ECDSA P-256 (Secure Enclave) et l'anti-rejeu (compteur, nonce, horodatage ±60 s)
///   à travers `ServiceEvenementsSignesCryptoProtocol` (`MAC-4`).
/// - Stocker l'historique des alertes **chiffré en `AES-256-GCM` en mémoire vive** à travers `ServiceHistoriqueChiffreCryptoProtocol` (`MAC-5`),
///   sans aucune écriture dans un fichier ni dans `UserDefaults` (`ARCH-7`, menace `I4`).
/// - Rejeter rapidement en `O(1)` tout message non authentifié ou en excès de débit avant d'invoquer CryptoKit
///   à travers `ServiceLimitationDebitProtocol` (`MAC-6`, menaces `D2`, `E2`).
/// - Fournir la purge immédiate en mémoire (historique chiffré + destruction de clé *crypto-shredding* + état anti-rejeu +
///   clés de session + clés d'appairage + limiteur de débit + arrêt réseau) sur action de l'utilisateur **et** à la fermeture de l'app (`MAC-7`, `I4`, `C3`).
#if canImport(Observation)
@Observable
#endif
public final class CentraleMacViewModel {
    /// Plafond de sécurité du nombre d'alertes gardées en mémoire vive pendant une séance (contre `D2`).
    public static let nombreMaxAlertesEnMemoire = 500
    /// Port par défaut utilisé pour l'affichage du QR code si l'écouteur n'a pas encore attribué de port dynamique.
    public static let portParDefautQR: UInt16 = 54321

    /// État courant du serveur de réception TCP.
    public private(set) var etatServeur: EtatServeurCentrale = .arrete
    /// État courant de l'appairage par QR code et de la vérification d'empreinte (`MAC-2`).
    public private(set) var etatAppairage: EtatAppairageMac = .nonAppaire {
        didSet {
            synchroniserTypesAcceptes()
            // Le fichier de démonstration n'existe que tant que le QR est affiché (voir `ExportQRDemo`).
            if case .qrCodeAffiche = etatAppairage {} else { exportQRDemo?.supprimer() }
        }
    }
    /// Export du QR vers un fichier temporaire pour le simulateur d'iPhone (démonstration). `nil` hors démonstration :
    /// la centrale n'écrit alors rien sur le disque (MAC-7).
    public var exportQRDemo: ExportQRDemo?
    /// État courant du canal chiffré ECDH + HKDF + AES-256-GCM (`MAC-3`).
    public private(set) var etatCanalChiffre: EtatCanalChiffreMac = .ferme {
        didSet { synchroniserTypesAcceptes() }
    }
    /// Dernier compteur anti-rejeu accepté pour un événement signé (`MAC-4`).
    public private(set) var dernierCompteurAntiRejeu: UInt64 = 0
    /// Nombre d'entrées actuellement chiffrées dans le coffre d'historique en mémoire (`MAC-5`).
    public private(set) var nombreEntreesHistoriqueChiffre: Int = 0
    /// Compteur du nombre de trames invalides ou suspectes rejetées en sécurité pendant la séance.
    public private(set) var nombreTramesRejetees: Int = 0
    /// Dernière décision de rejet rapide ou de limitation de débit (`MAC-6`).
    public private(set) var derniereDecisionFiltrageRapide: DecisionFiltrageRapide?
    /// Dernière erreur de transport relevée (sans aucune donnée personnelle ni identifiant brut, menace `I2`).
    public private(set) var derniereErreurTransport: ErreurTransportCentrale?
    /// Dernière erreur de vérification d'événement signé / anti-rejeu relevée (`MAC-4`).
    public private(set) var derniereErreurEvenementSigne: ErreurEvenementSigneCrypto?
    /// Dernière erreur d'intégrité du coffre d'historique chiffré relevée (`MAC-5`).
    public private(set) var derniereErreurHistoriqueChiffre: ErreurHistoriqueChiffreCrypto?
    /// Nombre total de purges complètes exécutées au cours du cycle de vie de l'application (`MAC-7`).
    public private(set) var nombrePurgesEffectuees: Int = 0
    /// Date de la dernière purge effectuée (`MAC-7`).
    public private(set) var dateDernierePurge: Date?
    /// Motif de la dernière purge effectuée (`actionUtilisateur` ou `fermetureApplication`, `MAC-7` / `C3`).
    public private(set) var dernierMotifPurge: MotifPurgeCentrale?

    /// Alertes déchiffrées à la volée depuis le coffre `AES-256-GCM` en RAM pour l'affichage SwiftUI (`MAC-1` + `MAC-5`).
    ///
    /// En cas d'altération d'une entrée chiffrée (`T3`/`T4`), le coffre échoue en sécurité et retourne une liste vide (`[]`).
    public var alertesRecues: [Alerte] {
        // L'accès à `nombreEntreesHistoriqueChiffre` permet à `@Observable` de rafraîchir automatiquement la vue SwiftUI.
        _ = nombreEntreesHistoriqueChiffre
        do {
            return try serviceHistoriqueChiffre.lireAlertesDechiffrees()
        } catch let erreurCoffre as ErreurHistoriqueChiffreCrypto {
            derniereErreurHistoriqueChiffre = erreurCoffre
            nombreEntreesHistoriqueChiffre = serviceHistoriqueChiffre.nombreEntreesChiffrees
            return []
        } catch {
            return []
        }
    }

    /// Service réseau injecté via son protocole (permet l'injection d'un bouchon dans les tests unitaires).
    private let serviceReception: ServiceReceptionAlertesProtocol
    /// Service cryptographique d'appairage par QR code injecté via son protocole (`MAC-2`).
    private let serviceAppairage: ServiceAppairageCryptoProtocol
    /// Service cryptographique de canal chiffré injecté via son protocole (`MAC-3`).
    private let serviceCanalChiffre: ServiceCanalChiffreCryptoProtocol
    /// Service cryptographique de vérification des événements signés et d'anti-rejeu (`MAC-4`).
    private let serviceEvenementsSignes: ServiceEvenementsSignesCryptoProtocol
    /// Service cryptographique du coffre d'historique chiffré en RAM (`MAC-5`).
    private let serviceHistoriqueChiffre: ServiceHistoriqueChiffreCryptoProtocol
    /// Service de rejet rapide des messages non authentifiés et de limitation de débit (`MAC-6`).
    private let serviceLimitationDebit: ServiceLimitationDebitProtocol
    /// Adresse de bouclage écrite dans le QR quand le Mac n'a aucune adresse réseau utilisable (mode démo locale).
    public static let adresseBouclageDemoLocale = "127.0.0.1"
    /// Vrai si le QR affiché porte l'adresse de bouclage : seul un client tournant sur ce Mac peut s'y connecter,
    /// pas un vrai iPhone (démo avec le client de simulation, `PROTOCOLE.md` §11).
    public private(set) var qrEnModeLocalSeulement = false {
        // Mode local : le service n'accepte alors que les connexions du bouclage (aucun appareil du hotspot).
        didSet { serviceReception.accepterSeulementLeBouclage = qrEnModeLocalSeulement }
    }
    /// Donne l'adresse IPv4 du Mac à écrire dans le QR code (injectable pour les tests ; `nil` = aucun réseau).
    private let fournisseurAdresseHote: () -> String?

    /// Initialise le Vue-Modèle avec les services de réception, d'appairage, de canal chiffré,
    /// de vérification d'événements signés, de coffre d'historique chiffré et de limitation de débit.
    public init(
        serviceReception: ServiceReceptionAlertesProtocol,
        serviceAppairage: ServiceAppairageCryptoProtocol = ServiceAppairageCrypto(),
        serviceCanalChiffre: ServiceCanalChiffreCryptoProtocol? = nil,
        serviceEvenementsSignes: ServiceEvenementsSignesCryptoProtocol? = nil,
        serviceHistoriqueChiffre: ServiceHistoriqueChiffreCryptoProtocol = ServiceHistoriqueChiffreCrypto(),
        // PROTOCOLE.md §9 (revue d'Aida, PR D) : pas de fenêtre de débit globale dans le vue-modèle. Un intrus qui se
        // reconnecte en boucle consommerait la fenêtre commune et ferait refuser le bloc légitime de l'iPhone. Le débit est
        // limité PAR CONNEXION par le service réseau (#105). Le limiteur ne garde ici que les contrôles d'état et de taille.
        serviceLimitationDebit: ServiceLimitationDebitProtocol = ServiceLimitationDebit(nombreMaxMessagesParFenetre: Int.max),
        fournisseurAdresseHote: @escaping () -> String? = { AdresseReseauLocale.adresseIPv4Principale() }
    ) {
        self.fournisseurAdresseHote = fournisseurAdresseHote
        self.serviceReception = serviceReception
        self.serviceAppairage = serviceAppairage
        let canal = serviceCanalChiffre ?? ServiceCanalChiffreCrypto(serviceAppairage: serviceAppairage)
        self.serviceCanalChiffre = canal
        let verificateurEvenements = serviceEvenementsSignes ?? ServiceEvenementsSignesCrypto(serviceAppairage: serviceAppairage)
        self.serviceEvenementsSignes = verificateurEvenements
        self.serviceHistoriqueChiffre = serviceHistoriqueChiffre
        self.serviceLimitationDebit = serviceLimitationDebit
        self.etatAppairage = serviceAppairage.etat
        self.etatCanalChiffre = canal.etat
        self.dernierCompteurAntiRejeu = verificateurEvenements.dernierCompteurAccepte
        self.nombreEntreesHistoriqueChiffre = serviceHistoriqueChiffre.nombreEntreesChiffrees
        configurerRappelsService()
    }

    deinit {
        // Filet de sécurité supplémentaire (C3, I4) : purge des structures et destruction des clés à la désallocation.
        serviceLimitationDebit.reinitialiserLimiteur()
        serviceHistoriqueChiffre.purgerHistoriqueEtCle(regenererNouvelleCle: false)
        serviceEvenementsSignes.reinitialiserEtatAntiRejeu()
        serviceCanalChiffre.purgerCanalEnMemoire()
        serviceAppairage.purgerClesEnMemoire()
        serviceReception.arreterEcoute()
    }

    /// Démarre l'écoute des alertes entrantes sur le réseau local.
    public func demarrerCentrale() {
        serviceReception.demarrerEcoute()
    }

    /// Arrête l'écoute réseau de la centrale.
    public func arreterCentrale() {
        serviceReception.arreterEcoute()
    }

    // MARK: - Actions d'appairage par QR code (MAC-2)

    /// Génère une nouvelle clé d'identité P-256 en RAM et affiche le QR code d'appairage (`MAC-2`).
    /// Toute régénération de QR code ferme également le canal chiffré et réinitialise le compteur anti-rejeu et le limiteur.
    public func genererQRCodeAppairage() {
        serviceLimitationDebit.reinitialiserLimiteur()
        derniereDecisionFiltrageRapide = nil
        serviceEvenementsSignes.reinitialiserEtatAntiRejeu()
        dernierCompteurAntiRejeu = serviceEvenementsSignes.dernierCompteurAccepte
        serviceCanalChiffre.purgerCanalEnMemoire()
        etatCanalChiffre = serviceCanalChiffre.etat

        let port = portEcouteActif ?? Self.portParDefautQR
        // Sans adresse IPv4 utilisable (ex. hotspot IPv6 seul), le QR porte l'adresse de bouclage et l'écran le dit :
        // la démo avec le client de simulation (sur ce Mac) reste possible, un vrai iPhone ne pourrait pas se connecter.
        let adresseReseau = fournisseurAdresseHote()
        qrEnModeLocalSeulement = (adresseReseau == nil)
        let adresseHote = adresseReseau ?? Self.adresseBouclageDemoLocale
        do {
            _ = try serviceAppairage.demarrerNouvelAppairage(
                nomService: "CentraleAntiTraceur",
                adresseHote: adresseHote,
                port: port
            )
            etatAppairage = serviceAppairage.etat
            if case .qrCodeAffiche(let chargeQR, _) = etatAppairage {
                exportQRDemo?.ecrire(chargeQR)
            }
        } catch {
            etatAppairage = .rejete(raison: "Impossible de générer le QR code d'appairage.")
        }
    }

    /// Reçoit et vérifie une demande d'appairage d'un iPhone (`MAC-2`, contre `S1`, `S2`).
    ///
    /// - Parameter demande: La demande signée de l'iPhone.
    /// - Returns: La réponse signée du Mac, ou `nil` si la vérification échoue en sécurité.
    @discardableResult
    public func recevoirDemandeAppairage(_ demande: DemandeAppairageIPhone) -> ReponseAppairageMac? {
        do {
            let reponse = try serviceAppairage.traiterDemandeAppairageIPhone(demande)
            etatAppairage = serviceAppairage.etat
            return reponse
        } catch {
            etatAppairage = serviceAppairage.etat
            nombreTramesRejetees += 1
            return nil
        }
    }

    /// Confirme que le code court à 6 chiffres et l'empreinte affichés sur le Mac correspondent à ceux de l'iPhone (`S4`, `E2`).
    public func confirmerAppairage() {
        do {
            try serviceAppairage.confirmerEmpreinteParUtilisateur()
            etatAppairage = serviceAppairage.etat
        } catch {
            etatAppairage = serviceAppairage.etat
        }
    }

    /// Refuse l'appairage si le code court affiché sur le Mac diffère de celui de l'iPhone (`S4`, `E2`).
    public func refuserAppairage() {
        serviceLimitationDebit.reinitialiserLimiteur()
        derniereDecisionFiltrageRapide = nil
        serviceEvenementsSignes.reinitialiserEtatAntiRejeu()
        dernierCompteurAntiRejeu = serviceEvenementsSignes.dernierCompteurAccepte
        serviceCanalChiffre.purgerCanalEnMemoire()
        etatCanalChiffre = serviceCanalChiffre.etat
        serviceAppairage.refuserEmpreinteParUtilisateur()
        etatAppairage = serviceAppairage.etat
    }

    // MARK: - Actions du canal chiffré (MAC-3), Événements signés (MAC-4) et Rejet rapide / Limitation de débit (MAC-6)

    /// Établit le canal chiffré à partir du message d'échange ECDH signé de l'iPhone (`MAC-3`, contre `S1`, `I1`, `E2`),
    /// et remet à zéro le compteur anti-rejeu pour cette nouvelle session (`MAC-4`).
    /// Le limiteur de débit n'est PAS remis à zéro ici : un échange de clés (même un ancien échange rejoué) ne doit pas
    /// lever un blocage en cours (revue d'Aida, PR #81). Il l'est par la purge, le refus et la régénération du QR code.
    ///
    /// - Parameter messageECDH: La clé publique ECDH éphémère de l'iPhone et sa signature ECDSA P-256.
    /// - Returns: La réponse ECDH signée du Mac, ou `nil` si l'échange est refusé en sécurité.
    @discardableResult
    public func ouvrirCanalChiffre(_ messageECDH: MessageEchangeECDHIPhone) -> ReponseEchangeECDHMac? {
        do {
            let reponse = try serviceCanalChiffre.etablirCanalDepuisMessageIPhone(messageECDH)
            // RT4-F1 : l'anti-rejeu n'est remis à zéro qu'APRÈS un échange réussi (nouvelle session, compteur repart à 1).
            // Avant, un échange invalide remettait le compteur à zéro sans changer de session : un ancien événement valide
            // de la session en cours pouvait alors être rejoué.
            serviceEvenementsSignes.reinitialiserEtatAntiRejeu()
            dernierCompteurAntiRejeu = serviceEvenementsSignes.dernierCompteurAccepte
            etatCanalChiffre = serviceCanalChiffre.etat
            return reponse
        } catch {
            etatCanalChiffre = serviceCanalChiffre.etat
            nombreTramesRejetees += 1
            return nil
        }
    }

    /// Filtre rapidement en `O(1)` le message entrant (`MAC-6` : état d'appairage, état du canal, taille, débit, seuil d'échecs),
    /// puis déchiffre le bloc `AES-256-GCM` (`MAC-3`), vérifie sa signature `P-256 ECDSA` et ses 3 règles anti-rejeu (`MAC-4`),
    /// et enfin le rechiffre dans le coffre d'historique en RAM (`MAC-5`).
    ///
    /// - Parameters:
    ///   - blocAESGCM: Le bloc AES-GCM combiné contenant l'`EvenementAlerteSigne`.
    ///   - dateReferenceMac: L'heure courante du Mac (`Date()` par défaut).
    /// - Returns: `true` si l'événement est autorisé, authentifié, frais et ajouté à l'historique ; `false` s'il est rejeté.
    @discardableResult
    public func recevoirEvenementSigneEtChiffre(
        _ blocAESGCM: Data,
        dateReferenceMac: Date = Date()
    ) -> Bool {
        // 1. Rejet rapide pré-cryptographique et contrôle de débit en O(1) (MAC-6 : contre D2, E2, D3).
        let decision = serviceLimitationDebit.evaluerMessageEntrant(
            tailleOctets: blocAESGCM.count,
            estPairAppaire: serviceAppairage.estAppaire,
            estCanalOuvert: serviceCanalChiffre.estOuvert,
            dateReception: dateReferenceMac
        )
        guard decision == .autorise else {
            derniereDecisionFiltrageRapide = decision
            derniereErreurTransport = .rejeteParLimiteurDebit(decision)
            nombreTramesRejetees += 1
            return false
        }

        // 2. Déchiffrement AES-256-GCM (MAC-3) + vérification de signature ECDSA P-256 et anti-rejeu (MAC-4).
        do {
            let alerte = try serviceEvenementsSignes.dechiffrerEtVerifierEvenement(
                blocChiffreAESGCM: blocAESGCM,
                via: serviceCanalChiffre,
                dateReferenceMac: dateReferenceMac
            )
            serviceLimitationDebit.signalerSuccesAuthentification()
            derniereDecisionFiltrageRapide = .autorise
            dernierCompteurAntiRejeu = serviceEvenementsSignes.dernierCompteurAccepte
            derniereErreurEvenementSigne = nil
            enregistrerAlerteEnMemoire(alerte)
            return true
        } catch {
            nombreTramesRejetees += 1
            if let erreurSigne = error as? ErreurEvenementSigneCrypto {
                derniereErreurEvenementSigne = erreurSigne
            }
            // Seule une vraie falsification (échec AES-GCM ou signature invalide) compte vers le blocage temporaire.
            // Un rejeu est un vrai message, déchiffré sans erreur, puis refusé par l'anti-rejeu : s'il comptait, un espion
            // du réseau bloquerait la session légitime en rejouant une trame capturée (revue d'Aida, PR #81).
            // PROTOCOLE.md §9 : plus de blocage global après des falsifications (un attaquant qui se reconnecte aurait bloqué
            // l'iPhone, en boucle). La sanction est la coupure de la connexion fautive, par le verdict `refusee` du service
            // réseau. Les falsifications restent comptées (`nombreTramesRejetees`), sans toucher au limiteur.
            // Pas de purge des clés : le canal reste ouvert pour l'iPhone légitime.
            return false
        }
    }

    // MARK: - Purge de fin de séance (MAC-7, menace I4, remarque C3)

    /// Indique si la centrale ne contient plus aucune donnée sensible ni clé de session/appairage en mémoire vive (`MAC-7`).
    public var estSessionTotalementPurgee: Bool {
        serviceHistoriqueChiffre.nombreEntreesChiffrees == 0 &&
        nombreEntreesHistoriqueChiffre == 0 &&
        dernierCompteurAntiRejeu == 0 &&
        serviceEvenementsSignes.dernierCompteurAccepte == 0 &&
        serviceEvenementsSignes.nombreNoncesVus == 0 &&
        !serviceCanalChiffre.estOuvert &&
        etatCanalChiffre == .ferme &&
        !serviceAppairage.estAppaire &&
        serviceAppairage.clePubliqueIPhoneAppaire == nil &&
        serviceAppairage.clePubliqueIdentiteMac == nil &&
        etatAppairage == .nonAppaire &&
        serviceLimitationDebit.echecsAuthentificationConsecutifs == 0
    }

    /// Purge intégralement l'historique chiffré (en détruisant sa clé AES-256 par *crypto-shredding*),
    /// l'état anti-rejeu (compteur et nonces), le limiteur de débit, les clés de session du canal chiffré,
    /// les clés d'appairage et les compteurs en mémoire vive (`MAC-5` + `MAC-6` + `MAC-7`).
    ///
    /// Menace STRIDE visée : `I4` (aucune donnée ni clé laissée à l'utilisateur suivant du Mac prêté).
    ///
    /// - Parameters:
    ///   - motif: Motif de la purge (`.actionUtilisateur` par défaut, ou `.fermetureApplication`).
    ///   - arreterReseau: Si `true`, ferme également l'écouteur TCP et toutes les connexions actives.
    public func purgerHistoriqueSession(
        motif: MotifPurgeCentrale = .actionUtilisateur,
        arreterReseau: Bool = false
    ) {
        // 1. Destruction de la clé AES-256 de l'historique et vidage des blocs chiffrés en RAM (MAC-5 / MAC-7).
        let regenererCleCoffre = (motif == .actionUtilisateur)
        serviceHistoriqueChiffre.purgerHistoriqueEtCle(regenererNouvelleCle: regenererCleCoffre)
        nombreEntreesHistoriqueChiffre = serviceHistoriqueChiffre.nombreEntreesChiffrees
        nombreTramesRejetees = 0
        derniereDecisionFiltrageRapide = nil
        derniereErreurTransport = nil
        derniereErreurEvenementSigne = nil
        derniereErreurHistoriqueChiffre = nil

        // 2. Réinitialisation du limiteur de débit et du compteur d'échecs d'authentification (MAC-6).
        serviceLimitationDebit.reinitialiserLimiteur()

        // 3. Réinitialisation du compteur anti-rejeu et de la table des nonces en RAM (MAC-4).
        serviceEvenementsSignes.reinitialiserEtatAntiRejeu()
        dernierCompteurAntiRejeu = serviceEvenementsSignes.dernierCompteurAccepte

        // 4. Destruction des clés symétriques directionnelles AES-256 en RAM (MAC-3).
        serviceCanalChiffre.purgerCanalEnMemoire()
        etatCanalChiffre = serviceCanalChiffre.etat

        // 5. Destruction de la clé privée d'identité du Mac, de la clé publique de l'iPhone et du QR code en RAM (MAC-2).
        serviceAppairage.purgerClesEnMemoire()
        qrEnModeLocalSeulement = false
        etatAppairage = serviceAppairage.etat

        // 6. Nettoyage défensif des caches volatiles du processus sur le Mac prêté (I4).
        URLCache.shared.removeAllCachedResponses()
        if let identifiantBundle = Bundle.main.bundleIdentifier {
            UserDefaults.standard.removePersistentDomain(forName: identifiantBundle)
        }

        // 7. Arrêt optionnel de l'écouteur TCP (systématique lors de la fermeture de l'app).
        if arreterReseau {
            serviceReception.arreterEcoute()
            etatServeur = .arrete
        }

        // 8. Traçabilité de la purge en mémoire pour confirmation visuelle dans l'interface.
        nombrePurgesEffectuees += 1
        dateDernierePurge = Date()
        dernierMotifPurge = motif
    }

    /// Déclenche la purge complète de fin de séance lors de la fermeture de la fenêtre ou de l'application (`MAC-7`, `C3`).
    ///
    /// Coupe l'écouteur TCP et détruit l'intégralité de l'historique chiffré et des clés en mémoire vive.
    public func purgerLorsDeLaFermeture() {
        exportQRDemo?.supprimer()
        purgerHistoriqueSession(motif: .fermetureApplication, arreterReseau: true)
    }

    /// Retourne les alertes filtrées selon un niveau de gravité optionnel (`nil` retourne tout l'historique).
    ///
    /// - Parameter niveau: Niveau à filtrer (`info`, `alerte`, `critique`) ou `nil`.
    /// - Returns: Les alertes correspondantes, de la plus récente à la plus ancienne.
    public func alertesFiltrees(par niveau: NiveauAlerte?) -> [Alerte] {
        let toutes = alertesRecues
        guard let niveau = niveau else {
            return toutes
        }
        return toutes.filter { $0.niveau == niveau }
    }

    // MARK: - Liaison interne avec le service réseau

    /// Port TCP actif de l'écouteur s'il est démarré.
    private var portEcouteActif: UInt16? {
        switch etatServeur {
        case .enEcoute(let port), .clientConnecte(let port):
            return port > 0 ? port : nil
        case .arrete, .demarrage, .erreur:
            return nil
        }
    }

    /// Régénère le QR code affiché s'il ne correspond plus au port d'écoute.
    ///
    /// Un QR généré **avant** le démarrage de la centrale porte le port par défaut ; une fois l'écoute démarrée sur un autre
    /// port, ce QR est inutilisable mais resterait affiché (un iPhone obtiendrait « centrale injoignable »). Seul un QR
    /// encore en attente de scan est remplacé : un appairage en cours (code court affiché) n'est jamais interrompu.
    private func regenererQRSiPortPerime() {
        guard case .qrCodeAffiche(let chargeQR, _) = etatAppairage,
              let port = portEcouteActif,
              chargeQR.port != port else { return }
        genererQRCodeAppairage()
    }

    /// Relie les événements du service réseau à l'état en mémoire du Vue-Modèle.
    private func configurerRappelsService() {
        serviceReception.surChangementEtat = { [weak self] nouvelEtat in
            guard let self = self else { return }
            self.executerSurFilPrincipal {
                self.etatServeur = nouvelEtat
                self.regenererQRSiPortPerime()
            }
        }

        // Trames acceptées par le cadrage (type, sens, état, bornes) : décodées et traitées par les services crypto,
        // sur le fil principal (le vue-modèle est observé par SwiftUI). Le verdict est rendu au service réseau.
        serviceReception.surReceptionTrame = { [weak self] type, corps, verdict in
            guard let self = self else {
                verdict(.refusee)
                return
            }
            self.executerSurFilPrincipal {
                verdict(self.traiterTrameRecue(type: type, corps: corps))
            }
        }
        synchroniserTypesAcceptes()

        serviceReception.surRejetTrame = { [weak self] erreur in
            guard let self = self else { return }
            self.executerSurFilPrincipal {
                self.nombreTramesRejetees += 1
                self.derniereErreurTransport = erreur
            }
        }
    }

    /// Traite une trame qui a passé le cadrage et retourne le verdict pour le service réseau (`PROTOCOLE.md` §5, §9).
    ///
    /// Le filtre de types du service n'est qu'un tri préalable (`PROTOCOLE.md` §3.3) : les services crypto revérifient
    /// toujours l'état (appairage, QR expiré, canal ouvert). Toute erreur de décodage ou de vérification donne `refusee`,
    /// donc la coupure de la connexion, sans message d'erreur renvoyé à l'émetteur.
    ///
    /// - `0x01` : décode `DemandeAppairageIPhone`, vérifie, répond `0x02` (`ReponseAppairageMac`).
    /// - `0x03` : décode `MessageEchangeECDHIPhone`, ouvre le canal, répond `0x04` (`ReponseEchangeECDHMac`).
    /// - `0x05` : déchiffre, vérifie la signature et l'anti-rejeu, enregistre l'alerte ; pas de réponse.
    func traiterTrameRecue(type: TypeTrameTCP, corps: Data) -> VerdictTrame {
        switch type {
        case .demandeAppairage:
            guard let demande = decoderCorpsJSON(DemandeAppairageIPhone.self, depuis: corps),
                  let reponse = recevoirDemandeAppairage(demande),
                  let json = encoderCorpsJSON(reponse) else {
                return .refusee
            }
            return .accepteeAvecReponse(type: .reponseAppairage, corps: json)

        case .echangeECDHIPhone:
            guard let message = decoderCorpsJSON(MessageEchangeECDHIPhone.self, depuis: corps),
                  let reponse = ouvrirCanalChiffre(message),
                  let json = encoderCorpsJSON(reponse) else {
                return .refusee
            }
            return .accepteeAvecReponse(type: .reponseECDHMac, corps: json)

        case .blocChiffre:
            return recevoirEvenementSigneEtChiffre(corps) ? .acceptee : .refusee

        case .reponseAppairage, .reponseECDHMac:
            // Types du sens Mac → iPhone : déjà refusés par le cadrage, jamais acceptés ici (défense en profondeur).
            return .refusee
        }
    }

    /// Décode un corps JSON (`PROTOCOLE.md` §1 : `Data` en Base64) ; compte un rejet et retourne `nil` si le format est invalide.
    private func decoderCorpsJSON<T: Decodable>(_ type: T.Type, depuis corps: Data) -> T? {
        do {
            return try JSONDecoder().decode(type, from: corps)
        } catch {
            nombreTramesRejetees += 1
            derniereErreurTransport = .decodageEchoue
            return nil
        }
    }

    /// Encode une réponse en JSON (clés triées, `PROTOCOLE.md` §1) ; `nil` en cas d'échec interne.
    private func encoderCorpsJSON<T: Encodable>(_ valeur: T) -> Data? {
        let encodeur = JSONEncoder()
        encodeur.outputFormatting = [.sortedKeys]
        return try? encodeur.encode(valeur)
    }

    /// Donne au service réseau la liste des types de trames autorisés par l'état d'appairage et de canal
    /// (`PROTOCOLE.md` §5). Appelé à chaque changement de l'un des deux états : le service refuse le reste avant CryptoKit.
    private func synchroniserTypesAcceptes() {
        serviceReception.typesAcceptes = TypeTrameTCP.typesAcceptes(appairage: etatAppairage, canal: etatCanalChiffre)
    }

    /// Exécute la mise à jour d'état directement si l'appel est déjà sur le thread principal (ex. tests unitaires),
    /// ou la bascule sur `DispatchQueue.main` si elle provient de la file réseau en arrière-plan.
    private func executerSurFilPrincipal(_ action: @escaping () -> Void) {
        if Thread.isMainThread {
            action()
        } else {
            DispatchQueue.main.async(execute: action)
        }
    }

    /// Chiffre et ajoute une alerte validée en tête du coffre d'historique en mémoire (`MAC-5`).
    ///
    /// Visibilité `internal` (et non `private`) uniquement pour que les tests du module (`@testable`) puissent
    /// tester l'historique sans passer par le canal chiffré. Elle n'est appelée en production que depuis
    /// `recevoirEvenementSigneEtChiffre`, après authentification AES-GCM, signature ECDSA et contrôles anti-rejeu.
    func enregistrerAlerteEnMemoire(_ alerte: Alerte) {
        do {
            let ajoutee = try serviceHistoriqueChiffre.ajouterAlerteChiffree(alerte)
            if ajoutee {
                nombreEntreesHistoriqueChiffre = serviceHistoriqueChiffre.nombreEntreesChiffrees
                derniereErreurHistoriqueChiffre = nil
            }
        } catch let erreurCoffre as ErreurHistoriqueChiffreCrypto {
            derniereErreurHistoriqueChiffre = erreurCoffre
            nombreEntreesHistoriqueChiffre = serviceHistoriqueChiffre.nombreEntreesChiffrees
        } catch {
            nombreEntreesHistoriqueChiffre = serviceHistoriqueChiffre.nombreEntreesChiffrees
        }
    }
}
