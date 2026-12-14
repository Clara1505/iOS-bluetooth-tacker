//
//  LiaisonCentraleVueModele.swift
//  IOSBluetoothTracker
//

import AntiTraceurPartage
import Foundation

/// Ce dont le vue-modèle a besoin d'une session avec la centrale. `SessionCentrale` s'y conforme ;
/// les tests utilisent un faux.
@MainActor
protocol SessionVersCentrale: AnyObject {
    var canalOuvert: Bool { get }
    /// Vrai tant que la connexion existe et n'a pas été coupée par la centrale ou le réseau.
    var estConnectee: Bool { get }
    /// Secondes depuis la dernière trame envoyée à la centrale (`nil` sans canal) : sert à reconnaître une fermeture normale.
    var secondesDepuisDerniereTrame: TimeInterval? { get }
    func appairer() async throws -> String
    func ouvrirCanal() async throws
    func envoyerAlerte(_ alerte: Alerte) async throws
    func rafraichirCanalSiInactif() async throws
    func terminer()
}

extension SessionCentrale: SessionVersCentrale {}

/// Étape de la liaison avec la centrale, affichée à l'utilisateur.
enum EtatLiaison: Equatable {
    /// Pas de centrale : rien n'est envoyé, le contrôle de sécurité marche seul.
    case aucune
    /// La caméra lit le QR code affiché sur le Mac.
    case scan
    /// Appairage en cours (demande signée, preuve du Mac).
    case connexion
    /// Le code court est affiché : à comparer avec le Mac, puis à confirmer **sur le Mac**.
    case attenteConfirmation(code: String)
    /// Ouverture du canal chiffré en cours.
    case ouvertureCanal
    /// Canal ouvert : les alertes d'un contrôle partent vers la centrale.
    case connectee
    /// La connexion a été perdue (appairage conservé) : on peut se reconnecter.
    case coupee(message: String)
    /// L'appairage a échoué : il faut recommencer.
    case erreur(message: String)
}

/// Vue-modèle de la liaison avec la centrale : scan du QR, appairage, canal, envoi des alertes d'un contrôle.
///
/// Aucune cryptographie ici : tout passe par `SessionCentrale` (bibliothèque partagée relue par Aida).
/// Rien n'est enregistré : après un redémarrage de l'app, l'appairage est à refaire (I4).
@MainActor
final class LiaisonCentraleVueModele: ObservableObject {
    /// Écart entre deux alertes, en secondes : la centrale accepte 10 trames par seconde et par connexion.
    nonisolated static let ecartEntreAlertes: TimeInterval = 0.2

    @Published private(set) var etat: EtatLiaison = .aucune
    /// Résumé du dernier envoi (« 3 alertes envoyées à la centrale »), ou `nil`.
    @Published private(set) var dernierEnvoi: String?
    /// Vrai pendant l'envoi des alertes d'un contrôle.
    @Published private(set) var envoiEnCours = false
    /// Message affiché sous le code court quand la confirmation a échoué mais que l'appairage est conservé, ou `nil`.
    @Published private(set) var avisConfirmation: String?
    /// Dernier code court affiché, gardé pour le rétablir si la confirmation échoue.
    private var codeCourtCourant: String?

    private let fabriqueSession: @MainActor (ChargeUtileQRAppairage) -> SessionVersCentrale
    private let ecart: TimeInterval
    private let intervalleSurveillance: TimeInterval
    private var session: SessionVersCentrale?
    private var surveillance: Task<Void, Never>?

    /// - Parameters:
    ///   - fabriqueSession: crée la session pour la centrale décrite par le QR (la vraie en production).
    ///   - ecart: écart entre deux alertes, en secondes (0 dans les tests).
    ///   - intervalleSurveillance: délai entre deux vérifications de la connexion, en secondes.
    init(
        fabriqueSession: @escaping @MainActor (ChargeUtileQRAppairage) -> SessionVersCentrale = {
            SessionCentrale(charge: $0, identite: ServiceIdentiteIPhone())
        },
        ecart: TimeInterval = LiaisonCentraleVueModele.ecartEntreAlertes,
        intervalleSurveillance: TimeInterval = 1
    ) {
        self.fabriqueSession = fabriqueSession
        self.ecart = ecart
        self.intervalleSurveillance = intervalleSurveillance
    }

    // MARK: - Appairage

    /// Ouvre la caméra pour lire le QR code de la centrale.
    func commencerScan() {
        guard !envoiEnCours else { return }
        oublierSession()
        dernierEnvoi = nil
        etat = .scan
    }

    /// La caméra n'est pas utilisable (permission refusée, pas de caméra).
    func cameraIndisponible(_ erreur: ErreurLecteurQR) {
        switch erreur {
        case .permissionRefusee:
            etat = .erreur(message: "L'accès à la caméra est refusé. Autorisez-le dans Réglages pour scanner le QR code.")
        case .cameraIndisponible:
            etat = .erreur(message: "La caméra n'est pas disponible sur cet appareil.")
        }
    }

    /// Un QR code a été lu : il est validé (format, taille, adresse IPv4), puis l'appairage commence.
    /// - Parameter octets: contenu du QR, déjà borné à 1 024 octets par le lecteur.
    func qrLu(_ octets: Data) async {
        guard etat == .scan else { return }
        let charge: ChargeUtileQRAppairage
        do {
            charge = try ChargeUtileQRAppairage.decoderDepuisQRCode(octets)
        } catch {
            etat = .erreur(message: "Ce QR code n'est pas celui de la centrale. Affichez le QR de l'appairage sur le Mac et recommencez.")
            return
        }
        let nouvelle = fabriqueSession(charge)
        session = nouvelle
        etat = .connexion
        do {
            let code = try await nouvelle.appairer()
            guard session === nouvelle else { return } // annulé pendant l'attente
            codeCourtCourant = code
            avisConfirmation = nil
            etat = .attenteConfirmation(code: code)
        } catch {
            guard session === nouvelle else { return }
            echecAppairage(error)
        }
    }

    /// L'utilisateur a comparé les codes et **confirmé sur le Mac** : ouvre le canal chiffré (nouvelle connexion).
    func confirmerSurLeMac() async {
        guard case .attenteConfirmation = etat, let courante = session else { return }
        let code = codeCourtCourant
        etat = .ouvertureCanal
        do {
            try await courante.ouvrirCanal()
            guard session === courante else { return }
            avisConfirmation = nil
            etat = .connectee
            surveillerConnexion(courante)
        } catch {
            guard session === courante else { return }
            // Confirmation touchée trop tôt, ou connexion coupée : la centrale attend toujours la confirmation, et
            // l'appairage est conservé. On revient au code court pour réessayer, sans refaire le QR code.
            if case ErreurSessionCentrale.transport = error, let code {
                avisConfirmation = Self.message(pour: error) + " Confirmez sur le Mac, puis touchez « Réessayer »."
                etat = .attenteConfirmation(code: code)
            } else {
                echecAppairage(error)
            }
        }
    }

    /// Les codes sont différents (ou l'utilisateur renonce) : on oublie tout, sans rien envoyer.
    func refuserLesCodes() {
        oublierSession()
        etat = .aucune
    }

    /// Se reconnecter après une coupure, sans refaire l'appairage.
    func reconnecter() async {
        guard case .coupee = etat, let courante = session else { return }
        etat = .ouvertureCanal
        do {
            try await courante.ouvrirCanal()
            guard session === courante else { return }
            etat = .connectee
            surveillerConnexion(courante)
        } catch {
            guard session === courante else { return }
            etat = .coupee(message: Self.message(pour: error))
        }
    }

    /// Fin de la liaison : ferme la connexion et oublie l'appairage et les clés.
    func deconnecter() {
        guard !envoiEnCours else { return }
        oublierSession()
        etat = .aucune
    }

    // MARK: - Alertes

    /// Envoie les alertes d'un contrôle, une par une, espacées. Sans effet si la liaison n'est pas `connectee`.
    ///
    /// Si la connexion est coupée, une seule reconnexion est tentée, puis l'envoi reprend à l'alerte en cours ;
    /// en cas d'échec, la liaison passe à `coupee` et les alertes restantes ne sont pas envoyées.
    /// Un seul envoi à la fois (le compteur anti-rejeu doit rester dans l'ordre).
    func envoyer(_ alertes: [Alerte]) async {
        guard case .connectee = etat, let courante = session, !envoiEnCours, !alertes.isEmpty else { return }
        envoiEnCours = true
        defer { envoiEnCours = false }
        var envoyees = 0
        var dejaReconnecte = false
        var indice = 0
        // La centrale coupe après 10 s sans trame : on rouvre le canal avant d'envoyer si nécessaire.
        do {
            try await courante.rafraichirCanalSiInactif()
        } catch {
            etat = .coupee(message: Self.message(pour: error))
            return
        }
        while indice < alertes.count {
            guard session === courante else { break } // liaison arrêtée pendant l'envoi
            do {
                try await courante.envoyerAlerte(alertes[indice])
                envoyees += 1
                indice += 1
                if indice < alertes.count { try await Attente.dormir(secondes: ecart) }
            } catch is CancellationError {
                break
            } catch {
                if !dejaReconnecte, Self.estUneCoupure(error) {
                    dejaReconnecte = true
                    do {
                        try await courante.ouvrirCanal()
                        continue // on renvoie la même alerte sur le nouveau canal
                    } catch {
                        etat = .coupee(message: Self.message(pour: error))
                        break
                    }
                }
                etat = .coupee(message: Self.message(pour: error))
                break
            }
        }
        dernierEnvoi = envoyees == alertes.count
            ? "\(envoyees) alerte(s) envoyée(s) à la centrale."
            : "\(envoyees) alerte(s) sur \(alertes.count) envoyée(s) à la centrale."
    }

    // MARK: - Privé

    /// Surveille la connexion tant que la liaison est « connectée » : si la centrale la ferme (arrêt, révocation, réseau
    /// perdu), l'écran passe en « connexion perdue » tout de suite, au lieu d'attendre le prochain envoi.
    /// Pendant un envoi, la vérification est suspendue (une réouverture de canal rend la connexion fermée un instant).
    private func surveillerConnexion(_ courante: SessionVersCentrale) {
        surveillance?.cancel()
        let intervalle = intervalleSurveillance
        surveillance = Task { @MainActor [weak self] in
            while !Task.isCancelled {
                try? await Attente.dormir(secondes: intervalle)
                guard let self, !Task.isCancelled, self.session === courante, case .connectee = self.etat else { return }
                if self.envoiEnCours { continue }
                if !courante.estConnectee {
                    // La centrale ferme toute connexion restée 10 s sans trame : ce n'est pas une panne. L'écran reste
                    // « connecté » et le prochain envoi rouvre le canal (`rafraichirCanalSiInactif`). Une fermeture plus
                    // tôt (arrêt de la centrale, réseau perdu) est, elle, signalée tout de suite.
                    if let inactivite = courante.secondesDepuisDerniereTrame, inactivite >= Self.seuilFermetureNormaleSecondes {
                        continue
                    }
                    self.etat = .coupee(message: Self.messageConnexionFermee)
                    return
                }
            }
        }
    }

    /// Inactivité à partir de laquelle une fermeture est considérée comme normale (la centrale ferme à 10 s) : 1 s de marge.
    nonisolated static let seuilFermetureNormaleSecondes: TimeInterval = 9

    /// Message quand la centrale a fermé la connexion sans qu'on ait rien envoyé.
    static let messageConnexionFermee = "La centrale a fermé la connexion (arrêtée, appairage révoqué ou réseau perdu). Reconnectez-vous ; si cela échoue, refaites l'appairage avec un nouveau QR code."

    private func oublierSession() {
        surveillance?.cancel()
        surveillance = nil
        codeCourtCourant = nil
        avisConfirmation = nil
        session?.terminer()
        session = nil
    }

    private func echecAppairage(_ erreur: Error) {
        oublierSession()
        etat = .erreur(message: Self.message(pour: erreur))
    }

    private static func estUneCoupure(_ erreur: Error) -> Bool {
        guard let erreur = erreur as? ErreurSessionCentrale, case .transport = erreur else { return false }
        return true
    }

    /// Message affiché à l'utilisateur : en français, sans détail technique ni donnée sensible.
    static func message(pour erreur: Error) -> String {
        guard let erreur = erreur as? ErreurSessionCentrale else {
            return "Erreur inattendue avec la centrale. Recommencez l'appairage."
        }
        switch erreur {
        case .etapeHorsSequence:
            return "Étape impossible pour le moment. Recommencez l'appairage."
        case .niveauInterdit:
            return "Cette alerte ne peut pas être envoyée par l'iPhone."
        case .reponseInvalide:
            return "La centrale a répondu de façon inattendue. Recommencez l'appairage."
        case .verificationEchouee:
            return "La centrale n'a pas pu être authentifiée : rien n'a été envoyé. Recommencez avec le QR code affiché sur le Mac."
        case .signatureImpossible, .identiteIndisponible:
            return "La clé de sécurité de l'iPhone (Secure Enclave) est indisponible."
        case .transport(let transport):
            switch transport {
            case .adresseInvalide:
                return "L'adresse de la centrale est invalide."
            case .connexionImpossible:
                return "Centrale injoignable. L'iPhone et le Mac sont-ils sur le même Wi-Fi ? L'accès au réseau local est-il autorisé dans Réglages ?"
            case .delaiDepasse:
                return "La centrale ne répond pas (délai dépassé)."
            case .connexionCoupee:
                return "La centrale a coupé la connexion : QR code expiré (10 minutes), code non confirmé sur le Mac, ou centrale arrêtée."
            case .trameInvalide:
                return "La centrale a envoyé une réponse invalide."
            case .nonConnecte:
                return "Pas de connexion avec la centrale."
            }
        }
    }
}
