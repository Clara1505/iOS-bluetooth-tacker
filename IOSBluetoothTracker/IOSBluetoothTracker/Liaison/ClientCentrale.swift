//
//  ClientCentrale.swift
//  IOSBluetoothTracker
//

import Foundation
import Network

/// Erreurs du client TCP de la centrale.
enum ErreurClientCentrale: Error, Equatable {
    /// Adresse ou port refusé avant toute connexion (adresse non IPv4 stricte, port 0).
    case adresseInvalide
    /// La connexion n'a pas pu être établie (centrale absente, port fermé, réseau injoignable).
    case connexionImpossible
    /// La connexion n'a pas abouti dans le délai.
    case delaiDepasse
    /// La centrale a fermé la connexion (10 s sans trame valide, trame refusée, arrêt).
    case connexionCoupee
    /// La réponse de la centrale est hors format (taille, type, bornes).
    case trameInvalide
    /// Aucune connexion ouverte.
    case nonConnecte
}

/// Client TCP vers la centrale Mac. Derrière un `protocol` pour être remplacé par un faux dans les tests.
protocol ClientCentrale: AnyObject {
    /// Vrai si aucune connexion n'est ouverte ou si elle a été coupée.
    var estFermee: Bool { get }

    /// Ouvre une connexion TCP vers la centrale (remplace une connexion précédente).
    /// - Parameters:
    ///   - hote: adresse IPv4 lue dans le QR code.
    ///   - port: port TCP lu dans le QR code.
    /// - Throws: `ErreurClientCentrale.adresseInvalide`, `.connexionImpossible` ou `.delaiDepasse`.
    func ouvrir(hote: String, port: UInt16) async throws

    /// Envoie une trame (`[taille][type][corps]`).
    /// - Throws: `ErreurCadrage` si le type ou le corps est hors bornes, `.nonConnecte` ou `.connexionCoupee`.
    func envoyer(type: TypeTrame, corps: Data) async throws

    /// Lit la prochaine trame de la centrale (réponse `0x02` ou `0x04`).
    /// - Parameter delaiSecondes: délai maximal d'attente de la trame entière ; au-delà la connexion est fermée.
    /// - Throws: `.nonConnecte`, `.connexionCoupee`, `.delaiDepasse` ou `.trameInvalide`.
    func recevoir(delaiSecondes: TimeInterval) async throws -> (type: TypeTrame, corps: Data)

    /// Détecte la fermeture par la centrale quand on n'attend plus de réponse (après `0x04`, la centrale n'envoie plus rien).
    /// À appeler une seule fois, après la poignée de main ; `recevoir()` n'est plus utilisable ensuite.
    func surveillerFermeture()

    /// Ferme la connexion.
    func fermer()
}

/// Reprend une continuation au plus une fois (l'état d'une connexion peut changer plusieurs fois).
private final class ReprisePourUneFois: @unchecked Sendable {
    private let verrou = NSLock()
    private var dejaRepris = false
    private let suite: CheckedContinuation<Void, Error>

    init(_ suite: CheckedContinuation<Void, Error>) { self.suite = suite }

    func reprendre(_ resultat: Result<Void, Error>) {
        verrou.lock(); defer { verrou.unlock() }
        guard !dejaRepris else { return }
        dejaRepris = true
        suite.resume(with: resultat)
    }
}

/// Indique qu'une minuterie a expiré (lue par le rappel de lecture, d'où le verrou).
private final class IndicateurDelai: @unchecked Sendable {
    private let verrou = NSLock()
    private var actif = false
    var estActive: Bool { verrou.lock(); defer { verrou.unlock() }; return actif }
    func activer() { verrou.lock(); actif = true; verrou.unlock() }
}

/// Implémentation réseau du client (`Network.framework`, disponible depuis iOS 12).
///
/// Les octets reçus sont des données externes : l'en-tête de taille est validé avant de lire le contenu, et le type et le
/// corps sont validés avant d'être rendus (`CadrageTrame`).
final class ClientCentraleReseau: ClientCentrale, @unchecked Sendable {
    /// Délai maximal d'établissement de la connexion, en secondes.
    static let delaiConnexionSecondes: TimeInterval = 10

    private let verrou = NSLock()
    private var connexion: NWConnection?
    private var fermee = true
    private let file = DispatchQueue(label: "client-centrale")

    var estFermee: Bool { verrou.lock(); defer { verrou.unlock() }; return fermee || connexion == nil }

    /// Marque la connexion fermée, mais seulement si `connexion` est toujours la connexion courante : l'annulation tardive
    /// d'une ancienne connexion ne doit pas fermer la nouvelle.
    private func marquerFermee(_ connexion: NWConnection) {
        verrou.lock(); defer { verrou.unlock() }
        if self.connexion === connexion { fermee = true }
    }

    /// Fait de `connexion` la connexion courante, encore fermée tant qu'elle n'est pas prête.
    private func installer(_ nouvelle: NWConnection) {
        verrou.lock(); defer { verrou.unlock() }
        connexion = nouvelle
        fermee = true
    }

    private func marquerOuverte(_ connexion: NWConnection) {
        verrou.lock(); defer { verrou.unlock() }
        if self.connexion === connexion { fermee = false }
    }

    private func connexionCourante() throws -> NWConnection {
        verrou.lock(); defer { verrou.unlock() }
        guard let connexion = connexion else { throw ErreurClientCentrale.nonConnecte }
        guard !fermee else { throw ErreurClientCentrale.connexionCoupee }
        return connexion
    }

    func ouvrir(hote: String, port: UInt16) async throws {
        guard AdresseCentrale.estIPv4Valide(hote), port != 0, let portReseau = NWEndpoint.Port(rawValue: port) else {
            throw ErreurClientCentrale.adresseInvalide
        }
        fermer()
        let nouvelle = NWConnection(host: NWEndpoint.Host(hote), port: portReseau, using: .tcp)
        installer(nouvelle)

        try await withCheckedThrowingContinuation { (suite: CheckedContinuation<Void, Error>) in
            let unique = ReprisePourUneFois(suite)
            nouvelle.stateUpdateHandler = { [weak self] etat in
                switch etat {
                case .ready:
                    self?.marquerOuverte(nouvelle)
                    unique.reprendre(.success(()))
                // `.waiting` : le système attend un réseau (port fermé, hôte injoignable). On n'attend pas sans fin.
                case .failed, .cancelled, .waiting:
                    self?.marquerFermee(nouvelle)
                    unique.reprendre(.failure(ErreurClientCentrale.connexionImpossible))
                    nouvelle.cancel()
                default:
                    break
                }
            }
            nouvelle.start(queue: file)
            file.asyncAfter(deadline: .now() + Self.delaiConnexionSecondes) {
                unique.reprendre(.failure(ErreurClientCentrale.delaiDepasse))
                // Annule seulement si la connexion n'est toujours pas prête.
                if nouvelle.state != .ready { nouvelle.cancel() }
            }
        }
    }

    func envoyer(type: TypeTrame, corps: Data) async throws {
        let trame = try CadrageTrame.encapsuler(type: type, corps: corps)
        let connexion = try connexionCourante()
        try await withCheckedThrowingContinuation { (suite: CheckedContinuation<Void, Error>) in
            connexion.send(content: trame, completion: .contentProcessed { [weak self] erreur in
                if erreur != nil {
                    self?.marquerFermee(connexion)
                    suite.resume(throwing: ErreurClientCentrale.connexionCoupee)
                } else {
                    suite.resume()
                }
            })
        }
    }

    /// Lit exactement `n` octets avant `echeance`, ou lève `connexionCoupee` / `delaiDepasse`.
    /// Au-delà de l'échéance la connexion est annulée : une centrale muette ne bloque jamais l'app.
    private func lire(exactement n: Int, sur connexion: NWConnection, avant echeance: Date) async throws -> Data {
        let delai = echeance.timeIntervalSinceNow
        guard delai > 0 else {
            marquerFermee(connexion)
            connexion.cancel()
            throw ErreurClientCentrale.delaiDepasse
        }
        let depasse = IndicateurDelai()
        let minuterie = DispatchWorkItem { depasse.activer(); connexion.cancel() }
        file.asyncAfter(deadline: .now() + delai, execute: minuterie)
        defer { minuterie.cancel() }
        return try await withCheckedThrowingContinuation { (suite: CheckedContinuation<Data, Error>) in
            connexion.receive(minimumIncompleteLength: n, maximumLength: n) { [weak self] donnees, _, _, erreur in
                if let donnees = donnees, donnees.count == n, erreur == nil {
                    suite.resume(returning: donnees)
                } else {
                    self?.marquerFermee(connexion)
                    suite.resume(throwing: depasse.estActive ? ErreurClientCentrale.delaiDepasse : ErreurClientCentrale.connexionCoupee)
                }
            }
        }
    }

    func recevoir(delaiSecondes: TimeInterval = 10) async throws -> (type: TypeTrame, corps: Data) {
        let connexion = try connexionCourante()
        // Une seule échéance pour toute la trame (en-tête et contenu) : un envoi au compte-gouttes ne la prolonge pas.
        let echeance = Date().addingTimeInterval(min(max(delaiSecondes, 0.1), 60))
        let entete = try await lire(exactement: CadrageTrame.tailleEntete, sur: connexion, avant: echeance)
        let taille: Int
        do { taille = try CadrageTrame.validerEnteteTaille(entete) } catch { throw ErreurClientCentrale.trameInvalide }
        let contenu = try await lire(exactement: taille, sur: connexion, avant: echeance)
        do { return try CadrageTrame.decoderTrameRecue(contenu) } catch { throw ErreurClientCentrale.trameInvalide }
    }

    func surveillerFermeture() {
        guard let connexion = try? connexionCourante() else { return }
        surveiller(connexion)
    }

    private func surveiller(_ connexion: NWConnection) {
        connexion.receive(minimumIncompleteLength: 1, maximumLength: 1) { [weak self] donnees, _, termine, erreur in
            if termine || erreur != nil {
                self?.marquerFermee(connexion)
            } else if donnees != nil {
                self?.surveiller(connexion) // octet inattendu ignoré : on continue de surveiller
            }
        }
    }

    func fermer() {
        verrou.lock()
        let ancienne = connexion
        connexion = nil
        fermee = true
        verrou.unlock()
        ancienne?.cancel()
    }
}
