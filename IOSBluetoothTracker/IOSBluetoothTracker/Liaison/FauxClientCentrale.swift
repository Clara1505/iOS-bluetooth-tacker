//
//  FauxClientCentrale.swift
//  IOSBluetoothTracker
//

import Foundation

/// Faux client de la centrale, pour les tests et les aperçus SwiftUI : aucune connexion réelle, aucun réseau.
final class FauxClientCentrale: ClientCentrale {
    /// Trames envoyées, dans l'ordre.
    private(set) var tramesEnvoyees: [(type: TypeTrame, corps: Data)] = []
    /// Réponses rendues par `recevoir()`, dans l'ordre.
    var reponses: [(type: TypeTrame, corps: Data)] = []
    /// Erreur à lever à la prochaine ouverture, si définie.
    var erreurOuverture: ErreurClientCentrale?
    /// Erreur à lever à la prochaine lecture ou envoi, si définie.
    var erreurTransport: ErreurClientCentrale?
    private(set) var hoteOuvert: String?
    private(set) var portOuvert: UInt16?
    private(set) var surveillanceDemandee = false
    private(set) var fermee = true
    var estFermee: Bool { fermee }

    func ouvrir(hote: String, port: UInt16) async throws {
        if let erreur = erreurOuverture { throw erreur }
        hoteOuvert = hote
        portOuvert = port
        fermee = false
    }

    func envoyer(type: TypeTrame, corps: Data) async throws {
        if let erreur = erreurTransport { fermee = true; throw erreur }
        guard !fermee else { throw ErreurClientCentrale.nonConnecte }
        tramesEnvoyees.append((type, corps))
    }

    func recevoir(delaiSecondes: TimeInterval) async throws -> (type: TypeTrame, corps: Data) {
        if let erreur = erreurTransport { fermee = true; throw erreur }
        guard !fermee else { throw ErreurClientCentrale.nonConnecte }
        guard !reponses.isEmpty else { throw ErreurClientCentrale.connexionCoupee }
        return reponses.removeFirst()
    }

    func surveillerFermeture() { surveillanceDemandee = true }

    func fermer() { fermee = true }
}
