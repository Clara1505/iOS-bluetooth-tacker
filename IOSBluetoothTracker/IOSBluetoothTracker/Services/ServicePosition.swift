//
//  ServicePosition.swift
//  IOSBluetoothTracker
//

import Foundation

/// Règles du relevé de position (IOS-7).
enum ReglesPosition {
    /// Durée maximale d'attente d'une position, en secondes. Inférieure à celle du balayage (30 s) :
    /// la position n'allonge donc jamais le contrôle de sécurité. Elle inclut le temps que
    /// l'utilisateur met à répondre à la demande de permission la première fois.
    static let delaiMaxSecondes: TimeInterval = 20
}

/// Service qui relève la position de l'iPhone une seule fois.
///
/// Implémenté par `ServicePositionCoreLocation` et par un faux pour les tests (même principe que `ServiceBalayage`).
/// Jamais de suivi continu : une demande = une seule lecture (CLAUDE.md, section 5).
@MainActor
protocol ServicePosition {
    /// Relève la position une fois.
    /// - Parameter delaiMax: durée maximale d'attente, en secondes.
    /// - Returns: la position, ou `nil` si la permission est refusée, si la lecture échoue, si le délai
    ///   est dépassé ou si la tâche est annulée. Le contrôle de sécurité continue sans position dans tous ces cas.
    func lireUnePosition(delaiMax: TimeInterval) async -> PositionBalayage?
}
