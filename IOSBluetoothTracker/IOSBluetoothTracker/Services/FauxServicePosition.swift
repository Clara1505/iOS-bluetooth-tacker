//
//  FauxServicePosition.swift
//  IOSBluetoothTracker
//

#if DEBUG
import Foundation

/// Faux service de position pour les tests et les aperçus (coordonnées fictives uniquement).
/// Compilé seulement en Debug, comme `FauxServiceBalayage`.
@MainActor
final class FauxServicePosition: ServicePosition {
    /// Position renvoyée à chaque appel, ou `nil` pour simuler un refus ou un échec.
    var position: PositionBalayage?
    /// Nombre de lectures demandées (pour vérifier qu'il n'y en a qu'une par contrôle).
    private(set) var nombreDeLectures = 0
    /// Dernier délai maximal demandé.
    private(set) var dernierDelaiMax: TimeInterval?

    init(position: PositionBalayage?) {
        self.position = position
    }

    /// Renvoie immédiatement `position` et compte l'appel.
    func lireUnePosition(delaiMax: TimeInterval) async -> PositionBalayage? {
        nombreDeLectures += 1
        dernierDelaiMax = delaiMax
        return position
    }
}
#endif
