//
//  PositionBalayage.swift
//  IOSBluetoothTracker
//

import Foundation

/// Position de l'iPhone relevée une seule fois, au moment d'un contrôle de sécurité (IOS-7, actif A7).
///
/// Reste en mémoire uniquement : jamais écrite sur disque, journalisée ni envoyée à la centrale
/// dans cette version (le stockage chiffré avec purge de 72 h viendra avec la relecture d'Aida).
/// Les coordonnées sont arrondies à 3 décimales (environ 100 m) : c'est la précision demandée au système,
/// et il n'y a pas de raison d'en garder davantage pour comparer des lieux entre deux contrôles.
struct PositionBalayage: Equatable, Sendable {
    /// Latitude en degrés, entre -90 et 90, arrondie à 3 décimales.
    let latitude: Double
    /// Longitude en degrés, entre -180 et 180, arrondie à 3 décimales.
    let longitude: Double

    /// Crée une position après avoir vérifié les valeurs (la source est le système, mais on ne fait pas confiance).
    /// - Parameters:
    ///   - latitude: latitude en degrés.
    ///   - longitude: longitude en degrés.
    /// - Returns: `nil` si une valeur n'est pas un nombre fini ou sort de son intervalle (NaN, infini, 91°, 181°…).
    init?(latitude: Double, longitude: Double) {
        guard latitude.isFinite, longitude.isFinite,
              (-90...90).contains(latitude), (-180...180).contains(longitude) else {
            return nil
        }
        self.latitude = (latitude * 1_000).rounded() / 1_000
        self.longitude = (longitude * 1_000).rounded() / 1_000
    }
}

/// Une position ne doit jamais apparaître dans un log ni dans un message de test par accident (I2) :
/// `print`, `String(describing:)` et l'interpolation renvoient un texte neutre.
extension PositionBalayage: CustomStringConvertible, CustomDebugStringConvertible {
    var description: String { "Position(masquée)" }
    var debugDescription: String { description }
}
