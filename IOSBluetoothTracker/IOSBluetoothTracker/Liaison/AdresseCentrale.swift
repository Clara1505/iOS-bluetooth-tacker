//
//  AdresseCentrale.swift
//  IOSBluetoothTracker
//

import Foundation

/// Validation de l'adresse de la centrale lue dans le QR code (donnée externe : jamais utilisée sans contrôle, T4).
enum AdresseCentrale {
    /// Vrai si `texte` est une adresse IPv4 stricte en notation pointée.
    ///
    /// Mêmes règles que la centrale (`estAdresseIPv4Valide`) : 4 groupes de 1 à 3 chiffres ASCII, valeur de 0 à 255, sans zéro
    /// initial superflu, ni `0.0.0.0`, ni diffusion ou multidiffusion (premier groupe ≥ 224). Aucun nom d'hôte, aucune
    /// résolution de nom.
    static func estIPv4Valide(_ texte: String) -> Bool {
        let groupes = texte.split(separator: ".", omittingEmptySubsequences: false)
        guard groupes.count == 4 else { return false }
        var valeurs: [Int] = []
        for groupe in groupes {
            let octets = Array(groupe.utf8)
            guard (1...3).contains(octets.count),
                  octets.allSatisfy({ $0 >= 0x30 && $0 <= 0x39 }),
                  octets.count == 1 || octets[0] != 0x30,
                  let valeur = Int(groupe), valeur <= 255 else { return false }
            valeurs.append(valeur)
        }
        return valeurs != [0, 0, 0, 0] && valeurs[0] < 224
    }
}
