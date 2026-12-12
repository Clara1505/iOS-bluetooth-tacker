//
//  ValidationTexteQR.swift
//  IOSBluetoothTracker
//

import Foundation

/// Contrôle du texte lu dans un QR code. Le QR vient de l'extérieur (T4) : sa taille est bornée avant tout décodage.
/// Le contenu (JSON de la charge d'appairage) est ensuite validé par le module crypto (version, adresse, empreinte, nonce).
enum ValidationTexteQR {
    /// Taille maximale du contenu d'un QR d'appairage, en octets (`PROTOCOLE.md` §4).
    static let tailleMaxOctets = 1_024

    /// Retourne les octets UTF-8 du texte si sa taille est dans les bornes (1 à 1 024 octets), sinon `nil`.
    static func valider(_ texte: String) -> Data? {
        let octets = Data(texte.utf8)
        guard !octets.isEmpty, octets.count <= tailleMaxOctets else { return nil }
        return octets
    }
}
