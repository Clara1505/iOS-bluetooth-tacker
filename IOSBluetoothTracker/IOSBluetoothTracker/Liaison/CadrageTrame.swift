//
//  CadrageTrame.swift
//  IOSBluetoothTracker
//

import Foundation

/// Types de trame du protocole iPhone ↔ Mac (`docs/securite/PROTOCOLE.md` §3.2).
///
/// Une trame est `[4 octets : taille N][1 octet : type][corps]`, avec `N` = type + corps, `2 ≤ N ≤ 65 536`.
enum TypeTrame: UInt8 {
    /// iPhone → Mac : demande d'appairage signée (JSON).
    case demandeAppairage = 0x01
    /// Mac → iPhone : réponse d'appairage (JSON).
    case reponseAppairage = 0x02
    /// iPhone → Mac : échange ECDH éphémère signé (JSON).
    case echangeECDHIPhone = 0x03
    /// Mac → iPhone : réponse ECDH (JSON).
    case reponseECDHMac = 0x04
    /// iPhone → Mac : événement signé et chiffré AES-GCM (octets bruts, pas de réponse).
    case blocChiffre = 0x05

    /// Vrai pour les types que l'iPhone envoie (le sens contraire est refusé à la réception).
    var estEnvoyeParLIPhone: Bool {
        switch self {
        case .demandeAppairage, .echangeECDHIPhone, .blocChiffre: return true
        case .reponseAppairage, .reponseECDHMac: return false
        }
    }

    /// Taille minimale du corps, en octets (29 = nonce 12 + 1 octet chiffré + étiquette 16 pour un bloc chiffré).
    var tailleCorpsMin: Int { self == .blocChiffre ? 29 : 1 }

    /// Taille maximale du corps, en octets (1 024 pour un JSON, 65 535 pour un bloc chiffré).
    var tailleCorpsMax: Int { self == .blocChiffre ? CadrageTrame.tailleMaxMessage - 1 : 1_024 }
}

/// Erreurs de cadrage d'une trame (envoi ou réception).
enum ErreurCadrage: Error, Equatable {
    /// La taille annoncée est hors de `2...65 536`, ou l'en-tête n'a pas 4 octets.
    case tailleInvalide
    /// L'octet de type n'est pas un type connu.
    case typeInconnu
    /// Le type est connu mais n'est pas attendu dans ce sens (l'iPhone ne reçoit que `0x02` et `0x04`).
    case typeSensInterdit
    /// Le corps est hors des bornes du type.
    case corpsHorsBornes
}

/// Encodage et validation du cadrage TCP, sans état, côté iPhone. Même format que la centrale (`CadrageTrameTCP`).
enum CadrageTrame {
    /// Taille de l'en-tête de longueur, en octets.
    static let tailleEntete = 4
    /// Taille maximale d'un message (type + corps), en octets.
    static let tailleMaxMessage = 65_536
    /// Taille minimale d'un message : le type et au moins un octet de corps.
    static let tailleMinMessage = 2

    /// Construit une trame à envoyer : en-tête de taille (4 octets, grand-boutiste), type, corps.
    ///
    /// - Parameters:
    ///   - type: type de la trame, un type que l'iPhone envoie.
    ///   - corps: corps de la trame, dans les bornes du type.
    /// - Returns: les octets à écrire sur la connexion.
    /// - Throws: `ErreurCadrage.typeSensInterdit` ou `.corpsHorsBornes`.
    static func encapsuler(type: TypeTrame, corps: Data) throws -> Data {
        guard type.estEnvoyeParLIPhone else { throw ErreurCadrage.typeSensInterdit }
        guard corps.count >= type.tailleCorpsMin, corps.count <= type.tailleCorpsMax else {
            throw ErreurCadrage.corpsHorsBornes
        }
        let taille = UInt32(corps.count + 1)
        var trame = Data()
        trame.append(UInt8((taille >> 24) & 0xFF))
        trame.append(UInt8((taille >> 16) & 0xFF))
        trame.append(UInt8((taille >> 8) & 0xFF))
        trame.append(UInt8(taille & 0xFF))
        trame.append(type.rawValue)
        trame.append(corps)
        return trame
    }

    /// Valide l'en-tête de taille reçu, **avant** de lire ou d'allouer le contenu (D2).
    ///
    /// - Parameter entete: les 4 premiers octets reçus.
    /// - Returns: la taille `N` (type + corps), entre 2 et 65 536.
    /// - Throws: `ErreurCadrage.tailleInvalide`.
    static func validerEnteteTaille(_ entete: Data) throws -> Int {
        guard entete.count == tailleEntete else { throw ErreurCadrage.tailleInvalide }
        // Assemblage explicite des 4 octets : pas de lecture non alignée, pas de force unwrap.
        let octets = [UInt8](entete)
        let taille = (Int(octets[0]) << 24) | (Int(octets[1]) << 16) | (Int(octets[2]) << 8) | Int(octets[3])
        guard taille >= tailleMinMessage, taille <= tailleMaxMessage else { throw ErreurCadrage.tailleInvalide }
        return taille
    }

    /// Valide une trame reçue du Mac (type + corps), avant tout traitement du corps.
    ///
    /// - Parameter contenu: les `N` octets lus après l'en-tête : le type, puis le corps.
    /// - Returns: le type et le corps.
    /// - Throws: `ErreurCadrage.typeInconnu`, `.typeSensInterdit` (seuls `0x02` et `0x04` sont acceptés) ou `.corpsHorsBornes`.
    static func decoderTrameRecue(_ contenu: Data) throws -> (type: TypeTrame, corps: Data) {
        guard let premier = contenu.first else { throw ErreurCadrage.tailleInvalide }
        guard let type = TypeTrame(rawValue: premier) else { throw ErreurCadrage.typeInconnu }
        guard !type.estEnvoyeParLIPhone else { throw ErreurCadrage.typeSensInterdit }
        let corps = Data(contenu.dropFirst())
        guard corps.count >= type.tailleCorpsMin, corps.count <= type.tailleCorpsMax else {
            throw ErreurCadrage.corpsHorsBornes
        }
        return (type, corps)
    }
}
