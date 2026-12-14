//
//  CadrageTrame.swift
//  IOSBluetoothTracker
//

import AntiTraceurPartage
import Foundation

/// Types de trame du protocole iPhone ↔ Mac (`docs/securite/PROTOCOLE.md` §3.2).
///
/// Même type que celui de la centrale : il vient de la bibliothèque partagée `AntiTraceurPartage`
/// (valeurs d'octet et bornes de taille définies à un seul endroit, relues par Aida).
typealias TypeTrame = TypeTrameTCP

extension TypeTrameTCP {
    /// Vrai pour les types que l'iPhone envoie (le sens contraire est refusé à la réception).
    /// C'est exactement l'ensemble des types que la centrale accepte de recevoir.
    var estEnvoyeParLIPhone: Bool { estRecevableParLeMac }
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

/// Encodage et validation du cadrage TCP, côté iPhone.
///
/// L'en-tête de taille (4 octets grand-boutiste) est écrit et lu par `CadrageTrameTCP`, la même fonction que la
/// centrale (bibliothèque partagée). Ce fichier n'ajoute que ce qui est propre au sens iPhone → Mac :
/// l'iPhone n'envoie que les types `0x01`, `0x03` et `0x05`, et ne reçoit que `0x02` et `0x04`.
enum CadrageTrame {
    /// Taille de l'en-tête de longueur, en octets.
    static let tailleEntete = CadrageTrameTCP.tailleEntete
    /// Taille maximale d'un message (type + corps), en octets.
    static let tailleMaxMessage = Int(CadrageTrameTCP.tailleMaxMessage)
    /// Taille minimale d'un message : le type et au moins un octet de corps.
    static let tailleMinMessage = Int(CadrageTrameTCP.tailleMinMessage)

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
        do {
            return try CadrageTrameTCP.encapsuler(type: type, corps: corps)
        } catch {
            // Ne peut pas arriver après les contrôles ci-dessus ; échec en sécurité si le cadrage partagé refuse.
            throw ErreurCadrage.corpsHorsBornes
        }
    }

    /// Valide l'en-tête de taille reçu, **avant** de lire ou d'allouer le contenu (D2).
    ///
    /// - Parameter entete: les 4 premiers octets reçus.
    /// - Returns: la taille `N` (type + corps), entre 2 et 65 536.
    /// - Throws: `ErreurCadrage.tailleInvalide`.
    static func validerEnteteTaille(_ entete: Data) throws -> Int {
        do {
            return try CadrageTrameTCP.validerEnteteTaille(entete)
        } catch {
            // En-tête incomplet, taille < 2 ou > 65 536 : toutes les erreurs du cadrage partagé sont des tailles invalides.
            throw ErreurCadrage.tailleInvalide
        }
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
