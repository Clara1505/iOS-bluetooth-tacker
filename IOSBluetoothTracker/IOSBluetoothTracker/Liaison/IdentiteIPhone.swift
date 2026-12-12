//
//  IdentiteIPhone.swift
//  IOSBluetoothTracker
//

import AntiTraceurPartage
import Foundation
import Security

/// Erreurs de la clé d'identité de l'iPhone.
enum ErreurIdentiteIPhone: Error, Equatable {
    /// Le jeton enregistré ne correspond à aucune clé utilisable (corrompu, ou clé d'un autre appareil).
    case jetonInvalide
    /// Erreur du Keychain.
    case erreurKeychain
}

/// Signataire P-256 dont la clé peut être retrouvée plus tard grâce à un jeton opaque.
///
/// Sur l'iPhone, c'est `SignataireSecureEnclaveP256` : la clé privée reste dans la puce, le jeton
/// (`dataRepresentation`) n'est pas la clé et ne sert qu'à cet appareil (CHOIX_CRYPTO §3.1, hypothèse H3).
protocol SignataireIdentite: SignataireEvenementP256Protocol {
    /// Jeton opaque à conserver pour retrouver la même clé dans la Secure Enclave.
    var representationOpaque: Data { get }
}

extension SignataireSecureEnclaveP256: SignataireIdentite {}

/// Crée ou reconstruit une clé d'identité. Protocole pour pouvoir tester sans Secure Enclave.
protocol FabriqueIdentite {
    /// Crée une nouvelle clé.
    func creer() throws -> any SignataireIdentite
    /// Retrouve une clé à partir de son jeton opaque.
    func reconstruire(depuis jeton: Data) throws -> any SignataireIdentite
}

/// Fabrique de production : clés non exportables de la Secure Enclave.
struct FabriqueIdentiteSecureEnclave: FabriqueIdentite {
    func creer() throws -> any SignataireIdentite {
        try SignataireSecureEnclaveP256()
    }

    func reconstruire(depuis jeton: Data) throws -> any SignataireIdentite {
        try SignataireSecureEnclaveP256(representationOpaque: jeton)
    }
}

/// Stockage du jeton opaque de la clé d'identité. Protocole pour pouvoir tester sans Keychain.
protocol MagasinIdentiteIPhone {
    /// - Returns: le jeton, ou `nil` s'il n'y en a pas.
    func lire() throws -> Data?
    /// Enregistre le jeton en remplaçant l'ancien (une seule identité à la fois).
    func ecrire(_ jeton: Data) throws
    /// Supprime le jeton (sans erreur s'il n'y en a pas).
    func supprimer() throws
}

/// Jeton dans le Keychain, accessible seulement déverrouillé et lié à cet appareil (« ThisDeviceOnly »).
final class MagasinIdentiteKeychain: MagasinIdentiteIPhone {
    private static let service = "fr.tracker.bluetooth.identite"
    private static let compte = "jeton"

    func lire() throws -> Data? {
        var requete = requeteDeBase()
        requete[kSecReturnData as String] = true
        requete[kSecMatchLimit as String] = kSecMatchLimitOne
        var resultat: AnyObject?
        let statut = SecItemCopyMatching(requete as CFDictionary, &resultat)
        if statut == errSecItemNotFound {
            return nil
        }
        guard statut == errSecSuccess, let octets = resultat as? Data else {
            throw ErreurIdentiteIPhone.erreurKeychain
        }
        return octets
    }

    func ecrire(_ jeton: Data) throws {
        let requete = requeteDeBase()
        SecItemDelete(requete as CFDictionary)
        var ajout = requete
        ajout[kSecValueData as String] = jeton
        guard SecItemAdd(ajout as CFDictionary, nil) == errSecSuccess else {
            throw ErreurIdentiteIPhone.erreurKeychain
        }
    }

    func supprimer() throws {
        let statut = SecItemDelete(requeteDeBase() as CFDictionary)
        guard statut == errSecSuccess || statut == errSecItemNotFound else {
            throw ErreurIdentiteIPhone.erreurKeychain
        }
    }

    private func requeteDeBase() -> [String: Any] {
        [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: Self.service,
            kSecAttrAccount as String: Self.compte,
            kSecAttrAccessible as String: kSecAttrAccessibleWhenUnlockedThisDeviceOnly
        ]
    }
}

/// Gère la clé d'identité de l'iPhone pour l'appairage avec la centrale.
///
/// Règles (décisions d'Aida, 12/12) :
/// - **une nouvelle clé à chaque appairage** : l'ancienne est supprimée (son jeton est remplacé), jamais réutilisée ;
/// - le jeton est dans le Keychain « ThisDeviceOnly » et supprimé au premier lancement après installation
///   (`PremierLancement`), car le Keychain peut survivre à la désinstallation ;
/// - la clé privée ne quitte jamais la Secure Enclave : on ne manipule que la clé publique et des signatures.
final class ServiceIdentiteIPhone {
    private let magasin: MagasinIdentiteIPhone
    private let fabrique: FabriqueIdentite

    /// - Parameters:
    ///   - magasin: où est gardé le jeton de la clé courante.
    ///   - fabrique: crée ou retrouve les clés (Secure Enclave en production, mémoire dans les tests).
    init(magasin: MagasinIdentiteIPhone = MagasinIdentiteKeychain(),
         fabrique: FabriqueIdentite = FabriqueIdentiteSecureEnclave()) {
        self.magasin = magasin
        self.fabrique = fabrique
    }

    /// Crée la clé d'identité d'un nouvel appairage et en garde le jeton à la place de l'ancien.
    ///
    /// La nouvelle clé est créée **avant** de toucher à l'ancien jeton : si la création ou l'écriture échoue,
    /// l'ancien jeton reste en place et l'erreur remonte (l'appairage n'a pas lieu, échec en sécurité).
    /// - Returns: le signataire de la nouvelle clé.
    /// - Throws: l'erreur de création (Secure Enclave indisponible) ou `ErreurIdentiteIPhone.erreurKeychain`.
    func nouvelleIdentitePourAppairage() throws -> any SignataireIdentite {
        let identite = try fabrique.creer()
        try magasin.ecrire(identite.representationOpaque)
        return identite
    }

    /// Retrouve la clé de l'appairage en cours (par exemple pour signer l'échange ECDH après une reconnexion).
    /// - Returns: le signataire, ou `nil` s'il n'y a pas d'identité enregistrée.
    /// - Throws: `ErreurIdentiteIPhone.jetonInvalide` si le jeton ne donne pas de clé utilisable.
    func identiteCourante() throws -> (any SignataireIdentite)? {
        guard let jeton = try magasin.lire() else { return nil }
        do {
            return try fabrique.reconstruire(depuis: jeton)
        } catch {
            throw ErreurIdentiteIPhone.jetonInvalide
        }
    }

    /// Oublie l'identité (fin de séance, premier lancement).
    func supprimer() throws {
        try magasin.supprimer()
    }
}
