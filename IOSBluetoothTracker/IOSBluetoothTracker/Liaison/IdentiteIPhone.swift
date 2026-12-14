//
//  IdentiteIPhone.swift
//  IOSBluetoothTracker
//

import AntiTraceurPartage
import Foundation

/// Signataire P-256 de la clé d'identité de l'iPhone.
///
/// Sur l'iPhone, c'est `SignataireSecureEnclaveP256` : la clé privée est créée dans la Secure Enclave et n'en sort jamais
/// (CHOIX_CRYPTO §3.1, hypothèse H3). Elle n'est **pas enregistrée** : elle ne vit qu'en mémoire, le temps de la séance.
protocol SignataireIdentite: SignataireEvenementP256Protocol {}

extension SignataireSecureEnclaveP256: SignataireIdentite {}

/// Crée une clé d'identité. Protocole pour pouvoir tester sans Secure Enclave.
protocol FabriqueIdentite {
    /// Crée une nouvelle clé.
    /// - Throws: l'erreur de création (Secure Enclave indisponible).
    func creer() throws -> any SignataireIdentite
}

/// Fabrique de production : clés non exportables de la Secure Enclave.
struct FabriqueIdentiteSecureEnclave: FabriqueIdentite {
    func creer() throws -> any SignataireIdentite {
        try SignataireSecureEnclaveP256()
    }
}

/// Gère la clé d'identité de l'iPhone pour l'appairage avec la centrale.
///
/// Règles (décisions d'Aida, 12/12 et 13/12, relecture de la PR #123) :
/// - **une nouvelle clé à chaque appairage** : l'ancienne est oubliée, jamais réutilisée ;
/// - **rien n'est enregistré** (ni Keychain, ni fichier) : la clé publique du Mac n'est elle-même qu'en mémoire, donc après
///   un redémarrage de l'app l'appairage est de toute façon à refaire, et une clé gardée ne servirait à rien (I4, « rien de
///   persistant ») ;
/// - la clé privée ne quitte jamais la Secure Enclave : on ne manipule que la clé publique et des signatures.
final class ServiceIdentiteIPhone {
    private let fabrique: FabriqueIdentite
    private var courante: (any SignataireIdentite)?

    /// - Parameter fabrique: crée les clés (Secure Enclave en production, mémoire dans les tests).
    init(fabrique: FabriqueIdentite = FabriqueIdentiteSecureEnclave()) {
        self.fabrique = fabrique
    }

    /// Crée la clé d'identité d'un nouvel appairage, à la place de l'ancienne.
    ///
    /// La nouvelle clé est créée **avant** d'oublier l'ancienne : si la création échoue, l'ancienne reste en place et
    /// l'erreur remonte (l'appairage n'a pas lieu, échec en sécurité).
    /// - Returns: le signataire de la nouvelle clé.
    /// - Throws: l'erreur de création (Secure Enclave indisponible).
    func nouvelleIdentitePourAppairage() throws -> any SignataireIdentite {
        let identite = try fabrique.creer()
        courante = identite
        return identite
    }

    /// - Returns: la clé de l'appairage en cours, ou `nil` s'il n'y en a pas.
    func identiteCourante() -> (any SignataireIdentite)? {
        courante
    }

    /// Oublie l'identité (fin de séance). Sans effet s'il n'y en a pas.
    func supprimer() {
        courante = nil
    }
}
