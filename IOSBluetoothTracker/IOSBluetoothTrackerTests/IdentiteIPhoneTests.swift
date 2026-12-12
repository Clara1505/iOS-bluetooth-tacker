//
//  IdentiteIPhoneTests.swift
//  IOSBluetoothTrackerTests
//

import AntiTraceurPartage
import CryptoKit
import Foundation
import Testing
@testable import IOSBluetoothTracker

/// Signataire de test : clé P-256 en mémoire, jeton = clé privée brute (jamais le cas sur l'iPhone).
private struct SignataireFictif: SignataireIdentite {
    let cle: P256.Signing.PrivateKey
    var clePublique: P256.Signing.PublicKey { cle.publicKey }
    var representationOpaque: Data { cle.rawRepresentation }

    func signer(_ donnees: Data) throws -> P256.Signing.ECDSASignature {
        try cle.signature(for: donnees)
    }
}

private enum ErreurDeTest: Error { case voulue }

/// Fabrique de test : clés en mémoire, avec un échec réglable.
private final class FabriqueFictive: FabriqueIdentite {
    var echecCreation = false
    private(set) var creations = 0

    func creer() throws -> any SignataireIdentite {
        if echecCreation { throw ErreurDeTest.voulue }
        creations += 1
        return SignataireFictif(cle: P256.Signing.PrivateKey())
    }

    func reconstruire(depuis jeton: Data) throws -> any SignataireIdentite {
        SignataireFictif(cle: try P256.Signing.PrivateKey(rawRepresentation: jeton))
    }
}

/// Magasin de test : un seul jeton en mémoire, avec un échec d'écriture réglable.
private final class MagasinFictif: MagasinIdentiteIPhone {
    var jeton: Data?
    var echecEcriture = false

    func lire() throws -> Data? { jeton }

    func ecrire(_ nouveau: Data) throws {
        if echecEcriture { throw ErreurIdentiteIPhone.erreurKeychain }
        jeton = nouveau
    }

    func supprimer() throws { jeton = nil }
}

/// Tests de la clé d'identité de l'iPhone (appairage) : une nouvelle clé par appairage, jeton remplacé et supprimé.
/// Données fictives. Les tests de la vraie Secure Enclave et du vrai Keychain ne tournent que sur l'iPhone.
struct IdentiteIPhoneTests {
    private func fabriquer() -> (ServiceIdentiteIPhone, MagasinFictif, FabriqueFictive) {
        let magasin = MagasinFictif()
        let fabrique = FabriqueFictive()
        return (ServiceIdentiteIPhone(magasin: magasin, fabrique: fabrique), magasin, fabrique)
    }

    @Test func aucuneIdentiteAvantLePremierAppairage() throws {
        let (service, _, _) = fabriquer()
        #expect(try service.identiteCourante() == nil)
    }

    @Test func laNouvelleIdentiteEstGardeeEtRetrouvee() throws {
        let (service, magasin, _) = fabriquer()
        let identite = try service.nouvelleIdentitePourAppairage()
        #expect(magasin.jeton == identite.representationOpaque)
        let retrouvee = try service.identiteCourante()
        #expect(retrouvee?.clePublique.rawRepresentation == identite.clePublique.rawRepresentation)
    }

    /// Une nouvelle clé par appairage : la précédente n'est plus retrouvable.
    @Test func chaqueAppairageAUneNouvelleCle() throws {
        let (service, magasin, _) = fabriquer()
        let premiere = try service.nouvelleIdentitePourAppairage()
        let seconde = try service.nouvelleIdentitePourAppairage()
        #expect(premiere.clePublique.rawRepresentation != seconde.clePublique.rawRepresentation)
        #expect(magasin.jeton == seconde.representationOpaque)
        #expect(try service.identiteCourante()?.clePublique.rawRepresentation == seconde.clePublique.rawRepresentation)
    }

    /// Échec de création : l'ancienne identité reste en place, l'erreur remonte.
    @Test func echecDeCreationConserveLAncienneIdentite() throws {
        let (service, magasin, fabrique) = fabriquer()
        let ancienne = try service.nouvelleIdentitePourAppairage()
        fabrique.echecCreation = true
        #expect(throws: ErreurDeTest.self) { _ = try service.nouvelleIdentitePourAppairage() }
        #expect(magasin.jeton == ancienne.representationOpaque)
    }

    /// Échec d'écriture du jeton : l'erreur remonte, l'ancien jeton n'est pas écrasé, l'appairage n'a pas lieu.
    @Test func echecDEcritureConserveLAncienJeton() throws {
        let (service, magasin, _) = fabriquer()
        let ancienne = try service.nouvelleIdentitePourAppairage()
        magasin.echecEcriture = true
        #expect(throws: ErreurIdentiteIPhone.erreurKeychain) { _ = try service.nouvelleIdentitePourAppairage() }
        #expect(magasin.jeton == ancienne.representationOpaque)
    }

    @Test func unJetonCorrompuEstRefuse() throws {
        let (service, magasin, _) = fabriquer()
        magasin.jeton = Data([1, 2, 3])
        #expect(throws: ErreurIdentiteIPhone.jetonInvalide) { _ = try service.identiteCourante() }
    }

    @Test func supprimerOublieLIdentite() throws {
        let (service, magasin, _) = fabriquer()
        _ = try service.nouvelleIdentitePourAppairage()
        try service.supprimer()
        #expect(magasin.jeton == nil)
        #expect(try service.identiteCourante() == nil)
        // Supprimer une seconde fois ne fait pas d'erreur.
        try service.supprimer()
    }

    /// Au premier lancement après installation, le jeton hérité d'une installation précédente est supprimé.
    @Test func lePremierLancementSupprimeLeJetonHerite() throws {
        let (service, magasin, _) = fabriquer()
        _ = try service.nouvelleIdentitePourAppairage()
        let suite = "test-identite-\(UUID().uuidString)"
        let defauts = try #require(UserDefaults(suiteName: suite))
        defer { defauts.removePersistentDomain(forName: suite) }

        let premierLancement = PremierLancement(defauts: defauts, actions: [service.supprimer])
        #expect(try premierLancement.executerSiNecessaire())
        #expect(magasin.jeton == nil)
    }

    /// La signature de l'identité se vérifie avec sa clé publique, et seulement avec elle.
    @Test func laSignatureSeVerifieAvecLaClePublique() throws {
        let (service, _, _) = fabriquer()
        let identite = try service.nouvelleIdentitePourAppairage()
        let message = Data("message fictif".utf8)
        let signature = try identite.signer(message)
        #expect(identite.clePublique.isValidSignature(signature, for: message))
        #expect(!identite.clePublique.isValidSignature(signature, for: Data("autre".utf8)))
        let autre = try service.nouvelleIdentitePourAppairage()
        #expect(!autre.clePublique.isValidSignature(signature, for: message))
    }

    #if os(iOS)
    // MARK: - À lancer sur l'iPhone 7 seulement (vraie Secure Enclave et vrai Keychain)

    @Test("Vraie Secure Enclave : création, jeton, reconstruction et signature",
          .enabled(if: SecureEnclave.isAvailable))
    func secureEnclaveDeBout() throws {
        let fabrique = FabriqueIdentiteSecureEnclave()
        let cle = try fabrique.creer()
        let retrouvee = try fabrique.reconstruire(depuis: cle.representationOpaque)
        #expect(retrouvee.clePublique.rawRepresentation == cle.clePublique.rawRepresentation)
        let message = Data("message fictif".utf8)
        let signature = try retrouvee.signer(message)
        #expect(cle.clePublique.isValidSignature(signature, for: message))
        // Le jeton est opaque : il ne sert qu'à la Secure Enclave de cet appareil (la clé privée n'en sort pas).
        #expect(!cle.representationOpaque.isEmpty)
    }

    @Test("Vrai Keychain : écriture, lecture, remplacement et suppression du jeton")
    func keychainDeBout() throws {
        let magasin = MagasinIdentiteKeychain()
        try magasin.supprimer()
        defer { try? magasin.supprimer() }
        #expect(try magasin.lire() == nil)
        try magasin.ecrire(Data([1, 2, 3]))
        #expect(try magasin.lire() == Data([1, 2, 3]))
        try magasin.ecrire(Data([4, 5]))
        #expect(try magasin.lire() == Data([4, 5]))
        try magasin.supprimer()
        #expect(try magasin.lire() == nil)
    }
    #endif
}
