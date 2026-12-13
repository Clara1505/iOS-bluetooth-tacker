//
//  IdentiteIPhoneTests.swift
//  IOSBluetoothTrackerTests
//

import AntiTraceurPartage
import CryptoKit
import Foundation
import Testing
@testable import IOSBluetoothTracker

/// Signataire de test : clé P-256 en mémoire.
private struct SignataireFictif: SignataireIdentite {
    let cle: P256.Signing.PrivateKey
    var clePublique: P256.Signing.PublicKey { cle.publicKey }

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
}

/// Tests de la clé d'identité de l'iPhone (appairage) : une nouvelle clé par appairage, rien d'enregistré, oubli en fin de séance.
/// Données fictives. Le test de la vraie Secure Enclave ne tourne que sur l'iPhone.
struct IdentiteIPhoneTests {
    private func fabriquer() -> (ServiceIdentiteIPhone, FabriqueFictive) {
        let fabrique = FabriqueFictive()
        return (ServiceIdentiteIPhone(fabrique: fabrique), fabrique)
    }

    @Test func aucuneIdentiteAvantLePremierAppairage() {
        let (service, _) = fabriquer()
        #expect(service.identiteCourante() == nil)
    }

    @Test func laNouvelleIdentiteEstGardeeEnMemoire() throws {
        let (service, _) = fabriquer()
        let identite = try service.nouvelleIdentitePourAppairage()
        #expect(service.identiteCourante()?.clePublique.rawRepresentation == identite.clePublique.rawRepresentation)
    }

    /// Une nouvelle clé par appairage : la précédente n'est plus la clé courante.
    @Test func chaqueAppairageAUneNouvelleCle() throws {
        let (service, fabrique) = fabriquer()
        let premiere = try service.nouvelleIdentitePourAppairage()
        let seconde = try service.nouvelleIdentitePourAppairage()
        #expect(premiere.clePublique.rawRepresentation != seconde.clePublique.rawRepresentation)
        #expect(service.identiteCourante()?.clePublique.rawRepresentation == seconde.clePublique.rawRepresentation)
        #expect(fabrique.creations == 2)
    }

    /// Échec de création : l'ancienne identité reste en place, l'erreur remonte.
    @Test func echecDeCreationConserveLAncienneIdentite() throws {
        let (service, fabrique) = fabriquer()
        let ancienne = try service.nouvelleIdentitePourAppairage()
        fabrique.echecCreation = true
        #expect(throws: ErreurDeTest.self) { _ = try service.nouvelleIdentitePourAppairage() }
        #expect(service.identiteCourante()?.clePublique.rawRepresentation == ancienne.clePublique.rawRepresentation)
    }

    @Test func supprimerOublieLIdentite() throws {
        let (service, _) = fabriquer()
        _ = try service.nouvelleIdentitePourAppairage()
        service.supprimer()
        #expect(service.identiteCourante() == nil)
        // Supprimer une seconde fois ne fait pas d'erreur.
        service.supprimer()
    }

    /// Une nouvelle instance (redémarrage de l'app) ne retrouve rien : rien n'est enregistré (I4).
    @Test func rienNeSurvitAUnNouveauService() throws {
        let (service, _) = fabriquer()
        _ = try service.nouvelleIdentitePourAppairage()
        let apresRedemarrage = ServiceIdentiteIPhone(fabrique: FabriqueFictive())
        #expect(apresRedemarrage.identiteCourante() == nil)
    }

    /// La signature de l'identité se vérifie avec sa clé publique, et seulement avec elle.
    @Test func laSignatureSeVerifieAvecLaClePublique() throws {
        let (service, _) = fabriquer()
        let identite = try service.nouvelleIdentitePourAppairage()
        let message = Data("message fictif".utf8)
        let signature = try identite.signer(message)
        #expect(identite.clePublique.isValidSignature(signature, for: message))
        #expect(!identite.clePublique.isValidSignature(signature, for: Data("autre".utf8)))
        let autre = try service.nouvelleIdentitePourAppairage()
        #expect(!autre.clePublique.isValidSignature(signature, for: message))
    }

    #if os(iOS)
    // MARK: - À lancer sur l'iPhone 7 seulement (vraie Secure Enclave)

    @Test("Vraie Secure Enclave : création et signature",
          .enabled(if: SecureEnclave.isAvailable))
    func secureEnclaveDeBout() throws {
        let service = ServiceIdentiteIPhone()
        let cle = try service.nouvelleIdentitePourAppairage()
        let message = Data("message fictif".utf8)
        let signature = try cle.signer(message)
        #expect(cle.clePublique.isValidSignature(signature, for: message))
        #expect(!cle.clePublique.isValidSignature(signature, for: Data("autre".utf8)))
    }
    #endif
}
