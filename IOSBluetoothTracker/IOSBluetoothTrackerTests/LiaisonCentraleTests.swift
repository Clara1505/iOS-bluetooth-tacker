//
//  LiaisonCentraleTests.swift
//  IOSBluetoothTrackerTests
//

import Foundation
import Network
import Testing
@testable import IOSBluetoothTracker

/// Tests de la liaison iPhone → centrale (transport seulement, sans crypto) : cadrage, adresse, QR, client TCP.
/// Données fictives, bouclage uniquement.
struct CadrageTrameTests {
    @Test func trameDemandeAppairageAUneEnteteEtUnTypeCorrects() throws {
        let trame = try CadrageTrame.encapsuler(type: .demandeAppairage, corps: Data([0x7B, 0x7D]))
        // N = 1 (type) + 2 (corps) = 3
        #expect(Array(trame) == [0, 0, 0, 3, 0x01, 0x7B, 0x7D])
    }

    @Test func corpsVideEtCorpsTropGrosRefuses() {
        #expect(throws: ErreurCadrage.corpsHorsBornes) { try CadrageTrame.encapsuler(type: .demandeAppairage, corps: Data()) }
        #expect(throws: ErreurCadrage.corpsHorsBornes) {
            try CadrageTrame.encapsuler(type: .echangeECDHIPhone, corps: Data(repeating: 1, count: 1_025))
        }
        // Un JSON de 1 024 octets est accepté (borne incluse).
        #expect((try? CadrageTrame.encapsuler(type: .echangeECDHIPhone, corps: Data(repeating: 1, count: 1_024))) != nil)
    }

    @Test func blocChiffreBornes() {
        #expect(throws: ErreurCadrage.corpsHorsBornes) { try CadrageTrame.encapsuler(type: .blocChiffre, corps: Data(repeating: 1, count: 28)) }
        #expect((try? CadrageTrame.encapsuler(type: .blocChiffre, corps: Data(repeating: 1, count: 29))) != nil)
        #expect((try? CadrageTrame.encapsuler(type: .blocChiffre, corps: Data(repeating: 1, count: 65_535))) != nil)
        #expect(throws: ErreurCadrage.corpsHorsBornes) { try CadrageTrame.encapsuler(type: .blocChiffre, corps: Data(repeating: 1, count: 65_536)) }
    }

    @Test func l_iPhoneNEnvoiePasLesTypesDuMac() {
        #expect(throws: ErreurCadrage.typeSensInterdit) { try CadrageTrame.encapsuler(type: .reponseAppairage, corps: Data([1])) }
        #expect(throws: ErreurCadrage.typeSensInterdit) { try CadrageTrame.encapsuler(type: .reponseECDHMac, corps: Data([1])) }
    }

    @Test(arguments: [
        ([0, 0, 0, 0], false), ([0, 0, 0, 1], false), ([0, 0, 0, 2], true), ([0, 1, 0, 0], true),
        ([0, 1, 0, 1], false), ([0xFF, 0xFF, 0xFF, 0xFF], false), ([0x80, 0, 0, 0], false)
    ] as [([UInt8], Bool)])
    func entetesDeTaille(octets: [UInt8], valide: Bool) {
        #expect(((try? CadrageTrame.validerEnteteTaille(Data(octets))) != nil) == valide)
    }

    @Test func enteteDeMauvaiseLongueur() {
        #expect(throws: ErreurCadrage.tailleInvalide) { try CadrageTrame.validerEnteteTaille(Data([0, 0, 2])) }
        #expect(throws: ErreurCadrage.tailleInvalide) { try CadrageTrame.validerEnteteTaille(Data([0, 0, 0, 2, 0])) }
    }

    @Test func receptionAccepteSeulementLesReponsesDuMac() throws {
        let reponse = try CadrageTrame.decoderTrameRecue(Data([0x02, 0x7B, 0x7D]))
        #expect(reponse.type == .reponseAppairage)
        #expect(reponse.corps == Data([0x7B, 0x7D]))
        #expect(try CadrageTrame.decoderTrameRecue(Data([0x04, 0x7B])).type == .reponseECDHMac)
        #expect(throws: ErreurCadrage.typeSensInterdit) { try CadrageTrame.decoderTrameRecue(Data([0x01, 0x7B])) }
        #expect(throws: ErreurCadrage.typeSensInterdit) { try CadrageTrame.decoderTrameRecue(Data([0x05, 0x7B])) }
        #expect(throws: ErreurCadrage.typeInconnu) { try CadrageTrame.decoderTrameRecue(Data([0x00, 0x7B])) }
        #expect(throws: ErreurCadrage.typeInconnu) { try CadrageTrame.decoderTrameRecue(Data([0xFF, 0x7B])) }
        #expect(throws: ErreurCadrage.corpsHorsBornes) { try CadrageTrame.decoderTrameRecue(Data([0x02])) }
        #expect(throws: ErreurCadrage.corpsHorsBornes) { try CadrageTrame.decoderTrameRecue(Data([0x02]) + Data(repeating: 1, count: 1_025)) }
        #expect(throws: ErreurCadrage.tailleInvalide) { try CadrageTrame.decoderTrameRecue(Data()) }
    }
}

struct AdresseCentraleTests {
    @Test(arguments: ["192.168.1.20", "10.0.0.5", "172.20.10.2", "127.0.0.1", "0.1.2.3", "223.255.255.255"])
    func adressesValides(texte: String) {
        #expect(AdresseCentrale.estIPv4Valide(texte))
    }

    @Test(arguments: ["", "0.0.0.0", "224.0.0.1", "255.255.255.255", "256.1.1.1", "01.2.3.4", "1.2.3", "1.2.3.4.5",
                      "1.2.3.", ".1.2.3", "1..2.3", "a.b.c.d", "1.2.3.4 ", " 1.2.3.4", "1.2.3.-4", "1.2.3.+4",
                      "monmac.local", "fe80::1", "1.2.3.4:80", "٣.٣.٣.٣", "1.2.3.1234"])
    func adressesRefusees(texte: String) {
        #expect(!AdresseCentrale.estIPv4Valide(texte))
    }
}

struct ValidationTexteQRTests {
    @Test func tailleBornes() {
        #expect(ValidationTexteQR.valider("") == nil)
        #expect(ValidationTexteQR.valider("{}") == Data("{}".utf8))
        #expect(ValidationTexteQR.valider(String(repeating: "a", count: 1_024)) != nil)
        #expect(ValidationTexteQR.valider(String(repeating: "a", count: 1_025)) == nil)
    }

    @Test func tailleEnOctetsEtNonEnCaracteres() {
        // 600 caractères de 2 octets = 1 200 octets : refusé alors que 600 < 1 024 caractères.
        #expect(ValidationTexteQR.valider(String(repeating: "é", count: 600)) == nil)
    }
}

/// Drapeau à usage unique, sûr entre threads : `prendre()` ne renvoie `true` qu'au premier appel.
/// Remplace une variable capturée et modifiée depuis un gestionnaire concurrent (avertissement Swift 6).
private final class DrapeauUnique: @unchecked Sendable {
    private let verrou = NSLock()
    private var pris = false

    /// - Returns: `true` la première fois, `false` ensuite.
    func prendre() -> Bool {
        verrou.lock(); defer { verrou.unlock() }
        if pris { return false }
        pris = true
        return true
    }
}

/// Faux serveur TCP local pour tester le vrai client sans centrale.
private final class ServeurDeTest: @unchecked Sendable {
    private let ecouteur: NWListener
    private let file = DispatchQueue(label: "serveur-de-test")
    private let verrou = NSLock()
    private var connexions: [NWConnection] = []
    private var _recu = Data()
    private(set) var port: UInt16 = 0

    var recu: Data { verrou.lock(); defer { verrou.unlock() }; return _recu }

    /// Nombre de connexions acceptées. Fonction synchrone : le verrou ne doit pas être pris dans une fonction `async`.
    private var nombreDeConnexions: Int { verrou.lock(); defer { verrou.unlock() }; return connexions.count }

    init() throws {
        ecouteur = try NWListener(using: .tcp, on: .any)
    }

    func demarrer() async throws {
        try await withCheckedThrowingContinuation { (suite: CheckedContinuation<Void, Error>) in
            let reprise = DrapeauUnique()
            ecouteur.newConnectionHandler = { [weak self] connexion in
                guard let self = self else { return }
                self.verrou.lock(); self.connexions.append(connexion); self.verrou.unlock()
                connexion.start(queue: self.file)
                self.lire(connexion)
            }
            ecouteur.stateUpdateHandler = { [weak self] etat in
                guard case .ready = etat else {
                    if case .failed = etat, reprise.prendre() {
                        suite.resume(throwing: ErreurClientCentrale.connexionImpossible)
                    }
                    return
                }
                if reprise.prendre() {
                    self?.port = self?.ecouteur.port?.rawValue ?? 0
                    suite.resume()
                }
            }
            ecouteur.start(queue: file)
        }
    }

    private func lire(_ connexion: NWConnection) {
        connexion.receive(minimumIncompleteLength: 1, maximumLength: 4_096) { [weak self] donnees, _, termine, erreur in
            if let donnees = donnees, !donnees.isEmpty {
                self?.verrou.lock(); self?._recu.append(donnees); self?.verrou.unlock()
            }
            if !termine && erreur == nil { self?.lire(connexion) }
        }
    }

    /// Envoie des octets bruts sur la première connexion.
    func envoyer(_ donnees: Data) {
        verrou.lock(); let premiere = connexions.first; verrou.unlock()
        premiere?.send(content: donnees, completion: .contentProcessed { _ in })
    }

    /// Attend que le serveur ait accepté au moins une connexion (le client « prêt » ne prouve pas que le serveur l'a vue).
    func attendreConnexion() async -> Bool {
        let fin = Date().addingTimeInterval(5)
        while Date() < fin {
            if nombreDeConnexions > 0 { return true }
            try? await Task.sleep(nanoseconds: 20_000_000)
        }
        return false
    }

    func couperClients() {
        verrou.lock(); let toutes = connexions; verrou.unlock()
        toutes.forEach { $0.cancel() }
    }

    func arreter() { couperClients(); ecouteur.cancel() }
}

/// Attend au plus `delai` secondes qu'une condition devienne vraie.
private func attendre(delai: TimeInterval = 5, _ condition: () -> Bool) async -> Bool {
    let fin = Date().addingTimeInterval(delai)
    while Date() < fin {
        if condition() { return true }
        try? await Task.sleep(nanoseconds: 20_000_000)
    }
    return condition()
}

@Suite(.serialized)
struct ClientCentraleReseauTests {
    @Test func envoiEtReceptionSurUneVraieConnexionLocale() async throws {
        let serveur = try ServeurDeTest()
        try await serveur.demarrer()
        defer { serveur.arreter() }
        let client = ClientCentraleReseau()
        defer { client.fermer() }
        try await client.ouvrir(hote: "127.0.0.1", port: serveur.port)
        #expect(await serveur.attendreConnexion())
        #expect(!client.estFermee)

        try await client.envoyer(type: .demandeAppairage, corps: Data("{}".utf8))
        #expect(await attendre { serveur.recu == Data([0, 0, 0, 3, 0x01, 0x7B, 0x7D]) })

        serveur.envoyer(Data([0, 0, 0, 3, 0x02, 0x7B, 0x7D]))
        let reponse = try await client.recevoir(delaiSecondes: 2)
        #expect(reponse.type == .reponseAppairage)
        #expect(reponse.corps == Data("{}".utf8))
    }

    @Test func enteteDeTailleHostileRefuseAvantToutAllocation() async throws {
        let serveur = try ServeurDeTest()
        try await serveur.demarrer()
        defer { serveur.arreter() }
        let client = ClientCentraleReseau()
        defer { client.fermer() }
        try await client.ouvrir(hote: "127.0.0.1", port: serveur.port)
        #expect(await serveur.attendreConnexion())
        // Taille annoncée de 4 Go : doit être refusée sans attendre ce nombre d'octets.
        serveur.envoyer(Data([0xFF, 0xFF, 0xFF, 0xFF]))
        await #expect(throws: ErreurClientCentrale.trameInvalide) { _ = try await client.recevoir(delaiSecondes: 2) }
    }

    @Test func typeDuSensIPhoneVersMacRefuseEnReception() async throws {
        let serveur = try ServeurDeTest()
        try await serveur.demarrer()
        defer { serveur.arreter() }
        let client = ClientCentraleReseau()
        defer { client.fermer() }
        try await client.ouvrir(hote: "127.0.0.1", port: serveur.port)
        #expect(await serveur.attendreConnexion())
        serveur.envoyer(Data([0, 0, 0, 3, 0x05, 0x7B, 0x7D]))
        await #expect(throws: ErreurClientCentrale.trameInvalide) { _ = try await client.recevoir(delaiSecondes: 2) }
    }

    @Test func fermetureParLaCentraleDetecteeParLaSurveillance() async throws {
        let serveur = try ServeurDeTest()
        try await serveur.demarrer()
        defer { serveur.arreter() }
        let client = ClientCentraleReseau()
        defer { client.fermer() }
        try await client.ouvrir(hote: "127.0.0.1", port: serveur.port)
        #expect(await serveur.attendreConnexion())
        client.surveillerFermeture()
        serveur.couperClients()
        #expect(await attendre { client.estFermee })
        await #expect(throws: ErreurClientCentrale.self) { try await client.envoyer(type: .blocChiffre, corps: Data(repeating: 1, count: 29)) }
    }

    @Test func centraleAbsenteDonneConnexionImpossibleSansAttendre() async throws {
        // Un port local où personne n'écoute : on ouvre puis ferme un serveur pour obtenir un port libre.
        let serveur = try ServeurDeTest()
        try await serveur.demarrer()
        let portLibre = serveur.port
        serveur.arreter()
        try await Task.sleep(nanoseconds: 300_000_000)
        let client = ClientCentraleReseau()
        let debut = Date()
        await #expect(throws: ErreurClientCentrale.connexionImpossible) { try await client.ouvrir(hote: "127.0.0.1", port: portLibre) }
        #expect(Date().timeIntervalSince(debut) < 5)
        #expect(client.estFermee)
    }

    @Test func centraleMuetteDonneUnDelaiDepasseSansBloquer() async throws {
        let serveur = try ServeurDeTest()
        try await serveur.demarrer()
        defer { serveur.arreter() }
        let client = ClientCentraleReseau()
        defer { client.fermer() }
        try await client.ouvrir(hote: "127.0.0.1", port: serveur.port)
        let debut = Date()
        await #expect(throws: ErreurClientCentrale.delaiDepasse) { _ = try await client.recevoir(delaiSecondes: 0.5) }
        #expect(Date().timeIntervalSince(debut) < 3)
        #expect(client.estFermee)
    }

    @Test func enteteEnvoyeAuCompteGouttesNeProlongePasLEcheance() async throws {
        let serveur = try ServeurDeTest()
        try await serveur.demarrer()
        defer { serveur.arreter() }
        let client = ClientCentraleReseau()
        defer { client.fermer() }
        try await client.ouvrir(hote: "127.0.0.1", port: serveur.port)
        #expect(await serveur.attendreConnexion())
        // L'en-tête annonce 3 octets mais le contenu n'arrive jamais : l'échéance unique de la trame s'applique.
        serveur.envoyer(Data([0, 0, 0, 3]))
        await #expect(throws: ErreurClientCentrale.delaiDepasse) { _ = try await client.recevoir(delaiSecondes: 0.5) }
    }

    @Test func adresseOuPortInvalidesRefuses() async {
        let client = ClientCentraleReseau()
        for hote in ["monmac.local", "0.0.0.0", "fe80::1", "", "1.2.3"] {
            await #expect(throws: ErreurClientCentrale.adresseInvalide) { try await client.ouvrir(hote: hote, port: 5000) }
        }
        await #expect(throws: ErreurClientCentrale.adresseInvalide) { try await client.ouvrir(hote: "127.0.0.1", port: 0) }
    }

    @Test func sansConnexionEnvoiEtLectureRefuses() async {
        let client = ClientCentraleReseau()
        #expect(client.estFermee)
        await #expect(throws: ErreurClientCentrale.nonConnecte) { try await client.envoyer(type: .blocChiffre, corps: Data(repeating: 1, count: 29)) }
        await #expect(throws: ErreurClientCentrale.nonConnecte) { _ = try await client.recevoir(delaiSecondes: 2) }
    }

    @Test func reconnexionOuvreUneNouvelleConnexionSansFermerLaNouvelle() async throws {
        let serveur = try ServeurDeTest()
        try await serveur.demarrer()
        defer { serveur.arreter() }
        let client = ClientCentraleReseau()
        defer { client.fermer() }
        try await client.ouvrir(hote: "127.0.0.1", port: serveur.port)
        try await client.ouvrir(hote: "127.0.0.1", port: serveur.port)
        // L'annulation tardive de l'ancienne connexion ne doit pas marquer la nouvelle comme fermée.
        try await Task.sleep(nanoseconds: 500_000_000)
        #expect(!client.estFermee)
        try await client.envoyer(type: .blocChiffre, corps: Data(repeating: 1, count: 29))
    }
}

struct FauxClientCentraleTests {
    @Test func enregistreLesTramesEtRejoueLesReponses() async throws {
        let faux = FauxClientCentrale()
        faux.reponses = [(.reponseAppairage, Data([1]))]
        try await faux.ouvrir(hote: "10.0.0.2", port: 4242)
        try await faux.envoyer(type: .demandeAppairage, corps: Data([9]))
        #expect(faux.tramesEnvoyees.count == 1)
        #expect(faux.hoteOuvert == "10.0.0.2" && faux.portOuvert == 4242)
        #expect(try await faux.recevoir(delaiSecondes: 1).type == .reponseAppairage)
        await #expect(throws: ErreurClientCentrale.connexionCoupee) { _ = try await faux.recevoir(delaiSecondes: 1) }
    }
}
