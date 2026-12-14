//
//  SessionCentraleTests.swift
//  IOSBluetoothTrackerTests
//

import AntiTraceurPartage
import CryptoKit
import Foundation
import Testing
@testable import IOSBluetoothTracker

// MARK: - Une « vraie centrale » en mémoire

/// Côté Mac en mémoire : les **vrais** services crypto de la centrale (bibliothèque partagée), sans réseau.
/// Permet de tester la session de l'iPhone contre le vrai protocole, sur le Mac comme sur l'iPhone 7.
private final class MacEnMemoire {
    let appairage = ServiceAppairageCrypto()
    let canal: ServiceCanalChiffreCrypto
    let evenements: ServiceEvenementsSignesCrypto
    let charge: ChargeUtileQRAppairage
    /// Alertes que le Mac a acceptées (vérifiées, déchiffrées, anti-rejeu).
    private(set) var alertesAcceptees: [Alerte] = []
    /// Erreurs de vérification du Mac sur des blocs `0x05`.
    private(set) var erreursBloc: [Error] = []
    /// Nombre de connexions ouvertes par l'iPhone.
    private(set) var connexions = 0
    /// Si vrai, un octet de la prochaine réponse `0x02` est modifié (réponse falsifiée).
    var falsifierReponseAppairage = false
    /// Si défini, remplace le type de la prochaine réponse.
    var typeDeReponseForce: TypeTrame?

    init() throws {
        canal = ServiceCanalChiffreCrypto(serviceAppairage: appairage)
        evenements = ServiceEvenementsSignesCrypto(serviceAppairage: appairage)
        charge = try appairage.demarrerNouvelAppairage(nomService: "test", adresseHote: "127.0.0.1", port: 54_321).0
    }

    func nouvelleConnexion() -> ClientVersMacEnMemoire {
        connexions += 1
        return ClientVersMacEnMemoire(mac: self)
    }

    /// Traite une trame de l'iPhone comme le ferait la centrale, et renvoie la réponse éventuelle.
    fileprivate func traiter(type: TypeTrame, corps: Data) -> (type: TypeTrame, corps: Data)? {
        do {
            switch type {
            case .demandeAppairage:
                let demande = try JSONDecoder().decode(DemandeAppairageIPhone.self, from: corps)
                var json = try encoder(try appairage.traiterDemandeAppairageIPhone(demande))
                if falsifierReponseAppairage {
                    falsifierReponseAppairage = false
                    json = modifierUnOctet(json)
                }
                return (typeDeReponseForce ?? .reponseAppairage, json)
            case .echangeECDHIPhone:
                let message = try JSONDecoder().decode(MessageEchangeECDHIPhone.self, from: corps)
                let reponse = try canal.etablirCanalDepuisMessageIPhone(message)
                // Comme le vue-modèle de la centrale (RT4-F1) : l'anti-rejeu repart de zéro après un échange réussi seulement.
                evenements.reinitialiserEtatAntiRejeu()
                return (.reponseECDHMac, try encoder(reponse))
            case .blocChiffre:
                alertesAcceptees.append(try evenements.dechiffrerEtVerifierEvenement(
                    blocChiffreAESGCM: corps, via: canal, dateReferenceMac: Date()
                ))
                return nil
            default:
                return nil
            }
        } catch {
            if type == .blocChiffre { erreursBloc.append(error) }
            return nil
        }
    }

    private func encoder<T: Encodable>(_ valeur: T) throws -> Data {
        let encodeur = JSONEncoder()
        encodeur.outputFormatting = [.sortedKeys]
        return try encodeur.encode(valeur)
    }

    /// Change un caractère Base64 de la signature pour la falsifier sans casser le JSON.
    private func modifierUnOctet(_ json: Data) -> Data {
        guard var texte = String(data: json, encoding: .utf8),
              let plage = texte.range(of: "signaturePreuveMac\":\"") else { return json }
        let indice = plage.upperBound
        let caractere = texte[indice]
        texte.replaceSubrange(indice...indice, with: caractere == "A" ? "B" : "A")
        return Data(texte.utf8)
    }
}

/// Client de test relié à `MacEnMemoire` : chaque trame envoyée est traitée tout de suite par la vraie logique de la centrale.
private final class ClientVersMacEnMemoire: ClientCentrale {
    private let mac: MacEnMemoire
    private var file: [(type: TypeTrame, corps: Data)] = []
    private var ferme = true
    /// Trames `0x05` envoyées, pour les rejouer dans les tests.
    private(set) var blocsEnvoyes: [Data] = []
    private(set) var tramesEnvoyees: [(type: TypeTrame, corps: Data)] = []
    var erreurOuverture: ErreurClientCentrale?
    var estFermee: Bool { ferme }

    fileprivate init(mac: MacEnMemoire) { self.mac = mac }

    func ouvrir(hote: String, port: UInt16) async throws {
        if let erreurOuverture { throw erreurOuverture }
        ferme = false
    }

    func envoyer(type: TypeTrame, corps: Data) async throws {
        guard !ferme else { throw ErreurClientCentrale.nonConnecte }
        tramesEnvoyees.append((type, corps))
        if type == .blocChiffre { blocsEnvoyes.append(corps) }
        if let reponse = mac.traiter(type: type, corps: corps) { file.append(reponse) }
    }

    func recevoir(delaiSecondes: TimeInterval) async throws -> (type: TypeTrame, corps: Data) {
        guard !ferme else { throw ErreurClientCentrale.nonConnecte }
        guard !file.isEmpty else { throw ErreurClientCentrale.connexionCoupee }
        return file.removeFirst()
    }

    func surveillerFermeture() {}
    func fermer() { ferme = true }
    /// Simule la coupure par la centrale.
    func couper() { ferme = true }
}

// MARK: - Identité de test (clés en mémoire)

private struct SignataireDeTest: SignataireIdentite {
    let cle: P256.Signing.PrivateKey
    var clePublique: P256.Signing.PublicKey { cle.publicKey }
    func signer(_ donnees: Data) throws -> P256.Signing.ECDSASignature { try cle.signature(for: donnees) }
}

private struct FabriqueDeTest: FabriqueIdentite {
    func creer() throws -> any SignataireIdentite { SignataireDeTest(cle: P256.Signing.PrivateKey()) }
}

// MARK: - Tests

/// Tests de la session iPhone → centrale contre les **vrais** services crypto de la centrale (en mémoire, sans réseau).
/// Les clés de test sont en mémoire : la vraie Secure Enclave n'est testée que par `IdentiteIPhoneTests` sur l'iPhone.
/// Données fictives uniquement.
@MainActor
struct SessionCentraleTests {
    fileprivate struct Banc {
        let mac: MacEnMemoire
        let session: SessionCentrale
        let identite: ServiceIdentiteIPhone
        var derniersClients: () -> [ClientVersMacEnMemoire]
    }

    /// Construit un Mac en mémoire et une session iPhone qui s'y connecte. `chargeModifiee` remplace la charge du QR.
    fileprivate func fabriquer(chargeModifiee: ((ChargeUtileQRAppairage) -> ChargeUtileQRAppairage)? = nil,
                           erreurOuverture: ErreurClientCentrale? = nil,
                           maintenant: @escaping () -> Date = { Date() }) throws -> (Banc, ClientsSuivis) {
        let mac = try MacEnMemoire()
        let identite = ServiceIdentiteIPhone(fabrique: FabriqueDeTest())
        let suivis = ClientsSuivis()
        let charge = chargeModifiee?(mac.charge) ?? mac.charge
        let session = SessionCentrale(
            charge: charge,
            identite: identite,
            fabriqueClient: {
                let client = mac.nouvelleConnexion()
                client.erreurOuverture = erreurOuverture
                suivis.clients.append(client)
                return client
            },
            maintenant: maintenant
        )
        return (Banc(mac: mac, session: session, identite: identite, derniersClients: { suivis.clients }), suivis)
    }

    fileprivate final class ClientsSuivis { var clients: [ClientVersMacEnMemoire] = [] }

    private func alerte(_ niveau: AntiTraceurPartage.NiveauAlerte = .alerte, octet: UInt8 = 0x42) -> Alerte {
        Alerte(niveau: niveau, idHache: Data(repeating: octet, count: Alerte.tailleAttendueIdHache), balayagesRefs: [UUID()])
    }

    /// Appairage + confirmation sur le Mac + canal ouvert.
    fileprivate func etablir(_ banc: Banc) async throws {
        _ = try await banc.session.appairer()
        try banc.mac.appairage.confirmerEmpreinteParUtilisateur()
        try await banc.session.ouvrirCanal()
    }

    @Test func appairageDonneLeMemeCodeCourtQueLeMac() async throws {
        let (banc, _) = try fabriquer()
        let codeIPhone = try await banc.session.appairer()
        guard case .attenteConfirmationEmpreinte(let codeMac, _) = banc.mac.appairage.etat else {
            Issue.record("Le Mac n'attend pas la confirmation")
            return
        }
        #expect(codeIPhone == codeMac)
        // Format « NNN NNN » (PROTOCOLE.md §6) : six chiffres et une espace.
        #expect(codeIPhone.filter(\.isNumber).count == 6)
    }

    @Test func canalOuvertApresConfirmationSurLeMac() async throws {
        let (banc, _) = try fabriquer()
        try await etablir(banc)
        #expect(banc.mac.canal.estOuvert)
        #expect(banc.session.canalOuvert)
    }

    @Test func uneAlerteEstRecueEtVerifieeParLeMac() async throws {
        let (banc, _) = try fabriquer()
        try await etablir(banc)
        let envoyee = alerte(.info)
        try await banc.session.envoyerAlerte(envoyee)
        #expect(banc.mac.erreursBloc.isEmpty)
        #expect(banc.mac.alertesAcceptees.count == 1)
        #expect(banc.mac.alertesAcceptees.first?.niveau == .info)
        #expect(banc.mac.alertesAcceptees.first?.idHache == envoyee.idHache)
        #expect(banc.mac.alertesAcceptees.first?.balayagesRefs == envoyee.balayagesRefs)
    }

    @Test func leCompteurAugmenteADChaqueAlerte() async throws {
        let (banc, _) = try fabriquer()
        try await etablir(banc)
        for i in 0..<3 { try await banc.session.envoyerAlerte(alerte(octet: UInt8(i))) }
        #expect(banc.mac.alertesAcceptees.count == 3)
        #expect(banc.mac.evenements.dernierCompteurAccepte == 3)
    }

    /// Anti-rejeu : une trame `0x05` rejouée est refusée par le Mac.
    @Test func uneTrameRejoueeEstRefusee() async throws {
        let (banc, suivis) = try fabriquer()
        try await etablir(banc)
        try await banc.session.envoyerAlerte(alerte())
        let bloc = try #require(suivis.clients.last?.blocsEnvoyes.first)
        let rejeu = banc.mac.traiter(type: .blocChiffre, corps: bloc)
        #expect(rejeu == nil)
        #expect(banc.mac.alertesAcceptees.count == 1)
        #expect(banc.mac.erreursBloc.count == 1)
    }

    /// Reconnexion : nouvelle connexion, nouvelles clés, compteur de nouveau à 1, et le Mac accepte.
    @Test func laReconnexionOuvreUnNouveauCanalEtRepartDeUn() async throws {
        let (banc, suivis) = try fabriquer()
        try await etablir(banc)
        try await banc.session.envoyerAlerte(alerte())
        try await banc.session.envoyerAlerte(alerte())
        suivis.clients.last?.couper()
        #expect(!banc.session.estConnectee)

        try await banc.session.ouvrirCanal()
        try await banc.session.envoyerAlerte(alerte(octet: 7))
        #expect(banc.mac.erreursBloc.isEmpty)
        #expect(banc.mac.alertesAcceptees.count == 3)
        #expect(banc.mac.evenements.dernierCompteurAccepte == 1)
        #expect(suivis.clients.count == 3)
    }

    /// Horloge de test réglable.
    fileprivate final class Horloge { var instant = Date(timeIntervalSince1970: 1_000) }

    /// La centrale coupe après 10 s sans trame : au-delà de 8 s on rouvre le canal avant d'envoyer.
    @Test func unCanalInactifDepuisPlusDe8SecondesEstRouvertAvantL_envoi() async throws {
        let horloge = Horloge()
        let (banc, suivis) = try fabriquer(maintenant: { horloge.instant })
        try await etablir(banc)
        try await banc.session.envoyerAlerte(alerte())
        horloge.instant += 9
        try await banc.session.rafraichirCanalSiInactif()
        #expect(suivis.clients.count == 3) // appairage, canal, nouveau canal
        try await banc.session.envoyerAlerte(alerte(octet: 8))
        #expect(banc.mac.erreursBloc.isEmpty)
        #expect(banc.mac.evenements.dernierCompteurAccepte == 1) // le compteur repart de 1 sur le nouveau canal
    }

    @Test func unCanalRecentNEstPasRouvert() async throws {
        let horloge = Horloge()
        let (banc, suivis) = try fabriquer(maintenant: { horloge.instant })
        try await etablir(banc)
        horloge.instant += 7
        try await banc.session.rafraichirCanalSiInactif()
        #expect(suivis.clients.count == 2)
        // chaque trame envoyée repart de zéro
        try await banc.session.envoyerAlerte(alerte())
        horloge.instant += 7
        try await banc.session.rafraichirCanalSiInactif()
        #expect(suivis.clients.count == 2)
    }

    @Test func sansCanalOuvertLeRafraichissementNeFaitRien() async throws {
        let horloge = Horloge()
        let (banc, suivis) = try fabriquer(maintenant: { horloge.instant })
        horloge.instant += 100
        try await banc.session.rafraichirCanalSiInactif()
        #expect(suivis.clients.isEmpty)
    }

    @Test func leNiveauCritiqueNEstJamaisEnvoye() async throws {
        let (banc, suivis) = try fabriquer()
        try await etablir(banc)
        let avant = suivis.clients.last?.tramesEnvoyees.count
        await #expect(throws: ErreurSessionCentrale.niveauInterdit) {
            try await banc.session.envoyerAlerte(alerte(.critique))
        }
        #expect(suivis.clients.last?.tramesEnvoyees.count == avant)
        #expect(banc.mac.alertesAcceptees.isEmpty)
    }

    /// S1 : un QR dont l'empreinte ne correspond pas à la clé du Mac est refusé (homme du milieu).
    @Test func uneEmpreinteDeQRIncorrecteEstRefusee() async throws {
        let (banc, _) = try fabriquer(chargeModifiee: { charge in
            var empreinte = charge.empreinteClePubliqueMac
            empreinte[empreinte.startIndex] ^= 0xFF
            return ChargeUtileQRAppairage(
                version: charge.version, nomService: charge.nomService, adresseHote: charge.adresseHote,
                port: charge.port, empreinteClePubliqueMac: empreinte, nonceAppairage: charge.nonceAppairage
            )
        })
        await #expect(throws: ErreurSessionCentrale.self) { _ = try await banc.session.appairer() }
        #expect(!banc.session.estConnectee)
        #expect(!banc.session.canalOuvert)
    }

    /// Une réponse du Mac dont la signature est falsifiée est refusée, et la connexion est fermée.
    @Test func uneReponseFalsifieeEstRefusee() async throws {
        let (banc, _) = try fabriquer()
        banc.mac.falsifierReponseAppairage = true
        await #expect(throws: ErreurSessionCentrale.verificationEchouee) { _ = try await banc.session.appairer() }
        #expect(!banc.session.estConnectee)
    }

    @Test func unTypeDeReponseInattenduEstRefuse() async throws {
        let (banc, _) = try fabriquer()
        banc.mac.typeDeReponseForce = .reponseECDHMac
        await #expect(throws: ErreurSessionCentrale.reponseInvalide) { _ = try await banc.session.appairer() }
    }

    @Test func lesEtapesHorsSequenceSontRefusees() async throws {
        let (banc, _) = try fabriquer()
        await #expect(throws: ErreurSessionCentrale.etapeHorsSequence) { try await banc.session.ouvrirCanal() }
        await #expect(throws: ErreurSessionCentrale.etapeHorsSequence) { try await banc.session.envoyerAlerte(alerte()) }
        _ = try await banc.session.appairer()
        // Appairé mais canal pas encore ouvert : pas d'alerte.
        await #expect(throws: ErreurSessionCentrale.etapeHorsSequence) { try await banc.session.envoyerAlerte(alerte()) }
    }

    @Test func uneConnexionCoupeeEstSignalee() async throws {
        let (banc, suivis) = try fabriquer()
        try await etablir(banc)
        suivis.clients.last?.couper()
        await #expect(throws: ErreurSessionCentrale.transport(.connexionCoupee)) {
            try await banc.session.envoyerAlerte(alerte())
        }
    }

    @Test func uneCentraleInjoignableDonneUneErreurDeTransport() async throws {
        let (banc, _) = try fabriquer(erreurOuverture: .connexionImpossible)
        await #expect(throws: ErreurSessionCentrale.transport(.connexionImpossible)) { _ = try await banc.session.appairer() }
    }

    /// Une nouvelle clé d'identité à chaque appairage : le Mac voit deux clés différentes.
    @Test func chaqueAppairageUtiliseUneNouvelleCle() async throws {
        let (banc, _) = try fabriquer()
        _ = try await banc.session.appairer()
        let cleUne = banc.identite.identiteCourante()?.clePublique.rawRepresentation
        // Un second appairage sur un autre QR.
        let (banc2, _) = try fabriquer()
        _ = try await banc2.session.appairer()
        #expect(cleUne != nil)
        #expect(cleUne != banc2.identite.identiteCourante()?.clePublique.rawRepresentation)
    }

    @Test func terminerOublieToutEtOublieLaCle() async throws {
        let (banc, _) = try fabriquer()
        try await etablir(banc)
        banc.session.terminer()
        #expect(banc.identite.identiteCourante() == nil)
        #expect(!banc.session.estConnectee)
        #expect(!banc.session.canalOuvert)
        await #expect(throws: ErreurSessionCentrale.etapeHorsSequence) { try await banc.session.ouvrirCanal() }
    }

    /// L'alerte part en une seule trame de type `0x05`, dans les bornes du protocole.
    @Test func lAlerteEstUneTrame0x05DansLesBornes() async throws {
        let (banc, suivis) = try fabriquer()
        try await etablir(banc)
        try await banc.session.envoyerAlerte(alerte())
        let trame = try #require(suivis.clients.last?.tramesEnvoyees.last)
        #expect(trame.type == .blocChiffre)
        #expect(trame.corps.count >= TypeTrame.blocChiffre.tailleCorpsMin)
        #expect(trame.corps.count <= TypeTrame.blocChiffre.tailleCorpsMax)
    }
}
