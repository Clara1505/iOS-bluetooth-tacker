#if canImport(Testing) && canImport(Network)
import Foundation
import Network
import CryptoKit
import Testing
@testable import CentraleMacCore

/// Chaîne complète de la PR D de MAC-8 : un vrai client TCP (sur le bouclage) joue l'appairage, l'ouverture du canal
/// chiffré et l'envoi d'une alerte signée contre le **vrai** `ServiceReceptionAlertes`, le **vrai** vue-modèle et les
/// **vrais** services crypto. Le côté iPhone n'utilise que les fonctions publiques « côté iPhone » du paquet.
/// Données fictives uniquement (CLAUDE.md §5). Aucun trafic ne quitte la machine.
@MainActor
@Suite("Chaîne réseau complète (PR D de MAC-8) : vrai client TCP, vrai service, vrai vue-modèle, vrais services crypto", .serialized)
struct ChaineReseauCompleteTests {

    /// Session iPhone simulée, une fois l'appairage et le canal réussis.
    private struct SessionIPhone {
        let client: ClientAttaquant
        let cleIdentite: P256.Signing.PrivateKey
        let cleSessionIPhoneVersMac: SymmetricKey
    }

    private func demarrerCentrale() async throws -> (ServiceReceptionAlertes, CentraleMacViewModel, UInt16) {
        let service = ServiceReceptionAlertes()
        // Sans adresse réseau fournie : mode local, le QR porte 127.0.0.1 et seul le bouclage est accepté.
        let viewModel = CentraleMacViewModel(serviceReception: service, fournisseurAdresseHote: { nil })
        viewModel.demarrerCentrale()
        var port: UInt16 = 0
        for _ in 0..<250 {
            if case .enEcoute(let p) = viewModel.etatServeur { port = p; break }
            try await Task.sleep(nanoseconds: 20_000_000)
        }
        try #require(port != 0, "La centrale n'a pas démarré")
        return (service, viewModel, port)
    }

    /// Attend (au plus `delai` s) une condition, en laissant le fil principal traiter les verdicts du vue-modèle.
    private func attendre(delai: TimeInterval = 4, _ condition: () -> Bool) async throws -> Bool {
        let fin = Date().addingTimeInterval(delai)
        while Date() < fin {
            if condition() { return true }
            try await Task.sleep(nanoseconds: 20_000_000)
        }
        return condition()
    }

    private func encoder<T: Encodable>(_ valeur: T) throws -> Data {
        let encodeur = JSONEncoder()
        encodeur.outputFormatting = [.sortedKeys]
        return try encodeur.encode(valeur)
    }

    /// Lit une trame `[taille][type][corps]` envoyée par le Mac sur `client`.
    private func lireTrame(_ client: ClientAttaquant) async throws -> (TypeTrameTCP, Data)? {
        let complet = try await attendre {
            let recu = client.recu
            guard recu.count >= 5 else { return false }
            let taille = recu.prefix(4).reduce(0) { ($0 << 8) | Int($1) }
            return recu.count >= 4 + taille
        }
        guard complet else { return nil }
        let recu = client.recu
        guard let type = TypeTrameTCP(rawValue: recu[recu.startIndex + 4]) else { return nil }
        let taille = recu.prefix(4).reduce(0) { ($0 << 8) | Int($1) }
        let corps = Data(recu[(recu.startIndex + 5)..<(recu.startIndex + 4 + taille)])
        client.consommer(4 + taille) // la trame suivante commence juste après
        return (type, corps)
    }

    /// Joue l'appairage (0x01 / 0x02, confirmation du code court sur le Mac) puis l'ouverture du canal (0x03 / 0x04).
    private func appairerEtOuvrirLeCanal(viewModel: CentraleMacViewModel, port: UInt16) async throws -> SessionIPhone {
        viewModel.genererQRCodeAppairage()
        guard case .qrCodeAffiche(let charge, _) = viewModel.etatAppairage else {
            throw ErreurTestChaine.etatInattendu("QR non affiché")
        }
        #expect(charge.adresseHote == CentraleMacViewModel.adresseBouclageDemoLocale)
        #expect(charge.port == port)

        // 1. iPhone → Mac : 0x01 (demande d'appairage signée).
        let cleIdentite = P256.Signing.PrivateKey()
        let cleBrute = cleIdentite.publicKey.rawRepresentation
        let preuve = try cleIdentite.signature(for: ServiceAppairageCrypto.construireDonneesPreuveIPhone(
            nonceAppairage: charge.nonceAppairage,
            empreinteClePubliqueMac: charge.empreinteClePubliqueMac,
            clePubliqueIPhoneBrute: cleBrute
        ))
        let client = ClientAttaquant(port: charge.port)
        _ = try await attendre { client.pret }
        client.envoyer(try CadrageTrameTCP.encapsuler(type: .demandeAppairage, corps: try encoder(DemandeAppairageIPhone(
            clePubliqueIPhoneBrute: cleBrute,
            nonceAppairage: charge.nonceAppairage,
            signaturePreuveIPhone: preuve.rawRepresentation
        ))))

        // 2. Mac → iPhone : 0x02. L'iPhone vérifie l'empreinte du QR et la preuve du Mac.
        guard let (typeReponse, corpsReponse) = try await lireTrame(client), typeReponse == .reponseAppairage else {
            throw ErreurTestChaine.etatInattendu("pas de 0x02")
        }
        let reponseMac = try JSONDecoder().decode(ReponseAppairageMac.self, from: corpsReponse)
        let verification = try ServiceAppairageCrypto.verifierReponseMacCoteIPhone(
            reponse: reponseMac, chargeQR: charge, clePubliqueIPhoneBrute: cleBrute
        )
        guard case .attenteConfirmationEmpreinte(let codeCourtMac, _) = viewModel.etatAppairage else {
            throw ErreurTestChaine.etatInattendu("pas d'attente de confirmation")
        }
        #expect(verification.codeCourt == codeCourtMac, "Le code court doit être identique des deux côtés")

        // 3. L'utilisateur compare les codes et confirme sur le Mac.
        viewModel.confirmerAppairage()
        guard case .appaire = viewModel.etatAppairage else { throw ErreurTestChaine.etatInattendu("pas appairé") }

        // 4. iPhone → Mac : 0x03 (échange ECDH éphémère signé), Mac → iPhone : 0x04.
        let cleEphemere = P256.KeyAgreement.PrivateKey()
        let signatureECDH = try cleIdentite.signature(for: ServiceCanalChiffreCrypto.construireDonneesSignatureECDHIPhone(
            clePubliqueEphemeralIPhoneBrute: cleEphemere.publicKey.rawRepresentation,
            clePubliqueIdentiteMacBrute: reponseMac.clePubliqueMacBrute
        ))
        client.envoyer(try CadrageTrameTCP.encapsuler(type: .echangeECDHIPhone, corps: try encoder(MessageEchangeECDHIPhone(
            clePubliqueEphemeralIPhoneBrute: cleEphemere.publicKey.rawRepresentation,
            signatureIdentiteIPhone: signatureECDH.rawRepresentation
        ))))
        guard let (typeECDH, corpsECDH) = try await lireTrame(client), typeECDH == .reponseECDHMac else {
            throw ErreurTestChaine.etatInattendu("pas de 0x04")
        }
        let reponseECDH = try JSONDecoder().decode(ReponseEchangeECDHMac.self, from: corpsECDH)
        let cles = try ServiceCanalChiffreCrypto.finaliserCanalCoteIPhone(
            reponseMac: reponseECDH,
            clePriveeEphemeralIPhone: cleEphemere,
            clePubliqueIdentiteMac: verification.clePubliqueMac,
            clePubliqueIdentiteIPhoneBrute: cleBrute
        )
        guard case .ouvert = viewModel.etatCanalChiffre else { throw ErreurTestChaine.etatInattendu("canal non ouvert") }
        return SessionIPhone(client: client, cleIdentite: cleIdentite, cleSessionIPhoneVersMac: cles.cleIPhoneVersMac)
    }

    /// Trame `0x05` : événement signé par l'iPhone, chiffré avec la clé de session.
    private func trameAlerte(session: SessionIPhone, compteur: UInt64, niveau: NiveauAlerte = .alerte) throws -> Data {
        let alerte = Alerte(niveau: niveau, idHache: Data(repeating: 0x42, count: Alerte.tailleAttendueIdHache), balayagesRefs: [UUID()])
        let evenement = try ServiceEvenementsSignesCrypto.creerEvenementSigne(
            alerte: alerte, compteur: compteur, signataire: SignataireMemoireP256(clePrivee: session.cleIdentite)
        )
        let bloc = try ServiceEvenementsSignesCrypto.encoderEtChiffrerEvenementCoteIPhone(
            evenement: evenement, cleSessionIPhoneVersMac: session.cleSessionIPhoneVersMac
        )
        return try CadrageTrameTCP.encapsuler(type: .blocChiffre, corps: bloc)
    }

    @Test("Chaîne complète : appairage, code court identique, canal chiffré, alerte signée enregistrée, rejeu refusé et connexion coupée")
    func chaineCompleteDeBoutEnBout() async throws {
        let (service, viewModel, port) = try await demarrerCentrale()
        defer { service.arreterEcoute() }
        let session = try await appairerEtOuvrirLeCanal(viewModel: viewModel, port: port)
        defer { session.client.couper() }

        // 5. iPhone → Mac : 0x05 (alerte signée et chiffrée). Pas de réponse (PROTOCOLE §11).
        let trame = try trameAlerte(session: session, compteur: 1)
        session.client.envoyer(trame)
        #expect(try await attendre { viewModel.alertesRecues.count == 1 })
        #expect(viewModel.dernierCompteurAntiRejeu == 1)
        #expect(viewModel.alertesRecues.first?.niveau == .alerte)

        // 6. Rejeu de la même trame : refusé par l'anti-rejeu, la connexion est coupée, rien de plus n'est enregistré.
        session.client.envoyer(trame)
        #expect(try await attendre { session.client.ferme })
        #expect(viewModel.alertesRecues.count == 1)
        #expect(viewModel.nombreTramesRejetees >= 1)
    }

    @Test("Chaîne complète : un événement de niveau critique venant de l'iPhone est refusé et coupe la connexion")
    func niveauCritiqueRefuseDeBoutEnBout() async throws {
        let (service, viewModel, port) = try await demarrerCentrale()
        defer { service.arreterEcoute() }
        let session = try await appairerEtOuvrirLeCanal(viewModel: viewModel, port: port)
        defer { session.client.couper() }

        session.client.envoyer(try trameAlerte(session: session, compteur: 1, niveau: .critique))
        #expect(try await attendre { session.client.ferme })
        #expect(viewModel.alertesRecues.isEmpty)
        #expect(viewModel.derniereErreurEvenementSigne == .niveauCritiqueRefuse)
    }

    @Test("PROTOCOLE §9 : un intrus qui envoie des blocs falsifiés est coupé, sans bloquer la connexion authentifiée de l'iPhone")
    func intrusFalsifieNeBloquePasLIPhone() async throws {
        let (service, viewModel, port) = try await demarrerCentrale()
        defer { service.arreterEcoute() }
        let session = try await appairerEtOuvrirLeCanal(viewModel: viewModel, port: port)
        defer { session.client.couper() }

        // L'intrus ouvre sa connexion et envoie 3 blocs falsifiés (ancien seuil du blocage global de 5 s).
        for _ in 0..<3 {
            let intrus = ClientAttaquant(port: port)
            _ = try await attendre { intrus.pret }
            intrus.envoyer(try CadrageTrameTCP.encapsuler(type: .blocChiffre, corps: Data(repeating: 0xAA, count: 64)))
            #expect(try await attendre { intrus.ferme }, "Un bloc falsifié doit couper la connexion de l'intrus")
        }
        // L'iPhone n'a rien remarqué : sa connexion est ouverte et son alerte passe tout de suite.
        #expect(!session.client.ferme)
        session.client.envoyer(try trameAlerte(session: session, compteur: 1))
        #expect(try await attendre { viewModel.alertesRecues.count == 1 })
    }

    @Test("Le mode local du QR est transmis au service : bouclage seul sans adresse réseau, réseau accepté avec une adresse, remis à zéro à la purge")
    func modeLocalTransmisAuService() {
        let fauxSansReseau = FauxServiceReceptionAlertes()
        let sansReseau = CentraleMacViewModel(serviceReception: fauxSansReseau, fournisseurAdresseHote: { nil })
        #expect(!fauxSansReseau.accepterSeulementLeBouclage)
        sansReseau.genererQRCodeAppairage()
        #expect(fauxSansReseau.accepterSeulementLeBouclage, "Sans adresse réseau, seul le bouclage doit être accepté")
        sansReseau.purgerLorsDeLaFermeture()
        #expect(!fauxSansReseau.accepterSeulementLeBouclage)

        let fauxAvecReseau = FauxServiceReceptionAlertes()
        let avecReseau = CentraleMacViewModel(serviceReception: fauxAvecReseau, fournisseurAdresseHote: { "172.20.10.2" })
        avecReseau.genererQRCodeAppairage()
        #expect(!fauxAvecReseau.accepterSeulementLeBouclage, "Avec une adresse réseau, les connexions du réseau local sont acceptées")
    }

    @Test("Revue d'Aida (PR D) : 20 blocs falsifiés par un intrus en moins d'1 s ne font pas refuser le bloc valide de l'iPhone authentifié")
    func rafaleFalsifieeNeConsommePasLeDebitDeLIPhone() async throws {
        let (service, viewModel, port) = try await demarrerCentrale()
        defer { service.arreterEcoute() }
        let session = try await appairerEtOuvrirLeCanal(viewModel: viewModel, port: port)
        defer { session.client.couper() }

        // L'intrus se reconnecte en boucle (une connexion par bloc bidon) : 20 blocs en moins d'1 s, sans attendre.
        var intrus: [ClientAttaquant] = []
        let debut = Date()
        for _ in 0..<20 {
            let c = ClientAttaquant(port: port)
            intrus.append(c)
            c.envoyer(try CadrageTrameTCP.encapsuler(type: .blocChiffre, corps: Data(repeating: 0xAA, count: 64)))
            try await Task.sleep(nanoseconds: 20_000_000)
        }
        #expect(Date().timeIntervalSince(debut) < 1.5, "La rafale doit tenir dans environ une seconde")

        // Pendant la rafale, l'iPhone authentifié envoie un bloc valide : il doit être accepté, connexion ouverte.
        session.client.envoyer(try trameAlerte(session: session, compteur: 1))
        #expect(try await attendre { viewModel.alertesRecues.count == 1 })
        #expect(!session.client.ferme)
        #expect(viewModel.nombreTramesRejetees >= 1, "Des blocs falsifiés ont bien été rejetés")
        intrus.forEach { $0.couper() }
    }

    @Test("Trame dont le corps JSON est malformé, pour chaque type : refusée, aucun état modifié, aucun plantage")
    func corpsJSONMalformeRefuse() throws {
        let viewModel = CentraleMacViewModel(
            serviceReception: FauxServiceReceptionAlertes(), fournisseurAdresseHote: { "172.20.10.2" }
        )
        viewModel.genererQRCodeAppairage()
        let etatAvant = viewModel.etatAppairage
        let corpsHostiles = [Data("pas du json".utf8), Data("{}".utf8), Data(repeating: 0x7B, count: 1_024), Data([0xFF, 0x00])]
        for corps in corpsHostiles {
            #expect(viewModel.traiterTrameRecue(type: .demandeAppairage, corps: corps) == .refusee)
            #expect(viewModel.traiterTrameRecue(type: .echangeECDHIPhone, corps: corps) == .refusee)
        }
        // Un bloc chiffré alors que le canal est fermé, et les types Mac → iPhone : refusés aussi.
        #expect(viewModel.traiterTrameRecue(type: .blocChiffre, corps: Data(repeating: 1, count: 64)) == .refusee)
        #expect(viewModel.traiterTrameRecue(type: .reponseAppairage, corps: Data([1])) == .refusee)
        #expect(viewModel.traiterTrameRecue(type: .reponseECDHMac, corps: Data([1])) == .refusee)
        #expect(viewModel.etatAppairage == etatAvant, "Le QR en cours ne doit pas être détruit par des trames hostiles")
        #expect(viewModel.nombreTramesRejetees >= corpsHostiles.count * 2)
    }
}

/// Erreurs internes des tests de chaîne complète (échec explicite plutôt qu'un plantage).
private enum ErreurTestChaine: Error {
    case etatInattendu(String)
}
#endif
