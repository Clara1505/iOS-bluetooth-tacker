#if canImport(Testing) && canImport(CryptoKit)
import Foundation
import CryptoKit
import Testing
@testable import CentraleMacCore

@Suite("Tests unitaires MAC-6 : Rejet rapide des messages non authentifiés et limitation de débit (D2, E2)")
struct LimitationDebitTests {

    // MARK: - 1. Rejet pré-cryptographique en O(1) des messages non authentifiés (E2, D2)

    @Test("Contre E2 et D2 : Rejet immédiat en O(1) si aucun pair n'est appairé ou si le canal chiffré est fermé")
    func rejetRapideSansAppairageOuCanalFerme() {
        let limiteur = ServiceLimitationDebit(
            nombreMaxMessagesParFenetre: 10,
            dureeFenetreSecondes: 1.0,
            seuilEchecsAuthentificationConsecutifs: 3
        )
        let maintenant = Date()

        // 1. Pair non appairé -> rejet immédiat avant CryptoKit
        let decisionSansAppairage = limiteur.evaluerMessageEntrant(
            tailleOctets: 128,
            estPairAppaire: false,
            estCanalOuvert: false,
            dateReception: maintenant
        )
        #expect(decisionSansAppairage == .rejetePairNonAppaire)
        #expect(limiteur.nombreRejetsRapides == 1)
        // Un rejet avant crypto n'est pas une falsification : il ne compte pas vers le blocage (revue d'Aida, PR #81)
        #expect(limiteur.echecsAuthentificationConsecutifs == 0)

        // 2. Pair appairé mais canal chiffré non ouvert -> rejet immédiat avant CryptoKit
        let decisionCanalFerme = limiteur.evaluerMessageEntrant(
            tailleOctets: 128,
            estPairAppaire: true,
            estCanalOuvert: false,
            dateReception: maintenant
        )
        #expect(decisionCanalFerme == .rejeteCanalNonOuvert)
        #expect(limiteur.nombreRejetsRapides == 2)
        #expect(limiteur.echecsAuthentificationConsecutifs == 0)
    }

    @Test("Contre D2 et D3 : Rejet immédiat d'un paquet plus court que 29 octets (nonce + tag AES-GCM) ou > 64 Ko")
    func rejetRapideTailleImpossiblePourAESGCM() {
        let limiteur = ServiceLimitationDebit()
        let maintenant = Date()

        // Paquet de 10 octets (impossible pour AES-GCM qui exige au moins 12 o nonce + 16 o tag + 1 o = 29 o)
        let decisionTropCourt = limiteur.evaluerMessageEntrant(
            tailleOctets: 10,
            estPairAppaire: true,
            estCanalOuvert: true,
            dateReception: maintenant
        )
        #expect(decisionTropCourt == .rejeteTailleInvalide(10))

        // Paquet de 70 000 octets (> 65 536)
        let decisionTropGrand = limiteur.evaluerMessageEntrant(
            tailleOctets: 70_000,
            estPairAppaire: true,
            estCanalOuvert: true,
            dateReception: maintenant
        )
        #expect(decisionTropGrand == .rejeteTailleInvalide(70_000))
        // Un rejet de taille n'est pas une falsification : il ne rapproche pas du blocage (revue d'Aida, PR #81)
        #expect(limiteur.echecsAuthentificationConsecutifs == 0)
    }

    // MARK: - 2. Limitation de débit à fenêtre glissante contre un flood de messages (D2)

    @Test("Contre D2 : Envoi massif de messages (flood) -> rejet au-delà du plafond et reprise après la fenêtre")
    func limitationDebitFenetreGlissanteSousFlood() {
        let plafond = 5
        let limiteur = ServiceLimitationDebit(
            nombreMaxMessagesParFenetre: plafond,
            dureeFenetreSecondes: 1.0,
            seuilEchecsAuthentificationConsecutifs: 3
        )
        let instantZero = Date()

        // Les 5 premiers messages dans la même seconde sont autorisés
        for i in 0..<plafond {
            let decision = limiteur.evaluerMessageEntrant(
                tailleOctets: 200,
                estPairAppaire: true,
                estCanalOuvert: true,
                dateReception: instantZero.addingTimeInterval(Double(i) * 0.05)
            )
            #expect(decision == .autorise)
        }

        // Simulation d'un flood de 50 messages supplémentaires dans la même seconde : tous rejetés en O(1)
        for _ in 0..<50 {
            let decisionFlood = limiteur.evaluerMessageEntrant(
                tailleOctets: 200,
                estPairAppaire: true,
                estCanalOuvert: true,
                dateReception: instantZero.addingTimeInterval(0.5)
            )
            #expect(decisionFlood == .rejeteDebitDepasse(messagesDansFenetre: plafond, plafond: plafond))
        }
        #expect(limiteur.nombreRejetsRapides == 50)

        // 1,1 seconde plus tard (fenêtre glissante écoulée) : la centrale accepte à nouveau un message légitime
        let decisionApresFenetre = limiteur.evaluerMessageEntrant(
            tailleOctets: 200,
            estPairAppaire: true,
            estCanalOuvert: true,
            dateReception: instantZero.addingTimeInterval(1.1)
        )
        #expect(decisionApresFenetre == .autorise)
    }

    // MARK: - 3. Blocage temporaire après des falsifications (D2) et attaques relevées par Aida (PR #81)

    /// Session de test complète : appairage MAC-2, canal MAC-3 ouvert, et fabrique de paquets légitimes MAC-4 côté iPhone.
    private struct SessionDeTest {
        let viewModel: CentraleMacViewModel
        let serviceAppairage: ServiceAppairageCrypto
        let clePriveeIPhone: P256.Signing.PrivateKey
        let signataireIPhone: SignataireMemoireP256
        let cleSessionIPhoneVersMac: SymmetricKey
        let messageECDH: MessageEchangeECDHIPhone

        /// Fabrique un paquet légitime (signé puis chiffré) avec le compteur donné.
        func paquetLegitime(compteur: UInt64, date: Date) throws -> Data {
            let alerte = Alerte(
                niveau: .alerte,
                idHache: Data(repeating: 0x42, count: Alerte.tailleAttendueIdHache),
                balayagesRefs: [UUID()],
                date: date
            )
            let evenement = try ServiceEvenementsSignesCrypto.creerEvenementSigne(
                alerte: alerte,
                compteur: compteur,
                horodatage: date,
                signataire: signataireIPhone
            )
            return try ServiceEvenementsSignesCrypto.encoderEtChiffrerEvenementCoteIPhone(
                evenement: evenement,
                cleSessionIPhoneVersMac: cleSessionIPhoneVersMac
            )
        }
    }

    @MainActor
    private func ouvrirSessionDeTest(limiteur: ServiceLimitationDebit = ServiceLimitationDebit()) throws -> SessionDeTest? {
        let serviceAppairage = ServiceAppairageCrypto()
        let viewModel = CentraleMacViewModel(
            serviceReception: FauxServiceReceptionAlertes(),
            serviceAppairage: serviceAppairage,
            serviceLimitationDebit: limiteur,
            fournisseurAdresseHote: { "172.20.10.2" }
        )
        viewModel.genererQRCodeAppairage()
        guard case .qrCodeAffiche(let chargeQR, _) = viewModel.etatAppairage else {
            Issue.record("Le QR code devrait être affiché")
            return nil
        }
        let clePriveeIPhone = P256.Signing.PrivateKey()
        let cleBruteIPhone = clePriveeIPhone.publicKey.rawRepresentation
        let preuve = try clePriveeIPhone.signature(for: ServiceAppairageCrypto.construireDonneesPreuveIPhone(
            nonceAppairage: chargeQR.nonceAppairage,
            empreinteClePubliqueMac: chargeQR.empreinteClePubliqueMac,
            clePubliqueIPhoneBrute: cleBruteIPhone
        ))
        _ = viewModel.recevoirDemandeAppairage(DemandeAppairageIPhone(
            clePubliqueIPhoneBrute: cleBruteIPhone,
            nonceAppairage: chargeQR.nonceAppairage,
            signaturePreuveIPhone: preuve.rawRepresentation
        ))
        viewModel.confirmerAppairage()
        guard let clePubliqueMac = serviceAppairage.clePubliqueIdentiteMac else {
            Issue.record("Clé publique Mac attendue")
            return nil
        }
        let cleEphIPhone = P256.KeyAgreement.PrivateKey()
        let sigECDH = try clePriveeIPhone.signature(for: ServiceCanalChiffreCrypto.construireDonneesSignatureECDHIPhone(
            clePubliqueEphemeralIPhoneBrute: cleEphIPhone.publicKey.rawRepresentation,
            clePubliqueIdentiteMacBrute: clePubliqueMac.rawRepresentation
        ))
        let messageECDH = MessageEchangeECDHIPhone(
            clePubliqueEphemeralIPhoneBrute: cleEphIPhone.publicKey.rawRepresentation,
            signatureIdentiteIPhone: sigECDH.rawRepresentation
        )
        guard let reponse = viewModel.ouvrirCanalChiffre(messageECDH) else {
            Issue.record("Le canal chiffré aurait dû s'ouvrir")
            return nil
        }
        let cles = try ServiceCanalChiffreCrypto.finaliserCanalCoteIPhone(
            reponseMac: reponse,
            clePriveeEphemeralIPhone: cleEphIPhone,
            clePubliqueIdentiteMac: clePubliqueMac,
            clePubliqueIdentiteIPhoneBrute: cleBruteIPhone
        )
        return SessionDeTest(
            viewModel: viewModel,
            serviceAppairage: serviceAppairage,
            clePriveeIPhone: clePriveeIPhone,
            signataireIPhone: SignataireMemoireP256(clePrivee: clePriveeIPhone),
            cleSessionIPhoneVersMac: cles.cleIPhoneVersMac,
            messageECDH: messageECDH
        )
    }

    @MainActor
    @Test("Contre D2 : 3 paquets aléatoires bloquent temporairement la centrale mais ne détruisent aucune clé, puis elle reprend")
    func blocageTemporaireSansPurgeDesCles() throws {
        guard let session = try ouvrirSessionDeTest() else { return }
        let viewModel = session.viewModel
        let t0 = Date(timeIntervalSince1970: 1_800_000_000)
        let paquetAleatoire = Data(repeating: 0xAA, count: 64)

        // 3 paquets aléatoires (échec AES-GCM) : le 3e déclenche le blocage temporaire
        for _ in 0..<3 {
            #expect(!viewModel.recevoirEvenementSigneEtChiffre(paquetAleatoire, dateReferenceMac: t0))
        }

        // Le canal n'est PAS coupé et les clés sont intactes (revue d'Aida : plus de purge sur échecs)
        #expect(viewModel.etatCanalChiffre != .ferme)
        if case .verrouille = viewModel.etatCanalChiffre {
            Issue.record("Le canal ne doit plus être verrouillé par de simples paquets aléatoires")
        }

        // Pendant le blocage, même un paquet légitime est rejeté en O(1)
        let paquetLegitime = try session.paquetLegitime(compteur: 1, date: t0)
        #expect(!viewModel.recevoirEvenementSigneEtChiffre(paquetLegitime, dateReferenceMac: t0.addingTimeInterval(1)))
        #expect(viewModel.derniereDecisionFiltrageRapide == .rejeteBlocageTemporaire(echecsConsecutifs: 3))

        // Après la durée de blocage (5 s), la centrale reprend toute seule avec la MÊME session
        let apres = t0.addingTimeInterval(6)
        let paquetApres = try session.paquetLegitime(compteur: 1, date: apres)
        #expect(viewModel.recevoirEvenementSigneEtChiffre(paquetApres, dateReferenceMac: apres))
        #expect(viewModel.alertesRecues.count == 1)
    }

    @MainActor
    @Test("Contre T2 et D2 : rejouer une vraie trame capturée ne bloque jamais la session légitime (attaque d'Aida)")
    func rejeuDUneTrameCaptureeNeBloquePas() throws {
        guard let session = try ouvrirSessionDeTest() else { return }
        let viewModel = session.viewModel
        let t0 = Date(timeIntervalSince1970: 1_800_000_000)

        let trameCapturee = try session.paquetLegitime(compteur: 1, date: t0)
        #expect(viewModel.recevoirEvenementSigneEtChiffre(trameCapturee, dateReferenceMac: t0))

        // L'espion renvoie 5 fois la trame capturée : toutes sont refusées par l'anti-rejeu...
        // (dates espacées de 0,3 s pour rester sous le plafond de 10 messages par seconde)
        for i in 1...5 {
            let instant = t0.addingTimeInterval(Double(i) * 0.3)
            #expect(!viewModel.recevoirEvenementSigneEtChiffre(trameCapturee, dateReferenceMac: instant))
            #expect(viewModel.derniereDecisionFiltrageRapide == .autorise)
        }

        // ... mais ne comptent pas comme falsifications : le message légitime suivant passe, le canal est intact
        let suivant = t0.addingTimeInterval(2)
        let trameSuivante = try session.paquetLegitime(compteur: 2, date: suivant)
        #expect(viewModel.recevoirEvenementSigneEtChiffre(trameSuivante, dateReferenceMac: suivant))
        #expect(viewModel.alertesRecues.count == 2)
        #expect(viewModel.etatCanalChiffre != .ferme)
    }

    @MainActor
    @Test("Contre T2 : un échange de clés (même rejoué) ne lève pas un blocage en cours (attaque d'Aida)")
    func echangeDeClesNeLevePasLeBlocage() throws {
        guard let session = try ouvrirSessionDeTest() else { return }
        let viewModel = session.viewModel
        let t0 = Date(timeIntervalSince1970: 1_800_000_000)

        for _ in 0..<3 {
            _ = viewModel.recevoirEvenementSigneEtChiffre(Data(repeating: 0xAA, count: 64), dateReferenceMac: t0)
        }

        // L'attaquant rejoue un échange de clés : il ne doit pas remettre le limiteur à zéro
        _ = viewModel.ouvrirCanalChiffre(session.messageECDH)
        let paquet = Data(repeating: 0xBB, count: 64)
        #expect(!viewModel.recevoirEvenementSigneEtChiffre(paquet, dateReferenceMac: t0.addingTimeInterval(1)))
        #expect(viewModel.derniereDecisionFiltrageRapide == .rejeteBlocageTemporaire(echecsConsecutifs: 3))
    }

    @Test("Contre D2 : le blocage temporaire du limiteur se lève seul après sa durée et repart de zéro")
    func limiteurReprendApresBlocage() {
        let limiteur = ServiceLimitationDebit(dureeBlocageSecondes: 5.0)
        let t0 = Date(timeIntervalSince1970: 1_800_000_000)

        for _ in 0..<3 { limiteur.signalerEchecAuthentification(dateEchec: t0) }
        #expect(limiteur.evaluerMessageEntrant(tailleOctets: 100, estPairAppaire: true, estCanalOuvert: true,
                                               dateReception: t0.addingTimeInterval(4.9))
                == .rejeteBlocageTemporaire(echecsConsecutifs: 3))
        #expect(limiteur.evaluerMessageEntrant(tailleOctets: 100, estPairAppaire: true, estCanalOuvert: true,
                                               dateReception: t0.addingTimeInterval(5.1)) == .autorise)
        #expect(limiteur.echecsAuthentificationConsecutifs == 0)
    }
}
#endif
