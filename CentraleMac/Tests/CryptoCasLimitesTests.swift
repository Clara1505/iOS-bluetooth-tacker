#if canImport(Testing) && canImport(CryptoKit)
import Foundation
import CryptoKit
import Testing
@testable import CentraleMacCore

/// Tests QA-3 : cas limites et attaques sur la cryptographie de la centrale (appairage, canal, événements signés).
///
/// Complète les suites MAC-2 à MAC-5 avec des entrées malformées, des valeurs extrêmes et des messages rejoués
/// (CLAUDE.md §7 : « un test qui passe ne prouve pas que la fonction est sûre : tenter aussi de la casser »).
/// Toutes les données sont fictives et générées à la volée. Tests à faire relire par Aida (code de sécurité).
@Suite("Tests QA-3 : cas limites et attaques sur la crypto (appairage, canal, événements signés)")
struct CryptoCasLimitesTests {

    // MARK: - Outils de test

    private static let instantFixe = Date(timeIntervalSince1970: 1_800_000_000)

    /// Appairage MAC-2 complet entre un faux iPhone (clé en mémoire) et un service Mac.
    private func appairer() throws -> (service: ServiceAppairageCrypto, clePriveeIPhone: P256.Signing.PrivateKey, charge: ChargeUtileQRAppairage) {
        let service = ServiceAppairageCrypto()
        let (charge, _) = try service.demarrerNouvelAppairage(nomService: "CentraleTest", adresseHote: "172.20.10.2", port: 4242)
        let clePriveeIPhone = P256.Signing.PrivateKey()
        let demande = try Self.creerDemande(clePriveeIPhone: clePriveeIPhone, charge: charge)
        _ = try service.traiterDemandeAppairageIPhone(demande)
        try service.confirmerEmpreinteParUtilisateur()
        return (service, clePriveeIPhone, charge)
    }

    private static func creerDemande(
        clePriveeIPhone: P256.Signing.PrivateKey,
        charge: ChargeUtileQRAppairage
    ) throws -> DemandeAppairageIPhone {
        let cleBrute = clePriveeIPhone.publicKey.rawRepresentation
        let preuve = try clePriveeIPhone.signature(for: ServiceAppairageCrypto.construireDonneesPreuveIPhone(
            nonceAppairage: charge.nonceAppairage,
            empreinteClePubliqueMac: charge.empreinteClePubliqueMac,
            clePubliqueIPhoneBrute: cleBrute
        ))
        return DemandeAppairageIPhone(
            clePubliqueIPhoneBrute: cleBrute,
            nonceAppairage: charge.nonceAppairage,
            signaturePreuveIPhone: preuve.rawRepresentation
        )
    }

    private struct SessionCanal {
        let canal: ServiceCanalChiffreCrypto
        let cles: (cleIPhoneVersMac: SymmetricKey, cleMacVersIPhone: SymmetricKey, empreinteSessionHex: String)
        let messageECDH: MessageEchangeECDHIPhone
    }

    /// Ouvre un canal chiffré MAC-3 (échange ECDH signé) et renvoie les clés vues côté iPhone.
    private func ouvrirCanal(
        service: ServiceAppairageCrypto,
        clePriveeIPhone: P256.Signing.PrivateKey,
        canal: ServiceCanalChiffreCrypto? = nil
    ) throws -> SessionCanal {
        let canal = canal ?? ServiceCanalChiffreCrypto(serviceAppairage: service)
        guard let cleMac = service.clePubliqueIdentiteMac else { throw ErreurCanalChiffreCrypto.pairNonAppaire }
        let cleEph = P256.KeyAgreement.PrivateKey()
        let signature = try clePriveeIPhone.signature(for: ServiceCanalChiffreCrypto.construireDonneesSignatureECDHIPhone(
            clePubliqueEphemeralIPhoneBrute: cleEph.publicKey.rawRepresentation,
            clePubliqueIdentiteMacBrute: cleMac.rawRepresentation
        ))
        let message = MessageEchangeECDHIPhone(
            clePubliqueEphemeralIPhoneBrute: cleEph.publicKey.rawRepresentation,
            signatureIdentiteIPhone: signature.rawRepresentation
        )
        let reponse = try canal.etablirCanalDepuisMessageIPhone(message)
        let cles = try ServiceCanalChiffreCrypto.finaliserCanalCoteIPhone(
            reponseMac: reponse,
            clePriveeEphemeralIPhone: cleEph,
            clePubliqueIdentiteMac: cleMac,
            clePubliqueIdentiteIPhoneBrute: clePriveeIPhone.publicKey.rawRepresentation
        )
        return SessionCanal(canal: canal, cles: cles, messageECDH: message)
    }

    private func alerteFictive(octetIdHache: UInt8 = 0x42) -> Alerte {
        Alerte(
            niveau: .alerte,
            idHache: Data(repeating: octetIdHache, count: Alerte.tailleAttendueIdHache),
            balayagesRefs: [UUID()],
            date: Self.instantFixe
        )
    }

    private func evenement(
        _ compteur: UInt64,
        signataire: SignataireMemoireP256,
        horodatage: Date = CryptoCasLimitesTests.instantFixe,
        nonce: Data? = nil,
        alerte: Alerte? = nil
    ) throws -> EvenementAlerteSigne {
        try ServiceEvenementsSignesCrypto.creerEvenementSigne(
            alerte: alerte ?? alerteFictive(),
            compteur: compteur,
            nonce: nonce ?? Data((0..<16).map { _ in UInt8.random(in: 0...255) }),
            horodatage: horodatage,
            signataire: signataire
        )
    }

    // MARK: - 1. Appairage (MAC-2) : demandes malformées, rejouées ou hors état (S1, S2, E2)

    @Test("Contre S1/E2 : une clé publique iPhone de 63, 65 ou 0 octet, ou un point hors courbe, est refusée sans plantage",
          arguments: [0, 63, 65])
    func appairageCleDeMauvaiseTaille(taille: Int) throws {
        let service = ServiceAppairageCrypto()
        let (charge, _) = try service.demarrerNouvelAppairage(nomService: "CentraleTest", adresseHote: "172.20.10.2", port: 4242)
        let valide = try Self.creerDemande(clePriveeIPhone: P256.Signing.PrivateKey(), charge: charge)
        let demande = DemandeAppairageIPhone(
            clePubliqueIPhoneBrute: Data(repeating: 0x01, count: taille),
            nonceAppairage: charge.nonceAppairage,
            signaturePreuveIPhone: valide.signaturePreuveIPhone
        )
        #expect(throws: ErreurAppairageCrypto.clePubliqueP256Invalide) {
            _ = try service.traiterDemandeAppairageIPhone(demande)
        }
        #expect(!service.estAppaire)
    }

    @Test("Contre S1 : 64 octets nuls (pas un point de la courbe P-256) sont refusés, quelle que soit l'erreur levée")
    func appairagePointHorsCourbe() throws {
        let service = ServiceAppairageCrypto()
        let (charge, _) = try service.demarrerNouvelAppairage(nomService: "CentraleTest", adresseHote: "172.20.10.2", port: 4242)
        let valide = try Self.creerDemande(clePriveeIPhone: P256.Signing.PrivateKey(), charge: charge)
        let demande = DemandeAppairageIPhone(
            clePubliqueIPhoneBrute: Data(repeating: 0x00, count: 64),
            nonceAppairage: charge.nonceAppairage,
            signaturePreuveIPhone: valide.signaturePreuveIPhone
        )
        // CONSTAT (observé) : l'import de la clé ne valide pas le point. Pour 64 octets nuls, l'erreur levée est
        // `signaturePreuveInvalide` et non `clePubliqueP256Invalide` : l'import a donc réussi et le refus vient seulement de
        // la vérification de la signature (la clé est refusée, mais pas parce qu'elle est hors courbe).
        #expect(throws: ErreurAppairageCrypto.self) {
            _ = try service.traiterDemandeAppairageIPhone(demande)
        }
        #expect(!service.estAppaire)
    }

    @Test("Contre S2 : une signature de preuve tronquée ou vide est refusée sans plantage", arguments: [0, 1, 63, 65])
    func appairageSignatureDeMauvaiseTaille(taille: Int) throws {
        let service = ServiceAppairageCrypto()
        let (charge, _) = try service.demarrerNouvelAppairage(nomService: "CentraleTest", adresseHote: "172.20.10.2", port: 4242)
        let cle = P256.Signing.PrivateKey()
        let demande = DemandeAppairageIPhone(
            clePubliqueIPhoneBrute: cle.publicKey.rawRepresentation,
            nonceAppairage: charge.nonceAppairage,
            signaturePreuveIPhone: Data(repeating: 0x07, count: taille)
        )
        #expect(throws: ErreurAppairageCrypto.signaturePreuveInvalide) {
            _ = try service.traiterDemandeAppairageIPhone(demande)
        }
        #expect(!service.estAppaire)
    }

    @Test("Contre T2/S1 : une demande avec un autre nonce que celui du QR code est refusée")
    func appairageNonceDifferent() throws {
        let service = ServiceAppairageCrypto()
        let (charge, _) = try service.demarrerNouvelAppairage(nomService: "CentraleTest", adresseHote: "172.20.10.2", port: 4242)
        let cle = P256.Signing.PrivateKey()
        let autreNonce = Data(repeating: 0xEE, count: ChargeUtileQRAppairage.tailleNonceAppairage)
        let demande = DemandeAppairageIPhone(
            clePubliqueIPhoneBrute: cle.publicKey.rawRepresentation,
            nonceAppairage: autreNonce,
            signaturePreuveIPhone: try cle.signature(for: ServiceAppairageCrypto.construireDonneesPreuveIPhone(
                nonceAppairage: autreNonce,
                empreinteClePubliqueMac: charge.empreinteClePubliqueMac,
                clePubliqueIPhoneBrute: cle.publicKey.rawRepresentation
            )).rawRepresentation
        )
        #expect(throws: ErreurAppairageCrypto.nonceNonConcordant) {
            _ = try service.traiterDemandeAppairageIPhone(demande)
        }
        #expect(!service.estAppaire)
    }

    @Test("Contre T2/E2 : une demande valide REJOUÉE après l'appairage, ou un second iPhone, ne remplace pas le pair")
    func appairageRejeuEtSecondIPhone() throws {
        let (service, clePremierIPhone, charge) = try appairer()
        let empreinteAvant = service.clePubliqueIPhoneAppaire?.rawRepresentation

        // 1. Rejeu exact de la demande du premier iPhone
        let rejeu = try Self.creerDemande(clePriveeIPhone: clePremierIPhone, charge: charge)
        #expect(throws: ErreurAppairageCrypto.etatAppairageInvalide) {
            _ = try service.traiterDemandeAppairageIPhone(rejeu)
        }

        // 2. Un attaquant qui a vu le QR code (nonce public) tente de s'appairer à la place
        let attaquant = try Self.creerDemande(clePriveeIPhone: P256.Signing.PrivateKey(), charge: charge)
        #expect(throws: ErreurAppairageCrypto.etatAppairageInvalide) {
            _ = try service.traiterDemandeAppairageIPhone(attaquant)
        }

        // Le premier iPhone reste le seul pair appairé
        #expect(service.estAppaire)
        #expect(service.clePubliqueIPhoneAppaire?.rawRepresentation == empreinteAvant)
    }

    @Test("Contre E2 : confirmer l'empreinte sans demande d'appairage préalable est refusé")
    func appairageConfirmationSansDemande() throws {
        let service = ServiceAppairageCrypto()
        _ = try service.demarrerNouvelAppairage(nomService: "CentraleTest", adresseHote: "172.20.10.2", port: 4242)
        #expect(throws: ErreurAppairageCrypto.etatAppairageInvalide) {
            try service.confirmerEmpreinteParUtilisateur()
        }
        #expect(!service.estAppaire)
    }

    @Test("Contre T2 : régénérer le QR code invalide l'ancienne demande (ancien nonce)")
    func appairageAncienQRInvalide() throws {
        let service = ServiceAppairageCrypto()
        let (ancienneCharge, _) = try service.demarrerNouvelAppairage(nomService: "CentraleTest", adresseHote: "172.20.10.2", port: 4242)
        let ancienneDemande = try Self.creerDemande(clePriveeIPhone: P256.Signing.PrivateKey(), charge: ancienneCharge)
        _ = try service.demarrerNouvelAppairage(nomService: "CentraleTest", adresseHote: "172.20.10.2", port: 4242)
        #expect(throws: (any Error).self) {
            _ = try service.traiterDemandeAppairageIPhone(ancienneDemande)
        }
        #expect(!service.estAppaire)
    }

    @Test("Contre D2/E2 : une demande d'appairage invalide ne doit pas détruire le QR code en cours (RT4-F2)")
    func demandeInvalideNeDetruitPasLeQR() throws {
        let service = ServiceAppairageCrypto()
        let (charge, _) = try service.demarrerNouvelAppairage(nomService: "CentraleTest", adresseHote: "172.20.10.2", port: 4242)
        let cleIPhone = P256.Signing.PrivateKey()

        // Un attaquant qui connaît l'adresse et le port envoie une demande dont la signature est quelconque
        let attaque = DemandeAppairageIPhone(
            clePubliqueIPhoneBrute: cleIPhone.publicKey.rawRepresentation,
            nonceAppairage: charge.nonceAppairage,
            signaturePreuveIPhone: Data(repeating: 0x01, count: 64)
        )
        #expect(throws: ErreurAppairageCrypto.self) { _ = try service.traiterDemandeAppairageIPhone(attaque) }
        #expect(!service.estAppaire)

        // Le vrai iPhone envoie ensuite sa demande valide : elle est acceptée, le QR affiché est resté utilisable (RT4-F2 corrigé).
        let valide = try Self.creerDemande(clePriveeIPhone: cleIPhone, charge: charge)
        _ = try service.traiterDemandeAppairageIPhone(valide)
        if case .attenteConfirmationEmpreinte = service.etat {} else { Issue.record("L'appairage aurait dû passer en attente de confirmation") }
    }

    @Test("Contre S1 : une demande d'appairage non appairée n'ouvre jamais de canal chiffré")
    func canalImpossibleSansAppairage() throws {
        let service = ServiceAppairageCrypto()
        let canal = ServiceCanalChiffreCrypto(serviceAppairage: service)
        #expect(throws: ErreurCanalChiffreCrypto.canalNonOuvert) {
            _ = try canal.dechiffrerMessageDepuisIPhone(Data(repeating: 0, count: 64))
        }
        #expect(throws: ErreurCanalChiffreCrypto.canalNonOuvert) {
            _ = try canal.chiffrerMessageVersIPhone(Data([1]))
        }
    }

    @Test("Contre D2/E2 (RT4-F2) : 100 demandes invalides de natures différentes ne détruisent pas le QR ; la demande valide passe ensuite")
    func rafaleDeDemandesInvalidesNeDetruitPasLeQR() throws {
        let service = ServiceAppairageCrypto()
        let (charge, _) = try service.demarrerNouvelAppairage(nomService: "CentraleTest", adresseHote: "172.20.10.2", port: 4242)
        let cleIPhone = P256.Signing.PrivateKey()
        let cleBrute = cleIPhone.publicKey.rawRepresentation
        let attaques: [DemandeAppairageIPhone] = [
            DemandeAppairageIPhone(clePubliqueIPhoneBrute: cleBrute, nonceAppairage: Data(repeating: 9, count: 16), signaturePreuveIPhone: Data(repeating: 1, count: 64)),   // mauvais nonce
            DemandeAppairageIPhone(clePubliqueIPhoneBrute: cleBrute, nonceAppairage: Data(repeating: 9, count: 3), signaturePreuveIPhone: Data(repeating: 1, count: 64)),    // nonce de mauvaise taille
            DemandeAppairageIPhone(clePubliqueIPhoneBrute: Data(repeating: 0, count: 10), nonceAppairage: charge.nonceAppairage, signaturePreuveIPhone: Data(repeating: 1, count: 64)), // clé de mauvaise taille
            DemandeAppairageIPhone(clePubliqueIPhoneBrute: Data(repeating: 0, count: 64), nonceAppairage: charge.nonceAppairage, signaturePreuveIPhone: Data(repeating: 1, count: 64)), // point hors courbe
            DemandeAppairageIPhone(clePubliqueIPhoneBrute: cleBrute, nonceAppairage: charge.nonceAppairage, signaturePreuveIPhone: Data(repeating: 1, count: 7)),            // signature mal formée
            DemandeAppairageIPhone(clePubliqueIPhoneBrute: cleBrute, nonceAppairage: charge.nonceAppairage, signaturePreuveIPhone: Data(repeating: 1, count: 64))            // signature fausse
        ]
        for i in 0..<100 {
            #expect(throws: ErreurAppairageCrypto.self) { _ = try service.traiterDemandeAppairageIPhone(attaques[i % attaques.count]) }
        }
        if case .qrCodeAffiche = service.etat {} else { Issue.record("Le QR devrait toujours être affiché") }
        #expect(!service.estAppaire)
        _ = try service.traiterDemandeAppairageIPhone(try Self.creerDemande(clePriveeIPhone: cleIPhone, charge: charge))
    }

    @Test("Contre S1 : un QR déjà utilisé ne peut pas servir deux fois (la demande valide est rejouée avant puis après confirmation)")
    func qrDejaUtiliseNeServiraPasDeuxFois() throws {
        let service = ServiceAppairageCrypto()
        let (charge, _) = try service.demarrerNouvelAppairage(nomService: "CentraleTest", adresseHote: "172.20.10.2", port: 4242)
        let cleIPhone = P256.Signing.PrivateKey()
        let valide = try Self.creerDemande(clePriveeIPhone: cleIPhone, charge: charge)
        _ = try service.traiterDemandeAppairageIPhone(valide)

        // Rejeu pendant l'attente de confirmation : refusé, l'attente continue.
        #expect(throws: ErreurAppairageCrypto.etatAppairageInvalide) { _ = try service.traiterDemandeAppairageIPhone(valide) }
        if case .attenteConfirmationEmpreinte = service.etat {} else { Issue.record("L'attente de confirmation aurait dû continuer") }

        // Rejeu par un autre iPhone avec le même nonce, après confirmation : refusé, l'appairage reste celui du premier.
        try service.confirmerEmpreinteParUtilisateur()
        let autre = P256.Signing.PrivateKey()
        #expect(throws: ErreurAppairageCrypto.etatAppairageInvalide) {
            _ = try service.traiterDemandeAppairageIPhone(try Self.creerDemande(clePriveeIPhone: autre, charge: charge))
        }
        #expect(service.estAppaire)
        #expect(service.clePubliqueIPhoneAppaire?.rawRepresentation == cleIPhone.publicKey.rawRepresentation)
    }

    @Test("Contre S1/D2 (RT4-F2) : le QR expire à date fixe (600 s) : accepté à 600 s pile, refusé après ; des demandes invalides ne changent pas l'échéance")
    func qrExpireADateFixe() throws {
        final class Horloge { var maintenant = Date(timeIntervalSince1970: 1_800_000_000) }
        let horloge = Horloge()
        let cleIPhone = P256.Signing.PrivateKey()

        // À 600 s pile : accepté, même après des demandes invalides.
        let serviceA = ServiceAppairageCrypto(horloge: { horloge.maintenant }, dureeValiditeQRSecondes: 600)
        let (chargeA, _) = try serviceA.demarrerNouvelAppairage(nomService: "CentraleTest", adresseHote: "172.20.10.2", port: 4242)
        let invalide = DemandeAppairageIPhone(
            clePubliqueIPhoneBrute: cleIPhone.publicKey.rawRepresentation,
            nonceAppairage: chargeA.nonceAppairage,
            signaturePreuveIPhone: Data(repeating: 1, count: 64)
        )
        for _ in 0..<20 { #expect(throws: ErreurAppairageCrypto.self) { _ = try serviceA.traiterDemandeAppairageIPhone(invalide) } }
        horloge.maintenant = horloge.maintenant.addingTimeInterval(600)
        _ = try serviceA.traiterDemandeAppairageIPhone(try Self.creerDemande(clePriveeIPhone: cleIPhone, charge: chargeA))

        // À 600,001 s : refusé, QR expiré, état « rejeté ».
        horloge.maintenant = Date(timeIntervalSince1970: 1_800_000_000)
        let serviceB = ServiceAppairageCrypto(horloge: { horloge.maintenant }, dureeValiditeQRSecondes: 600)
        let (chargeB, _) = try serviceB.demarrerNouvelAppairage(nomService: "CentraleTest", adresseHote: "172.20.10.2", port: 4242)
        horloge.maintenant = horloge.maintenant.addingTimeInterval(600.001)
        #expect(throws: ErreurAppairageCrypto.qrCodeExpire) {
            _ = try serviceB.traiterDemandeAppairageIPhone(try Self.creerDemande(clePriveeIPhone: cleIPhone, charge: chargeB))
        }
        if case .rejete = serviceB.etat {} else { Issue.record("Le QR expiré devrait mettre l'appairage en état .rejete") }
        #expect(!serviceB.estAppaire)
    }

    // MARK: - 2. Canal chiffré (MAC-3) : tailles, nonces, sessions (I1, T1, T2)

    @Test("Contre T2 : les nonces AES-GCM ne sont jamais fixes (1 000 chiffrements du même message, tous différents)")
    func nonceAESGCMJamaisFixe() throws {
        let cle = SymmetricKey(size: .bits256)
        let aad = ServiceCanalChiffreCrypto.aadDirectionIPhoneVersMac
        var noncesVus = Set<Data>()
        var chiffresVus = Set<Data>()
        for _ in 0..<1_000 {
            let bloc = try ServiceCanalChiffreCrypto.chiffrerAESGCM(donneesClaires: Data("meme message".utf8), cle: cle, donneesAssociees: aad)
            noncesVus.insert(bloc.prefix(12))
            chiffresVus.insert(bloc)
        }
        #expect(noncesVus.count == 1_000)
        #expect(chiffresVus.count == 1_000)
    }

    @Test("Contre D3 : tailles limites du texte clair (vide refusé, 65 507 aller-retour OK, 65 508 refusé)")
    func tailleTexteClairLimites() throws {
        let cle = SymmetricKey(size: .bits256)
        let aad = ServiceCanalChiffreCrypto.aadDirectionIPhoneVersMac
        #expect(throws: ErreurCanalChiffreCrypto.tailleMessageClairInvalide(0)) {
            _ = try ServiceCanalChiffreCrypto.chiffrerAESGCM(donneesClaires: Data(), cle: cle, donneesAssociees: aad)
        }
        // 65 507 octets clairs (= 65 535 - 28 octets de nonce et de tag) donnent un bloc de 65 535 octets : c'est le plus
        // grand message émis (PROTOCOLE.md §7), il tient dans une trame et la réception l'accepte.
        let clair = Data(repeating: 1, count: 65_507)
        let bloc = try ServiceCanalChiffreCrypto.chiffrerAESGCM(donneesClaires: clair, cle: cle, donneesAssociees: aad)
        #expect(bloc.count == 65_535)
        #expect(try ServiceCanalChiffreCrypto.dechiffrerAESGCM(donneesCombinees: bloc, cle: cle, donneesAssociees: aad) == clair)
        #expect(throws: ErreurCanalChiffreCrypto.tailleMessageClairInvalide(65_508)) {
            _ = try ServiceCanalChiffreCrypto.chiffrerAESGCM(donneesClaires: Data(repeating: 1, count: 65_508), cle: cle, donneesAssociees: aad)
        }
    }

    @Test("Contre D3 : tout message chiffré par la centrale doit pouvoir être reçu (plafonds émission et réception incohérents)")
    func plafondEmissionEtReceptionCoherents() throws {
        let cle = SymmetricKey(size: .bits256)
        let aad = ServiceCanalChiffreCrypto.aadDirectionIPhoneVersMac
        // Tout message accepté à l'émission doit être accepté à la réception. Avant la correction, `chiffrerAESGCM` acceptait
        // 65 536 octets clairs (bloc de 65 564 octets) alors que `dechiffrerAESGCM` refusait plus de 65 536 octets.
        // On vérifie le plafond d'émission et que chaque taille acceptée fait l'aller-retour.
        #expect(throws: ErreurCanalChiffreCrypto.tailleMessageClairInvalide(65_536)) {
            _ = try ServiceCanalChiffreCrypto.chiffrerAESGCM(donneesClaires: Data(repeating: 1, count: 65_536), cle: cle, donneesAssociees: aad)
        }
        for taille in [1, 2, 1_000, 65_506, 65_507] {
            let clair = Data(repeating: 7, count: taille)
            let bloc = try ServiceCanalChiffreCrypto.chiffrerAESGCM(donneesClaires: clair, cle: cle, donneesAssociees: aad)
            #expect(bloc.count <= 65_535, "Le bloc doit tenir dans le corps d'une trame (PROTOCOLE.md §3.2)")
            #expect(try ServiceCanalChiffreCrypto.dechiffrerAESGCM(donneesCombinees: bloc, cle: cle, donneesAssociees: aad) == clair)
        }
    }

    @Test("Contre D3 : un bloc chiffré de 0, 1, 28 octets ou de plus de 64 Ko est refusé sans plantage", arguments: [0, 1, 28, 65_537])
    func tailleBlocChiffreInvalide(taille: Int) throws {
        let cle = SymmetricKey(size: .bits256)
        #expect(throws: ErreurCanalChiffreCrypto.tailleMessageChiffreInvalide(taille)) {
            _ = try ServiceCanalChiffreCrypto.dechiffrerAESGCM(
                donneesCombinees: Data(repeating: 0xAB, count: taille),
                cle: cle,
                donneesAssociees: ServiceCanalChiffreCrypto.aadDirectionIPhoneVersMac
            )
        }
    }

    @Test("Contre T1 : bloc tronqué, rallongé, tag altéré ou nonce altéré : tous refusés par AES-GCM")
    func blocChiffreAltere() throws {
        let (service, clePriveeIPhone, _) = try appairer()
        let session = try ouvrirCanal(service: service, clePriveeIPhone: clePriveeIPhone)
        let bloc = try ServiceCanalChiffreCrypto.chiffrerAESGCM(
            donneesClaires: Data("message de test".utf8),
            cle: session.cles.cleIPhoneVersMac,
            donneesAssociees: ServiceCanalChiffreCrypto.aadDirectionIPhoneVersMac
        )

        var tronque = bloc; tronque.removeLast()
        var rallonge = bloc; rallonge.append(0x00)
        var tagAltere = bloc; tagAltere[tagAltere.count - 1] ^= 0x01
        var nonceAltere = bloc; nonceAltere[0] ^= 0x01
        for variante in [tronque, rallonge, tagAltere, nonceAltere] {
            #expect(throws: ErreurCanalChiffreCrypto.integriteOuDechiffrementAESGCMEchoue) {
                _ = try session.canal.dechiffrerMessageDepuisIPhone(variante)
            }
        }
        // Le bloc d'origine, lui, passe : le canal n'a pas été détruit par les tentatives
        #expect(try session.canal.dechiffrerMessageDepuisIPhone(bloc) == Data("message de test".utf8))
    }

    @Test("Contre T2 : un bloc chiffré d'une ancienne session est refusé dans une nouvelle session (clés éphémères)")
    func blocAncienneSessionRefuse() throws {
        let (service, clePriveeIPhone, _) = try appairer()
        let canal = ServiceCanalChiffreCrypto(serviceAppairage: service)
        let session1 = try ouvrirCanal(service: service, clePriveeIPhone: clePriveeIPhone, canal: canal)
        let blocSession1 = try ServiceCanalChiffreCrypto.chiffrerAESGCM(
            donneesClaires: Data("ancienne session".utf8),
            cle: session1.cles.cleIPhoneVersMac,
            donneesAssociees: ServiceCanalChiffreCrypto.aadDirectionIPhoneVersMac
        )
        // Nouvelle session (nouvel échange ECDH) sur le même canal
        _ = try ouvrirCanal(service: service, clePriveeIPhone: clePriveeIPhone, canal: canal)
        #expect(throws: ErreurCanalChiffreCrypto.integriteOuDechiffrementAESGCMEchoue) {
            _ = try canal.dechiffrerMessageDepuisIPhone(blocSession1)
        }
    }

    /// Fabrique un échange ECDH dont la clé éphémère brute est donnée, signé (ou non) par la clé d'identité de l'iPhone.
    private func messageECDH(
        cleEphemereBrute: Data,
        service: ServiceAppairageCrypto,
        clePriveeIPhone: P256.Signing.PrivateKey,
        signe: Bool
    ) throws -> MessageEchangeECDHIPhone {
        guard let cleMac = service.clePubliqueIdentiteMac else { throw ErreurCanalChiffreCrypto.pairNonAppaire }
        let signature: Data = signe
            ? try clePriveeIPhone.signature(for: ServiceCanalChiffreCrypto.construireDonneesSignatureECDHIPhone(
                clePubliqueEphemeralIPhoneBrute: cleEphemereBrute,
                clePubliqueIdentiteMacBrute: cleMac.rawRepresentation
            )).rawRepresentation
            : Data(repeating: 0x01, count: 64)
        return MessageEchangeECDHIPhone(clePubliqueEphemeralIPhoneBrute: cleEphemereBrute, signatureIdentiteIPhone: signature)
    }

    @Test("Contre S1 : une clé éphémère de 64 octets nuls, ou un point dont x est valide mais y faux, n'ouvre jamais le canal",
          arguments: [true, false])
    func echangeECDHAvecPointInvalideNeOuvrePasLeCanal(signe: Bool) throws {
        let (service, clePriveeIPhone, _) = try appairer()

        // Point dont x est celui d'une vraie clé P-256 mais dont y est faux (dernier octet modifié)
        var xValideYFaux = P256.KeyAgreement.PrivateKey().publicKey.rawRepresentation
        xValideYFaux[xValideYFaux.count - 1] ^= 0x01
        let cas: [Data] = [Data(repeating: 0x00, count: 64), xValideYFaux]

        // `signe == true` : hypothèse la plus défavorable, l'attaquant a la clé d'identité de l'iPhone et signe son point.
        for cleBrute in cas {
            let canal = ServiceCanalChiffreCrypto(serviceAppairage: service)
            let message = try messageECDH(cleEphemereBrute: cleBrute, service: service, clePriveeIPhone: clePriveeIPhone, signe: signe)
            // Constat observé le 09/12/2026 (macOS 14.8.9) : signé, le point arrive jusqu'à l'accord de clé, que CryptoKit refuse
            // (`accordECDHImpossible`) ; non signé, c'est la vérification de signature qui le refuse. Dans les deux cas le canal reste fermé.
            let erreurAttendue: ErreurCanalChiffreCrypto = signe ? .accordECDHImpossible : .signatureEphemeralInvalide
            #expect(throws: erreurAttendue) { _ = try canal.etablirCanalDepuisMessageIPhone(message) }
            #expect(!canal.estOuvert)
        }
    }

    @Test("Contre S1 : un point P-256 hors courbe ne donne jamais de secret partagé (l'import ne le valide pas, l'accord de clé le refuse)")
    func pointHorsCourbeRefuseParLAccordDeCle() throws {
        let zeros = Data(repeating: 0x00, count: 64)
        let cle = P256.KeyAgreement.PrivateKey()

        // CONSTAT observé le 09/12/2026 (macOS 14.8.9, CryptoKit du système) : `PublicKey(rawRepresentation:)` ACCEPTE
        // 64 octets nuls, c'est-à-dire que l'import ne valide pas le point. Le refus se produit seulement à l'accord de clé.
        // Ce constat dépend de la version de CryptoKit : on n'affirme donc pas l'import dans ce test, seulement la propriété
        // de sécurité qui compte : aucun secret partagé n'est jamais produit pour un point hors courbe.
        if let pointImporte = try? P256.KeyAgreement.PublicKey(rawRepresentation: zeros) {
            #expect(throws: (any Error).self) {
                _ = try cle.sharedSecretFromKeyAgreement(with: pointImporte)
            }
        }
        // Sinon, l'import a refusé le point : propriété également respectée.
    }

    @Test("Contre T2 : un ancien échange ECDH valide rejoué ne devrait pas remplacer la session en cours (RT4-F3, point 4 de la revue MAC-3)")
    func rejeuDUnAncienEchangeECDH() throws {
        let (service, clePriveeIPhone, _) = try appairer()
        let canal = ServiceCanalChiffreCrypto(serviceAppairage: service)
        let session = try ouvrirCanal(service: service, clePriveeIPhone: clePriveeIPhone, canal: canal)
        let bloc = try ServiceCanalChiffreCrypto.chiffrerAESGCM(
            donneesClaires: Data("message de la session en cours".utf8),
            cle: session.cles.cleIPhoneVersMac,
            donneesAssociees: ServiceCanalChiffreCrypto.aadDirectionIPhoneVersMac
        )
        #expect(try canal.dechiffrerMessageDepuisIPhone(bloc) == Data("message de la session en cours".utf8))

        // Un espion rejoue l'échange ECDH signé, capturé au début de la session : il est valide, donc le Mac l'accepte
        // et dérive de NOUVELLES clés (clé éphémère Mac différente). Les clés de la session en cours sont remplacées.
        _ = try canal.etablirCanalDepuisMessageIPhone(session.messageECDH)

        // Comportement attendu en sécurité : la session de l'iPhone légitime continue de fonctionner.
        // Marqué « problème connu » : le test échoue aujourd'hui (à décider avec Aida : preuve de fraîcheur côté Mac).
        withKnownIssue("RT4-F3 : un échange ECDH valide rejoué remplace la session en cours : l'iPhone légitime ne peut plus envoyer") {
            let clair = try canal.dechiffrerMessageDepuisIPhone(bloc)
            #expect(clair == Data("message de la session en cours".utf8))
        }
    }

    @MainActor
    @Test("Contre T2 et D2 : une trame légitime rejouée 3 fois ne coupe pas la session (corrigé dans MAC-6, test de non-régression)")
    func trameLegitimeRejoueeTroisFoisNeCoupePasLaSession() throws {
        let (service, clePriveeIPhone, _) = try appairer()
        let canal = ServiceCanalChiffreCrypto(serviceAppairage: service)
        let viewModel = CentraleMacViewModel(
            serviceReception: FauxServiceReceptionAlertes(),
            serviceAppairage: service,
            serviceCanalChiffre: canal
        )
        let session = try ouvrirCanal(service: service, clePriveeIPhone: clePriveeIPhone, canal: canal)
        let signataire = SignataireMemoireP256(clePrivee: clePriveeIPhone)
        let t0 = Self.instantFixe

        let trame = try ServiceEvenementsSignesCrypto.encoderEtChiffrerEvenementCoteIPhone(
            evenement: try evenement(1, signataire: signataire),
            cleSessionIPhoneVersMac: session.cles.cleIPhoneVersMac
        )
        #expect(viewModel.recevoirEvenementSigneEtChiffre(trame, dateReferenceMac: t0))

        // Rejeu exact, 3 fois (au-delà du seuil d'échecs du limiteur), espacé pour rester sous le plafond de débit
        for i in 1...3 {
            #expect(!viewModel.recevoirEvenementSigneEtChiffre(trame, dateReferenceMac: t0.addingTimeInterval(Double(i) * 0.3)))
        }
        #expect(canal.estOuvert)

        // La session légitime continue : le message suivant de l'iPhone est accepté
        let suivante = try ServiceEvenementsSignesCrypto.encoderEtChiffrerEvenementCoteIPhone(
            evenement: try evenement(2, signataire: signataire),
            cleSessionIPhoneVersMac: session.cles.cleIPhoneVersMac
        )
        #expect(viewModel.recevoirEvenementSigneEtChiffre(suivante, dateReferenceMac: t0.addingTimeInterval(2)))
        #expect(viewModel.alertesRecues.count == 2)
    }

    @Test("Contre D2/E2 : un échange ECDH invalide reçu pendant une session ouverte ne doit pas la détruire")
    func echangeECDHInvalideNeCoupePasLaSession() throws {
        let (service, clePriveeIPhone, _) = try appairer()
        let session = try ouvrirCanal(service: service, clePriveeIPhone: clePriveeIPhone)
        #expect(session.canal.estOuvert)

        // Un attaquant du réseau local envoie un échange ECDH sans signature valide
        let attaque = MessageEchangeECDHIPhone(
            clePubliqueEphemeralIPhoneBrute: P256.KeyAgreement.PrivateKey().publicKey.rawRepresentation,
            signatureIdentiteIPhone: Data(repeating: 0x01, count: 64)
        )
        #expect(throws: (any Error).self) { _ = try session.canal.etablirCanalDepuisMessageIPhone(attaque) }

        // RT4-F1 corrigé : la session légitime survit et ses clés fonctionnent toujours.
        #expect(session.canal.estOuvert)
        let bloc = try ServiceCanalChiffreCrypto.chiffrerAESGCM(
            donneesClaires: Data([1, 2, 3]),
            cle: session.cles.cleIPhoneVersMac,
            donneesAssociees: ServiceCanalChiffreCrypto.aadDirectionIPhoneVersMac
        )
        #expect(try session.canal.dechiffrerMessageDepuisIPhone(bloc) == Data([1, 2, 3]))
    }

    @Test("Contre D2/E2 : 100 échanges ECDH invalides de natures différentes ne détruisent jamais la session ouverte")
    func rafaleDEchangesInvalidesNeCoupePasLaSession() throws {
        let (service, clePriveeIPhone, _) = try appairer()
        let session = try ouvrirCanal(service: service, clePriveeIPhone: clePriveeIPhone)
        let cleBonne = P256.KeyAgreement.PrivateKey().publicKey.rawRepresentation
        let attaques: [MessageEchangeECDHIPhone] = [
            MessageEchangeECDHIPhone(clePubliqueEphemeralIPhoneBrute: cleBonne, signatureIdentiteIPhone: Data(repeating: 1, count: 64)),
            MessageEchangeECDHIPhone(clePubliqueEphemeralIPhoneBrute: cleBonne, signatureIdentiteIPhone: Data(repeating: 1, count: 10)),
            MessageEchangeECDHIPhone(clePubliqueEphemeralIPhoneBrute: Data(repeating: 0, count: 63), signatureIdentiteIPhone: Data(repeating: 1, count: 64)),
            MessageEchangeECDHIPhone(clePubliqueEphemeralIPhoneBrute: Data(repeating: 0, count: 64), signatureIdentiteIPhone: Data(repeating: 1, count: 64)),
            // Signature d'une autre identité : valide en format, fausse pour cet iPhone.
            MessageEchangeECDHIPhone(
                clePubliqueEphemeralIPhoneBrute: cleBonne,
                signatureIdentiteIPhone: try P256.Signing.PrivateKey().signature(for: Data("x".utf8)).rawRepresentation
            )
        ]
        for i in 0..<100 {
            #expect(throws: (any Error).self) { _ = try session.canal.etablirCanalDepuisMessageIPhone(attaques[i % attaques.count]) }
        }
        #expect(session.canal.estOuvert)
        if case .ouvert = session.canal.etat {} else { Issue.record("L'état du canal devrait être resté .ouvert") }
    }

    @MainActor
    @Test("Contre T2 (RT4-F1, point 2) : un échange invalide ne remet pas l'anti-rejeu à zéro ; un échange valide le remet à zéro")
    func echangeInvalideNeRemetPasLAntiRejeuAZero() throws {
        let (service, clePriveeIPhone, _) = try appairer()
        let canal = ServiceCanalChiffreCrypto(serviceAppairage: service)
        let viewModel = CentraleMacViewModel(
            serviceReception: FauxServiceReceptionAlertes(),
            serviceAppairage: service,
            serviceCanalChiffre: canal
        )
        let session = try ouvrirCanal(service: service, clePriveeIPhone: clePriveeIPhone, canal: canal)
        let signataire = SignataireMemoireP256(clePrivee: clePriveeIPhone)
        let t0 = Self.instantFixe

        let trame1 = try ServiceEvenementsSignesCrypto.encoderEtChiffrerEvenementCoteIPhone(
            evenement: try evenement(1, signataire: signataire),
            cleSessionIPhoneVersMac: session.cles.cleIPhoneVersMac
        )
        #expect(viewModel.recevoirEvenementSigneEtChiffre(trame1, dateReferenceMac: t0))
        #expect(viewModel.dernierCompteurAntiRejeu == 1)

        // Échange invalide par le ViewModel : refusé, session intacte, compteur anti-rejeu inchangé.
        let attaque = MessageEchangeECDHIPhone(
            clePubliqueEphemeralIPhoneBrute: P256.KeyAgreement.PrivateKey().publicKey.rawRepresentation,
            signatureIdentiteIPhone: Data(repeating: 0x01, count: 64)
        )
        #expect(viewModel.ouvrirCanalChiffre(attaque) == nil)
        #expect(canal.estOuvert)
        #expect(viewModel.dernierCompteurAntiRejeu == 1)

        // Le rejeu de l'ancien événement reste refusé (avant la correction, le compteur était remis à zéro et il passait).
        #expect(!viewModel.recevoirEvenementSigneEtChiffre(trame1, dateReferenceMac: t0.addingTimeInterval(2)))

        // L'événement suivant de la même session est accepté.
        let trame2 = try ServiceEvenementsSignesCrypto.encoderEtChiffrerEvenementCoteIPhone(
            evenement: try evenement(2, signataire: signataire),
            cleSessionIPhoneVersMac: session.cles.cleIPhoneVersMac
        )
        #expect(viewModel.recevoirEvenementSigneEtChiffre(trame2, dateReferenceMac: t0.addingTimeInterval(3)))

        // Un échange VALIDE ouvre une nouvelle session : le compteur repart à zéro, l'événement n° 1 de la nouvelle session passe.
        let cleEph = P256.KeyAgreement.PrivateKey()
        guard let cleMac = service.clePubliqueIdentiteMac else { throw ErreurCanalChiffreCrypto.pairNonAppaire }
        let signature = try clePriveeIPhone.signature(for: ServiceCanalChiffreCrypto.construireDonneesSignatureECDHIPhone(
            clePubliqueEphemeralIPhoneBrute: cleEph.publicKey.rawRepresentation,
            clePubliqueIdentiteMacBrute: cleMac.rawRepresentation
        ))
        let valide = MessageEchangeECDHIPhone(
            clePubliqueEphemeralIPhoneBrute: cleEph.publicKey.rawRepresentation,
            signatureIdentiteIPhone: signature.rawRepresentation
        )
        let reponse = try #require(viewModel.ouvrirCanalChiffre(valide))
        #expect(viewModel.dernierCompteurAntiRejeu == 0)
        let nouvellesCles = try ServiceCanalChiffreCrypto.finaliserCanalCoteIPhone(
            reponseMac: reponse,
            clePriveeEphemeralIPhone: cleEph,
            clePubliqueIdentiteMac: cleMac,
            clePubliqueIdentiteIPhoneBrute: clePriveeIPhone.publicKey.rawRepresentation
        )
        let trameNouvelle = try ServiceEvenementsSignesCrypto.encoderEtChiffrerEvenementCoteIPhone(
            evenement: try evenement(1, signataire: signataire),
            cleSessionIPhoneVersMac: nouvellesCles.cleIPhoneVersMac
        )
        #expect(viewModel.recevoirEvenementSigneEtChiffre(trameNouvelle, dateReferenceMac: t0.addingTimeInterval(4)))
    }

    // MARK: - 3. Événements signés (MAC-4) : valeurs extrêmes et anti-rejeu (T1, T2, D3)

    @Test("Contre T2 : compteur 0 refusé, compteur UInt64.max accepté une fois puis plus aucun événement")
    func compteursExtremes() throws {
        let (service, clePriveeIPhone, _) = try appairer()
        let signataire = SignataireMemoireP256(clePrivee: clePriveeIPhone)
        let verificateur = ServiceEvenementsSignesCrypto(serviceAppairage: service)

        #expect(throws: ErreurEvenementSigneCrypto.compteurNonStrictementCroissant(recu: 0, dernierAccepte: 0)) {
            _ = try verificateur.verifierEtAccepterEvenement(try evenement(0, signataire: signataire), dateReferenceMac: Self.instantFixe)
        }
        _ = try verificateur.verifierEtAccepterEvenement(try evenement(UInt64.max, signataire: signataire), dateReferenceMac: Self.instantFixe)
        #expect(verificateur.dernierCompteurAccepte == UInt64.max)
        // Plus aucun événement possible dans cette session (échec en sécurité), même avec un compteur « normal »
        #expect(throws: ErreurEvenementSigneCrypto.self) {
            _ = try verificateur.verifierEtAccepterEvenement(try evenement(1, signataire: signataire), dateReferenceMac: Self.instantFixe)
        }
    }

    @Test("Contre T2 : horodatage exactement à ±60 s accepté, à ±61 s refusé, sans faire avancer l'état")
    func horodatageAuxBornes() throws {
        let (service, clePriveeIPhone, _) = try appairer()
        let signataire = SignataireMemoireP256(clePrivee: clePriveeIPhone)
        let verificateur = ServiceEvenementsSignesCrypto(serviceAppairage: service)
        let maintenant = Self.instantFixe

        for decalage in [-61.0, 61.0] {
            #expect(throws: ErreurEvenementSigneCrypto.horodatageHorsTolerance(ecartSecondes: 61)) {
                _ = try verificateur.verifierEtAccepterEvenement(
                    try evenement(1, signataire: signataire, horodatage: maintenant.addingTimeInterval(decalage)),
                    dateReferenceMac: maintenant)
            }
            #expect(verificateur.dernierCompteurAccepte == 0)
        }
        _ = try verificateur.verifierEtAccepterEvenement(
            try evenement(1, signataire: signataire, horodatage: maintenant.addingTimeInterval(-60)), dateReferenceMac: maintenant)
        _ = try verificateur.verifierEtAccepterEvenement(
            try evenement(2, signataire: signataire, horodatage: maintenant.addingTimeInterval(60)), dateReferenceMac: maintenant)
        #expect(verificateur.dernierCompteurAccepte == 2)
    }

    @Test("Contre D3 : un nonce de 0, 15 ou 17 octets, pourtant correctement signé, est refusé par le vérificateur du Mac",
          arguments: [0, 15, 17])
    func nonceDeMauvaiseTaille(taille: Int) throws {
        let (service, clePriveeIPhone, _) = try appairer()
        let verificateur = ServiceEvenementsSignesCrypto(serviceAppairage: service)

        // Un attaquant ne passe pas par `creerEvenementSigne` (qui refuse les mauvais nonces) : il fabrique l'événement
        // à la main avec la vraie clé (hypothèse la plus défavorable : clé d'identité volée) pour atteindre le vérificateur.
        let alerte = alerteFictive()
        let nonce = Data(repeating: 0x5A, count: taille)
        let signature = try clePriveeIPhone.signature(for: ServiceEvenementsSignesCrypto.construireDonneesCanoniquesASigner(
            alerte: alerte, compteur: 1, nonce: nonce, horodatage: Self.instantFixe
        ))
        let evenementForge = EvenementAlerteSigne(
            alerte: alerte, compteur: 1, nonce: nonce, horodatage: Self.instantFixe,
            signatureECDSA: signature.rawRepresentation
        )
        #expect(throws: ErreurEvenementSigneCrypto.tailleNonceInvalide(taille)) {
            _ = try verificateur.verifierEtAccepterEvenement(evenementForge, dateReferenceMac: Self.instantFixe)
        }
        #expect(verificateur.dernierCompteurAccepte == 0)
    }

    @Test("Contre D3/I5 : une alerte invalide (idHache de 31 octets, balayagesRefs vide), pourtant correctement signée, est refusée")
    func alerteSigneeMaisInvalide() throws {
        let (service, clePriveeIPhone, _) = try appairer()
        let verificateur = ServiceEvenementsSignesCrypto(serviceAppairage: service)

        let idCourt = Alerte(niveau: .alerte, idHache: Data(repeating: 1, count: 31), balayagesRefs: [UUID()], date: Self.instantFixe)
        let sansRefs = Alerte(niveau: .alerte, idHache: Data(repeating: 1, count: 32), balayagesRefs: [], date: Self.instantFixe)
        for alerte in [idCourt, sansRefs] {
            // Événement fabriqué à la main (clé volée) pour atteindre le vérificateur : `creerEvenementSigne` refuse déjà ces alertes.
            let nonce = Data(repeating: 0x33, count: EvenementAlerteSigne.tailleNonceOctets)
            let signature = try clePriveeIPhone.signature(for: ServiceEvenementsSignesCrypto.construireDonneesCanoniquesASigner(
                alerte: alerte, compteur: 1, nonce: nonce, horodatage: Self.instantFixe
            ))
            let forge = EvenementAlerteSigne(
                alerte: alerte, compteur: 1, nonce: nonce, horodatage: Self.instantFixe,
                signatureECDSA: signature.rawRepresentation
            )
            #expect(throws: ErreurEvenementSigneCrypto.self) {
                _ = try verificateur.verifierEtAccepterEvenement(forge, dateReferenceMac: Self.instantFixe)
            }
        }
        #expect(verificateur.dernierCompteurAccepte == 0)
        #expect(verificateur.nombreNoncesVus == 0)
    }

    @Test("Contre T2/D2 : la mémoire des nonces est bornée (2 048) et un vieil événement reste refusé par le compteur")
    func memoireDesNoncesBornee() throws {
        let (service, clePriveeIPhone, _) = try appairer()
        let signataire = SignataireMemoireP256(clePrivee: clePriveeIPhone)
        let verificateur = ServiceEvenementsSignesCrypto(serviceAppairage: service)

        let premier = try evenement(1, signataire: signataire)
        _ = try verificateur.verifierEtAccepterEvenement(premier, dateReferenceMac: Self.instantFixe)
        for compteur in 2...2_100 {
            _ = try verificateur.verifierEtAccepterEvenement(try evenement(UInt64(compteur), signataire: signataire), dateReferenceMac: Self.instantFixe)
        }
        #expect(verificateur.nombreNoncesVus <= ServiceEvenementsSignesCrypto.nombreMaxNoncesEnMemoire)
        // Le nonce du premier événement a été évincé de la mémoire, mais le compteur le refuse toujours
        #expect(throws: ErreurEvenementSigneCrypto.self) {
            _ = try verificateur.verifierEtAccepterEvenement(premier, dateReferenceMac: Self.instantFixe)
        }
    }

    @Test("Contre T1/D3 : JSON d'événement malformé, vide ou énorme refusé sans plantage")
    func jsonEvenementMalforme() throws {
        let cas: [Data] = [
            Data(),
            Data("{".utf8),
            Data("null".utf8),
            Data("{\"compteur\":-1}".utf8),
            Data(repeating: 0x7B, count: 100_000)
        ]
        for donnees in cas {
            #expect(throws: (any Error).self) {
                _ = try ServiceEvenementsSignesCrypto.decoderEvenementSigne(depuis: donnees)
            }
        }
    }

    @Test("Contre S2 : un événement signé par l'iPhone appairé mais chiffré avec la clé de l'autre sens est refusé")
    func evenementChiffreAvecMauvaiseCle() throws {
        let (service, clePriveeIPhone, _) = try appairer()
        let session = try ouvrirCanal(service: service, clePriveeIPhone: clePriveeIPhone)
        let signataire = SignataireMemoireP256(clePrivee: clePriveeIPhone)
        let verificateur = ServiceEvenementsSignesCrypto(serviceAppairage: service)

        let bloc = try ServiceEvenementsSignesCrypto.encoderEtChiffrerEvenementCoteIPhone(
            evenement: try evenement(1, signataire: signataire),
            cleSessionIPhoneVersMac: session.cles.cleMacVersIPhone
        )
        #expect(throws: ErreurCanalChiffreCrypto.integriteOuDechiffrementAESGCMEchoue) {
            _ = try verificateur.dechiffrerEtVerifierEvenement(blocChiffreAESGCM: bloc, via: session.canal, dateReferenceMac: Self.instantFixe)
        }
        #expect(verificateur.dernierCompteurAccepte == 0)
    }
}
#endif
