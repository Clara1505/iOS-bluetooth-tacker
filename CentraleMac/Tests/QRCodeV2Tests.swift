#if canImport(Testing)
import Foundation
import Testing
@testable import CentraleMacCore

/// Tests du QR code v2 (`PROTOCOLE.md` §4) : ajout de `adresseHote`, refus du v1. Données fictives uniquement.
@Suite("QR code v2 : adresse de l'hôte (PR B de MAC-8)")
struct QRCodeV2Tests {

    private func charge(version: String = ChargeUtileQRAppairage.versionAttendue, adresse: String) -> ChargeUtileQRAppairage {
        ChargeUtileQRAppairage(
            version: version,
            nomService: "Centrale",
            adresseHote: adresse,
            port: 54321,
            empreinteClePubliqueMac: Data(repeating: 0xAA, count: 32),
            nonceAppairage: Data(repeating: 0xBB, count: 16)
        )
    }

    @Test("Le libellé de version est antitracker-qr-v2")
    func libelleVersion() {
        #expect(ChargeUtileQRAppairage.versionAttendue == "antitracker-qr-v2")
    }

    @Test("Un QR v1 est refusé (aucun client v1 n'existe)")
    func qrV1Refuse() {
        #expect(throws: ErreurAppairageCrypto.versionProtocoleInconnue("antitracker-qr-v1")) {
            try charge(version: "antitracker-qr-v1", adresse: "172.20.10.3").validerFormat()
        }
    }

    @Test("Adresses IPv4 acceptées", arguments: ["172.20.10.3", "192.168.0.1", "10.0.0.255", "127.0.0.1", "1.2.3.4", "0.1.2.3"])
    func adressesValides(adresse: String) throws {
        try charge(adresse: adresse).validerFormat()
    }

    @Test("Adresses refusées : format, bornes, zéro initial, diffusion, noms, injections",
          arguments: ["", " ", "172.20.10", "172.20.10.3.4", "172.20.10.256", "172.20.10.-1", "172.20.10.03",
                      "172.20.10.", ".172.20.10", "172..10.3", "0.0.0.0", "224.0.0.1", "255.255.255.255",
                      "abc.def.ghi.jkl", "localhost", "172.20.10.3 ", " 172.20.10.3", "172.20.10.3\n",
                      "172.20.10.3:80", "172.20.10.3/24", "::1", "1.2.3.4e", "１７２.20.10.3",
                      "172.20.10.3\u{0}", "http://172.20.10.3", "1.2.3.1000"])
    func adressesRefusees(adresse: String) {
        #expect(throws: ErreurAppairageCrypto.adresseHoteInvalide) {
            try charge(adresse: adresse).validerFormat()
        }
    }

    @Test("Le QR encodé contient l'adresse et se relit à l'identique")
    func aller_retour() throws {
        let donnees = try charge(adresse: "172.20.10.3").encoderPourQRCode()
        let relue = try ChargeUtileQRAppairage.decoderDepuisQRCode(donnees)
        #expect(relue.adresseHote == "172.20.10.3")
        #expect(relue.port == 54321)
    }

    @Test("Un QR sans le champ adresseHote est refusé au décodage")
    func champManquant() {
        let json = """
        {"version":"antitracker-qr-v2","nomService":"Centrale","port":54321,\
        "empreinteClePubliqueMac":"\(Data(repeating: 0xAA, count: 32).base64EncodedString())",\
        "nonceAppairage":"\(Data(repeating: 0xBB, count: 16).base64EncodedString())"}
        """
        #expect(throws: ErreurAppairageCrypto.formatJSONInvalide) {
            _ = try ChargeUtileQRAppairage.decoderDepuisQRCode(Data(json.utf8))
        }
    }

    @Test("Le Mac génère le QR avec l'adresse fournie, via le service d'appairage")
    func generationAvecAdresse() throws {
        let service = ServiceAppairageCrypto()
        let (chargeQR, _) = try service.demarrerNouvelAppairage(nomService: "Centrale", adresseHote: "172.20.10.3", port: 4242)
        #expect(chargeQR.adresseHote == "172.20.10.3")
        #expect(throws: ErreurAppairageCrypto.adresseHoteInvalide) {
            try service.demarrerNouvelAppairage(nomService: "Centrale", adresseHote: "pas une adresse", port: 4242)
        }
    }

    @MainActor
    @Test("Sans adresse réseau utilisable, le QR porte le bouclage et le mode local est signalé ; avec une adresse, non")
    func modeLocalSeulement() {
        let sansReseau = CentraleMacViewModel(
            serviceReception: FauxServiceReceptionAlertes(),
            serviceAppairage: ServiceAppairageCrypto(),
            fournisseurAdresseHote: { nil }
        )
        sansReseau.genererQRCodeAppairage()
        guard case .qrCodeAffiche(let charge, _) = sansReseau.etatAppairage else {
            Issue.record("Un QR devrait être affiché, obtenu \(sansReseau.etatAppairage)")
            return
        }
        #expect(charge.adresseHote == CentraleMacViewModel.adresseBouclageDemoLocale)
        #expect(sansReseau.qrEnModeLocalSeulement)
        sansReseau.purgerLorsDeLaFermeture()
        #expect(!sansReseau.qrEnModeLocalSeulement)

        let avecReseau = CentraleMacViewModel(
            serviceReception: FauxServiceReceptionAlertes(),
            serviceAppairage: ServiceAppairageCrypto(),
            fournisseurAdresseHote: { "172.20.10.3" }
        )
        avecReseau.genererQRCodeAppairage()
        #expect(!avecReseau.qrEnModeLocalSeulement)
    }

    @Test("Adresses utilisables par l'iPhone : CLAT 192.0.0.x et auto-attribuées 169.254.x.x écartées",
          arguments: [("172.20.10.3", true), ("192.168.1.20", true), ("10.0.0.5", true),
                      ("192.0.0.2", false), ("192.0.0.1", false), ("169.254.12.1", false),
                      ("0.0.0.0", false), ("pas une adresse", false), ("192.0.1.2", true)])
    func adresseJoignable(adresse: String, attendu: Bool) {
        #expect(AdresseReseauLocale.estJoignableParLIPhone(adresse) == attendu)
    }

    @Test("L'adresse trouvée sur ce Mac, s'il y en a une, est acceptée par le QR (aucune valeur affichée)")
    func adresseLocaleCoherente() {
        if let adresse = AdresseReseauLocale.adresseIPv4Principale() {
            #expect(ChargeUtileQRAppairage.estAdresseIPv4Valide(adresse))
            #expect(!adresse.hasPrefix("169.254."))
        }
    }
}
#endif
