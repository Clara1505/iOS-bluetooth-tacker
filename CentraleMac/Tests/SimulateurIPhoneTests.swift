#if canImport(Testing) && canImport(Network)
import Foundation
import Testing
@testable import CentraleMacCore
import SimulateurKit

/// Tests de la PR E de MAC-8 : export du QR pour la démonstration et simulateur d'iPhone contre la vraie centrale.
/// Données fictives, bouclage uniquement.
@MainActor
@Suite("Simulateur d'iPhone et export du QR pour la démonstration (PR E de MAC-8)", .serialized)
struct SimulateurIPhoneTests {

    private func urlTemporaire() -> URL {
        URL(fileURLWithPath: NSTemporaryDirectory()).appendingPathComponent("test-qr-\(UUID().uuidString).json")
    }

    private func attendre(delai: TimeInterval = 5, _ condition: () -> Bool) async throws -> Bool {
        let fin = Date().addingTimeInterval(delai)
        while Date() < fin {
            if condition() { return true }
            try await Task.sleep(nanoseconds: 20_000_000)
        }
        return condition()
    }

    /// Démarre la vraie centrale en mode local, avec un export du QR vers un fichier de test.
    private func demarrer(delaiInactiviteSecondes: TimeInterval = 10) async throws
        -> (ServiceReceptionAlertes, CentraleMacViewModel, ExportQRDemo) {
        let service = ServiceReceptionAlertes(delaiInactiviteSecondes: delaiInactiviteSecondes)
        let viewModel = CentraleMacViewModel(serviceReception: service, fournisseurAdresseHote: { nil })
        let export = ExportQRDemo(url: urlTemporaire())
        viewModel.exportQRDemo = export
        viewModel.demarrerCentrale()
        let pret = try await attendre {
            if case .enEcoute = viewModel.etatServeur { return true }
            return false
        }
        try #require(pret, "La centrale n'a pas démarré")
        return (service, viewModel, export)
    }

    // MARK: - Export du QR

    @Test("Export du QR : fichier 0600, contenu relu et validé, supprimé dès que le QR n'est plus affiché")
    func exportDuQR() async throws {
        let (service, viewModel, export) = try await demarrer()
        defer { service.arreterEcoute(); export.supprimer() }
        #expect(!FileManager.default.fileExists(atPath: export.url.path), "Rien n'est écrit avant l'affichage du QR")

        viewModel.genererQRCodeAppairage()
        #expect(FileManager.default.fileExists(atPath: export.url.path))
        let droits = try FileManager.default.attributesOfItem(atPath: export.url.path)[.posixPermissions] as? NSNumber
        #expect(droits?.intValue == 0o600, "Lecture et écriture réservées au propriétaire")
        guard case .qrCodeAffiche(let affichee, _) = viewModel.etatAppairage,
              let lue = ExportQRDemo.lire(depuis: export.url) else {
            Issue.record("QR affiché et fichier lisible attendus")
            return
        }
        #expect(lue == affichee, "Le fichier contient la même charge que le QR affiché")

        viewModel.refuserAppairage()
        #expect(!FileManager.default.fileExists(atPath: export.url.path), "Supprimé quand le QR disparaît")

        viewModel.genererQRCodeAppairage()
        #expect(FileManager.default.fileExists(atPath: export.url.path))
        viewModel.purgerLorsDeLaFermeture()
        #expect(!FileManager.default.fileExists(atPath: export.url.path), "Supprimé à la fermeture")
    }

    @Test("Sans export (hors --demo), la centrale n'écrit rien sur le disque")
    func aucunFichierHorsDemo() {
        let viewModel = CentraleMacViewModel(serviceReception: FauxServiceReceptionAlertes(), fournisseurAdresseHote: { nil })
        let temoin = ExportQRDemo(url: urlTemporaire())
        viewModel.genererQRCodeAppairage()
        #expect(viewModel.exportQRDemo == nil)
        #expect(!FileManager.default.fileExists(atPath: temoin.url.path))
    }

    @Test("Lecture d'un fichier de QR hostile : absent, vide, trop gros, JSON invalide, adresse non IPv4 : refusé sans plantage")
    func lectureHostile() throws {
        let url = urlTemporaire()
        defer { try? FileManager.default.removeItem(at: url) }
        #expect(ExportQRDemo.lire(depuis: url) == nil, "Fichier absent")
        let cas: [Data] = [Data(), Data("pas du json".utf8), Data(repeating: 0x41, count: 5_000), Data("{}".utf8),
                           Data("{\"version\":\"antitracker-qr-v2\"}".utf8)]
        for donnees in cas {
            try donnees.write(to: url)
            #expect(ExportQRDemo.lire(depuis: url) == nil)
        }
    }

    // MARK: - Simulateur contre la vraie centrale

    @Test("Simulateur : appairage, code court identique, canal, alertes enregistrées avec compteur croissant")
    func simulateurDeBoutEnBout() async throws {
        let (service, viewModel, export) = try await demarrer()
        defer { service.arreterEcoute(); export.supprimer() }
        viewModel.genererQRCodeAppairage()
        let charge = try #require(ExportQRDemo.lire(depuis: export.url))
        let simulateur = SimulateurIPhone(charge: charge)
        defer { simulateur.arreter() }

        let code = try await simulateur.appairer()
        guard case .attenteConfirmationEmpreinte(let codeMac, _) = viewModel.etatAppairage else {
            Issue.record("La centrale devrait attendre la confirmation")
            return
        }
        #expect(code == codeMac)
        #expect(!FileManager.default.fileExists(atPath: export.url.path), "Fichier supprimé dès la demande d'appairage")
        viewModel.confirmerAppairage()
        try await simulateur.ouvrirCanal()
        try await simulateur.envoyerAlerte(niveau: .info)
        try await simulateur.envoyerAlerte(niveau: .alerte)
        #expect(try await attendre { viewModel.alertesRecues.count == 2 })
        #expect(viewModel.dernierCompteurAntiRejeu == 2)
    }

    @Test("Simulateur : mauvais ordre d'étapes et centrale absente : erreurs claires, pas de plantage")
    func simulateurErreurs() async throws {
        let charge = ChargeUtileQRAppairage(
            nomService: "Test", adresseHote: "127.0.0.1", port: 1,
            empreinteClePubliqueMac: Data(repeating: 1, count: 32), nonceAppairage: Data(repeating: 2, count: 16)
        )
        let simulateur = SimulateurIPhone(charge: charge)
        await #expect(throws: ErreurSimulateurIPhone.etapeHorsSequence) { try await simulateur.ouvrirCanal() }
        await #expect(throws: ErreurSimulateurIPhone.etapeHorsSequence) { try await simulateur.envoyerAlerte(niveau: .info) }
        await #expect(throws: ErreurSimulateurIPhone.etapeHorsSequence) { try await simulateur.reconnecter() }
        await #expect(throws: ErreurSimulateurIPhone.connexionImpossible) { _ = try await simulateur.appairer() }
        #expect(!simulateur.connexionOuverte)
    }

    @Test("Messages d'erreur du simulateur : en français, avec la marche à suivre pour une centrale non démarrée")
    func messagesDErreur() {
        #expect(ErreurSimulateurIPhone.connexionImpossible.description.contains("Démarrer"))
        #expect(ErreurSimulateurIPhone.connexionImpossible.description.contains("régénérer le QR"))
        for erreur in [ErreurSimulateurIPhone.connexionCoupee, .reponseInvalide, .verificationEchouee, .etapeHorsSequence] {
            #expect(!erreur.description.isEmpty)
        }
    }

    @Test("Simulateur : une alerte critique est refusée par la centrale, qui coupe la connexion")
    func simulateurCritiqueRefuse() async throws {
        let (service, viewModel, export) = try await demarrer()
        defer { service.arreterEcoute(); export.supprimer() }
        viewModel.genererQRCodeAppairage()
        let simulateur = SimulateurIPhone(charge: try #require(ExportQRDemo.lire(depuis: export.url)))
        defer { simulateur.arreter() }
        _ = try await simulateur.appairer()
        viewModel.confirmerAppairage()
        try await simulateur.ouvrirCanal()
        try await simulateur.envoyerAlerte(niveau: .critique)
        #expect(try await attendre { !simulateur.connexionOuverte })
        #expect(viewModel.alertesRecues.isEmpty)
    }

    @Test("Comparaison des codes plus lente que le délai de la centrale : la connexion est coupée, une connexion neuve ouvre le canal")
    func confirmationHumaineLente() async throws {
        let (service, viewModel, export) = try await demarrer(delaiInactiviteSecondes: 1)
        defer { service.arreterEcoute(); export.supprimer() }
        viewModel.genererQRCodeAppairage()
        let simulateur = SimulateurIPhone(charge: try #require(ExportQRDemo.lire(depuis: export.url)))
        defer { simulateur.arreter() }
        _ = try await simulateur.appairer()
        // L'humain compare les codes pendant plus que le délai : la centrale coupe la connexion d'appairage.
        try await Task.sleep(nanoseconds: 2_000_000_000)
        viewModel.confirmerAppairage()
        guard case .appaire = viewModel.etatAppairage else {
            Issue.record("L'appairage devrait être confirmé")
            return
        }
        // L'ancien enchaînement (canal sur la connexion d'appairage) échoue : la centrale l'a coupée.
        await #expect(throws: ErreurSimulateurIPhone.self) { try await simulateur.ouvrirCanal() }
        // Connexion neuve (comme dans la démonstration) : le canal s'ouvre et l'alerte passe.
        try await simulateur.reconnecter()
        try await simulateur.envoyerAlerte(niveau: .info)
        #expect(try await attendre { viewModel.alertesRecues.count == 1 })
    }

    @Test("Reconnexion : après une coupure pour inactivité, le simulateur rouvre un canal et ses alertes passent à nouveau")
    func reconnexionApresCoupure() async throws {
        // Délai d'inactivité court (1 s) pour ne pas attendre 10 s ; la règle est la même (PROTOCOLE.md §8).
        let (service, viewModel, export) = try await demarrer(delaiInactiviteSecondes: 1)
        defer { service.arreterEcoute(); export.supprimer() }
        viewModel.genererQRCodeAppairage()
        let simulateur = SimulateurIPhone(charge: try #require(ExportQRDemo.lire(depuis: export.url)))
        defer { simulateur.arreter() }
        _ = try await simulateur.appairer()
        viewModel.confirmerAppairage()
        try await simulateur.ouvrirCanal()
        try await simulateur.envoyerAlerte(niveau: .info)
        #expect(try await attendre { viewModel.alertesRecues.count == 1 })

        // Silence : la centrale coupe la connexion après le délai d'inactivité.
        #expect(try await attendre(delai: 6) { !simulateur.connexionOuverte }, "La centrale doit couper la connexion inactive")
        // Le simulateur le voit à l'envoi suivant, se reconnecte, rouvre un canal (compteur remis à 1) et renvoie.
        await #expect(throws: ErreurSimulateurIPhone.connexionCoupee) { try await simulateur.envoyerAlerte(niveau: .alerte) }
        try await simulateur.reconnecter()
        try await simulateur.envoyerAlerte(niveau: .alerte)
        #expect(try await attendre { viewModel.alertesRecues.count == 2 })
        #expect(viewModel.dernierCompteurAntiRejeu == 1, "Nouvelle session : le compteur repart de 1")
    }
}
#endif
