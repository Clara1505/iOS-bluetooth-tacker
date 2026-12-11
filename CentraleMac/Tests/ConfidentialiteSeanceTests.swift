#if canImport(Testing) && canImport(CryptoKit)
import Foundation
import CryptoKit
import Testing
@testable import CentraleMacCore

/// Tests de confidentialité de la centrale (RT-4 ; scénarios RT2-20 et RT2-21, menaces I2 et I4).
///
/// Principe : on joue une séance complète (appairage, canal chiffré, événement accepté, événements falsifiés, purge)
/// avec des **valeurs-marqueurs fictives** tirées au hasard à chaque lancement, puis on cherche ces marqueurs là où
/// ils ne doivent jamais apparaître : sortie console, messages d'erreur, fichiers écrits pendant le test.
/// Un marqueur tiré au hasard ne peut venir d'un ancien lancement : toute occurrence est une vraie fuite.
///
/// Limites :
/// - Ces tests tournent dans le processus de test, pas dans l'app lancée à la main.
/// - Ils ne voient que `print`, `NSLog` et ce qui s'écrit sur la sortie standard ou d'erreur. `os_log` et `Logger`
///   écrivent dans le journal système d'Apple : ils échappent à ces tests. Pour eux, le garde-fou reste la
///   recherche dans le code (COM-7 de la fiche `TESTS_PAR_PR.md`).
/// - La clé privée de l'iPhone sert de marqueur mais n'entre jamais dans le processus du Mac : la chercher prouve peu.
///   La clé privée d'identité du Mac n'est pas surveillée (elle est `private` dans le service).
/// - Ils ne disent rien du swap ni des résidus en mémoire vive après la purge (hypothèse non testée, voir RT2-20).
///
/// L'alerte de la séance est de niveau `.alerte` : d'après `PROTOCOLE.md` §8, l'iPhone n'envoie que `info` et `alerte`,
/// et le Mac refusera `critique` venant de l'iPhone.
@MainActor
@Suite("Confidentialité de la séance : logs, messages d'erreur et fichiers (RT2-20, RT2-21, I2, I4)", .serialized)
struct ConfidentialiteSeanceTests {

    /// Valeurs sensibles fictives d'une séance, sous toutes les formes où un log pourrait les écrire.
    struct Marqueurs {
        let idHache: Data
        let cleSessionIPhoneVersMac: Data
        let cleSessionMacVersIPhone: Data
        let clePriveeIPhone: Data

        /// Représentations textuelles à chercher : hexadécimal, base64, base64url et liste décimale d'octets.
        var motifsTextuels: [String] {
            [idHache, cleSessionIPhoneVersMac, cleSessionMacVersIPhone, clePriveeIPhone].flatMap { donnees -> [String] in
                [
                    donnees.map { String(format: "%02x", $0) }.joined(),
                    donnees.base64EncodedString(),
                    donnees.base64EncodedString()
                        .replacingOccurrences(of: "+", with: "-")
                        .replacingOccurrences(of: "/", with: "_")
                        .replacingOccurrences(of: "=", with: ""),
                    donnees.map(String.init).joined(separator: ", ")
                ]
            }
        }

        /// Octets bruts à chercher dans les fichiers.
        var motifsBinaires: [Data] {
            [idHache, cleSessionIPhoneVersMac, cleSessionMacVersIPhone, clePriveeIPhone]
        }
    }

    /// Résultat d'une séance jouée : le ViewModel, les marqueurs et les messages d'erreur produits.
    struct Seance {
        let viewModel: CentraleMacViewModel
        let marqueurs: Marqueurs
        let descriptionsErreurs: [String]
    }

    /// Joue une séance complète avec marqueurs, y compris des événements falsifiés, rejoués et mal formés,
    /// puis, si demandé, la purge de fin de séance.
    private func jouerSeance(purger: Bool) throws -> Seance {
        let fauxReseau = FauxServiceReceptionAlertes()
        let serviceAppairage = ServiceAppairageCrypto()
        let serviceCanal = ServiceCanalChiffreCrypto(serviceAppairage: serviceAppairage)
        let serviceEvenements = ServiceEvenementsSignesCrypto(serviceAppairage: serviceAppairage)
        let viewModel = CentraleMacViewModel(
            serviceReception: fauxReseau,
            serviceAppairage: serviceAppairage,
            serviceCanalChiffre: serviceCanal,
            serviceEvenementsSignes: serviceEvenements,
            fournisseurAdresseHote: { "172.20.10.2" }
        )
        viewModel.demarrerCentrale()

        // Appairage
        viewModel.genererQRCodeAppairage()
        guard case .qrCodeAffiche(let chargeQR, _) = viewModel.etatAppairage else {
            throw ErreurAppairageCrypto.etatAppairageInvalide
        }
        let clePriveeIPhone = P256.Signing.PrivateKey()
        let signataire = SignataireMemoireP256(clePrivee: clePriveeIPhone)
        let cleIPhoneBrute = clePriveeIPhone.publicKey.rawRepresentation
        let preuve = ServiceAppairageCrypto.construireDonneesPreuveIPhone(
            nonceAppairage: chargeQR.nonceAppairage,
            empreinteClePubliqueMac: chargeQR.empreinteClePubliqueMac,
            clePubliqueIPhoneBrute: cleIPhoneBrute
        )
        let demande = DemandeAppairageIPhone(
            clePubliqueIPhoneBrute: cleIPhoneBrute,
            nonceAppairage: chargeQR.nonceAppairage,
            signaturePreuveIPhone: try clePriveeIPhone.signature(for: preuve).rawRepresentation
        )
        _ = viewModel.recevoirDemandeAppairage(demande)
        viewModel.confirmerAppairage()
        guard let cleMac = serviceAppairage.clePubliqueIdentiteMac else {
            throw ErreurAppairageCrypto.etatAppairageInvalide
        }

        // Canal chiffré
        let cleEphemere = P256.KeyAgreement.PrivateKey()
        let donneesECDH = ServiceCanalChiffreCrypto.construireDonneesSignatureECDHIPhone(
            clePubliqueEphemeralIPhoneBrute: cleEphemere.publicKey.rawRepresentation,
            clePubliqueIdentiteMacBrute: cleMac.rawRepresentation
        )
        let messageECDH = MessageEchangeECDHIPhone(
            clePubliqueEphemeralIPhoneBrute: cleEphemere.publicKey.rawRepresentation,
            signatureIdentiteIPhone: try clePriveeIPhone.signature(for: donneesECDH).rawRepresentation
        )
        guard let reponse = viewModel.ouvrirCanalChiffre(messageECDH) else {
            throw ErreurCanalChiffreCrypto.canalNonOuvert
        }
        let cles = try ServiceCanalChiffreCrypto.finaliserCanalCoteIPhone(
            reponseMac: reponse,
            clePriveeEphemeralIPhone: cleEphemere,
            clePubliqueIdentiteMac: cleMac,
            clePubliqueIdentiteIPhoneBrute: cleIPhoneBrute
        )

        // Marqueurs : identifiant haché aléatoire (32 octets) et clés réelles de la séance.
        let marqueurs = Marqueurs(
            idHache: Data((0..<Alerte.tailleAttendueIdHache).map { _ in UInt8.random(in: 0...255) }),
            cleSessionIPhoneVersMac: cles.cleIPhoneVersMac.withUnsafeBytes { Data($0) },
            cleSessionMacVersIPhone: cles.cleMacVersIPhone.withUnsafeBytes { Data($0) },
            clePriveeIPhone: clePriveeIPhone.rawRepresentation
        )

        // Événements : un valide, un octet modifié, un rejeu, un bloc trop court, un chiffré avec une mauvaise clé.
        let maintenant = Date()
        let alerte = Alerte(niveau: .alerte, idHache: marqueurs.idHache, balayagesRefs: [UUID()], date: maintenant)
        func bloc(compteur: UInt64) throws -> Data {
            let evenement = try ServiceEvenementsSignesCrypto.creerEvenementSigne(
                alerte: alerte, compteur: compteur, horodatage: maintenant, signataire: signataire
            )
            return try ServiceEvenementsSignesCrypto.encoderEtChiffrerEvenementCoteIPhone(
                evenement: evenement, cleSessionIPhoneVersMac: cles.cleIPhoneVersMac
            )
        }
        let valide = try bloc(compteur: 1)
        #expect(viewModel.recevoirEvenementSigneEtChiffre(valide, dateReferenceMac: maintenant))

        var descriptions: [String] = []
        func noter() {
            if let e = viewModel.derniereErreurEvenementSigne { descriptions.append(String(describing: e)); descriptions.append(e.localizedDescription) }
            if let e = viewModel.derniereErreurTransport { descriptions.append(String(describing: e)) }
            if let e = viewModel.derniereErreurHistoriqueChiffre { descriptions.append(String(describing: e)) }
            descriptions.append(String(describing: viewModel.etatAppairage))
            descriptions.append(String(describing: viewModel.etatCanalChiffre))
        }

        var modifie = try bloc(compteur: 2)
        modifie[modifie.count - 1] ^= 0x01
        _ = viewModel.recevoirEvenementSigneEtChiffre(modifie, dateReferenceMac: maintenant); noter()
        _ = viewModel.recevoirEvenementSigneEtChiffre(valide, dateReferenceMac: maintenant); noter()
        _ = viewModel.recevoirEvenementSigneEtChiffre(Data([1, 2, 3]), dateReferenceMac: maintenant); noter()
        let mauvaiseCle = try ServiceEvenementsSignesCrypto.encoderEtChiffrerEvenementCoteIPhone(
            evenement: try ServiceEvenementsSignesCrypto.creerEvenementSigne(
                alerte: alerte, compteur: 3, horodatage: maintenant, signataire: signataire
            ),
            cleSessionIPhoneVersMac: SymmetricKey(size: .bits256)
        )
        _ = viewModel.recevoirEvenementSigneEtChiffre(mauvaiseCle, dateReferenceMac: maintenant); noter()
        // Les alertes reçues sont aussi décrites (affichage de la centrale) : elles ne doivent pas exposer l'identifiant en clair.
        descriptions.append(contentsOf: viewModel.alertesRecues.map { $0.empreinteCourteAffichage })

        if purger { viewModel.purgerLorsDeLaFermeture(); noter() }
        return Seance(viewModel: viewModel, marqueurs: marqueurs, descriptionsErreurs: descriptions)
    }

    /// Exécute `travail` en redirigeant la sortie standard et la sortie d'erreur vers un fichier, et retourne ce qui a été écrit.
    private func capturerSortieConsole(_ travail: () throws -> Void) rethrows -> String {
        let chemin = FileManager.default.temporaryDirectory.appendingPathComponent("capture-\(UUID().uuidString).txt")
        defer { try? FileManager.default.removeItem(at: chemin) }
        fflush(stdout); fflush(stderr)
        let ancienneSortie = dup(STDOUT_FILENO), ancienneErreur = dup(STDERR_FILENO)
        let fichier = open(chemin.path, O_WRONLY | O_CREAT | O_TRUNC, 0o600)
        dup2(fichier, STDOUT_FILENO); dup2(fichier, STDERR_FILENO)
        do {
            try travail()
        } catch {
            fflush(stdout); fflush(stderr)
            dup2(ancienneSortie, STDOUT_FILENO); dup2(ancienneErreur, STDERR_FILENO)
            close(fichier); close(ancienneSortie); close(ancienneErreur)
            throw error
        }
        fflush(stdout); fflush(stderr)
        dup2(ancienneSortie, STDOUT_FILENO); dup2(ancienneErreur, STDERR_FILENO)
        close(fichier); close(ancienneSortie); close(ancienneErreur)
        return (try? String(contentsOf: chemin, encoding: .utf8)) ?? ""
    }

    // MARK: - RT2-21 (I2) : sortie console

    @Test("RT2-21 (I2) : aucune clé ni identifiant sur la sortie standard ou d'erreur pendant une séance complète, falsifiée et purgée")
    func aucuneFuiteSurLaConsole() throws {
        var marqueursSeance: Marqueurs?
        let sortie = try capturerSortieConsole {
            // Témoin : prouve que la capture fonctionne, sinon le test serait vide de sens.
            print("TEMOIN-CAPTURE-\(UUID().uuidString.prefix(8))")
            marqueursSeance = try jouerSeance(purger: true).marqueurs
        }
        #expect(sortie.contains("TEMOIN-CAPTURE-"), "La capture de la console ne fonctionne pas")
        let marqueurs = try #require(marqueursSeance)
        for motif in marqueurs.motifsTextuels {
            #expect(!sortie.contains(motif), "Une valeur sensible apparaît sur la console")
        }
    }

    // MARK: - I2 : messages d'erreur et états affichés

    @Test("I2 : les erreurs et états affichés (falsification, rejeu, bloc court, mauvaise clé, purge) ne contiennent aucune valeur sensible")
    func messagesDErreurSansSecret() throws {
        let seance = try jouerSeance(purger: true)
        #expect(seance.descriptionsErreurs.count >= 8)
        for texte in seance.descriptionsErreurs {
            for motif in seance.marqueurs.motifsTextuels {
                #expect(!texte.contains(motif), "Un message d'erreur expose une valeur sensible : \(texte)")
            }
        }
    }

    // MARK: - RT2-20 (I4) : aucun fichier

    /// Cherche les octets `motifs` dans les fichiers de `racine` modifiés depuis `depuis` (taille limitée à 20 Mo).
    private func fichiersContenant(_ motifs: [Data], sous racine: URL, depuis: Date) -> [String] {
        guard let parcours = FileManager.default.enumerator(
            at: racine, includingPropertiesForKeys: [.isRegularFileKey, .contentModificationDateKey, .fileSizeKey],
            options: [], errorHandler: { _, _ in true }
        ) else { return [] }
        var trouves: [String] = []
        for case let url as URL in parcours {
            guard let valeurs = try? url.resourceValues(forKeys: [.isRegularFileKey, .contentModificationDateKey, .fileSizeKey]),
                  valeurs.isRegularFile == true,
                  let modif = valeurs.contentModificationDate, modif >= depuis,
                  let taille = valeurs.fileSize, taille <= 20_000_000,
                  let contenu = try? Data(contentsOf: url, options: .mappedIfSafe) else { continue }
            if motifs.contains(where: { contenu.range(of: $0) != nil }) { trouves.append(url.path) }
        }
        return trouves
    }

    @Test("RT2-20 (I4) : après une séance complète et la purge, aucun fichier récent du dossier temporaire, des préférences ou de l'état sauvegardé ne contient un marqueur")
    func aucuneEcritureDisque() throws {
        let debut = Date().addingTimeInterval(-1)
        let seance = try jouerSeance(purger: true)
        let bibliotheque = FileManager.default.homeDirectoryForCurrentUser.appendingPathComponent("Library")
        let dossiers = [
            FileManager.default.temporaryDirectory,
            bibliotheque.appendingPathComponent("Preferences"),
            bibliotheque.appendingPathComponent("Saved Application State")
        ]
        // Témoin : un fichier contenant un marqueur doit bien être trouvé, sinon la recherche serait vide de sens.
        let temoin = FileManager.default.temporaryDirectory.appendingPathComponent("temoin-\(UUID().uuidString).bin")
        try seance.marqueurs.idHache.write(to: temoin)
        defer { try? FileManager.default.removeItem(at: temoin) }
        #expect(fichiersContenant(seance.marqueurs.motifsBinaires, sous: FileManager.default.temporaryDirectory, depuis: debut)
                    .contains { URL(fileURLWithPath: $0).resolvingSymlinksInPath().path == temoin.resolvingSymlinksInPath().path },
                "La recherche ne retrouve pas le fichier témoin")
        try FileManager.default.removeItem(at: temoin)

        for dossier in dossiers {
            let trouves = fichiersContenant(seance.marqueurs.motifsBinaires, sous: dossier, depuis: debut)
            #expect(trouves.isEmpty, "Marqueur trouvé dans \(trouves)")
        }
    }
}
#endif
