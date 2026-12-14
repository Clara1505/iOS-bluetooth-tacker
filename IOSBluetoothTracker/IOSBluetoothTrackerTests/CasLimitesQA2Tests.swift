//
//  CasLimitesQA2Tests.swift
//  IOSBluetoothTrackerTests
//

import Foundation
import Testing
@testable import IOSBluetoothTracker

/// Faux stockage en mémoire pour les tests de la liste de confiance (propre à ce fichier).
private final class FauxStockageQA2: StockageListeDeConfiance {
    private(set) var contenu = ContenuListe()

    func lire() throws -> ContenuListe {
        contenu
    }

    func modifier(entree: EntreeHistorique, _ transformation: (inout ContenuListe) throws -> Void) throws {
        var copie = contenu
        copie.ajouterHistorique(entree)
        try transformation(&copie)
        contenu = copie
    }

    func reinitialiser() throws {
        contenu = ContenuListe()
    }
}

/// Tests QA-2 : cas limites des règles d'alerte, des noms d'appareils et des données signées de la liste de confiance.
///
/// Complètent `ReglesAlerteTests`, `ListeDeConfianceTests` et `ModificateurListeTest` (CLAUDE.md §7 : « un test qui passe ne prouve
/// pas que la fonction est sûre : tenter aussi de la casser »). Données fictives uniquement.
/// **À exécuter sur l'iPhone 7 (iOS 15.8.7) avant d'être comptés comme passés** (fiche `docs/qualite/TESTS_PAR_PR.md`).
@Suite("Tests QA-2 : cas limites (niveaux d'alerte, noms, données signées)")
struct CasLimitesQA2Tests {

    private let debut = Date(timeIntervalSince1970: 1_000_000)

    private func appareil(rssi: Int, duree: TimeInterval) -> AppareilDetecte {
        AppareilDetecte(
            identifiantSysteme: UUID(),
            nomAnnonce: nil,
            rssi: rssi,
            premiereDetection: debut,
            derniereDetection: debut + duree
        )
    }

    // MARK: - 1. Niveaux d'alerte : valeurs extrêmes (ARCH-4 §6)

    @Test("Une durée de présence énorme (un an) donne alerte pour un appareil proche, sans plantage")
    func dureeDePresenceEnorme() {
        let unAn: TimeInterval = 365 * 24 * 3_600
        #expect(ReglesAlerte.niveau(pour: appareil(rssi: -40, duree: unAn), estDeConfiance: false) == .alerte)
        #expect(ReglesAlerte.niveau(pour: appareil(rssi: -90, duree: unAn), estDeConfiance: false) == .info)
    }

    @Test("Une durée nulle ne donne jamais alerte, même avec le signal le plus fort")
    func dureeNulle() {
        #expect(ReglesAlerte.niveau(pour: appareil(rssi: 0, duree: 0), estDeConfiance: false) == .info)
    }

    @Test("Aucun RSSI, même extrême, ne fait planter les règles ; seul un signal >= -60 dBm est « proche »",
          arguments: [Int.min, -128, -127, -61, -60, -59, 0, 1, 127, Int.max])
    func rssiExtremes(rssi: Int) {
        let niveau = ReglesAlerte.niveau(pour: appareil(rssi: rssi, duree: 30), estDeConfiance: false)
        // Les valeurs hors de [-127, 0] sont normalement écartées en amont par `ReglesBalayage.rssiValide` (le collecteur
        // ne transmet jamais un RSSI invalide) ; ici on vérifie que la règle seule reste sûre et sans plantage.
        #expect(niveau == (rssi >= ReglesAlerte.rssiProche ? .alerte : .info))
    }

    @Test("Un RSSI hors de [-127, 0] est refusé par le garde-fou en amont (127 = « indisponible » pour CoreBluetooth)",
          arguments: [Int.min, -128, 1, 127, Int.max])
    func rssiHorsPlageRefuseEnAmont(rssi: Int) {
        #expect(!ReglesBalayage.rssiValide(rssi))
    }

    @Test("Un balayage de 10 000 appareils est évalué sans plantage : le niveau de chacun est correct et le tri place les alertes en premier")
    func grandeListeEvalueeCorrectement() {
        var appareils: [AppareilDetecte] = []
        for i in 0..<10_000 {
            // Un appareil sur dix est proche et resté là (alerte), les autres sont lointains (info).
            appareils.append(appareil(rssi: i % 10 == 0 ? -40 : -90, duree: 30))
        }
        let evaluations = ReglesAlerte.evaluer(appareils, estDeConfiance: { _ in false })
        #expect(evaluations.count == 10_000)
        #expect(evaluations.filter { $0.niveau == .alerte }.count == 1_000)
        #expect(evaluations.prefix(1_000).allSatisfy { $0.niveau == .alerte })
        #expect(evaluations.suffix(9_000).allSatisfy { $0.niveau == .info })
        #expect(ReglesAlerte.niveauGlobal(evaluations) == .alerte)
    }

    @Test("Un appareil de confiance reste sans niveau quel que soit son signal ou sa durée",
          arguments: [Int.min, -127, -60, 0, Int.max])
    func confianceSansNiveauMemeAvecSignalExtreme(rssi: Int) {
        #expect(ReglesAlerte.niveau(pour: appareil(rssi: rssi, duree: 3_600), estDeConfiance: true) == nil)
    }

    // MARK: - 2. Noms d'appareils (TRU-1) : caractères piégeux (T5, S3)

    @Test("Un nom contenant un caractère de contrôle, un espace insécable intérieur ou un caractère invisible est refusé",
          arguments: [
            "Sac\nBleu",              // retour à la ligne
            "Sac\tBleu",              // tabulation intérieure
            "Sac\u{0}Bleu",           // caractère nul
            "Sac\u{00A0}Bleu",        // espace insécable intérieur
            "Sac\u{200B}Bleu",        // espace de largeur nulle
            "Sac\u{200D}Bleu",        // joint de largeur nulle
            "\u{202E}Sac",            // inversion du sens de lecture
            "Sac\u{FEFF}",            // marque d'ordre des octets
            "\u{2066}Sac\u{2069}"     // isolats directionnels
          ])
    func nomAvecCaractereInvisibleRefuse(brut: String) {
        #expect(throws: ErreurNomAppareil.caractereNonAutorise) {
            _ = try NomAppareil(brut)
        }
    }

    @Test("Des lettres d'un autre alphabet ou en pleine largeur, ressemblant à des lettres latines, sont refusées",
          arguments: [
            "Sаc",                    // « а » cyrillique
            "Ｓａｃ",                   // lettres pleine largeur
            "Sac٣٤",                   // chiffres arabo-indiens
            "Ｓac",                    // mélange
            "Sac１"                    // chiffre pleine largeur
          ])
    func nomAvecLettresSosiesRefuse(brut: String) {
        #expect(throws: ErreurNomAppareil.caractereNonAutorise) {
            _ = try NomAppareil(brut)
        }
    }

    @Test("Un nom énorme (10 000 caractères) est refusé comme trop long, sans plantage ni lenteur")
    func nomEnorme() {
        #expect(throws: ErreurNomAppareil.tropLong) {
            _ = try NomAppareil(String(repeating: "A", count: 10_000))
        }
        // Le plus long nom accepté fait 15 caractères
        #expect(throws: Never.self) { _ = try NomAppareil(String(repeating: "A", count: 15)) }
        #expect(throws: ErreurNomAppareil.tropLong) { _ = try NomAppareil(String(repeating: "A", count: 16)) }
    }

    @Test("Les espaces et tabulations en bordure sont retirés, mais pas une tabulation ou un retour à la ligne à l'intérieur")
    func espacesEnBordure() throws {
        #expect(try NomAppareil("\t Sac \t").valeur == "Sac")
        #expect(throws: ErreurNomAppareil.caractereNonAutorise) { _ = try NomAppareil("\nSac") }
        #expect(throws: ErreurNomAppareil.caractereNonAutorise) { _ = try NomAppareil("Sac\n") }
    }

    // MARK: - 2 bis. Noms annoncés par un appareil Bluetooth (T5) : caractères invisibles retirés

    @Test("Le nom annoncé par un appareil est débarrassé des caractères de contrôle, de largeur nulle et d'inversion de lecture",
          arguments: [
            "\u{202E}Sac",           // inversion du sens de lecture
            "A\u{200B}B",            // espace de largeur nulle
            "\u{2066}A\u{2069}",    // isolats directionnels
            "A\nB",                  // retour à la ligne
            "A\u{0}B",               // caractère nul
            "A\u{FEFF}",             // marque d'ordre des octets
            "A\u{200D}B"             // joint de largeur nulle
          ])
    func nomAnnonceSansCaracteresInvisibles(brut: String) {
        // Constat sur macOS : `CharacterSet.controlCharacters` couvre aussi ces caractères de format. Ce test vérifie que
        // c'est vrai sur l'iPhone 7 (iOS 15.8.7) : aucun caractère de catégorie « contrôle » ou « format » ne doit rester.
        guard let nettoye = ReglesBalayage.nettoyerNom(brut) else { return }
        for scalaire in nettoye.unicodeScalars {
            #expect(scalaire.properties.generalCategory != .control)
            #expect(scalaire.properties.generalCategory != .format)
        }
    }

    @Test("Un nom annoncé de 10 000 caractères est coupé à 64 caractères")
    func nomAnnonceEnormeCoupe() {
        let nettoye = ReglesBalayage.nettoyerNom(String(repeating: "A", count: 10_000))
        #expect(nettoye?.count == ReglesBalayage.longueurNomMaximale)
    }

    @Test("Un nom annoncé composé uniquement de caractères invisibles ou d'espaces devient « sans nom »")
    func nomAnnonceInvisibleDevientAbsent() {
        #expect(ReglesBalayage.nettoyerNom("\u{200B}\u{202E}  \n") == nil)
        #expect(ReglesBalayage.nettoyerNom("   ") == nil)
        #expect(ReglesBalayage.nettoyerNom(nil) == nil)
    }

    // MARK: - 3. Données signées de la liste de confiance (TRU-2, T1, T2)

    @Test("Versions extrêmes : 0 et UInt64.max se codent sur 8 octets exactement, sans plantage", arguments: [UInt64(0), 1, UInt64.max])
    func versionsExtremesDonneesSignees(version: UInt64) {
        let bloc = Data([1, 2, 3])
        let donnees = DonneesSignees.construire(version: version, bloc: bloc)
        #expect(donnees.count == DonneesSignees.libelle.count + 8 + bloc.count)
        #expect(donnees.suffix(bloc.count) == bloc)
    }

    @Test("Un bloc vide est codé sans plantage (le déchiffrement le refusera ensuite)")
    func blocVideDonneesSignees() {
        #expect(DonneesSignees.construire(version: 5, bloc: Data()).count == DonneesSignees.libelle.count + 8)
    }

    @Test("Un seul bit modifié dans le bloc, ou une version différente, change les données signées")
    func modificationUnBitChangeLesDonneesSignees() {
        let bloc = Data(repeating: 0x00, count: 40)
        var bloc2 = bloc
        bloc2[39] ^= 0x01
        let reference = DonneesSignees.construire(version: 7, bloc: bloc)
        #expect(reference != DonneesSignees.construire(version: 7, bloc: bloc2))
        #expect(reference != DonneesSignees.construire(version: 8, bloc: bloc))
    }

    @Test("La frontière entre version et bloc ne peut pas être décalée pour obtenir les mêmes données signées")
    func frontiereVersionBlocNonAmbigue() {
        // Version 1 + bloc B  contre  version 0 + (8 octets « 0…01 » suivis de B) : les données ne doivent jamais coïncider.
        let blocB = Data([9, 9, 9])
        let decale = DonneesSignees.construire(version: 0, bloc: Data([0, 0, 0, 0, 0, 0, 0, 1]) + blocB)
        #expect(DonneesSignees.construire(version: 1, bloc: blocB) != decale)
    }

    @Test("Acceptation de version aux extrêmes : retour arrière refusé, version identique non mémorisée, max accepté")
    func accepterVersionExtremes() throws {
        #expect(try DonneesSignees.accepterVersion(lue: 0, memorisee: 0) == false)
        #expect(try DonneesSignees.accepterVersion(lue: UInt64.max, memorisee: UInt64.max - 1) == true)
        #expect(try DonneesSignees.accepterVersion(lue: UInt64.max, memorisee: UInt64.max) == false)
        #expect(throws: ErreurListeDeConfiance.versionPerimee) {
            _ = try DonneesSignees.accepterVersion(lue: UInt64.max - 1, memorisee: UInt64.max)
        }
        #expect(throws: ErreurListeDeConfiance.versionPerimee) {
            _ = try DonneesSignees.accepterVersion(lue: 0, memorisee: 1)
        }
    }

    // MARK: - 4. Décisions de Clara du 09/12/2026 sur la liste de confiance (corrigées)
    //
    // Comportement décidé : refuser les doublons, plafonner la liste à 100 appareils, valider le nom à la suppression.
    // Ces trois tests étaient des problèmes connus (`withKnownIssue`) tant que le code n'était pas corrigé ;
    // l'enveloppe est retirée : ils vérifient maintenant le vrai comportement.

    private let dateFixe = Date(timeIntervalSince1970: 1_800_000_000)

    @Test("Un appareil déjà dans la liste (même identifiant haché) est refusé : pas de doublon")
    func doublonRefuse() throws {
        let stockage = FauxStockageQA2()
        let modificateur = ModificateurListeDeConfiance(stockage: stockage)
        let id = Data([1, 2, 3, 4])
        let premier = try modificateur.ajouterAppareil(nomBrut: "Sac", idHache: id, date: dateFixe, mode: .biometrie)
        #expect(premier == .reussie)

        let second = try modificateur.ajouterAppareil(nomBrut: "Casque", idHache: id, date: dateFixe, mode: .biometrie)
        #expect(second == .refuseDoublon)
        #expect(stockage.contenu.appareils.count == 1)
    }

    @Test("La liste de confiance est plafonnée à 100 appareils : le 101e est refusé")
    func plafondDe100Appareils() throws {
        let stockage = FauxStockageQA2()
        let modificateur = ModificateurListeDeConfiance(stockage: stockage)
        var dernier = ResultatModificationListe.reussie
        for i in 0..<101 {
            let id = withUnsafeBytes(of: UInt32(i)) { Data($0) }
            dernier = try modificateur.ajouterAppareil(nomBrut: "A\(i)", idHache: id, date: dateFixe, mode: .code)
        }
        #expect(dernier == .refuseListePleine)
        #expect(stockage.contenu.appareils.count == 100)
    }

    @Test("Le nom écrit dans l'historique lors d'une suppression est validé (pas de retour à la ligne, 15 caractères au plus)")
    func nomValideALaSuppression() {
        let stockage = FauxStockageQA2()
        let modificateur = ModificateurListeDeConfiance(stockage: stockage)
        let nomPiege = String(repeating: "Z", count: 100_000) + "\n\u{202E}"
        let resultat = modificateur.supprimerAppareil(nomAppareil: nomPiege, idHache: Data([9]), date: dateFixe, mode: .code)

        // La suppression a lieu quand même (retirer un appareil de confiance est une action prudente).
        #expect(resultat == .reussie)
        let nomStocke = stockage.contenu.historique.last?.nomAppareil ?? ""
        #expect(nomStocke == ModificateurListeDeConfiance.nomHistoriqueParDefaut)
        #expect(nomStocke.count <= NomAppareil.longueurMax)
        #expect(!nomStocke.contains("\n"))
    }

    // MARK: - 5. Limites et refus de la liste de confiance (cas limites ajoutés avec la correction)

    /// Ajoute `n` appareils fictifs distincts.
    private func remplir(_ modificateur: ModificateurListeDeConfiance, avec n: Int) throws {
        for i in 0..<n {
            let id = withUnsafeBytes(of: UInt32(i)) { Data($0) }
            _ = try modificateur.ajouterAppareil(nomBrut: "A\(i)", idHache: id, date: dateFixe, mode: .code)
        }
    }

    @Test("Le 100e appareil est accepté (limite exacte)")
    func centiemeAppareilAccepte() throws {
        let stockage = FauxStockageQA2()
        let modificateur = ModificateurListeDeConfiance(stockage: stockage)
        try remplir(modificateur, avec: 99)
        let id = Data([0xAA])
        let resultat = try modificateur.ajouterAppareil(nomBrut: "Dernier", idHache: id, date: dateFixe, mode: .code)
        #expect(resultat == .reussie)
        #expect(stockage.contenu.appareils.count == 100)
    }

    @Test("Un refus ne laisse aucune trace : ni appareil, ni entrée d'historique")
    func refusSansTrace() throws {
        let stockage = FauxStockageQA2()
        let modificateur = ModificateurListeDeConfiance(stockage: stockage)
        try remplir(modificateur, avec: 100)
        let historiqueAvant = stockage.contenu.historique.count

        let plein = try modificateur.ajouterAppareil(nomBrut: "Trop", idHache: Data([0xBB]), date: dateFixe, mode: .code)
        let doublon = try modificateur.ajouterAppareil(
            nomBrut: "Copie", idHache: withUnsafeBytes(of: UInt32(0)) { Data($0) }, date: dateFixe, mode: .code
        )
        #expect(plein == .refuseListePleine)
        #expect(doublon == .refuseDoublon)
        #expect(stockage.contenu.appareils.count == 100)
        #expect(stockage.contenu.historique.count == historiqueAvant)
    }

    @Test("Après une suppression, la place est libre et l'identifiant retiré n'est plus un doublon")
    func placeLibereeApresSuppression() throws {
        let stockage = FauxStockageQA2()
        let modificateur = ModificateurListeDeConfiance(stockage: stockage)
        try remplir(modificateur, avec: 100)
        let idRetire = withUnsafeBytes(of: UInt32(5)) { Data($0) }
        #expect(modificateur.supprimerAppareil(nomAppareil: "A5", idHache: idRetire, date: dateFixe, mode: .code) == .reussie)
        #expect(stockage.contenu.appareils.count == 99)

        // Le même identifiant peut revenir une fois retiré.
        let retour = try modificateur.ajouterAppareil(nomBrut: "Retour", idHache: idRetire, date: dateFixe, mode: .code)
        #expect(retour == .reussie)
        // La liste est de nouveau pleine.
        let trop = try modificateur.ajouterAppareil(nomBrut: "Neuf", idHache: Data([0xCC]), date: dateFixe, mode: .code)
        #expect(trop == .refuseListePleine)
    }

    @Test("Un nom valide à la suppression est conservé tel quel dans l'historique")
    func nomValideConserve() {
        let stockage = FauxStockageQA2()
        let modificateur = ModificateurListeDeConfiance(stockage: stockage)
        _ = modificateur.supprimerAppareil(nomAppareil: "Sac a dos", idHache: Data([1]), date: dateFixe, mode: .code)
        #expect(stockage.contenu.historique.last?.nomAppareil == "Sac a dos")
    }

    @Test("Les deux refus ont un message clair pour l'utilisateur")
    func messagesDeRefus() {
        #expect(ResultatModificationListe.refuseDoublon.messageUtilisateur?.contains("déjà") == true)
        #expect(ResultatModificationListe.refuseListePleine.messageUtilisateur?.contains("100") == true)
    }
}
