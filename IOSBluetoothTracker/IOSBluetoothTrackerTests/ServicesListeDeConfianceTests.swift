//
//  ServicesListeDeConfianceTests.swift
//  IOSBluetoothTrackerTests
//

import CryptoKit
import Foundation
import Testing
@testable import IOSBluetoothTracker

/// Stockage en mémoire : applique la transformation comme le vrai stockage (contrôles dans la même opération),
/// avec un refus d'authentification réglable. Données fictives.
private final class StockageMemoire: StockageListeDeConfiance {
    var contenu = ContenuListe()
    var erreurModifier: Error?
    var erreurLire: Error?

    func lire() throws -> ContenuListe {
        if let erreurLire { throw erreurLire }
        return contenu
    }

    func modifier(entree: EntreeHistorique, _ transformation: (inout ContenuListe) throws -> Void) throws {
        if let erreurModifier { throw erreurModifier }
        var copie = contenu
        try transformation(&copie)
        copie.ajouterHistorique(entree)
        contenu = copie
    }

    func reinitialiser() throws { contenu = ContenuListe() }
}

private struct HacheurSHA: HacheurIdentifiant {
    func hacher(_ identifiant: UUID) -> Data {
        Data(SHA256.hash(data: withUnsafeBytes(of: identifiant.uuid) { Data($0) }))
    }
}

private func unAppareilProche() -> AppareilDetecte {
    AppareilDetecte(identifiantSysteme: UUID(), nomAnnonce: "Nom fictif", rssi: -40,
                    premiereDetection: Date(timeIntervalSince1970: 0), derniereDetection: Date(timeIntervalSince1970: 30))
}

/// Tests du branchement de la liste de confiance sur l'app : enrôler un appareil détecté, le retirer, et l'effet sur les contrôles.
/// L'authentification (biométrie ou code, Secure Enclave) n'est pas testée ici : elle est simulée par le stockage de test.
@MainActor
struct ServicesListeDeConfianceTests {
    private func fabriquer(mode: ModeAuthentification = .biometrie, codeDefini: Bool = true) -> (ServicesListeDeConfiance, StockageMemoire) {
        let stockage = StockageMemoire()
        return (ServicesListeDeConfiance(stockage: stockage, hacheur: HacheurSHA(), mode: { mode }, codeDefini: { codeDefini }), stockage)
    }

    private func enroler(_ appareil: AppareilDetecte, nom: String = "Sac bleu", _ services: ServicesListeDeConfiance) -> EnrolementVueModele {
        let vm = services.vueModeleEnrolement()
        vm.nomSaisi = nom
        vm.enroler(appareil)
        return vm
    }

    private func controle(_ appareils: [AppareilDetecte], _ services: ServicesListeDeConfiance) async -> BalayageVueModele {
        let vm = BalayageVueModele(service: FauxServiceBalayage(resultat: .complet(appareils)), verificateur: services.verificateur)
        await vm.lancerControle()
        return vm
    }

    @Test func unAppareilEnroleNeDeclencheAucuneAlerte() async {
        let (services, _) = fabriquer()
        let appareil = unAppareilProche()
        // Avant : inconnu, proche et resté : alerte.
        #expect(await controle([appareil], services).niveauGlobal == .alerte)

        let enrolement = enroler(appareil, services)
        #expect(enrolement.etat == .termine)

        // Après : de confiance, plus aucun niveau, donc plus aucune alerte à envoyer.
        let apres = await controle([appareil], services)
        #expect(apres.evaluations.map(\.niveau) == [nil])
        #expect(ConversionAlertes.alertes(depuis: apres.evaluations, idHache: services.verificateur.idHache(de:), controleId: UUID()).isEmpty)
    }

    @Test func enrolerUnAppareilNeChangePasLesAutres() async {
        let (services, _) = fabriquer()
        let a = unAppareilProche()
        let b = unAppareilProche()
        _ = enroler(a, services)
        let vm = await controle([a, b], services)
        #expect(vm.evaluations.first { $0.appareil.id == a.id }?.niveau == nil)
        #expect(vm.evaluations.first { $0.appareil.id == b.id }?.niveau == .alerte)
    }

    @Test func lAuthentificationRefuseeLaisseLaListeIntacte() async {
        let (services, stockage) = fabriquer()
        stockage.erreurModifier = ErreurListeDeConfiance.authentificationEchouee
        let appareil = unAppareilProche()
        let enrolement = enroler(appareil, services)
        #expect(enrolement.etat == .authentificationRefusee)
        #expect(stockage.contenu.appareils.isEmpty)
        #expect(await controle([appareil], services).niveauGlobal == .alerte)
    }

    /// Sans code de verrouillage : message clair, rien n'est écrit, aucune demande d'authentification.
    @Test func sansCodeDeVerrouillageOnLeDitEtRienNEstEcrit() async {
        let (services, stockage) = fabriquer(codeDefini: false)
        let appareil = unAppareilProche()
        let enrolement = enroler(appareil, services)
        #expect(enrolement.etat == .codeAbsent)
        #expect(stockage.contenu.appareils.isEmpty)
        #expect(stockage.contenu.historique.isEmpty)
        #expect(await controle([appareil], services).niveauGlobal == .alerte)
    }

    @Test func sansCodeDeVerrouillageLeRetraitEstRefuseAvecUnMessage() throws {
        let (avec, stockage) = fabriquer()
        _ = enroler(unAppareilProche(), avec)
        let sans = ServicesListeDeConfiance(stockage: stockage, hacheur: HacheurSHA(), mode: { .code }, codeDefini: { false })
        let liste = sans.vueModeleListe()
        liste.charger()
        liste.supprimer(try #require(liste.contenu.appareils.first))
        #expect(liste.contenu.appareils.count == 1)
        #expect(liste.messageErreur == ListeConfianceVueModele.messageCodeAbsent)
    }

    @Test func unDoublonEstRefuse() {
        let (services, stockage) = fabriquer()
        let appareil = unAppareilProche()
        _ = enroler(appareil, services)
        let second = enroler(appareil, nom: "Autre nom", services)
        #expect(second.etat == .dejaDansLaListe)
        #expect(stockage.contenu.appareils.count == 1)
    }

    @Test func unNomInvalideEstRefuseSansRienEcrire() {
        let (services, stockage) = fabriquer()
        let vide = enroler(unAppareilProche(), nom: "   ", services)
        let accent = enroler(unAppareilProche(), nom: "Téléphone", services)
        let long = enroler(unAppareilProche(), nom: String(repeating: "a", count: 16), services)
        for vm in [vide, accent, long] {
            guard case .nomInvalide = vm.etat else { Issue.record("attendu : nom invalide"); return }
        }
        #expect(stockage.contenu.appareils.isEmpty)
    }

    /// Le mode d'authentification fourni par l'app est celui qui est écrit dans l'historique (R2).
    @Test(arguments: [ModeAuthentification.biometrie, ModeAuthentification.code])
    func leModeEstEnregistreDansLHistorique(mode: ModeAuthentification) {
        let (services, stockage) = fabriquer(mode: mode)
        _ = enroler(unAppareilProche(), services)
        #expect(stockage.contenu.historique.map(\.mode) == [mode])
        #expect(stockage.contenu.historique.map(\.action) == [.ajout])
    }

    @Test func leModeDuRetraitEstEnregistreDansLHistorique() throws {
        let (services, stockage) = fabriquer(mode: .code)
        _ = enroler(unAppareilProche(), services)
        let liste = services.vueModeleListe()
        liste.charger()
        liste.supprimer(try #require(liste.contenu.appareils.first))
        #expect(stockage.contenu.historique.map(\.mode) == [.code, .code])
        #expect(stockage.contenu.historique.map(\.action) == [.ajout, .suppression])
    }

    @Test func retirerUnAppareilLeRendInconnu() async throws {
        let (services, stockage) = fabriquer()
        let appareil = unAppareilProche()
        _ = enroler(appareil, services)
        let liste = services.vueModeleListe()
        liste.charger()
        let entree = try #require(liste.contenu.appareils.first)
        liste.supprimer(entree)
        #expect(liste.contenu.appareils.isEmpty)
        #expect(liste.messageErreur == nil)
        #expect(stockage.contenu.historique.map(\.action) == [.ajout, .suppression])
        #expect(await controle([appareil], services).niveauGlobal == .alerte)
    }

    @Test func unRetraitRefuseGardeLAppareil() {
        let (services, stockage) = fabriquer()
        _ = enroler(unAppareilProche(), services)
        let liste = services.vueModeleListe()
        liste.charger()
        stockage.erreurModifier = ErreurListeDeConfiance.authentificationEchouee
        if let entree = liste.contenu.appareils.first { liste.supprimer(entree) }
        #expect(liste.contenu.appareils.count == 1)
        #expect(liste.messageErreur != nil)
    }

    /// Liste illisible : jamais « liste vide » ; tout appareil reste inconnu (échec en sécurité).
    @Test func uneListeIllisibleLaisseToutInconnu() async {
        let (services, stockage) = fabriquer()
        let appareil = unAppareilProche()
        _ = enroler(appareil, services)
        stockage.erreurLire = ErreurListeDeConfiance.signatureInvalide
        #expect(await controle([appareil], services).niveauGlobal == .alerte)
        let liste = services.vueModeleListe()
        liste.charger()
        #expect(liste.listeIllisible)
    }

    @Test func leIdentifiantHacheEstCeluiDuVerificateur() {
        let (services, stockage) = fabriquer()
        let appareil = unAppareilProche()
        _ = enroler(appareil, services)
        #expect(stockage.contenu.appareils.map(\.idHache) == [services.verificateur.idHache(de: appareil)])
        #expect(stockage.contenu.appareils.first?.idHache != withUnsafeBytes(of: appareil.identifiantSysteme.uuid) { Data($0) })
    }
}
