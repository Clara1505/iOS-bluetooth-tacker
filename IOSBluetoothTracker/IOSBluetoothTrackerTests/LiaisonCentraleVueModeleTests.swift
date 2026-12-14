//
//  LiaisonCentraleVueModeleTests.swift
//  IOSBluetoothTrackerTests
//

import AntiTraceurPartage
import CryptoKit
import Foundation
import Testing
@testable import IOSBluetoothTracker

// MARK: - Fausses sessions et outils (données fictives)

/// Fausse session : enregistre les appels, échecs réglables par étape.
@MainActor
private final class FausseSession: SessionVersCentrale {
    var canalOuvert = false
    /// Réglable : simule une connexion fermée par la centrale.
    var estConnectee = true
    /// Réglable : secondes depuis la dernière trame (une fermeture après 9 s est une inactivité normale).
    var secondesDepuisDerniereTrame: TimeInterval? = 1
    var codeCourt = "123 456"
    var erreurAppairage: ErreurSessionCentrale?
    /// Erreurs rendues par `ouvrirCanal()`, dans l'ordre (la première est consommée à chaque appel).
    var erreursCanal: [ErreurSessionCentrale] = []
    /// Erreurs rendues par `envoyerAlerte()`, dans l'ordre.
    var erreursEnvoi: [ErreurSessionCentrale] = []
    private(set) var alertesEnvoyees: [Alerte] = []
    private(set) var ouverturesCanal = 0
    private(set) var termine = false
    /// Si défini, appelé avant chaque envoi (pour simuler une action de l'utilisateur pendant l'envoi).
    var avantEnvoi: ((Int) -> Void)?

    func appairer() async throws -> String {
        if let erreurAppairage { throw erreurAppairage }
        return codeCourt
    }

    func ouvrirCanal() async throws {
        ouverturesCanal += 1
        estConnectee = true
        if !erreursCanal.isEmpty { throw erreursCanal.removeFirst() }
        canalOuvert = true
    }

    func envoyerAlerte(_ alerte: Alerte) async throws {
        avantEnvoi?(alertesEnvoyees.count)
        if !erreursEnvoi.isEmpty { throw erreursEnvoi.removeFirst() }
        alertesEnvoyees.append(alerte)
    }

    private(set) var rafraichissements = 0
    /// Erreur rendue par `rafraichirCanalSiInactif()` (réouverture du canal avant un envoi).
    var erreurRafraichissement: ErreurSessionCentrale?

    func rafraichirCanalSiInactif() async throws {
        rafraichissements += 1
        if let erreurRafraichissement { throw erreurRafraichissement }
    }

    func terminer() { termine = true; canalOuvert = false }
}

private func chargeValide() throws -> Data {
    let charge = ChargeUtileQRAppairage(
        nomService: "test", adresseHote: "192.168.1.20", port: 50_000,
        empreinteClePubliqueMac: Data(repeating: 1, count: 32), nonceAppairage: Data(repeating: 2, count: 16)
    )
    return try charge.encoderPourQRCode()
}

private func uneAlerte(_ niveau: AntiTraceurPartage.NiveauAlerte = .info, octet: UInt8 = 1) -> Alerte {
    Alerte(niveau: niveau, idHache: Data(repeating: octet, count: 32), balayagesRefs: [UUID()])
}

@MainActor
private func fabriquer(_ session: FausseSession? = nil) -> (LiaisonCentraleVueModele, FausseSession) {
    let session = session ?? FausseSession()
    return (LiaisonCentraleVueModele(fabriqueSession: { _ in session }, ecart: 0), session)
}

/// Mène la liaison jusqu'à `connectee`.
@MainActor
private func connecter(_ vm: LiaisonCentraleVueModele) async throws {
    vm.commencerScan()
    await vm.qrLu(try chargeValide())
    await vm.confirmerSurLeMac()
}

// MARK: - Tests de la liaison

@MainActor
struct LiaisonCentraleVueModeleTests {
    @Test func l_etat_de_depart_est_non_connecte() {
        let (vm, _) = fabriquer()
        #expect(vm.etat == .aucune)
    }

    @Test func le_parcours_complet_mene_a_connectee() async throws {
        let (vm, session) = fabriquer()
        vm.commencerScan()
        #expect(vm.etat == .scan)
        await vm.qrLu(try chargeValide())
        #expect(vm.etat == .attenteConfirmation(code: "123 456"))
        // Le canal ne s'ouvre pas avant le bouton « J'ai confirmé sur le Mac ».
        #expect(session.ouverturesCanal == 0)
        await vm.confirmerSurLeMac()
        #expect(vm.etat == .connectee)
        #expect(session.ouverturesCanal == 1)
    }

    @Test func un_qr_invalide_est_refuse_sans_session() async {
        var sessionsCreees = 0
        let vm = LiaisonCentraleVueModele(fabriqueSession: { _ in sessionsCreees += 1; return FausseSession() }, ecart: 0)
        vm.commencerScan()
        await vm.qrLu(Data("pas du json".utf8))
        guard case .erreur = vm.etat else { Issue.record("attendu : erreur"); return }
        #expect(sessionsCreees == 0)
    }

    @Test func un_qr_avec_une_adresse_non_ipv4_est_refuse() async throws {
        var sessionsCreees = 0
        let vm = LiaisonCentraleVueModele(fabriqueSession: { _ in sessionsCreees += 1; return FausseSession() }, ecart: 0)
        let charge = ChargeUtileQRAppairage(
            nomService: "test", adresseHote: "exemple.invalide", port: 50_000,
            empreinteClePubliqueMac: Data(repeating: 1, count: 32), nonceAppairage: Data(repeating: 2, count: 16)
        )
        vm.commencerScan()
        // Le QR est encodé sans validation : c'est le décodage de l'iPhone qui doit refuser l'adresse.
        let octets = try JSONEncoder().encode(charge)
        await vm.qrLu(octets)
        guard case .erreur = vm.etat else { Issue.record("attendu : erreur"); return }
        #expect(sessionsCreees == 0)
    }

    @Test func un_qr_n_est_lu_que_pendant_le_scan() async throws {
        let (vm, _) = fabriquer()
        await vm.qrLu(try chargeValide())
        #expect(vm.etat == .aucune)
    }

    @Test func un_echec_d_appairage_donne_une_erreur_et_oublie_la_session() async throws {
        let (vm, session) = fabriquer()
        session.erreurAppairage = .verificationEchouee
        vm.commencerScan()
        await vm.qrLu(try chargeValide())
        guard case .erreur(let message) = vm.etat else { Issue.record("attendu : erreur"); return }
        #expect(message.contains("authentifiée"))
        #expect(session.termine)
    }

    @Test func les_codes_differents_oublient_tout() async throws {
        let (vm, session) = fabriquer()
        vm.commencerScan()
        await vm.qrLu(try chargeValide())
        vm.refuserLesCodes()
        #expect(vm.etat == .aucune)
        #expect(session.termine)
        #expect(session.ouverturesCanal == 0)
    }

    /// Un second appui sur « J'ai confirmé » une fois connecté ne rouvre pas de canal (le compteur repartirait de 1).
    @Test func un_second_appui_de_confirmation_n_ouvre_pas_un_second_canal() async throws {
        let (vm, session) = fabriquer()
        try await connecter(vm)
        await vm.confirmerSurLeMac()
        #expect(session.ouverturesCanal == 1)
        #expect(vm.etat == .connectee)
    }

    @Test func le_bouton_de_confirmation_n_a_pas_d_effet_hors_attente() async {
        let (vm, session) = fabriquer()
        await vm.confirmerSurLeMac()
        #expect(vm.etat == .aucune)
        #expect(session.ouverturesCanal == 0)
    }

    /// Confirmation touchée trop tôt (la centrale coupe) : l'appairage est gardé, on peut réessayer sans refaire le QR.
    @Test func une_centrale_qui_coupe_a_la_confirmation_laisse_reessayer() async throws {
        let (vm, session) = fabriquer()
        session.erreursCanal = [.transport(.connexionCoupee)]
        vm.commencerScan()
        await vm.qrLu(try chargeValide())
        await vm.confirmerSurLeMac()
        #expect(vm.etat == .attenteConfirmation(code: "123 456"))
        #expect(vm.avisConfirmation?.contains("Réessayer") == true)
        #expect(!session.termine)

        await vm.confirmerSurLeMac() // deuxième essai, après confirmation sur le Mac
        #expect(vm.etat == .connectee)
        #expect(vm.avisConfirmation == nil)
        #expect(session.ouverturesCanal == 2)
    }

    /// Une erreur qui n'est pas de transport (authentification de la centrale échouée) oublie tout, comme avant.
    @Test func une_verification_echouee_a_la_confirmation_oublie_l_appairage() async throws {
        let (vm, session) = fabriquer()
        session.erreursCanal = [.verificationEchouee]
        vm.commencerScan()
        await vm.qrLu(try chargeValide())
        await vm.confirmerSurLeMac()
        guard case .erreur = vm.etat else { Issue.record("attendu : erreur"); return }
        #expect(session.termine)
        #expect(vm.avisConfirmation == nil)
    }

    @Test func refuser_les_codes_efface_l_avis_de_confirmation() async throws {
        let (vm, session) = fabriquer()
        session.erreursCanal = [.transport(.connexionCoupee)]
        vm.commencerScan()
        await vm.qrLu(try chargeValide())
        await vm.confirmerSurLeMac()
        vm.refuserLesCodes()
        #expect(vm.etat == .aucune)
        #expect(vm.avisConfirmation == nil)
        #expect(session.termine)
    }

    // MARK: Canal inactif avant l'envoi

    /// Avant chaque envoi, la session peut rouvrir le canal (la centrale coupe après 10 s sans trame).
    @Test func le_canal_est_rafraichi_avant_l_envoi() async throws {
        let (vm, session) = fabriquer()
        vm.commencerScan()
        await vm.qrLu(try chargeValide())
        await vm.confirmerSurLeMac()
        await vm.envoyer([uneAlerte(), uneAlerte(octet: 2)])
        #expect(session.rafraichissements == 1)
        #expect(session.alertesEnvoyees.count == 2)
    }

    @Test func un_rafraichissement_qui_echoue_n_envoie_rien_et_signale_la_coupure() async throws {
        let (vm, session) = fabriquer()
        vm.commencerScan()
        await vm.qrLu(try chargeValide())
        await vm.confirmerSurLeMac()
        session.erreurRafraichissement = .transport(.connexionImpossible)
        await vm.envoyer([uneAlerte()])
        #expect(session.alertesEnvoyees.isEmpty)
        guard case .coupee = vm.etat else { Issue.record("attendu : coupée"); return }
        #expect(!vm.envoiEnCours)
    }

    // MARK: Connexion fermée par la centrale

    /// Révocation, arrêt de la centrale ou réseau perdu : l'écran le dit sans attendre un envoi.
    @Test func une_connexion_fermee_par_la_centrale_est_signalee_sans_envoi() async throws {
        let session = FausseSession()
        let vm = LiaisonCentraleVueModele(fabriqueSession: { _ in session }, ecart: 0, intervalleSurveillance: 0.01)
        vm.commencerScan()
        await vm.qrLu(try chargeValide())
        await vm.confirmerSurLeMac()
        #expect(vm.etat == .connectee)
        session.estConnectee = false
        try await Attente.dormir(secondes: 0.2)
        #expect(vm.etat == .coupee(message: LiaisonCentraleVueModele.messageConnexionFermee))
        // « Se reconnecter » rouvre le canal et remet la surveillance en route.
        await vm.reconnecter()
        #expect(vm.etat == .connectee)
        session.estConnectee = false
        try await Attente.dormir(secondes: 0.2)
        guard case .coupee = vm.etat else { Issue.record("attendu : coupée à nouveau"); return }
    }

    /// La centrale ferme une liaison inactive depuis 10 s : l'écran reste « connecté » et l'envoi suivant se fait.
    @Test func une_fermeture_par_inactivite_n_est_pas_une_panne() async throws {
        let session = FausseSession()
        let vm = LiaisonCentraleVueModele(fabriqueSession: { _ in session }, ecart: 0, intervalleSurveillance: 0.01)
        vm.commencerScan()
        await vm.qrLu(try chargeValide())
        await vm.confirmerSurLeMac()
        session.secondesDepuisDerniereTrame = 12
        session.estConnectee = false
        try await Attente.dormir(secondes: 0.2)
        #expect(vm.etat == .connectee)
        await vm.envoyer([uneAlerte()])
        #expect(session.alertesEnvoyees.count == 1)
        #expect(vm.etat == .connectee)
    }

    @Test func une_connexion_vivante_reste_connectee_et_se_deconnecter_arrete_la_surveillance() async throws {
        let session = FausseSession()
        let vm = LiaisonCentraleVueModele(fabriqueSession: { _ in session }, ecart: 0, intervalleSurveillance: 0.01)
        vm.commencerScan()
        await vm.qrLu(try chargeValide())
        await vm.confirmerSurLeMac()
        try await Attente.dormir(secondes: 0.1)
        #expect(vm.etat == .connectee)
        vm.deconnecter()
        session.estConnectee = false
        try await Attente.dormir(secondes: 0.1)
        #expect(vm.etat == .aucune) // la surveillance n'a pas rouvert d'état « coupée »
    }

    @Test func la_camera_refusee_donne_un_message() {
        let (vm, _) = fabriquer()
        vm.commencerScan()
        vm.cameraIndisponible(.permissionRefusee)
        guard case .erreur(let message) = vm.etat else { Issue.record("attendu : erreur"); return }
        #expect(message.contains("caméra"))
    }

    // MARK: Envoi des alertes

    @Test func les_alertes_partent_dans_l_ordre_quand_la_liaison_est_connectee() async throws {
        let (vm, session) = fabriquer()
        try await connecter(vm)
        let alertes = [uneAlerte(.alerte, octet: 1), uneAlerte(.info, octet: 2), uneAlerte(.info, octet: 3)]
        await vm.envoyer(alertes)
        #expect(session.alertesEnvoyees == alertes)
        #expect(vm.dernierEnvoi == "3 alerte(s) envoyée(s) à la centrale.")
        #expect(!vm.envoiEnCours)
    }

    @Test func rien_ne_part_si_la_liaison_n_est_pas_connectee() async {
        let (vm, session) = fabriquer()
        await vm.envoyer([uneAlerte()])
        #expect(session.alertesEnvoyees.isEmpty)
        #expect(vm.dernierEnvoi == nil)
    }

    @Test func rien_ne_part_apres_deconnexion() async throws {
        let (vm, session) = fabriquer()
        try await connecter(vm)
        vm.deconnecter()
        await vm.envoyer([uneAlerte()])
        #expect(session.alertesEnvoyees.isEmpty)
        #expect(session.termine)
        #expect(vm.etat == .aucune)
    }

    /// Une coupure pendant l'envoi : une reconnexion, puis la même alerte est renvoyée sur le nouveau canal.
    @Test func une_coupure_declenche_une_reconnexion_et_l_alerte_est_renvoyee() async throws {
        let (vm, session) = fabriquer()
        try await connecter(vm)
        session.erreursEnvoi = [.transport(.connexionCoupee)]
        let alertes = [uneAlerte(octet: 1), uneAlerte(octet: 2)]
        await vm.envoyer(alertes)
        #expect(session.ouverturesCanal == 2)
        #expect(session.alertesEnvoyees == alertes)
        #expect(vm.etat == .connectee)
    }

    /// Reconnexion impossible : l'envoi s'arrête, l'état passe à « coupée », le résumé dit combien sont parties.
    @Test func une_reconnexion_ratee_arrete_l_envoi() async throws {
        let (vm, session) = fabriquer()
        try await connecter(vm)
        session.erreursEnvoi = [.transport(.connexionCoupee)]
        session.erreursCanal = [.transport(.connexionImpossible)]
        await vm.envoyer([uneAlerte(octet: 1), uneAlerte(octet: 2)])
        guard case .coupee = vm.etat else { Issue.record("attendu : coupée"); return }
        #expect(session.alertesEnvoyees.isEmpty)
        #expect(vm.dernierEnvoi == "0 alerte(s) sur 2 envoyée(s) à la centrale.")
    }

    /// Une seule reconnexion par envoi : pas de boucle infinie si la centrale coupe à chaque fois.
    @Test func une_seule_reconnexion_par_envoi() async throws {
        let (vm, session) = fabriquer()
        try await connecter(vm)
        session.erreursEnvoi = [.transport(.connexionCoupee), .transport(.connexionCoupee), .transport(.connexionCoupee)]
        await vm.envoyer([uneAlerte()])
        #expect(session.ouverturesCanal == 2) // la connexion initiale + une reconnexion
        guard case .coupee = vm.etat else { Issue.record("attendu : coupée"); return }
    }

    /// Une erreur qui n'est pas une coupure (par exemple niveau interdit) n'est pas retentée.
    @Test func une_erreur_hors_transport_n_est_pas_retentee() async throws {
        let (vm, session) = fabriquer()
        try await connecter(vm)
        session.erreursEnvoi = [.signatureImpossible]
        await vm.envoyer([uneAlerte()])
        #expect(session.ouverturesCanal == 1)
        guard case .coupee = vm.etat else { Issue.record("attendu : coupée"); return }
    }

    @Test func se_reconnecter_apres_une_coupure_ne_refait_pas_l_appairage() async throws {
        let (vm, session) = fabriquer()
        try await connecter(vm)
        session.erreursEnvoi = [.transport(.connexionCoupee)]
        session.erreursCanal = [.transport(.connexionImpossible)]
        await vm.envoyer([uneAlerte()])
        guard case .coupee = vm.etat else { Issue.record("attendu : coupée"); return }
        await vm.reconnecter()
        #expect(vm.etat == .connectee)
        #expect(!session.termine)
    }

    /// Les compteurs de l'anti-rejeu doivent rester dans l'ordre : un second envoi pendant le premier est ignoré.
    @Test func un_second_envoi_pendant_le_premier_est_ignore() async throws {
        let (vm, session) = fabriquer()
        try await connecter(vm)
        var secondLance = false
        session.avantEnvoi = { _ in
            guard !secondLance else { return }
            secondLance = true
            Task { @MainActor in await vm.envoyer([uneAlerte(octet: 9)]) }
        }
        await vm.envoyer([uneAlerte(octet: 1), uneAlerte(octet: 2)])
        #expect(session.alertesEnvoyees.count == 2)
        #expect(!session.alertesEnvoyees.contains { $0.idHache.first == 9 })
    }

    /// `deconnecter()` pendant un envoi est refusé : l'envoi va jusqu'au bout et la liaison reste ouverte.
    @Test func se_deconnecter_est_refuse_pendant_un_envoi() async throws {
        let (vm, session) = fabriquer()
        try await connecter(vm)
        session.avantEnvoi = { indice in if indice == 1 { vm.deconnecter() } }
        await vm.envoyer([uneAlerte(octet: 1), uneAlerte(octet: 2), uneAlerte(octet: 3)])
        #expect(session.alertesEnvoyees.count == 3)
        #expect(vm.etat == .connectee)
    }

    @Test func les_messages_d_erreur_sont_en_francais_et_sans_donnee_sensible() {
        let erreurs: [ErreurSessionCentrale] = [
            .etapeHorsSequence, .niveauInterdit, .reponseInvalide, .verificationEchouee, .signatureImpossible,
            .identiteIndisponible, .transport(.adresseInvalide), .transport(.connexionImpossible),
            .transport(.delaiDepasse), .transport(.connexionCoupee), .transport(.trameInvalide), .transport(.nonConnecte)
        ]
        for erreur in erreurs {
            let message = LiaisonCentraleVueModele.message(pour: erreur)
            #expect(!message.isEmpty)
            #expect(!message.contains("192.168"))
        }
        #expect(!LiaisonCentraleVueModele.message(pour: CancellationError()).isEmpty)
    }
}

// MARK: - Conversion des alertes

/// Hacheur de test : SHA-256 de l'identifiant (32 octets), clé fictive.
private struct HacheurTest: HacheurIdentifiant {
    func hacher(_ identifiant: UUID) -> Data {
        Data(SHA256.hash(data: withUnsafeBytes(of: identifiant.uuid) { Data($0) }))
    }
}

private func unAppareil(rssi: Int = -50) -> AppareilDetecte {
    AppareilDetecte(identifiantSysteme: UUID(), nomAnnonce: "Nom fictif", rssi: rssi,
                    premiereDetection: Date(timeIntervalSince1970: 0), derniereDetection: Date(timeIntervalSince1970: 30))
}

struct ConversionAlertesTests {
    private func convertir(_ evaluations: [AppareilEvalue], controle: UUID = UUID()) -> [Alerte] {
        ConversionAlertes.alertes(
            depuis: evaluations,
            idHache: { HacheurTest().hacher($0.identifiantSysteme) },
            controleId: controle
        )
    }

    @Test func les_appareils_de_confiance_ne_donnent_aucune_alerte() {
        let evaluations = [AppareilEvalue(appareil: unAppareil(), niveau: nil)]
        #expect(convertir(evaluations).isEmpty)
    }

    @Test func les_niveaux_sont_convertis_et_jamais_critiques() {
        let evaluations = [
            AppareilEvalue(appareil: unAppareil(), niveau: .alerte),
            AppareilEvalue(appareil: unAppareil(), niveau: .info)
        ]
        let niveaux = convertir(evaluations).map(\.niveau)
        #expect(niveaux == [.alerte, .info])
        #expect(!niveaux.contains(.critique))
    }

    /// Ce qui part : hachage et référence du contrôle. Rien de l'identifiant brut ni du nom.
    @Test func l_alerte_ne_contient_que_le_hachage_et_la_reference_du_controle() throws {
        let appareil = unAppareil()
        let controle = UUID()
        let alerte = try #require(convertir([AppareilEvalue(appareil: appareil, niveau: .alerte)], controle: controle).first)
        #expect(alerte.idHache == HacheurTest().hacher(appareil.identifiantSysteme))
        #expect(alerte.idHache.count == 32)
        #expect(alerte.balayagesRefs == [controle])
        let brut = withUnsafeBytes(of: appareil.identifiantSysteme.uuid) { Data($0) }
        #expect(alerte.idHache != brut)
        #expect(alerte.id != appareil.identifiantSysteme)
        #expect(throws: Never.self) { try alerte.validerFormat() }
    }

    @Test func le_plus_grave_puis_le_signal_le_plus_fort_passent_en_premier() {
        let faibleAlerte = unAppareil(rssi: -70)
        let forteAlerte = unAppareil(rssi: -40)
        let forteInfo = unAppareil(rssi: -30)
        let resultat = convertir([
            AppareilEvalue(appareil: forteInfo, niveau: .info),
            AppareilEvalue(appareil: faibleAlerte, niveau: .alerte),
            AppareilEvalue(appareil: forteAlerte, niveau: .alerte)
        ])
        #expect(resultat.map(\.idHache) == [forteAlerte, faibleAlerte, forteInfo].map { HacheurTest().hacher($0.identifiantSysteme) })
    }

    /// Plafond : les plus graves sont gardées, les infos en trop sont abandonnées.
    @Test func le_nombre_d_alertes_est_plafonne_en_gardant_les_plus_graves() {
        var evaluations = (0..<30).map { AppareilEvalue(appareil: unAppareil(rssi: -90 + $0), niveau: .info) }
        let graves = (0..<3).map { _ in AppareilEvalue(appareil: unAppareil(rssi: -99), niveau: .alerte) }
        evaluations.insert(contentsOf: graves, at: 0)
        let resultat = convertir(evaluations)
        #expect(resultat.count == ConversionAlertes.nombreMaxParControle)
        #expect(resultat.prefix(3).allSatisfy { $0.niveau == .alerte })
    }

    @Test func un_hachage_de_taille_inattendue_est_ignore() {
        let resultat = ConversionAlertes.alertes(
            depuis: [AppareilEvalue(appareil: unAppareil(), niveau: .alerte)],
            idHache: { _ in Data(repeating: 1, count: 31) },
            controleId: UUID()
        )
        #expect(resultat.isEmpty)
    }

    @Test func aucun_appareil_aucune_alerte() {
        #expect(convertir([]).isEmpty)
    }
}

// MARK: - Du contrôle à la centrale

/// Liste de confiance de test : des identifiants hachés fixes.
private final class StockageDeTest: StockageListeDeConfiance {
    let idsHaches: [Data]
    init(idsHaches: [Data]) { self.idsHaches = idsHaches }

    func lire() throws -> ContenuListe {
        var contenu = ContenuListe()
        contenu.appareils = idsHaches.map { AppareilDeConfiance(idHache: $0, nom: "Fictif", ajouteLe: Date(timeIntervalSince1970: 0)) }
        return contenu
    }

    func modifier(entree: EntreeHistorique, _ transformation: (inout ContenuListe) throws -> Void) throws {}

    func reinitialiser() throws {}
}

/// Appareil proche et resté 30 s : niveau `alerte` s'il est inconnu.
private func unAppareilProche() -> AppareilDetecte {
    AppareilDetecte(identifiantSysteme: UUID(), nomAnnonce: "Nom fictif", rssi: -40,
                    premiereDetection: Date(timeIntervalSince1970: 0), derniereDetection: Date(timeIntervalSince1970: 30))
}

@MainActor
struct ControleVersCentraleTests {
    private func vueModele(
        resultat: ResultatBalayage, deConfiance: [AppareilDetecte] = [], liaison: LiaisonCentraleVueModele?, avecVerificateur: Bool = true
    ) -> BalayageVueModele {
        let stockage = StockageDeTest(idsHaches: deConfiance.map { HacheurTest().hacher($0.identifiantSysteme) })
        return BalayageVueModele(
            service: FauxServiceBalayage(resultat: resultat),
            verificateur: avecVerificateur ? VerificateurConfiance(stockage: stockage, hacheur: HacheurTest()) : nil,
            liaison: liaison
        )
    }

    @Test func un_controle_complet_envoie_les_alertes_des_inconnus_seulement() async throws {
        let (liaison, session) = fabriquer()
        try await connecter(liaison)
        let confiance = unAppareilProche()
        let inconnu1 = unAppareilProche()
        let inconnu2 = unAppareilProche()
        let vm = vueModele(resultat: .complet([confiance, inconnu1, inconnu2]), deConfiance: [confiance], liaison: liaison)
        await vm.lancerControle()
        #expect(session.alertesEnvoyees.count == 2)
        let hachesEnvoyes = Set(session.alertesEnvoyees.map(\.idHache))
        #expect(hachesEnvoyes == Set([inconnu1, inconnu2].map { HacheurTest().hacher($0.identifiantSysteme) }))
        // Les deux alertes d'un même contrôle portent la même référence de contrôle.
        #expect(Set(session.alertesEnvoyees.flatMap(\.balayagesRefs)).count == 1)
        #expect(!vm.envoiEnCours)
    }

    @Test func deux_controles_ont_deux_references_differentes() async throws {
        let (liaison, session) = fabriquer()
        try await connecter(liaison)
        let vm = vueModele(resultat: .complet([unAppareilProche()]), liaison: liaison)
        await vm.lancerControle()
        await vm.lancerControle()
        #expect(session.alertesEnvoyees.count == 2)
        #expect(Set(session.alertesEnvoyees.flatMap(\.balayagesRefs)).count == 2)
    }

    @Test func un_controle_impossible_n_envoie_rien() async throws {
        let (liaison, session) = fabriquer()
        try await connecter(liaison)
        let vm = vueModele(resultat: .controleImpossible(.bluetoothCoupe), liaison: liaison)
        await vm.lancerControle()
        #expect(session.alertesEnvoyees.isEmpty)
    }

    @Test func sans_liaison_connectee_le_controle_marche_seul() async {
        let (liaison, session) = fabriquer()
        let vm = vueModele(resultat: .complet([unAppareilProche()]), liaison: liaison)
        await vm.lancerControle()
        #expect(session.alertesEnvoyees.isEmpty)
        #expect(vm.evaluations.count == 1)
    }

    @Test func sans_liste_de_confiance_lisible_rien_n_est_envoye() async throws {
        let (liaison, session) = fabriquer()
        try await connecter(liaison)
        let vm = vueModele(resultat: .complet([unAppareilProche()]), liaison: liaison, avecVerificateur: false)
        await vm.lancerControle()
        #expect(session.alertesEnvoyees.isEmpty)
        #expect(vm.niveauGlobal == .alerte)
    }

    @Test func un_echec_d_envoi_ne_change_pas_le_resultat_du_controle() async throws {
        let (liaison, session) = fabriquer()
        try await connecter(liaison)
        session.erreursEnvoi = [.signatureImpossible]
        let vm = vueModele(resultat: .complet([unAppareilProche()]), liaison: liaison)
        await vm.lancerControle()
        #expect(vm.niveauGlobal == .alerte)
        #expect(vm.evaluations.count == 1)
        guard case .coupee = liaison.etat else { Issue.record("attendu : coupée"); return }
    }

    /// Un nouveau contrôle pendant l'envoi du précédent est ignoré : les compteurs restent dans l'ordre.
    @Test func un_controle_lance_pendant_l_envoi_est_ignore() async throws {
        let (liaison, session) = fabriquer()
        try await connecter(liaison)
        let vm = vueModele(resultat: .complet([unAppareilProche(), unAppareilProche()]), liaison: liaison)
        var relance = false
        session.avantEnvoi = { _ in
            guard !relance else { return }
            relance = true
            Task { @MainActor in await vm.lancerControle() }
        }
        await vm.lancerControle()
        #expect(session.alertesEnvoyees.count == 2) // un seul contrôle envoyé, pas deux
    }

    @Test func le_nombre_d_alertes_envoyees_est_plafonne() async throws {
        let (liaison, session) = fabriquer()
        try await connecter(liaison)
        let appareils = (0..<40).map { _ in unAppareilProche() }
        let vm = vueModele(resultat: .complet(appareils), liaison: liaison)
        await vm.lancerControle()
        #expect(session.alertesEnvoyees.count == ConversionAlertes.nombreMaxParControle)
    }
}
