//
//  PositionBalayageTests.swift
//  IOSBluetoothTrackerTests
//

import Foundation
import Testing
@testable import IOSBluetoothTracker

/// Tests de IOS-7 : la position n'est relevée qu'au moment d'un contrôle, une seule fois, et reste en mémoire.
/// Données fictives uniquement. Le vrai `ServicePositionCoreLocation` (permission, GPS) ne se teste que sur l'iPhone.
@MainActor
struct PositionBalayageTests {
    /// Position fictive valide.
    private func positionFictive() -> PositionBalayage {
        guard let position = PositionBalayage(latitude: 12.3456, longitude: 65.4321) else {
            // Ne peut pas arriver : valeurs fixes dans les intervalles.
            preconditionFailure("position fictive invalide")
        }
        return position
    }

    private func appareilFictif() -> AppareilDetecte {
        AppareilDetecte(identifiantSysteme: UUID(), nomAnnonce: "Appareil fictif", rssi: -60,
                        premiereDetection: .now, derniereDetection: .now)
    }

    // MARK: - Le modèle

    @Test func accepteDesCoordonneesValides() {
        #expect(PositionBalayage(latitude: 0, longitude: 0) != nil)
        #expect(PositionBalayage(latitude: 90, longitude: 180) != nil)
        #expect(PositionBalayage(latitude: -90, longitude: -180) != nil)
    }

    /// Valeurs extrêmes : la source est le système, mais on ne fait pas confiance.
    @Test func refuseLesCoordonneesAberrantes() {
        #expect(PositionBalayage(latitude: 90.001, longitude: 0) == nil)
        #expect(PositionBalayage(latitude: -90.001, longitude: 0) == nil)
        #expect(PositionBalayage(latitude: 0, longitude: 180.001) == nil)
        #expect(PositionBalayage(latitude: 0, longitude: -180.001) == nil)
        #expect(PositionBalayage(latitude: .nan, longitude: 0) == nil)
        #expect(PositionBalayage(latitude: 0, longitude: .nan) == nil)
        #expect(PositionBalayage(latitude: .infinity, longitude: 0) == nil)
        #expect(PositionBalayage(latitude: 0, longitude: -.infinity) == nil)
    }

    /// Minimisation : trois décimales (environ 100 m), pas plus.
    @Test func arrondiATroisDecimales() {
        let position = positionFictive()
        #expect(position.latitude == 12.346)
        #expect(position.longitude == 65.432)
    }

    /// I2 : une position ne sort pas dans un log ni dans un message d'erreur de test.
    @Test func laDescriptionNeRevelePasLesCoordonnees() {
        let position = positionFictive()
        let textes = [String(describing: position), String(reflecting: position), "\(position)"]
        for texte in textes {
            #expect(!texte.contains("12.3"))
            #expect(!texte.contains("65.4"))
        }
    }

    // MARK: - Le vue-modèle

    @Test func aucuneLectureAvantUnControle() {
        let faux = FauxServicePosition(position: positionFictive())
        let vueModele = BalayageVueModele(
            service: FauxServiceBalayage(resultat: .complet([])), servicePosition: faux
        )
        #expect(vueModele.position == nil)
        #expect(faux.nombreDeLectures == 0)
    }

    @Test func publieLaPositionApresUnControleComplet() async {
        let faux = FauxServicePosition(position: positionFictive())
        let vueModele = BalayageVueModele(
            service: FauxServiceBalayage(resultat: .complet([appareilFictif()])), servicePosition: faux
        )
        await vueModele.lancerControle()
        #expect(vueModele.position == positionFictive())
        #expect(faux.nombreDeLectures == 1)
    }

    /// Exactement une lecture par contrôle (deux contrôles : deux lectures), jamais en continu.
    @Test func uneLecturePourChaqueControle() async {
        let faux = FauxServicePosition(position: positionFictive())
        let vueModele = BalayageVueModele(
            service: FauxServiceBalayage(resultat: .complet([])), servicePosition: faux
        )
        await vueModele.lancerControle()
        await vueModele.lancerControle()
        #expect(faux.nombreDeLectures == 2)
    }

    /// Permission refusée, échec ou délai dépassé : le contrôle reste complet et les appareils sont évalués.
    @Test func sansPositionLeControleAbouti() async {
        let appareil = appareilFictif()
        let vueModele = BalayageVueModele(
            service: FauxServiceBalayage(resultat: .complet([appareil])),
            servicePosition: FauxServicePosition(position: nil)
        )
        await vueModele.lancerControle()
        #expect(vueModele.position == nil)
        #expect(vueModele.resultat == .complet([appareil]))
        #expect(vueModele.evaluations.count == 1)
    }

    /// Pas de service de position : comportement d'avant IOS-7.
    @Test func sansServiceDePositionRienNeChange() async {
        let vueModele = BalayageVueModele(service: FauxServiceBalayage(resultat: .complet([appareilFictif()])))
        await vueModele.lancerControle()
        #expect(vueModele.position == nil)
        #expect(vueModele.evaluations.count == 1)
    }

    /// D4 : un contrôle impossible n'a pas de position, même si le service en avait une.
    @Test func pasDePositionQuandLeControleEstImpossible() async {
        let vueModele = BalayageVueModele(
            service: FauxServiceBalayage(resultat: .controleImpossible(.bluetoothCoupe)),
            servicePosition: FauxServicePosition(position: positionFictive())
        )
        await vueModele.lancerControle()
        #expect(vueModele.position == nil)
        #expect(vueModele.resultat == .controleImpossible(.bluetoothCoupe))
        #expect(vueModele.enCours == false)
    }

    /// La position d'un ancien contrôle ne reste pas affichée pour le suivant.
    @Test func laPositionDuControlePrecedentEstEffacee() async {
        let faux = FauxServicePosition(position: positionFictive())
        let vueModele = BalayageVueModele(
            service: FauxServiceBalayage(resultat: .complet([])), servicePosition: faux
        )
        await vueModele.lancerControle()
        #expect(vueModele.position != nil)
        faux.position = nil
        await vueModele.lancerControle()
        #expect(vueModele.position == nil)
    }

    /// Un contrôle complet avec position, puis un contrôle impossible : l'ancienne position ne doit pas rester.
    @Test func lAnciennePositionNeSurvitPasAUnControleImpossible() async {
        let service = ServiceBalayageEnSequence(resultats: [
            .complet([]), .controleImpossible(.interrompu)
        ])
        let vueModele = BalayageVueModele(service: service, servicePosition: FauxServicePosition(position: positionFictive()))
        await vueModele.lancerControle()
        #expect(vueModele.position != nil)
        await vueModele.lancerControle()
        #expect(vueModele.position == nil)
    }

    /// La position n'allonge pas le contrôle : son délai est inférieur à la durée du balayage.
    @Test func leDelaiDeLaPositionEstPlusCourtQueLeBalayage() async {
        let faux = FauxServicePosition(position: nil)
        let vueModele = BalayageVueModele(
            service: FauxServiceBalayage(resultat: .complet([])), servicePosition: faux
        )
        await vueModele.lancerControle()
        #expect(faux.dernierDelaiMax == ReglesPosition.delaiMaxSecondes)
        #expect(ReglesPosition.delaiMaxSecondes < ReglesBalayage.dureeParDefaut)
    }
}

/// Faux service de balayage qui renvoie une suite de résultats, un par appel (données fictives).
@MainActor
private final class ServiceBalayageEnSequence: ServiceBalayage {
    private var resultats: [ResultatBalayage]
    init(resultats: [ResultatBalayage]) { self.resultats = resultats }
    func lancerBalayage(duree: TimeInterval) async -> ResultatBalayage {
        resultats.isEmpty ? .controleImpossible(.interrompu) : resultats.removeFirst()
    }
}
