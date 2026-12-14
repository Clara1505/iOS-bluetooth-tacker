// Test de contrat de la liaison de l'écran : le vue-modèle de l'iPhone (scan du QR, code court, bouton de confirmation,
// envoi des alertes d'un contrôle) contre la VRAIE centrale en TCP sur le bouclage. Données fictives uniquement.
// Les clés d'identité sont en mémoire (pas de Secure Enclave sur le Mac) ; le reste est le vrai code de l'app.
import AntiTraceurPartage
import CentraleMacCore
import CryptoKit
import Foundation
import Testing
@testable import IOSBluetoothTracker

private struct SignataireMemoire: SignataireIdentite {
    let cle: P256.Signing.PrivateKey
    var clePublique: P256.Signing.PublicKey { cle.publicKey }
    func signer(_ d: Data) throws -> P256.Signing.ECDSASignature { try cle.signature(for: d) }
}
private struct FabriqueMemoire: FabriqueIdentite {
    func creer() throws -> any SignataireIdentite { SignataireMemoire(cle: P256.Signing.PrivateKey()) }
}

@MainActor
@Suite("Contrat : vue-modèle de l'iPhone contre la VRAIE centrale", .serialized)
struct ContratVueModeleTests {
    private func attendre(_ delai: TimeInterval = 5, _ c: () -> Bool) async throws -> Bool {
        let fin = Date().addingTimeInterval(delai)
        while Date() < fin { if c() { return true }; try await Task.sleep(nanoseconds: 20_000_000) }
        return c()
    }

    @Test func parcoursCompletDeLEcranContreLaVraieCentrale() async throws {
        let vm = CentraleMacViewModel(serviceReception: ServiceReceptionAlertes(), fournisseurAdresseHote: { nil })
        vm.demarrerCentrale()
        var port: UInt16 = 0
        for _ in 0..<250 { if case .enEcoute(let p) = vm.etatServeur { port = p; break }; try await Task.sleep(nanoseconds: 20_000_000) }
        try #require(port != 0)
        vm.genererQRCodeAppairage()
        guard case .qrCodeAffiche(let charge, _) = vm.etatAppairage else { Issue.record("pas de QR"); return }

        let liaison = LiaisonCentraleVueModele(
            fabriqueSession: { SessionCentrale(charge: $0, identite: ServiceIdentiteIPhone(fabrique: FabriqueMemoire())) },
            ecart: 0
        )
        // Scan : le texte du QR (JSON de la charge) arrive tel que la caméra le rend.
        liaison.commencerScan()
        await liaison.qrLu(try charge.encoderPourQRCode())
        guard case .attenteConfirmation(let code) = liaison.etat else { Issue.record("état : \(liaison.etat)"); return }
        guard case .attenteConfirmationEmpreinte(let codeMac, _) = vm.etatAppairage else { Issue.record("Mac n'attend pas"); return }
        #expect(code == codeMac, "Le code court affiché sur l'iPhone doit être celui du Mac")

        // Le canal ne s'ouvre qu'après la confirmation sur le Mac, puis le bouton de l'iPhone.
        vm.confirmerAppairage()
        await liaison.confirmerSurLeMac()
        #expect(liaison.etat == .connectee)
        guard case .ouvert = vm.etatCanalChiffre else { Issue.record("canal fermé"); return }

        // Alertes d'un contrôle : un inconnu proche (alerte), un inconnu lointain (info), puis hachage jamais brut.
        let hacheur = SHA256Fictif()
        let proche = AppareilDetecte(identifiantSysteme: UUID(), nomAnnonce: "Nom fictif", rssi: -40,
                                     premiereDetection: Date(timeIntervalSince1970: 0), derniereDetection: Date(timeIntervalSince1970: 30))
        let loin = AppareilDetecte(identifiantSysteme: UUID(), nomAnnonce: nil, rssi: -85,
                                   premiereDetection: Date(timeIntervalSince1970: 0), derniereDetection: Date(timeIntervalSince1970: 1))
        let alertes = ConversionAlertes.alertes(
            depuis: [AppareilEvalue(appareil: proche, niveau: .alerte), AppareilEvalue(appareil: loin, niveau: .info)],
            idHache: { hacheur.hacher($0.identifiantSysteme) },
            controleId: UUID()
        )
        await liaison.envoyer(alertes)
        #expect(try await attendre { vm.alertesRecues.count == 2 })
        #expect(vm.dernierCompteurAntiRejeu == 2)
        #expect(Set(vm.alertesRecues.map(\.niveau)) == [.alerte, .info])
        #expect(Set(vm.alertesRecues.map(\.idHache)) == Set([hacheur.hacher(proche.identifiantSysteme), hacheur.hacher(loin.identifiantSysteme)]))
        #expect(liaison.dernierEnvoi == "2 alerte(s) envoyée(s) à la centrale.")

        liaison.deconnecter()
        #expect(liaison.etat == .aucune)
    }

    /// Un QR dont l'empreinte n'est pas celle de la clé du Mac est refusé par l'iPhone, sans alerte envoyée.
    @Test func unQRFalsifieEstRefuseParLEcran() async throws {
        let vm = CentraleMacViewModel(serviceReception: ServiceReceptionAlertes(), fournisseurAdresseHote: { nil })
        vm.demarrerCentrale()
        var port: UInt16 = 0
        for _ in 0..<250 { if case .enEcoute(let p) = vm.etatServeur { port = p; break }; try await Task.sleep(nanoseconds: 20_000_000) }
        try #require(port != 0)
        vm.genererQRCodeAppairage()
        guard case .qrCodeAffiche(let charge, _) = vm.etatAppairage else { Issue.record("pas de QR"); return }
        var empreinte = charge.empreinteClePubliqueMac
        empreinte[empreinte.startIndex] ^= 0xFF
        let faux = ChargeUtileQRAppairage(nomService: charge.nomService, adresseHote: charge.adresseHote, port: charge.port,
                                          empreinteClePubliqueMac: empreinte, nonceAppairage: charge.nonceAppairage)
        let liaison = LiaisonCentraleVueModele(
            fabriqueSession: { SessionCentrale(charge: $0, identite: ServiceIdentiteIPhone(fabrique: FabriqueMemoire())) },
            ecart: 0
        )
        liaison.commencerScan()
        await liaison.qrLu(try faux.encoderPourQRCode())
        guard case .erreur = liaison.etat else { Issue.record("état : \(liaison.etat)"); return }
        #expect(vm.alertesRecues.isEmpty)
    }

    /// Régression (14/12) : la centrale ferme toute connexion restée sans trame (10 s en production, 0,5 s ici). Cette
    /// fermeture normale ne doit PAS passer pour une panne : l'écran reste « connecté » et l'envoi suivant rouvre le canal.
    @Test func laFermetureParInactiviteNEstPasUnePanne() async throws {
        final class Horloge { var t = Date(timeIntervalSince1970: 9_000) }
        let h = Horloge()
        let vm = CentraleMacViewModel(
            serviceReception: ServiceReceptionAlertes(delaiInactiviteSecondes: 0.5), fournisseurAdresseHote: { nil }
        )
        vm.demarrerCentrale()
        var port: UInt16 = 0
        for _ in 0..<250 { if case .enEcoute(let p) = vm.etatServeur { port = p; break }; try await Task.sleep(nanoseconds: 20_000_000) }
        try #require(port != 0)
        vm.genererQRCodeAppairage()
        guard case .qrCodeAffiche(let charge, _) = vm.etatAppairage else { Issue.record("pas de QR"); return }

        let liaison = LiaisonCentraleVueModele(
            fabriqueSession: {
                SessionCentrale(charge: $0, identite: ServiceIdentiteIPhone(fabrique: FabriqueMemoire()), maintenant: { h.t })
            },
            ecart: 0, intervalleSurveillance: 0.1
        )
        liaison.commencerScan()
        await liaison.qrLu(try charge.encoderPourQRCode())
        vm.confirmerAppairage()
        await liaison.confirmerSurLeMac()
        #expect(liaison.etat == .connectee)

        h.t += 12 // la liaison est restée inactive plus longtemps que le délai de la centrale
        try await Task.sleep(nanoseconds: 1_200_000_000) // la centrale ferme la connexion inactive
        #expect(liaison.etat == .connectee, "Une fermeture par inactivité n'est pas une panne")

        let alerte = Alerte(niveau: .alerte, idHache: Data(repeating: 9, count: 32), balayagesRefs: [UUID()])
        await liaison.envoyer([alerte])
        #expect(try await attendre { vm.alertesRecues.count == 1 })
        #expect(liaison.etat == .connectee)
        liaison.deconnecter()
    }

    /// Une fermeture **peu après** la dernière trame (arrêt de la centrale, réseau perdu) est bien signalée.
    @Test func laCentraleArreteeEstSignaleeSansEnvoi() async throws {
        let service = ServiceReceptionAlertes()
        let vm = CentraleMacViewModel(serviceReception: service, fournisseurAdresseHote: { nil })
        vm.demarrerCentrale()
        var port: UInt16 = 0
        for _ in 0..<250 { if case .enEcoute(let p) = vm.etatServeur { port = p; break }; try await Task.sleep(nanoseconds: 20_000_000) }
        try #require(port != 0)
        vm.genererQRCodeAppairage()
        guard case .qrCodeAffiche(let charge, _) = vm.etatAppairage else { Issue.record("pas de QR"); return }

        let liaison = LiaisonCentraleVueModele(
            fabriqueSession: { SessionCentrale(charge: $0, identite: ServiceIdentiteIPhone(fabrique: FabriqueMemoire())) },
            ecart: 0, intervalleSurveillance: 0.1
        )
        liaison.commencerScan()
        await liaison.qrLu(try charge.encoderPourQRCode())
        vm.confirmerAppairage()
        await liaison.confirmerSurLeMac()
        #expect(liaison.etat == .connectee)

        vm.arreterCentrale() // la centrale se ferme tout de suite : la liaison le dit sans attendre un envoi
        #expect(try await attendre { if case .coupee = liaison.etat { return true } else { return false } })
        liaison.deconnecter()
    }
}

/// Hachage de test sur 32 octets (le vrai hacheur HMAC est dans le Keychain de l'iPhone).
private struct SHA256Fictif {
    func hacher(_ identifiant: UUID) -> Data {
        Data(SHA256.hash(data: withUnsafeBytes(of: identifiant.uuid) { Data($0) }))
    }
}

