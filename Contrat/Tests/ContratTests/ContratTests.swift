// Test de contrat iPhone ↔ centrale : voir `Contrat/Package.swift`. Données fictives uniquement, aucun trafic hors du Mac.
// Les clés d'identité sont en mémoire (la Secure Enclave n'existe que sur l'iPhone) ; le reste est le vrai code.
// Une alerte réutilisée avec le même identifiant n'est pas comptée deux fois par la centrale (constaté, cause non
// analysée) : chaque envoi crée donc une nouvelle `Alerte`.
import AntiTraceurPartage
import CentraleMacCore
import CryptoKit
import Foundation
import Testing
@testable import IOSBluetoothTracker

private struct SigFictif: SignataireIdentite {
    let cle: P256.Signing.PrivateKey
    var clePublique: P256.Signing.PublicKey { cle.publicKey }
    var representationOpaque: Data { cle.rawRepresentation }
    func signer(_ d: Data) throws -> P256.Signing.ECDSASignature { try cle.signature(for: d) }
}
private struct FabFictive: FabriqueIdentite {
    func creer() throws -> any SignataireIdentite { SigFictif(cle: P256.Signing.PrivateKey()) }
    func reconstruire(depuis j: Data) throws -> any SignataireIdentite { SigFictif(cle: try P256.Signing.PrivateKey(rawRepresentation: j)) }
}
private final class MagFictif: MagasinIdentiteIPhone {
    var j: Data?
    func lire() throws -> Data? { j }; func ecrire(_ n: Data) throws { j = n }; func supprimer() throws { j = nil }
}

@MainActor
@Suite("Contrat : code iPhone contre la VRAIE centrale (TCP sur le bouclage)", .serialized)
struct ContratTests {
    private func attendre(_ delai: TimeInterval = 5, _ c: () -> Bool) async throws -> Bool {
        let fin = Date().addingTimeInterval(delai)
        while Date() < fin { if c() { return true }; try await Task.sleep(nanoseconds: 20_000_000) }
        return c()
    }

    @Test func chaineCompleteContreLaVraieCentrale() async throws {
        let service = ServiceReceptionAlertes()
        let vm = CentraleMacViewModel(serviceReception: service, fournisseurAdresseHote: { nil })
        vm.demarrerCentrale()
        var port: UInt16 = 0
        for _ in 0..<250 { if case .enEcoute(let p) = vm.etatServeur { port = p; break }; try await Task.sleep(nanoseconds: 20_000_000) }
        try #require(port != 0)
        vm.genererQRCodeAppairage()
        guard case .qrCodeAffiche(let charge, _) = vm.etatAppairage else { Issue.record("pas de QR"); return }

        let session = SessionCentrale(charge: charge,
            identite: ServiceIdentiteIPhone(magasin: MagFictif(), fabrique: FabFictive()))
        let code = try await session.appairer()
        guard case .attenteConfirmationEmpreinte(let codeMac, _) = vm.etatAppairage else { Issue.record("pas d'attente"); return }
        #expect(code == codeMac)
        vm.confirmerAppairage()
        try await session.ouvrirCanal()
        guard case .ouvert = vm.etatCanalChiffre else { Issue.record("canal fermé"); return }

        let a = Alerte(niveau: .info, idHache: Data(repeating: 1, count: 32), balayagesRefs: [UUID()])
        let b = Alerte(niveau: .alerte, idHache: Data(repeating: 2, count: 32), balayagesRefs: [UUID()])
        try await session.envoyerAlerte(a)
        try await session.envoyerAlerte(b)
        #expect(try await attendre { vm.alertesRecues.count == 2 })
        #expect(vm.dernierCompteurAntiRejeu == 2)
        #expect(Set(vm.alertesRecues.map(\.niveau)) == [.info, .alerte])

        // Reconnexion après coupure : nouveau canal, compteur repart de 1.
        session.fermerConnexion()
        try await session.ouvrirCanal()
        try await session.envoyerAlerte(Alerte(niveau: .info, idHache: Data(repeating: 4, count: 32), balayagesRefs: [UUID()]))
        #expect(try await attendre { vm.alertesRecues.count == 3 })
        #expect(vm.dernierCompteurAntiRejeu == 1)

        // Critique : refusé côté iPhone, jamais envoyé.
        await #expect(throws: ErreurSessionCentrale.niveauInterdit) {
            try await session.envoyerAlerte(Alerte(niveau: .critique, idHache: Data(repeating: 3, count: 32), balayagesRefs: [UUID()]))
        }
        session.terminer()
    }
}
