//
//  LiaisonCentraleVue.swift
//  IOSBluetoothTracker
//

import SwiftUI

/// Bouton de l'écran principal : état de la liaison avec la centrale, ouvre l'écran de liaison.
struct BoutonLiaisonVue: View {
    @ObservedObject var liaison: LiaisonCentraleVueModele
    /// Ouvre l'écran de liaison.
    let ouvrir: () -> Void

    var body: some View {
        VStack(spacing: 4) {
            Button(action: ouvrir) {
                Label(liaison.etat.titreCourt, systemImage: "desktopcomputer")
            }
            .buttonStyle(.bordered)
            // Dernier envoi : seulement un nombre, jamais d'identifiant.
            if let envoi = liaison.dernierEnvoi {
                Text(envoi).font(.footnote).foregroundStyle(.secondary)
            }
        }
    }
}

extension EtatLiaison {
    /// Texte court de l'état, pour le bouton de l'écran principal.
    var titreCourt: String {
        switch self {
        case .aucune: return "Centrale Mac : non connectée"
        case .scan, .connexion, .attenteConfirmation, .ouvertureCanal: return "Centrale Mac : appairage en cours"
        case .connectee: return "Centrale Mac : connectée"
        case .coupee: return "Centrale Mac : connexion perdue"
        case .erreur: return "Centrale Mac : échec"
        }
    }
}

/// Écran de liaison avec la centrale : scan du QR code, comparaison du code court, confirmation, état.
struct LiaisonCentraleVue: View {
    @ObservedObject var vueModele: LiaisonCentraleVueModele
    let fermer: () -> Void

    var body: some View {
        // NavigationView : NavigationStack demande iOS 16 (cible minimale iOS 15, PM-11).
        NavigationView {
            VStack(spacing: 20) {
                contenu
                Spacer(minLength: 0)
            }
            .padding()
            .navigationTitle("Centrale Mac")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .navigationBarTrailing) {
                    Button("Fermer", action: fermer)
                }
            }
        }
        .navigationViewStyle(.stack)
    }

    @ViewBuilder
    private var contenu: some View {
        switch vueModele.etat {
        case .aucune:
            Text("Sur le Mac, lancez la centrale et affichez le QR code d'appairage. L'iPhone et le Mac doivent être sur le même Wi-Fi.")
            Button("Scanner le QR code de la centrale") { vueModele.commencerScan() }
                .buttonStyle(.borderedProminent)

        case .scan:
            Text("Visez le QR code affiché sur le Mac.")
            LecteurQRCodeVue(
                surCodeLu: { octets in Task { @MainActor in await vueModele.qrLu(octets) } },
                surErreur: { erreur in Task { @MainActor in vueModele.cameraIndisponible(erreur) } }
            )
            .frame(minHeight: 320)
            .cornerRadius(12)

        case .connexion:
            ProgressView("Appairage avec la centrale…")

        case .attenteConfirmation(let code):
            Text("Comparez ce code avec celui affiché sur le Mac.")
            Text(code)
                .font(.system(size: 44, weight: .bold, design: .monospaced))
                .accessibilityLabel("Code de vérification \(code)")
            Text("S'ils sont identiques : confirmez d'abord sur le Mac, puis touchez le bouton ci-dessous.")
                .font(.footnote)
                .foregroundStyle(.secondary)
            if let avis = vueModele.avisConfirmation {
                Text(avis)
                    .font(.footnote)
                    .foregroundStyle(.orange)
            }
            Button(vueModele.avisConfirmation == nil ? "J'ai confirmé sur le Mac" : "Réessayer") {
                Task { await vueModele.confirmerSurLeMac() }
            }
                .buttonStyle(.borderedProminent)
            Button("Les codes sont différents", role: .destructive) { vueModele.refuserLesCodes() }

        case .ouvertureCanal:
            ProgressView("Ouverture du canal chiffré…")

        case .connectee:
            Label("Connectée à la centrale. Les alertes de chaque contrôle lui sont envoyées.", systemImage: "checkmark.shield")
                .foregroundStyle(.green)
            if let envoi = vueModele.dernierEnvoi { Text(envoi).font(.footnote) }
            Button("Se déconnecter", role: .destructive) { vueModele.deconnecter() }
                .disabled(vueModele.envoiEnCours)

        case .coupee(let message):
            Label(message, systemImage: "wifi.exclamationmark").foregroundStyle(.orange)
            Button("Se reconnecter") { Task { await vueModele.reconnecter() } }
                .buttonStyle(.borderedProminent)
            Button("Recommencer l'appairage") { vueModele.commencerScan() }

        case .erreur(let message):
            Label(message, systemImage: "xmark.octagon").foregroundStyle(.red)
            Button("Recommencer") { vueModele.commencerScan() }
                .buttonStyle(.borderedProminent)
        }
    }
}
