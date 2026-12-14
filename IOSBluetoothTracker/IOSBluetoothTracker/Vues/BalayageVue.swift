//
//  BalayageVue.swift
//  IOSBluetoothTracker
//

import SwiftUI

/// Écran principal : bouton « Contrôle de sécurité » et résultat du dernier contrôle.
struct BalayageVue: View {
    @StateObject private var vueModele: BalayageVueModele
    /// Liaison avec la centrale Mac, ou `nil` (aperçus, tests) : l'écran de liaison n'est alors pas proposé.
    private let liaison: LiaisonCentraleVueModele?
    /// Services de la liste de confiance, ou `nil` (liste inutilisable, aperçus) : ni enrôlement ni liste.
    private let listeDeConfiance: ServicesListeDeConfiance?
    /// Feuille affichée (une seule à la fois : plusieurs `.sheet` sur la même vue sont peu fiables sur iOS 15).
    @State private var feuille: FeuilleAffichee?

    /// - Parameters:
    ///   - service: service de balayage à utiliser.
    ///   - verificateur: vérificateur de la liste de confiance, ou `nil` si elle n'est pas disponible
    ///     (tout appareil est alors traité comme inconnu).
    ///   - servicePosition: service de position (IOS-7), ou `nil` pour un contrôle sans position.
    ///   - liaison: liaison avec la centrale Mac, ou `nil` pour un contrôle sans envoi d'alertes.
    ///   - listeDeConfiance: services pour enrôler un appareil et consulter la liste, ou `nil` pour ne pas les proposer.
    init(
        service: any ServiceBalayage,
        verificateur: VerificateurConfiance? = nil,
        servicePosition: (any ServicePosition)? = nil,
        liaison: LiaisonCentraleVueModele? = nil,
        listeDeConfiance: ServicesListeDeConfiance? = nil
    ) {
        _vueModele = StateObject(wrappedValue: BalayageVueModele(
            service: service,
            verificateur: verificateur,
            servicePosition: servicePosition,
            liaison: liaison
        ))
        self.liaison = liaison
        self.listeDeConfiance = listeDeConfiance
    }

    var body: some View {
        VStack(spacing: 16) {
            if let liaison {
                BoutonLiaisonVue(liaison: liaison, ouvrir: { feuille = .liaison })
            }

            Button("Contrôle de sécurité") {
                Task { await vueModele.lancerControle() }
            }
            .buttonStyle(.borderedProminent)
            .disabled(vueModele.enCours || vueModele.envoiEnCours)

            if listeDeConfiance != nil {
                Button {
                    feuille = .liste
                } label: {
                    Label("Mes appareils de confiance", systemImage: "list.bullet")
                }
                .buttonStyle(.bordered)
            }

            if vueModele.enCours {
                ProgressView("Balayage en cours…")
            }
            if vueModele.envoiEnCours {
                ProgressView("Envoi des alertes à la centrale…")
            }

            switch vueModele.resultat {
            case .complet(let appareils, let plafondAtteint):
                if plafondAtteint {
                    // D1 : la liste a été limitée, l'utilisateur doit le savoir.
                    Label(
                        "Trop d'appareils autour de vous : seuls les \(appareils.count) signaux les plus forts sont affichés.",
                        systemImage: "exclamationmark.triangle"
                    )
                    .foregroundStyle(.orange)
                }
                // Seul l'état est affiché, jamais les coordonnées (I2, I3).
                if vueModele.position != nil {
                    Label("Position relevée pour ce contrôle", systemImage: "location")
                        .font(.footnote)
                        .foregroundStyle(.secondary)
                }
                if appareils.isEmpty {
                    Text("Aucun appareil détecté")
                } else {
                    BandeauNiveauVue(niveau: vueModele.niveauGlobal)
                    ListeAppareilsVue(
                        evaluations: vueModele.evaluations,
                        surEnrolement: listeDeConfiance == nil ? nil : { feuille = .enrolement($0) }
                    )
                }
            case .controleImpossible(let raison):
                // D4 : jamais « aucun appareil » quand le contrôle n'a pas abouti.
                Label(raison.message, systemImage: "xmark.octagon")
                    .foregroundStyle(.red)
            case nil:
                Spacer()
            }
        }
        .padding()
        .sheet(item: $feuille) { feuille in
            // Une feuille est présentée par-dessus l'écran racine : le masquage de la racine ne la couvre pas (constaté sur
            // l'iPhone 7, 14/12 : liste et écran lisibles dans le sélecteur d'apps). Chaque feuille se masque donc elle-même.
            contenu(de: feuille)
                .masquerApercuMultitache()
        }
    }
}

/// Écran affiché en feuille par-dessus l'écran des contrôles.
enum FeuilleAffichee: Identifiable {
    case liaison
    case liste
    /// Enrôlement d'un appareil détecté pendant le dernier contrôle.
    case enrolement(AppareilDetecte)

    var id: String {
        switch self {
        case .liaison: return "liaison"
        case .liste: return "liste"
        case .enrolement(let appareil): return "enrolement-\(appareil.id.uuidString)"
        }
    }
}

extension BalayageVue {
    /// Contenu d'une feuille. Une feuille dont le service n'existe pas n'affiche rien (ne peut pas arriver : les boutons
    /// qui l'ouvrent ne sont proposés que si le service existe).
    @ViewBuilder
    fileprivate func contenu(de feuille: FeuilleAffichee) -> some View {
        switch feuille {
        case .liaison:
            if let liaison {
                LiaisonCentraleVue(vueModele: liaison, fermer: { self.feuille = nil })
            }
        case .liste:
            if let listeDeConfiance {
                ListeConfianceVue(vueModele: listeDeConfiance.vueModeleListe(), fermer: { self.feuille = nil })
            }
        case .enrolement(let appareil):
            if let listeDeConfiance {
                NavigationView {
                    EnrolementVue(appareil: appareil, vueModele: listeDeConfiance.vueModeleEnrolement())
                }
                .navigationViewStyle(.stack)
            }
        }
    }
}

/// Bandeau résumant le niveau le plus élevé du dernier contrôle.
struct BandeauNiveauVue: View {
    /// Niveau le plus élevé, ou `nil` s'il n'y a aucun appareil inconnu.
    let niveau: NiveauAlerte?

    var body: some View {
        switch niveau {
        case .alerte:
            Label("Alerte : un appareil inconnu est resté près de vous pendant tout le contrôle.",
                  systemImage: "exclamationmark.triangle.fill")
                .foregroundStyle(.red)
        case .info:
            Label("Appareils inconnus à proximité, sans signe de suivi.", systemImage: "info.circle")
                .foregroundStyle(.blue)
        case nil:
            Label("Aucun appareil inconnu.", systemImage: "checkmark.shield")
                .foregroundStyle(.green)
        }
    }
}

/// Liste des appareils détectés, du plus grave au moins grave puis du signal le plus fort au plus faible.
struct ListeAppareilsVue: View {
    let evaluations: [AppareilEvalue]
    /// Ouvre l'enrôlement d'un appareil inconnu, ou `nil` si la liste de confiance n'est pas disponible.
    var surEnrolement: ((AppareilDetecte) -> Void)?

    var body: some View {
        List {
            Section("\(evaluations.count) appareil(s) détecté(s)") {
                ForEach(evaluations) { evaluation in
                    HStack {
                        // L'identifiant n'est pas affiché : il n'aide pas l'utilisateur
                        // et c'est une donnée à protéger (I5).
                        Text(evaluation.appareil.nomAnnonce ?? "Appareil sans nom")
                        Spacer()
                        Text("\(evaluation.appareil.rssi) dBm")
                            .monospacedDigit()
                            .foregroundStyle(.secondary)
                        EtiquetteNiveauVue(niveau: evaluation.niveau)
                        // Seulement pour un appareil inconnu : un appareil déjà de confiance n'a rien à ajouter.
                        if evaluation.niveau != nil, let surEnrolement {
                            Button("C'est le mien") { surEnrolement(evaluation.appareil) }
                                .font(.caption)
                                .buttonStyle(.bordered)
                        }
                    }
                }
            }
        }
        .listStyle(.insetGrouped)
    }
}

/// Petite étiquette de niveau affichée sur chaque ligne.
struct EtiquetteNiveauVue: View {
    let niveau: NiveauAlerte?

    var body: some View {
        switch niveau {
        case .alerte:
            Text("Alerte").font(.caption.bold()).foregroundStyle(.red)
        case .info:
            Text("Info").font(.caption).foregroundStyle(.blue)
        case nil:
            Text("Confiance").font(.caption).foregroundStyle(.green)
        }
    }
}

extension RaisonEchec {
    /// Message affiché à l'utilisateur quand le contrôle est impossible.
    var message: String {
        switch self {
        case .bluetoothCoupe:
            return "Contrôle impossible : le Bluetooth est éteint."
        case .permissionRefusee:
            return "Contrôle impossible : l'accès au Bluetooth est refusé. Autorisez-le dans Réglages."
        case .interrompu:
            return "Contrôle impossible : le balayage a été interrompu. Relancez le contrôle."
        case .nonSupporte:
            return "Contrôle impossible : cet appareil ne gère pas le Bluetooth Low Energy."
        }
    }
}

#if DEBUG
/// Appareils fictifs pour les aperçus (aucune donnée réelle).
private let appareilsFictifs = [
    AppareilDetecte(identifiantSysteme: UUID(), nomAnnonce: "Casque fictif", rssi: -48,
                    premiereDetection: .now, derniereDetection: .now + 25),
    AppareilDetecte(identifiantSysteme: UUID(), nomAnnonce: nil, rssi: -77,
                    premiereDetection: .now, derniereDetection: .now),
]

#Preview("Contrôle impossible") {
    BalayageVue(service: FauxServiceBalayage(resultat: .controleImpossible(.bluetoothCoupe)))
}

#Preview("Liste") {
    BalayageVue(service: FauxServiceBalayage(resultat: .complet(appareilsFictifs)))
}

#Preview("Plafond atteint") {
    BalayageVue(service: FauxServiceBalayage(resultat: .complet(appareilsFictifs, plafondAtteint: true)))
}
#endif
