import SwiftUI

/// Écran de la liste de confiance : appareils de l'utilisateur et historique des modifications.
struct ListeConfianceVue: View {
    @StateObject private var vueModele: ListeConfianceVueModele
    /// Ferme la feuille quand l'écran est présenté en feuille, ou `nil`.
    private let fermer: (() -> Void)?

    /// - Parameters:
    ///   - vueModele: vue-modèle de la liste.
    ///   - fermer: ferme la feuille qui contient l'écran, ou `nil` s'il n'est pas dans une feuille.
    init(vueModele: ListeConfianceVueModele, fermer: (() -> Void)? = nil) {
        _vueModele = StateObject(wrappedValue: vueModele)
        self.fermer = fermer
    }

    var body: some View {
        // NavigationView : NavigationStack demande iOS 16 (cible minimale iOS 15, PM-11).
        // Le style .stack évite l'affichage en deux colonnes sur grand écran.
        NavigationView {
            List {
                if vueModele.listeIllisible {
                    // Jamais « liste vide » quand la liste n'a pas pu être vérifiée.
                    Section {
                        Label(
                            "La liste de confiance ne peut pas être vérifiée. Aucun appareil n'est considéré comme de confiance.",
                            systemImage: "exclamationmark.triangle"
                        )
                        .foregroundStyle(.red)
                    }
                } else {
                    Section("Mes appareils") {
                        if vueModele.contenu.appareils.isEmpty {
                            Text("Aucun appareil de confiance")
                        }
                        ForEach(vueModele.contenu.appareils, id: \.idHache) { appareil in
                            VStack(alignment: .leading) {
                                Text(appareil.nom)
                                Text("Ajouté le \(appareil.ajouteLe.formatted(date: .abbreviated, time: .shortened))")
                                    .font(.caption)
                                    .foregroundStyle(.secondary)
                            }
                            .swipeActions {
                                Button("Retirer", role: .destructive) {
                                    vueModele.supprimer(appareil)
                                }
                            }
                        }
                    }

                    Section("Historique") {
                        if vueModele.contenu.historique.isEmpty {
                            Text("Aucune modification")
                        }
                        ForEach(Array(vueModele.contenu.historique.enumerated()), id: \.offset) { _, entree in
                            Text("\(entree.action.libelle) : \(entree.nomAppareil) (\(entree.mode.libelle), \(entree.date.formatted(date: .abbreviated, time: .shortened)))")
                                .font(.caption)
                        }
                    }
                }

                if let message = vueModele.messageErreur {
                    Section {
                        Label(message, systemImage: "xmark.octagon")
                            .foregroundStyle(.red)
                    }
                }
            }
            .navigationTitle("Appareils de confiance")
            .toolbar {
                ToolbarItem(placement: .navigationBarTrailing) {
                    if let fermer {
                        Button("Fermer", action: fermer)
                    }
                }
            }
            .onAppear { vueModele.charger() }
        }
        .navigationViewStyle(.stack)
    }
}

extension ActionHistorique {
    /// Libellé affiché dans l'historique.
    var libelle: String {
        switch self {
        case .ajout: return "Ajout"
        case .suppression: return "Retrait"
        }
    }
}

extension ModeAuthentification {
    /// Libellé affiché dans l'historique.
    var libelle: String {
        switch self {
        case .biometrie: return "biométrie"
        case .code: return "code"
        case .authentifie: return "authentifié (biométrie ou code)"
        }
    }
}