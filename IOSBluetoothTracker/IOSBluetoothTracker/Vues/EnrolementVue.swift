import SwiftUI

/// Écran pour nommer un appareil détecté et l'ajouter à la liste de confiance .
struct EnrolementVue: View {
    @StateObject private var vueModele: EnrolementVueModele
    @Environment(\.dismiss) private var fermer
    private let appareil: AppareilDetecte

    /// - Parameters:
    ///   - appareil: appareil détecté à enrôler.
    ///   - vueModele: vue-modèle de l'enrôlement.
    init(appareil: AppareilDetecte, vueModele: EnrolementVueModele) {
        self.appareil = appareil
        _vueModele = StateObject(wrappedValue: vueModele)
    }

    /// Délai avant la fermeture automatique de l'écran, une fois l'appareil ajouté (le message reste lisible un instant).
    private static let delaiFermetureSecondes: TimeInterval = 1.2

    var body: some View {
        Form {
            Section {
                TextField("Ex. : Sac bleu", text: $vueModele.nomSaisi)
                    .disableAutocorrection(true)
            } header: {
                Text("Nom de l'appareil")
            } footer: {
                Text("15 caractères au maximum : lettres sans accent, chiffres et espaces. N'ajoutez que vos propres appareils : un appareil de la liste ne déclenche plus d'alerte.")
            }

            Section {
                Button("Ajouter à ma liste") {
                    // Ferme le clavier : sinon il cache le message (erreur ou « Appareil ajouté ») affiché sous le formulaire.
                    UIApplication.shared.sendAction(
                        #selector(UIResponder.resignFirstResponder), to: nil, from: nil, for: nil
                    )
                    vueModele.enroler(appareil)
                }
            }

            switch vueModele.etat {
            case .saisie:
                EmptyView()
            case .termine:
                Section {
                    Label("Appareil ajouté.", systemImage: "checkmark.circle")
                        .foregroundStyle(.green)
                    Button("Fermer") { fermer() }
                }
            case .nomInvalide(let erreur):
                Section {
                    Label(erreur.message, systemImage: "exclamationmark.triangle")
                        .foregroundStyle(.orange)
                }
            case .authentificationRefusee:
                Section {
                    Label("Authentification refusée : l'appareil n'a pas été ajouté.", systemImage: "xmark.octagon")
                        .foregroundStyle(.red)
                }
            case .dejaDansLaListe:
                Section {
                    Label("Cet appareil est déjà dans votre liste.", systemImage: "exclamationmark.triangle")
                        .foregroundStyle(.orange)
                }
            case .listePleine:
                Section {
                    Label(
                        "Votre liste est pleine (\(ModificateurListeDeConfiance.plafondAppareils) appareils au maximum). Retirez un appareil pour en ajouter un autre.",
                        systemImage: "exclamationmark.triangle"
                    )
                    .foregroundStyle(.orange)
                }
            case .codeAbsent:
                Section {
                    Label(
                        "Votre iPhone n'a pas de code de verrouillage : activez-en un dans Réglages (Touch ID et code) pour ajouter un appareil.",
                        systemImage: "lock.slash"
                    )
                    .foregroundStyle(.orange)
                }
            case .erreur:
                Section {
                    Label("Une erreur est survenue : l'appareil n'a pas été ajouté.", systemImage: "xmark.octagon")
                        .foregroundStyle(.red)
                }
            }
        }
        .navigationTitle("Nouvel appareil")
        // Appareil ajouté : l'écran se ferme tout seul après un court instant (le bouton « Fermer » reste disponible).
        .onChange(of: vueModele.etat) { nouvelEtat in
            guard nouvelEtat == .termine else { return }
            Task { @MainActor in
                try? await Attente.dormir(secondes: Self.delaiFermetureSecondes)
                fermer()
            }
        }
        .toolbar {
            ToolbarItem(placement: .navigationBarLeading) {
                Button("Annuler") { fermer() }
            }
        }
    }
}