import Foundation
import SwiftUI
import UIKit
import UniformTypeIdentifiers

/// Décide si le contenu doit être masqué selon la phase de la scène (TRU-4, menace I3).
enum PolitiqueMasquage {

    /// - Parameter phase: phase courante de la scène SwiftUI.
    /// - Returns: `true` si le contenu doit être masqué (app inactive ou en arrière-plan).
    static func doitMasquer(_ phase: ScenePhase) -> Bool {
        phase != .active
    }
}

/// Remplace le contenu par un écran neutre quand l'app quitte le premier plan.
/// Évite que l'aperçu du sélecteur d'apps montre la liste ou les résultats.
struct ModifierMasquageApercu: ViewModifier {

    @Environment(\.scenePhase) private var phase

    func body(content: Content) -> some View {
        content
            .overlay {
                if PolitiqueMasquage.doitMasquer(phase) {
                    Rectangle()
                        .fill(Color(.systemBackground))
                        .ignoresSafeArea()
                        .accessibilityHidden(true)
                }
            }
    }
}

extension View {

    /// Masque le contenu de la vue dans l'aperçu multitâche.
    /// À appliquer une seule fois, sur la vue racine de l'app.
    func masquerApercuMultitache() -> some View {
        modifier(ModifierMasquageApercu())
    }
}

/// Copie dans le presse-papiers sans synchronisation entre appareils et avec expiration (TRU-4, menace I3).
enum PressePapiersLocal {

    /// Durée de validité par défaut d'une copie, en secondes.
    static let dureeParDefaut: TimeInterval = 60

    /// - Parameters:
    ///   - texte: texte à copier.
    ///   - duree: durée au bout de laquelle le contenu n'est plus disponible.
    static func copier(_ texte: String, duree: TimeInterval = dureeParDefaut) {
        let options: [UIPasteboard.OptionsKey: Any] = [
            .localOnly: true,
            .expirationDate: Date().addingTimeInterval(duree)
        ]
        UIPasteboard.general.setItems(
            [[UTType.plainText.identifier: texte]],
            options: options
        )
    }
}

/// Vérifie l'attribut de protection d'un fichier (TRU-4, menace I6).
enum VerificationProtection {

    /// - Parameter url: fichier à contrôler.
    /// - Returns: `true` si le fichier a la protection « Complete ».
    /// - Throws: l'erreur système si les attributs du fichier ne peuvent pas être lus.
    static func estProtegeComplete(_ url: URL) throws -> Bool {
        let attributs = try FileManager.default.attributesOfItem(atPath: url.path)
        return attributs[.protectionKey] as? FileProtectionType == .complete
    }
}

/// Pose une fenêtre blanche au-dessus de tout (feuilles comprises) quand l'app quitte le premier plan (TRU-4, menace I3).
///
/// Pourquoi : le masquage par `ScenePhase` ne couvrait pas les feuilles (`.sheet`) sur l'iPhone 7 en iOS 15.8.7 :
/// la liste et l'écran d'ajout restaient lisibles dans le sélecteur d'apps (constaté par Clara le 14/12, deux fois).
/// Une fenêtre UIKit séparée, d'un niveau supérieur, couvre toute l'app quelle que soit la feuille ouverte.
/// `willResignActive` est envoyé avant la capture de l'aperçu : la fenêtre est posée à temps (hypothèse à vérifier
/// sur l'iPhone, voir fiche TRU4-T3 et T4).
///
/// Les notifications sont reçues sur la file principale (`queue: .main`) : tout le code de la classe s'exécute donc sur le
/// fil principal, sans passer par une API d'isolation postérieure à iOS 15.
final class FenetreMasquage {

    private var fenetre: UIWindow?
    private var observateurs: [NSObjectProtocol] = []

    /// Commence à écouter les passages en arrière-plan. À appeler une seule fois, au lancement de l'app.
    func demarrer() {
        guard observateurs.isEmpty else { return }
        let centre = NotificationCenter.default
        observateurs.append(centre.addObserver(
            forName: UIApplication.willResignActiveNotification, object: nil, queue: .main
        ) { [weak self] _ in
            self?.afficher()
        })
        observateurs.append(centre.addObserver(
            forName: UIApplication.didBecomeActiveNotification, object: nil, queue: .main
        ) { [weak self] _ in
            self?.retirer()
        })
    }

    /// Affiche la fenêtre blanche sur la scène active. Sans scène connectée, ne fait rien (le masquage par
    /// `ScenePhase` de la racine reste actif).
    private func afficher() {
        guard fenetre == nil else { return }
        let scene = UIApplication.shared.connectedScenes
            .compactMap { $0 as? UIWindowScene }
            .first
        guard let scene else { return }
        let nouvelle = UIWindow(windowScene: scene)
        // Au-dessus des feuilles et des alertes ; pas de makeKeyAndVisible : on ne vole pas le focus clavier.
        nouvelle.windowLevel = UIWindow.Level.alert + 1
        nouvelle.backgroundColor = .systemBackground
        nouvelle.rootViewController = UIViewController()
        nouvelle.rootViewController?.view.backgroundColor = .systemBackground
        nouvelle.isHidden = false
        fenetre = nouvelle
    }

    /// Retire la fenêtre quand l'app redevient active.
    private func retirer() {
        fenetre?.isHidden = true
        fenetre = nil
    }
}
