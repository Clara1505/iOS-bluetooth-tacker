import Foundation

/// Résultat d'une tentative de modification de la liste de confiance (TRU-3).
enum ResultatModificationListe: Equatable {
    /// La liste a été modifiée, signée et enregistrée.
    case reussie
    /// L'utilisateur n'a pas été authentifié (biométrie échouée ou code incorrect). Rien n'a été écrit.
    case echecAuthentification
    /// Erreur technique ou d'intégrité. Rien n'a été écrit.
    case erreurSysteme
    /// L'appareil est déjà dans la liste (même identifiant haché). Rien n'a été écrit, aucune authentification demandée.
    case refuseDoublon
    /// La liste a atteint le plafond d'appareils. Rien n'a été écrit, aucune authentification demandée.
    case refuseListePleine
}

/// Traduit une erreur de la couche stockage en résultat affichable à l'utilisateur.
enum InterpretationErreurModification {

    /// - Parameter erreur: erreur remontée par `StockageListeDeConfiance.modifier`.
    /// - Returns: le résultat à afficher. Une erreur inconnue devient `erreurSysteme`.
    static func resultat(pour erreur: Error) -> ResultatModificationListe {
        guard let erreurListe = erreur as? ErreurListeDeConfiance else {
            return .erreurSysteme
        }
        switch erreurListe {
        case .authentificationEchouee:
            return .echecAuthentification
        case .appareilDejaPresent:
            return .refuseDoublon
        case .listePleine:
            return .refuseListePleine
        default:
            return .erreurSysteme
        }
    }
}

/// Point d'entrée unique pour modifier la liste (TRU-3).
/// Toute modification passe par la signature de la Secure Enclave : sans authentification réussie, rien n'est écrit.
final class ModificateurListeDeConfiance {

    private let stockage: StockageListeDeConfiance

    /// Nombre maximal d'appareils dans la liste de confiance (décision de Clara du 09/12/2026).
    /// Sans plafond, une liste de milliers d'entrées gonflerait le fichier signé et ralentirait chaque contrôle.
    static let plafondAppareils = 100

    /// Nom enregistré dans l'historique quand le nom reçu à la suppression n'est pas valide.
    static let nomHistoriqueParDefaut = "Nom invalide"

    /// - Parameter stockage: accès à la liste (protocole, pour pouvoir tester avec un faux stockage).
    init(stockage: StockageListeDeConfiance) {
        self.stockage = stockage
    }

    /// Ajoute un appareil à la liste de confiance après authentification.
    /// - Parameters:
    ///   - nomBrut: nom saisi par l'utilisateur, validé par `NomAppareil`.
    ///   - idHache: identifiant haché de l'appareil.
    ///   - date: date de l'action, reprise dans l'historique.
    ///   - mode: méthode d'authentification enregistrée dans l'historique.
    /// - Throws: `ErreurNomAppareil` si le nom n'est pas valide. Dans ce cas, le stockage n'est pas appelé.
    /// - Returns: `reussie`, `echecAuthentification`, `erreurSysteme`, `refuseDoublon` (même identifiant haché déjà
    ///   dans la liste) ou `refuseListePleine` (plafond atteint). Les deux refus sont décidés avant l'authentification
    ///   et avant toute écriture : la liste et l'historique restent inchangés.
    func ajouterAppareil(
        nomBrut: String,
        idHache: Data,
        date: Date,
        mode: ModeAuthentification
    ) throws -> ResultatModificationListe {
        let nom = try NomAppareil(nomBrut)
        let appareil = AppareilDeConfiance(idHache: idHache, nom: nom.valeur, ajouteLe: date)
        let entree = EntreeHistorique(date: date, action: .ajout, nomAppareil: nom.valeur, mode: mode)

        return appliquer(entree: entree) { contenu in
            // Contrôles faits sur le contenu relu par le stockage, dans la même opération que l'écriture :
            // aucun écart possible entre le contrôle et la modification.
            guard !contenu.appareils.contains(where: { $0.idHache == idHache }) else {
                throw ErreurListeDeConfiance.appareilDejaPresent
            }
            guard contenu.appareils.count < Self.plafondAppareils else {
                throw ErreurListeDeConfiance.listePleine
            }
            contenu.appareils.append(appareil)
        }
    }

    /// Supprime un appareil de la liste de confiance après authentification.
    /// - Parameters:
    ///   - nomAppareil: nom de l'appareil, repris dans l'historique après validation par `NomAppareil` ;
    ///     un nom invalide (trop long, caractère interdit) est remplacé par `nomHistoriqueParDefaut`,
    ///     et la suppression a lieu quand même.
    ///   - idHache: identifiant haché de l'appareil à retirer.
    ///   - date: date de l'action.
    ///   - mode: méthode d'authentification enregistrée dans l'historique.
    /// - Returns: `reussie`, `echecAuthentification` ou `erreurSysteme`.
    func supprimerAppareil(
        nomAppareil: String,
        idHache: Data,
        date: Date,
        mode: ModeAuthentification
    ) -> ResultatModificationListe {
        // Le nom vient de l'appelant : on ne l'écrit pas dans l'historique signé sans le valider (longueur, caractères).
        let nomValide = (try? NomAppareil(nomAppareil))?.valeur ?? Self.nomHistoriqueParDefaut
        let entree = EntreeHistorique(date: date, action: .suppression, nomAppareil: nomValide, mode: mode)

        return appliquer(entree: entree) { contenu in
            contenu.appareils.removeAll { $0.idHache == idHache }
        }
    }

    // MARK: - Privé

    /// Applique la modification via le stockage et convertit le résultat.
    private func appliquer(
        entree: EntreeHistorique,
        _ transformation: (inout ContenuListe) throws -> Void
    ) -> ResultatModificationListe {
        do {
            try stockage.modifier(entree: entree, transformation)
            return .reussie
        } catch {
            return InterpretationErreurModification.resultat(pour: error)
        }
    }
}