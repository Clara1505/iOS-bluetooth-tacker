//
//  ServicesListeDeConfiance.swift
//  IOSBluetoothTracker
//

import Foundation
import LocalAuthentication

/// Mode d'authentification à écrire dans l'historique de la liste (R2).
///
/// **Limite connue** : la clé de signature de la liste est protégée par `.userPresence` (biométrie, avec repli sur le code
/// de l'iPhone) ; iOS ne dit pas lequel des deux l'utilisateur a réellement utilisé. On enregistre donc la méthode
/// **disponible** : `biometrie` si l'iPhone sait faire de la biométrie (Touch ID sur l'iPhone 7), `code` sinon.
enum DetecteurModeAuthentification {
    /// - Returns: `.biometrie` si une biométrie est utilisable sur cet iPhone, sinon `.code`.
    static func courant() -> ModeAuthentification {
        var erreur: NSError?
        let possible = LAContext().canEvaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, error: &erreur)
        return possible ? .biometrie : .code
    }

    /// Dit si l'iPhone a un code de verrouillage. Sans code, la clé de la liste (`.userPresence`) ne peut pas être créée :
    /// on le dit à l'utilisateur au lieu d'un message d'erreur générique. Toute autre raison d'échec de la vérification
    /// (biométrie absente, trop d'essais…) ne change rien : l'authentification par code reste possible.
    /// - Returns: `false` seulement si iOS répond « aucun code défini ».
    static func codeDefini() -> Bool {
        var erreur: NSError?
        let possible = LAContext().canEvaluatePolicy(.deviceOwnerAuthentication, error: &erreur)
        if possible { return true }
        return LAError.Code(rawValue: erreur?.code ?? 0) != .passcodeNotSet
    }
}

/// Les services de la liste de confiance, assemblés une fois par `CompositionApp` et partagés par l'écran des contrôles
/// (évaluation des appareils), l'écran de la liste et l'écran d'enrôlement.
///
/// Aucune crypto ici : le stockage (Secure Enclave, AES-GCM) et le hacheur (HMAC-SHA256) existent déjà (TRU-2, TRU-6).
struct ServicesListeDeConfiance {
    let stockage: StockageListeDeConfiance
    let hacheur: HacheurIdentifiant
    /// Mode d'authentification enregistré dans l'historique (remplaçable dans les tests).
    let mode: () -> ModeAuthentification
    /// Vrai si l'iPhone a un code de verrouillage (remplaçable dans les tests).
    let codeDefini: () -> Bool

    init(
        stockage: StockageListeDeConfiance,
        hacheur: HacheurIdentifiant,
        mode: @escaping () -> ModeAuthentification = DetecteurModeAuthentification.courant,
        codeDefini: @escaping () -> Bool = DetecteurModeAuthentification.codeDefini
    ) {
        self.stockage = stockage
        self.hacheur = hacheur
        self.mode = mode
        self.codeDefini = codeDefini
    }

    /// Vérificateur utilisé à chaque contrôle pour décider si un appareil est de confiance.
    var verificateur: VerificateurConfiance {
        VerificateurConfiance(stockage: stockage, hacheur: hacheur)
    }

    /// Vue-modèle de l'écran « Ajouter à ma liste » (demande l'authentification au moment d'enregistrer).
    @MainActor
    func vueModeleEnrolement() -> EnrolementVueModele {
        EnrolementVueModele(
            modificateur: ModificateurListeDeConfiance(stockage: stockage),
            hacheur: hacheur,
            mode: mode,
            codeDefini: codeDefini
        )
    }

    /// Vue-modèle de l'écran « Mes appareils de confiance » (le retrait demande l'authentification).
    @MainActor
    func vueModeleListe() -> ListeConfianceVueModele {
        ListeConfianceVueModele(
            stockage: stockage,
            modificateur: ModificateurListeDeConfiance(stockage: stockage),
            mode: mode,
            codeDefini: codeDefini
        )
    }
}
