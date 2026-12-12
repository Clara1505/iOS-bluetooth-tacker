import Foundation

/// Assemble la liste de confiance et le hacheur HMAC (TRU-6).
/// Aucune API postérieure à iOS 15. Non compilé : à vérifier par Clara (Xcode 16.2).
enum CompositionApp {

    /// Emplacement du fichier de la liste (dossier Application Support, créé si besoin).
    static func urlListe() throws -> URL {
        let base = try FileManager.default.url(
            for: .applicationSupportDirectory, in: .userDomainMask,
            appropriateFor: nil, create: true)
        return base.appendingPathComponent("liste-confiance.json")
    }

    /// Premier lancement : supprime la liste, la clé HMAC et le jeton de la clé d'identité (appairage) hérités
    /// d'une installation précédente (le Keychain peut survivre à la désinstallation, §3.8), puis construit le vérificateur.
    /// - Returns: `nil` si quoi que ce soit échoue : tout appareil reste alors inconnu (échec en sécurité).
    static func creerVerificateur(defauts: UserDefaults = .standard) -> VerificateurConfiance? {
        do {
            let magasin = MagasinCleKeychain()
            let stockage = StockageListeDeConfianceSecure(urlFichier: try urlListe())
            try PremierLancement(
                defauts: defauts,
                actions: [stockage.reinitialiser, magasin.supprimer, MagasinIdentiteKeychain().supprimer]
            ).executerSiNecessaire()
            let hacheur = try HacheurHMAC(magasin: magasin)
            return VerificateurConfiance(stockage: stockage, hacheur: hacheur)
        } catch {
            return nil
        }
    }
}