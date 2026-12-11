import Foundation

/// Écrit la charge utile du QR code d'appairage dans un fichier temporaire, **pour la démonstration seulement**.
///
/// Pourquoi : aucun iPhone ne sait encore scanner ni envoyer au réseau. Le client de démonstration (`SimulateurIPhone`)
/// tourne sur le Mac et « lit » le QR à la place de la caméra de l'iPhone. Ce fichier n'existe que si la centrale est
/// lancée avec `--demo` ; sans cet argument, la centrale n'écrit jamais rien sur le disque (règle MAC-7).
///
/// Précautions (revue d'Aida demandée, voir la PR) :
/// - fichier en lecture/écriture pour le seul propriétaire (`0600`), dans le dossier temporaire de l'utilisateur ;
/// - supprimé dès que le QR n'est plus affiché (demande d'appairage reçue, refus, purge, fermeture) ;
/// - la charge du QR est de toute façon affichée à l'écran : elle contient un nonce à usage unique et l'empreinte
///   d'une clé publique, aucun secret (`PROTOCOLE.md` §4). Son expiration est de 600 s.
public final class ExportQRDemo {
    /// Nom du fichier dans le dossier temporaire.
    public static let nomFichier = "antitracker-demo-qr.json"

    /// Emplacement du fichier (dossier temporaire de l'utilisateur par défaut ; injectable pour les tests).
    public let url: URL

    /// - Parameter url: Emplacement du fichier ; par défaut `Self.urlParDefaut`.
    public init(url: URL = ExportQRDemo.urlParDefaut) {
        self.url = url
    }

    /// Emplacement par défaut : dossier temporaire de l'utilisateur, partagé avec le simulateur.
    public static var urlParDefaut: URL {
        URL(fileURLWithPath: NSTemporaryDirectory()).appendingPathComponent(nomFichier)
    }

    /// Écrit la charge du QR (même JSON que celui du QR affiché), avec les droits `0600`.
    ///
    /// - Parameter charge: La charge utile du QR code courant.
    /// - Returns: `true` si le fichier a été écrit ; `false` en cas d'échec (la démo se fera alors sans le fichier).
    @discardableResult
    public func ecrire(_ charge: ChargeUtileQRAppairage) -> Bool {
        guard let donnees = try? charge.encoderPourQRCode() else { return false }
        // Supprime d'abord un éventuel ancien fichier : ses droits ou son propriétaire ne sont pas de confiance.
        supprimer()
        // `.atomic` : le simulateur ne lit jamais un fichier à moitié écrit.
        do {
            try donnees.write(to: url, options: .atomic)
            try FileManager.default.setAttributes([.posixPermissions: 0o600], ofItemAtPath: url.path)
            return true
        } catch {
            supprimer()
            return false
        }
    }

    /// Supprime le fichier s'il existe (sans erreur s'il n'existe pas).
    public func supprimer() {
        try? FileManager.default.removeItem(at: url)
    }

    /// Lit et valide la charge du QR (format, taille, version, adresse IPv4 : `decoderDepuisQRCode`).
    ///
    /// - Parameter url: Emplacement du fichier.
    /// - Returns: La charge validée, ou `nil` si le fichier est absent, trop gros ou invalide.
    public static func lire(depuis url: URL = ExportQRDemo.urlParDefaut) -> ChargeUtileQRAppairage? {
        guard let donnees = try? Data(contentsOf: url),
              donnees.count <= ChargeUtileQRAppairage.tailleMaxOctetsQR else { return nil }
        return try? ChargeUtileQRAppairage.decoderDepuisQRCode(donnees)
    }
}
