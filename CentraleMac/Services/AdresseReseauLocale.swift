import Foundation
#if canImport(Darwin)
import Darwin
#endif

/// Recherche l'adresse IPv4 du Mac sur le réseau local (le hotspot de l'iPhone), pour l'écrire dans le QR code v2
/// (`PROTOCOLE.md` §4, champ `adresseHote`).
///
/// **Hypothèse non testée sur un vrai hotspot** (règle de vérification, CLAUDE.md §5) : sur un Mac relié au hotspot
/// Wi-Fi d'un iPhone, l'interface est supposée s'appeler `en0` ou `en1` et porter une adresse du type `172.20.10.x`.
/// Le choix de l'interface n'est pas fixé par `PROTOCOLE.md` : à confirmer avec Aida et à tester par Clara.
public enum AdresseReseauLocale {
    /// Indique si une adresse IPv4 peut servir de point de contact pour l'iPhone.
    ///
    /// Sont écartées : les adresses auto-attribuées `169.254.x.x` (pas de vrai réseau) et le bloc réservé
    /// `192.0.0.0/24`, qui contient l'adresse technique CLAT (`192.0.0.2`) qu'un Mac reçoit sur un hotspot IPv6 seul
    /// (constat de Clara, iPhone 14, 11/12/2026) : cette adresse n'est pas joignable depuis l'iPhone.
    public static func estJoignableParLIPhone(_ adresse: String) -> Bool {
        guard ChargeUtileQRAppairage.estAdresseIPv4Valide(adresse) else { return false }
        return !adresse.hasPrefix("169.254.") && !adresse.hasPrefix("192.0.0.")
    }

    /// Retourne l'adresse IPv4 (notation pointée) de la première interface Ethernet/Wi-Fi (`en*`) active,
    /// ni bouclage ni adresse inutilisable (voir `estJoignableParLIPhone`), ou `nil` si aucune n'existe.
    public static func adresseIPv4Principale() -> String? {
        var liste: UnsafeMutablePointer<ifaddrs>?
        guard getifaddrs(&liste) == 0, let premiere = liste else { return nil }
        defer { freeifaddrs(liste) }

        var candidates: [(nom: String, adresse: String)] = []
        var courante: UnsafeMutablePointer<ifaddrs>? = premiere
        while let interface = courante {
            defer { courante = interface.pointee.ifa_next }
            let drapeaux = Int32(interface.pointee.ifa_flags)
            guard drapeaux & IFF_UP != 0, drapeaux & IFF_LOOPBACK == 0,
                  let adresseBrute = interface.pointee.ifa_addr,
                  adresseBrute.pointee.sa_family == sa_family_t(AF_INET) else { continue }
            let nom = String(cString: interface.pointee.ifa_name)
            guard nom.hasPrefix("en") else { continue }

            var tampon = [CChar](repeating: 0, count: Int(NI_MAXHOST))
            let resultat = getnameinfo(
                adresseBrute, socklen_t(adresseBrute.pointee.sa_len),
                &tampon, socklen_t(tampon.count), nil, 0, NI_NUMERICHOST
            )
            guard resultat == 0 else { continue }
            let adresse = String(cString: tampon)
            // Écarte les adresses auto-attribuées (pas de vrai réseau) et toute valeur que le QR refuserait.
            guard estJoignableParLIPhone(adresse) else { continue }
            candidates.append((nom, adresse))
        }
        // Ordre stable : en0 avant en1, etc.
        return candidates.sorted { $0.nom < $1.nom }.first?.adresse
    }
}
