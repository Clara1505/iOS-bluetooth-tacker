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
    /// Retourne l'adresse IPv4 (notation pointée) de la première interface Ethernet/Wi-Fi (`en*`) active,
    /// ni bouclage ni adresse auto-attribuée (`169.254.x.x`), ou `nil` si aucune n'existe.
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
            guard !adresse.hasPrefix("169.254."), ChargeUtileQRAppairage.estAdresseIPv4Valide(adresse) else { continue }
            candidates.append((nom, adresse))
        }
        // Ordre stable : en0 avant en1, etc.
        return candidates.sorted { $0.nom < $1.nom }.first?.adresse
    }
}
