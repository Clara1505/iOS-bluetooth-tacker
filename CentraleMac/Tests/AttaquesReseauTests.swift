#if canImport(Testing) && canImport(Network)
import Foundation
import Network
import Testing
@testable import CentraleMacCore

/// Attaques réseau de la red team (RT-4, scénarios RT2-15 à RT2-18) menées avec un vrai client TCP sur la boucle
/// locale (127.0.0.1) contre le vrai `ServiceReceptionAlertes` : jusqu'ici, seul le cadrage était testé en unitaire.
/// Données fictives uniquement (CLAUDE.md §5). Aucun trafic ne quitte la machine.

/// Observe le serveur : état, alertes reçues, rejets. Les rappels arrivent sur la file réseau du service, donc verrou.
final class ObservateurServeur: @unchecked Sendable {
    private let verrou = NSLock()
    private var _port: UInt16 = 0
    private var _trames: [(TypeTrameTCP, Int)] = []
    private var _rejets: [ErreurTransportCentrale] = []

    var port: UInt16 { verrou.lock(); defer { verrou.unlock() }; return _port }
    var tramesRecues: Int { verrou.lock(); defer { verrou.unlock() }; return _trames.count }
    /// Types et tailles de corps des trames qui ont passé le cadrage, dans l'ordre d'arrivée.
    var trames: [(type: TypeTrameTCP, tailleCorps: Int)] { verrou.lock(); defer { verrou.unlock() }; return _trames }
    var rejets: [ErreurTransportCentrale] { verrou.lock(); defer { verrou.unlock() }; return _rejets }

    func brancher(sur service: ServiceReceptionAlertes) {
        service.surChangementEtat = { [self] etat in
            if case .enEcoute(let p) = etat { verrou.lock(); _port = p; verrou.unlock() }
        }
        service.surReceptionTrame = { [self] type, corps in verrou.lock(); _trames.append((type, corps.count)); verrou.unlock() }
        service.surRejetTrame = { [self] erreur in verrou.lock(); _rejets.append(erreur); verrou.unlock() }
    }

    /// Attend (au plus `delai` s) qu'une condition soit vraie ; retourne son dernier résultat.
    func attendre(delai: TimeInterval = 3, _ condition: () -> Bool) async -> Bool {
        let fin = Date().addingTimeInterval(delai)
        while Date() < fin {
            if condition() { return true }
            try? await Task.sleep(nanoseconds: 20_000_000)
        }
        return condition()
    }
}

/// Client attaquant : ouvre une connexion TCP brute vers la centrale et envoie des octets choisis.
final class ClientAttaquant: @unchecked Sendable {
    private let connexion: NWConnection
    private let verrou = NSLock()
    private var _ferme = false
    private var _pret = false

    init(port: UInt16) {
        // Port toujours valide ici (obtenu de l'écouteur) ; repli sur un port inutilisable sinon, sans force unwrap.
        let portReseau = NWEndpoint.Port(rawValue: port) ?? .any
        connexion = NWConnection(host: "127.0.0.1", port: portReseau, using: .tcp)
        connexion.stateUpdateHandler = { [weak self] etat in
            guard let self = self else { return }
            self.verrou.lock(); defer { self.verrou.unlock() }
            switch etat {
            case .ready: self._pret = true
            case .failed, .cancelled: self._ferme = true
            default: break
            }
        }
        connexion.start(queue: DispatchQueue(label: "attaquant.\(UUID().uuidString)"))
        // Surveille la fermeture côté serveur : une lecture qui se termine (fin de flux ou erreur) = connexion coupée.
        surveillerFermeture()
    }

    var pret: Bool { verrou.lock(); defer { verrou.unlock() }; return _pret }
    var ferme: Bool { verrou.lock(); defer { verrou.unlock() }; return _ferme }

    private func surveillerFermeture() {
        connexion.receive(minimumIncompleteLength: 1, maximumLength: 1) { [weak self] donnees, _, estComplet, erreur in
            guard let self = self else { return }
            if erreur != nil || estComplet {
                self.verrou.lock(); self._ferme = true; self.verrou.unlock()
            } else if donnees != nil {
                self.surveillerFermeture()
            }
        }
    }

    func envoyer(_ donnees: Data) {
        connexion.send(content: donnees, completion: .contentProcessed { _ in })
    }

    func couper() { connexion.cancel() }
}

/// Fabrique de trames pour les attaques.
enum TramesAttaque {
    static func entete(_ taille: UInt32) -> Data {
        var grand = taille.bigEndian
        return Data(bytes: &grand, count: 4)
    }

    /// Trame `[taille][type][corps]` construite à la main, sans passer par `CadrageTrameTCP`, pour pouvoir forger
    /// des trames que le vrai code refuserait d'émettre (type inconnu, taille incohérente…).
    static func trame(type: UInt8, corps: Data) -> Data {
        entete(UInt32(corps.count + 1)) + Data([type]) + corps
    }

    /// Trame du bon format (type `0x01`, corps fictif de 100 octets), comme le ferait un client quelconque du réseau
    /// local : le cadrage l'accepte, sa validité cryptographique n'est pas vérifiée à ce niveau.
    static func trameDemandeAppairage() throws -> Data {
        try CadrageTrameTCP.encapsuler(type: .demandeAppairage, corps: Data(repeating: 0x7B, count: 100))
    }
}

@Suite("Attaques réseau RT-4 : vrai client TCP contre le vrai serveur de la centrale", .serialized)
struct AttaquesReseauTests {

    /// Démarre un serveur sur un port libre et attend qu'il écoute.
    private func demarrerServeur(
        typesAcceptes: Set<TypeTrameTCP> = [.demandeAppairage, .echangeECDHIPhone, .blocChiffre]
    ) async throws -> (ServiceReceptionAlertes, ObservateurServeur) {
        let service = ServiceReceptionAlertes()
        service.typesAcceptes = typesAcceptes
        let observateur = ObservateurServeur()
        observateur.brancher(sur: service)
        service.demarrerEcoute()
        let ecoute = await observateur.attendre(delai: 5) { observateur.port != 0 }
        try #require(ecoute, "Le serveur n'a pas démarré")
        return (service, observateur)
    }

    @Test("RT2-15 : en-têtes de taille hostiles (0, 1, 64 Ko + 1, 0xFFFFFFFF) : rejetés, connexion coupée, serveur toujours utilisable",
          arguments: [UInt32(0), 1, 65_537, 0xFFFF_FFFF, 0x8000_0000])
    func enteteHostile(taille: UInt32) async throws {
        let (service, obs) = try await demarrerServeur()
        defer { service.arreterEcoute() }

        let attaquant = ClientAttaquant(port: obs.port)
        _ = await obs.attendre { attaquant.pret }
        attaquant.envoyer(TramesAttaque.entete(taille))
        let coupe = await obs.attendre { attaquant.ferme }
        #expect(coupe, "La connexion à en-tête hostile doit être coupée")
        #expect(!obs.rejets.isEmpty)

        // Le serveur doit encore servir un client légitime juste après.
        let legitime = ClientAttaquant(port: obs.port)
        _ = await obs.attendre { legitime.pret }
        legitime.envoyer(try TramesAttaque.trameDemandeAppairage())
        let recu = await obs.attendre { obs.tramesRecues == 1 }
        #expect(recu, "Après l'attaque, une trame au bon format doit être reçue")
        legitime.couper()
    }

    /// Vérifie qu'un client légitime est encore servi (connexion acceptée, alerte au bon format reçue).
    private func clientLegitimeServi(_ obs: ObservateurServeur, attendus: Int) async throws -> Bool {
        let legitime = ClientAttaquant(port: obs.port)
        defer { legitime.couper() }
        _ = await obs.attendre { legitime.pret }
        legitime.envoyer(try TramesAttaque.trameDemandeAppairage())
        return await obs.attendre { obs.tramesRecues >= attendus }
    }

    @Test("RT2-15 : trame tronquée (longueur annoncée 100, type + 9 octets envoyés puis fermeture) : la place est libérée")
    func trameTronquee() async throws {
        let (service, obs) = try await demarrerServeur()
        defer { service.arreterEcoute() }
        let attaquant = ClientAttaquant(port: obs.port)
        _ = await obs.attendre { attaquant.pret }
        // Annonce 100 octets (type + corps) : le type est valide, puis seulement 9 octets de corps arrivent avant la coupure.
        attaquant.envoyer(TramesAttaque.entete(100) + Data([TypeTrameTCP.demandeAppairage.rawValue]) + Data(repeating: 0x41, count: 9))
        // Laisse partir les octets avant de fermer : sinon la fermeture peut devancer l'envoi.
        try await Task.sleep(nanoseconds: 300_000_000)
        attaquant.couper()
        #expect(await obs.attendre { obs.rejets.contains(.trameTronquee(attendu: 99, recu: 9)) })
        // La place doit se libérer sans attendre le délai de 10 s.
        #expect(try await clientLegitimeServi(obs, attendus: 1))
    }

    /// Envoie `octets` à un serveur neuf et retourne l'observateur une fois la connexion coupée par le serveur.
    private func envoyerEtAttendreCoupure(
        _ octets: Data, typesAcceptes: Set<TypeTrameTCP> = [.demandeAppairage, .echangeECDHIPhone, .blocChiffre]
    ) async throws -> (ObservateurServeur, ServiceReceptionAlertes, ClientAttaquant) {
        let (service, obs) = try await demarrerServeur(typesAcceptes: typesAcceptes)
        let attaquant = ClientAttaquant(port: obs.port)
        _ = await obs.attendre { attaquant.pret }
        attaquant.envoyer(octets)
        return (obs, service, attaquant)
    }

    @Test("PROTOCOLE §3.3 : type inconnu : connexion coupée, aucune réponse, rien transmis",
          arguments: [UInt8(0x00), 0x06, 0x7F, 0xFF])
    func typeInconnu(octet: UInt8) async throws {
        let (obs, service, attaquant) = try await envoyerEtAttendreCoupure(
            TramesAttaque.trame(type: octet, corps: Data(repeating: 1, count: 50)))
        defer { service.arreterEcoute() }
        #expect(await obs.attendre { attaquant.ferme })
        #expect(obs.rejets.contains(.typeInconnu(octet)))
        #expect(obs.tramesRecues == 0)
        #expect(try await clientLegitimeServi(obs, attendus: 1))
    }

    @Test("PROTOCOLE §3.3 : type du sens Mac → iPhone (0x02, 0x04) : connexion coupée, rien transmis",
          arguments: [TypeTrameTCP.reponseAppairage, .reponseECDHMac])
    func typeSensInterdit(type: TypeTrameTCP) async throws {
        // Même si l'état l'autorisait par erreur, le sens interdit prime : on met ces types dans l'ensemble accepté.
        let (obs, service, attaquant) = try await envoyerEtAttendreCoupure(
            TramesAttaque.trame(type: type.rawValue, corps: Data(repeating: 1, count: 50)),
            typesAcceptes: Set(TypeTrameTCP.allCases))
        defer { service.arreterEcoute() }
        #expect(await obs.attendre { attaquant.ferme })
        #expect(obs.rejets.contains(.typeSensInterdit(type)))
        #expect(obs.tramesRecues == 0)
    }

    @Test("PROTOCOLE §3.3 et §5 : type hors séquence pour l'état courant : connexion coupée, rien transmis",
          arguments: [TypeTrameTCP.echangeECDHIPhone, .blocChiffre])
    func typeHorsSequence(type: TypeTrameTCP) async throws {
        // État « QR affiché » : seul 0x01 est accepté.
        let (obs, service, attaquant) = try await envoyerEtAttendreCoupure(
            TramesAttaque.trame(type: type.rawValue, corps: Data(repeating: 1, count: 100)),
            typesAcceptes: [.demandeAppairage])
        defer { service.arreterEcoute() }
        #expect(await obs.attendre { attaquant.ferme })
        #expect(obs.rejets.contains(.typeHorsSequence(type)))
        #expect(obs.tramesRecues == 0)
    }

    @Test("PROTOCOLE §5 : en attente de confirmation (aucun type accepté), même 0x01 est refusé")
    func aucunTypeAccepte() async throws {
        let (obs, service, attaquant) = try await envoyerEtAttendreCoupure(
            try TramesAttaque.trameDemandeAppairage(), typesAcceptes: [])
        defer { service.arreterEcoute() }
        #expect(await obs.attendre { attaquant.ferme })
        #expect(obs.rejets.contains(.typeHorsSequence(.demandeAppairage)))
        #expect(obs.tramesRecues == 0)
    }

    @Test("PROTOCOLE §3.2 : corps hors des bornes du type (JSON > 1 024, bloc chiffré < 29) : coupé avant lecture du corps",
          arguments: [(TypeTrameTCP.demandeAppairage, 1_025), (.echangeECDHIPhone, 65_535), (.blocChiffre, 28), (.blocChiffre, 1)])
    func corpsHorsBornes(type: TypeTrameTCP, tailleCorps: Int) async throws {
        // On n'envoie que l'en-tête et le type : le serveur doit refuser sans attendre le corps annoncé.
        let enteteEtType = TramesAttaque.entete(UInt32(tailleCorps + 1)) + Data([type.rawValue])
        let (obs, service, attaquant) = try await envoyerEtAttendreCoupure(enteteEtType)
        defer { service.arreterEcoute() }
        #expect(await obs.attendre { attaquant.ferme })
        #expect(obs.rejets.contains(.corpsHorsBornes(type: type, tailleCorps: tailleCorps)))
        #expect(obs.tramesRecues == 0)
    }

    @Test("PROTOCOLE §3.2 : corps aux bornes exactes (JSON 1 024, bloc chiffré 29 et 65 535) : transmis",
          arguments: [(TypeTrameTCP.demandeAppairage, 1_024), (.echangeECDHIPhone, 1), (.blocChiffre, 29), (.blocChiffre, 65_535)])
    func corpsAuxBornes(type: TypeTrameTCP, tailleCorps: Int) async throws {
        let (obs, service, attaquant) = try await envoyerEtAttendreCoupure(
            TramesAttaque.trame(type: type.rawValue, corps: Data(repeating: 0x5A, count: tailleCorps)))
        defer { service.arreterEcoute(); attaquant.couper() }
        #expect(await obs.attendre { obs.tramesRecues == 1 })
        #expect(obs.trames.first?.type == type)
        #expect(obs.trames.first?.tailleCorps == tailleCorps)
        #expect(obs.rejets.isEmpty)
    }

    @Test("RT2-10/RT2-16 : un second client est refusé tant que le premier est connecté ; il est servi après son départ")
    func secondClientRefuse() async throws {
        let (service, obs) = try await demarrerServeur()
        defer { service.arreterEcoute() }
        let premier = ClientAttaquant(port: obs.port)
        _ = await obs.attendre { premier.pret }
        // Laisse le serveur enregistrer la première connexion avant la seconde.
        try await Task.sleep(nanoseconds: 300_000_000)
        let second = ClientAttaquant(port: obs.port)
        #expect(await obs.attendre { second.ferme }, "Le second client doit être coupé")
        premier.couper()
        try await Task.sleep(nanoseconds: 300_000_000)
        #expect(try await clientLegitimeServi(obs, attendus: 1))
    }

    @Test("RT2-16 (slowloris) : un client qui n'envoie rien est coupé au bout de 10 s environ, pas avant 9 s")
    func clientSilencieuxCoupe() async throws {
        let (service, obs) = try await demarrerServeur()
        defer { service.arreterEcoute() }
        let debut = Date()
        let silencieux = ClientAttaquant(port: obs.port)
        _ = await obs.attendre { silencieux.pret }
        #expect(await obs.attendre(delai: 14) { silencieux.ferme })
        let duree = Date().timeIntervalSince(debut)
        #expect(duree >= 9 && duree <= 13, "Coupé après \(duree) s")
        #expect(obs.rejets.contains(.delaiInactiviteDepasse))
    }

    @Test("RT2-16 : 300 connexions ouvertes en rafale puis fermées : le serveur reste utilisable")
    func rafaleDeConnexions() async throws {
        let (service, obs) = try await demarrerServeur()
        defer { service.arreterEcoute() }
        for _ in 0..<300 {
            let c = ClientAttaquant(port: obs.port)
            c.couper()
        }
        // Sur une machine chargée, le serveur met parfois plus d'1 s à fermer les 300
        // connexions : on laisse jusqu'à 4 essais espacés d'1 s au client légitime.
        // Ce qui compte : le serveur finit par servir, sans plantage ni blocage définitif.
        var servi = false
        for _ in 0..<4 where !servi {
            try await Task.sleep(nanoseconds: 1_000_000_000)
            servi = try await clientLegitimeServi(obs, attendus: 1)
        }
        #expect(servi, "Le serveur n'a servi aucun client légitime 4 s après la rafale")
    }

    @Test("RT4-F4 (D2) : un client non authentifié qui envoie une trame toutes les 4 s ne doit pas garder l'unique place")
    func accaparementDeLaPlace() async throws {
        let (service, obs) = try await demarrerServeur()
        defer { service.arreterEcoute() }
        let accapareur = ClientAttaquant(port: obs.port)
        _ = await obs.attendre { accapareur.pret }
        let trame = try TramesAttaque.trameDemandeAppairage()
        // 3 trames espacées de 4 s : 12 s au total, au-delà des 10 s accordées à une connexion sans échange valide.
        for _ in 0..<3 {
            accapareur.envoyer(trame)
            try await Task.sleep(nanoseconds: 4_000_000_000)
        }
        // Comportement décidé par Aida pour MAC-8 : une connexion sans échange valide sous 10 s est fermée.
        // Constat actuel (RT4-F4) : elle reste ouverte, et le client légitime est refusé. À corriger avec MAC-8 ;
        // quand ce sera fait, ce test échouera : retirer alors l'enveloppe `withKnownIssue`.
        await withKnownIssue("RT4-F4 : le délai de 10 s est réarmé par chaque trame, même non authentifiée") {
            #expect(accapareur.ferme, "La connexion non authentifiée aurait dû être fermée")
        }
        accapareur.couper()
    }
}
#endif
