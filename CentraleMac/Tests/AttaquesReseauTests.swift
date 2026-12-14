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
    private var _verdictsEnAttente: [(VerdictTrame) -> Void] = []
    /// Verdict rendu selon le type de la trame (par défaut : tout est accepté). À régler avant de brancher le service.
    var verdictPour: @Sendable (TypeTrameTCP) -> VerdictTrame = { _ in .acceptee }
    /// Si vrai, les verdicts ne sont pas rendus tout de suite : ils attendent `libererVerdicts()`.
    var suspendreLesVerdicts = false
    private var _rejets: [ErreurTransportCentrale] = []

    var port: UInt16 { verrou.lock(); defer { verrou.unlock() }; return _port }
    var tramesRecues: Int { verrou.lock(); defer { verrou.unlock() }; return _trames.count }
    /// Types et tailles de corps des trames qui ont passé le cadrage, dans l'ordre d'arrivée.
    var trames: [(type: TypeTrameTCP, tailleCorps: Int)] { verrou.lock(); defer { verrou.unlock() }; return _trames }
    var rejets: [ErreurTransportCentrale] { verrou.lock(); defer { verrou.unlock() }; return _rejets }

    func enregistrerPort(_ etat: EtatServeurCentrale) {
        if case .enEcoute(let p) = etat { verrou.lock(); _port = p; verrou.unlock() }
    }
    func enregistrerRejet(_ erreur: ErreurTransportCentrale) { verrou.lock(); _rejets.append(erreur); verrou.unlock() }

    func brancher(sur service: ServiceReceptionAlertes) {
        service.surChangementEtat = { [self] etat in
            enregistrerPort(etat)
        }
        service.surReceptionTrame = { [self] type, corps, verdict in
            verrou.lock()
            _trames.append((type, corps.count))
            let suspendre = suspendreLesVerdicts
            if suspendre { _verdictsEnAttente.append(verdict) }
            verrou.unlock()
            if !suspendre { verdict(verdictPour(type)) }
        }
        service.surRejetTrame = { [self] erreur in verrou.lock(); _rejets.append(erreur); verrou.unlock() }
    }

    /// Rend, en `acceptee`, tous les verdicts suspendus.
    func libererVerdicts() {
        verrou.lock(); let enAttente = _verdictsEnAttente; _verdictsEnAttente = []; suspendreLesVerdicts = false; verrou.unlock()
        for verdict in enAttente { verdict(.acceptee) }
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
    private var _recu = Data()

    /// Octets reçus du serveur depuis la connexion (réponses `0x02` / `0x04`).
    var recu: Data { verrou.lock(); defer { verrou.unlock() }; return _recu }
    /// Retire les `n` premiers octets déjà exploités du tampon de réception.
    func consommer(_ n: Int) { verrou.lock(); _recu = Data(_recu.dropFirst(n)); verrou.unlock() }

    init(port: UInt16, hote: String = "127.0.0.1") {
        // Port toujours valide ici (obtenu de l'écouteur) ; repli sur un port inutilisable sinon, sans force unwrap.
        let portReseau = NWEndpoint.Port(rawValue: port) ?? .any
        connexion = NWConnection(host: NWEndpoint.Host(hote), port: portReseau, using: .tcp)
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
            } else if let donnees = donnees {
                self.verrou.lock(); self._recu.append(donnees); self.verrou.unlock()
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
        typesAcceptes: Set<TypeTrameTCP> = [.demandeAppairage, .echangeECDHIPhone, .blocChiffre],
        delaiInactiviteSecondes: TimeInterval = ServiceReceptionAlertes.delaiMaxInactiviteSecondes,
        nombreMaxTramesParFenetre: Int = ServiceReceptionAlertes.nombreMaxTramesParFenetreParDefaut,
        dureeFenetreDebitSecondes: TimeInterval = ServiceReceptionAlertes.dureeFenetreDebitSecondesParDefaut,
        reglerObservateur: (ObservateurServeur) -> Void = { _ in }
    ) async throws -> (ServiceReceptionAlertes, ObservateurServeur) {
        let service = ServiceReceptionAlertes(
            delaiInactiviteSecondes: delaiInactiviteSecondes,
            nombreMaxTramesParFenetre: nombreMaxTramesParFenetre,
            dureeFenetreDebitSecondes: dureeFenetreDebitSecondes
        )
        service.typesAcceptes = typesAcceptes
        let observateur = ObservateurServeur()
        reglerObservateur(observateur)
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

    @Test("PROTOCOLE §9 : deux connexions silencieuses sont acceptées ; une troisième évince la plus ancienne")
    func troisiemeClientEvinceLaPlusAncienne() async throws {
        let (service, obs) = try await demarrerServeur()
        defer { service.arreterEcoute() }
        let premier = ClientAttaquant(port: obs.port)
        _ = await obs.attendre { premier.pret }
        try await Task.sleep(nanoseconds: 300_000_000)
        let second = ClientAttaquant(port: obs.port)
        _ = await obs.attendre { second.pret }
        try await Task.sleep(nanoseconds: 300_000_000)
        #expect(!premier.ferme && !second.ferme, "Deux connexions doivent être acceptées")
        let troisieme = ClientAttaquant(port: obs.port)
        #expect(await obs.attendre { premier.ferme }, "La plus ancienne connexion sans trame acceptée doit être évincée")
        _ = await obs.attendre { troisieme.pret }
        #expect(!second.ferme && !troisieme.ferme)
        second.couper(); troisieme.couper()
    }

    @Test("PROTOCOLE §9 : deux connexions qui ont fait accepter une trame ne sont jamais évincées ; une troisième est refusée")
    func connexionsAvecTrameAccepteeProtegees() async throws {
        let (service, obs) = try await demarrerServeur()
        defer { service.arreterEcoute() }
        let a = ClientAttaquant(port: obs.port)
        _ = await obs.attendre { a.pret }
        a.envoyer(try TramesAttaque.trameDemandeAppairage())
        #expect(await obs.attendre { obs.tramesRecues == 1 })
        try await Task.sleep(nanoseconds: 300_000_000)
        let b = ClientAttaquant(port: obs.port)
        _ = await obs.attendre { b.pret }
        b.envoyer(try TramesAttaque.trameDemandeAppairage())
        #expect(await obs.attendre { obs.tramesRecues == 2 })
        try await Task.sleep(nanoseconds: 300_000_000)
        let c = ClientAttaquant(port: obs.port)
        #expect(await obs.attendre { c.ferme }, "Aucune connexion évincable : la troisième est refusée")
        #expect(!a.ferme && !b.ferme)
        a.couper(); b.couper()
    }

    @Test("PROTOCOLE §9 : l'iPhone en cours d'appairage (0x01 acceptée) n'est pas évincé par des connexions ouvertes en boucle")
    func appairageNonEvinceParUneRafaleDeConnexions() async throws {
        let (service, obs) = try await demarrerServeur()
        defer { service.arreterEcoute() }
        let iphone = ClientAttaquant(port: obs.port)
        _ = await obs.attendre { iphone.pret }
        iphone.envoyer(try TramesAttaque.trameDemandeAppairage())
        #expect(await obs.attendre { obs.tramesRecues == 1 })
        try await Task.sleep(nanoseconds: 300_000_000)
        // 15 connexions silencieuses ouvertes à la suite : chacune évince la précédente, jamais l'iPhone.
        var intrus: [ClientAttaquant] = []
        for _ in 0..<15 {
            intrus.append(ClientAttaquant(port: obs.port))
            try await Task.sleep(nanoseconds: 80_000_000)
        }
        try await Task.sleep(nanoseconds: 300_000_000)
        #expect(!iphone.ferme, "La connexion de l'iPhone en cours d'appairage doit survivre à la rafale")
        intrus.forEach { $0.couper() }
        iphone.couper()
    }

    @Test("PROTOCOLE §9 : une connexion authentifiée n'est jamais évincée, même sous une rafale de connexions")
    func authentifieeNonEvinceeParUneRafale() async throws {
        let (service, obs) = try await demarrerServeur()
        defer { service.arreterEcoute() }
        let iphone = ClientAttaquant(port: obs.port)
        _ = await obs.attendre { iphone.pret }
        let corps = Data(repeating: 0x5A, count: 40)
        iphone.envoyer(TramesAttaque.trame(type: TypeTrameTCP.blocChiffre.rawValue, corps: corps))
        #expect(await obs.attendre { obs.tramesRecues == 1 })
        try await Task.sleep(nanoseconds: 300_000_000)
        var intrus: [ClientAttaquant] = []
        for _ in 0..<15 {
            intrus.append(ClientAttaquant(port: obs.port))
            try await Task.sleep(nanoseconds: 80_000_000)
        }
        try await Task.sleep(nanoseconds: 300_000_000)
        #expect(!iphone.ferme)
        iphone.envoyer(TramesAttaque.trame(type: TypeTrameTCP.blocChiffre.rawValue, corps: corps))
        #expect(await obs.attendre { obs.tramesRecues == 2 })
        intrus.forEach { $0.couper() }
        iphone.couper()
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

    @Test("RT4-F4 (D2, corrigé) : un client non authentifié qui envoie une trame toutes les 4 s est coupé au bout de 10 s")
    func accaparementDeLaPlace() async throws {
        let (service, obs) = try await demarrerServeur()
        defer { service.arreterEcoute() }
        let debut = Date()
        let accapareur = ClientAttaquant(port: obs.port)
        _ = await obs.attendre { accapareur.pret }
        let trame = try TramesAttaque.trameDemandeAppairage()
        // 3 trames valides mais non authentifiées (0x01), espacées de 4 s : avant la correction, chacune réarmait le délai.
        for _ in 0..<3 {
            accapareur.envoyer(trame)
            try await Task.sleep(nanoseconds: 4_000_000_000)
        }
        #expect(accapareur.ferme, "La connexion non authentifiée aurait dû être fermée")
        #expect(obs.rejets.contains(.delaiInactiviteDepasse))
        // Coupée environ 10 s après la première trame valide, pas après 12 s ni plus.
        accapareur.couper()
        #expect(Date().timeIntervalSince(debut) < 13)
        // La place est libre : un client légitime est servi.
        #expect(try await clientLegitimeServi(obs, attendus: 4))
    }

    // MARK: - État par connexion (PROTOCOLE §9), avec un délai réduit à 1 s pour garder des tests courts

    @Test("§9 : sans trame valide, une connexion est coupée à l'échéance ; une trame refusée ne compte pas comme valide")
    func premiereTrameValideObligatoire() async throws {
        let (service, obs) = try await demarrerServeur(delaiInactiviteSecondes: 1.0, reglerObservateur: {
            $0.verdictPour = { _ in .refusee }
        })
        defer { service.arreterEcoute() }
        let c = ClientAttaquant(port: obs.port)
        _ = await obs.attendre { c.pret }
        c.envoyer(try TramesAttaque.trameDemandeAppairage())
        // Verdict refusé : coupée tout de suite, bien avant l'échéance d'1 s.
        #expect(await obs.attendre(delai: 0.8) { c.ferme })
        #expect(obs.rejets.contains(.trameRefusee))
    }

    @Test("§9 : des trames 0x01 non authentifiées ne prolongent jamais le délai (une seule trame valide le déclenche)")
    func tramesNonAuthentifieesNeProlongentPas() async throws {
        let (service, obs) = try await demarrerServeur(delaiInactiviteSecondes: 1.0)
        defer { service.arreterEcoute() }
        let debut = Date()
        let c = ClientAttaquant(port: obs.port)
        _ = await obs.attendre { c.pret }
        let trame = try TramesAttaque.trameDemandeAppairage()
        // Une trame toutes les 0,4 s ; on surveille la fermeture toutes les 0,1 s pendant 2,5 s au plus.
        var instantFermeture: TimeInterval?
        for tic in 0..<25 {
            if tic % 4 == 0 { c.envoyer(trame) }
            try await Task.sleep(nanoseconds: 100_000_000)
            if c.ferme { instantFermeture = Date().timeIntervalSince(debut); break }
        }
        let duree = try #require(instantFermeture, "La connexion devait être coupée")
        // Échéance d'1 s après la première trame valide : coupée vers 1 s, pas vers 2 s (une trame réarmerait le délai).
        #expect(duree >= 0.9 && duree <= 1.6, "Coupée après \(duree) s")
        #expect(obs.rejets.contains(.delaiInactiviteDepasse))
    }

    @Test("§9 : une connexion authentifiée (0x05 acceptée) reste ouverte tant qu'elle envoie, et est coupée après son silence")
    func connexionAuthentifieeRearmeParSesTrames() async throws {
        let (service, obs) = try await demarrerServeur(delaiInactiviteSecondes: 1.0)
        defer { service.arreterEcoute() }
        let c = ClientAttaquant(port: obs.port)
        _ = await obs.attendre { c.pret }
        let corps = Data(repeating: 0x5A, count: 40)
        // 6 trames espacées de 0,5 s (3 s au total) : bien plus que le délai d'1 s, mais chaque trame le réarme.
        for _ in 0..<6 {
            c.envoyer(TramesAttaque.trame(type: TypeTrameTCP.blocChiffre.rawValue, corps: corps))
            try await Task.sleep(nanoseconds: 500_000_000)
        }
        #expect(!c.ferme, "Une connexion authentifiée active ne doit pas être coupée")
        #expect(obs.tramesRecues == 6)
        // Puis le silence : coupée à l'échéance suivante.
        #expect(await obs.attendre(delai: 2.5) { c.ferme })
        #expect(obs.rejets.contains(.delaiInactiviteDepasse))
    }

    @Test("§9 : au plus une connexion authentifiée : la nouvelle remplace l'ancienne (reconnexion de l'iPhone)")
    func uneSeuleConnexionAuthentifiee() async throws {
        let (service, obs) = try await demarrerServeur()
        defer { service.arreterEcoute() }
        let ancienne = ClientAttaquant(port: obs.port)
        _ = await obs.attendre { ancienne.pret }
        let corps = Data(repeating: 0x5A, count: 40)
        ancienne.envoyer(TramesAttaque.trame(type: TypeTrameTCP.blocChiffre.rawValue, corps: corps))
        #expect(await obs.attendre { obs.tramesRecues == 1 })
        try await Task.sleep(nanoseconds: 300_000_000)

        let nouvelle = ClientAttaquant(port: obs.port)
        _ = await obs.attendre { nouvelle.pret }
        nouvelle.envoyer(TramesAttaque.trame(type: TypeTrameTCP.echangeECDHIPhone.rawValue, corps: Data(repeating: 1, count: 100)))
        #expect(await obs.attendre { ancienne.ferme }, "L'ancienne connexion authentifiée doit être fermée")
        #expect(!nouvelle.ferme)
        nouvelle.envoyer(TramesAttaque.trame(type: TypeTrameTCP.blocChiffre.rawValue, corps: corps))
        #expect(await obs.attendre { obs.tramesRecues == 3 })
        nouvelle.couper()
    }

    @Test("§9 : un client non authentifié ne coupe pas la connexion authentifiée de l'iPhone")
    func nonAuthentifieNeCoupePasLAuthentifiee() async throws {
        let (service, obs) = try await demarrerServeur()
        defer { service.arreterEcoute() }
        let iphone = ClientAttaquant(port: obs.port)
        _ = await obs.attendre { iphone.pret }
        let corps = Data(repeating: 0x5A, count: 40)
        iphone.envoyer(TramesAttaque.trame(type: TypeTrameTCP.blocChiffre.rawValue, corps: corps))
        #expect(await obs.attendre { obs.tramesRecues == 1 })
        try await Task.sleep(nanoseconds: 300_000_000)

        let intrus = ClientAttaquant(port: obs.port)
        _ = await obs.attendre { intrus.pret }
        intrus.envoyer(try TramesAttaque.trameDemandeAppairage()) // acceptée mais non authentifiante
        try await Task.sleep(nanoseconds: 500_000_000)
        #expect(!iphone.ferme, "Un 0x01 d'un autre client ne doit pas couper l'iPhone authentifié")
        iphone.envoyer(TramesAttaque.trame(type: TypeTrameTCP.blocChiffre.rawValue, corps: corps))
        #expect(await obs.attendre { obs.tramesRecues == 3 })
        intrus.couper(); iphone.couper()
    }

    @Test("§9 : sans récepteur de trames, tout est refusé et la connexion coupée (échec en sécurité)")
    func sansRecepteurTrameRefusee() async throws {
        let service = ServiceReceptionAlertes()
        service.typesAcceptes = [.demandeAppairage]
        let obs = ObservateurServeur()
        // On branche seulement l'état et les rejets, PAS `surReceptionTrame`.
        service.surChangementEtat = { etat in obs.enregistrerPort(etat) }
        service.surRejetTrame = { erreur in obs.enregistrerRejet(erreur) }
        service.demarrerEcoute()
        defer { service.arreterEcoute() }
        _ = await obs.attendre(delai: 5) { obs.port != 0 }
        let c = ClientAttaquant(port: obs.port)
        _ = await obs.attendre { c.pret }
        c.envoyer(try TramesAttaque.trameDemandeAppairage())
        #expect(await obs.attendre { c.ferme })
        #expect(obs.rejets.contains(.trameRefusee))
    }

    @Test("§9 : la trame suivante n'est lue qu'après le verdict sur la précédente")
    func verdictAvantTrameSuivante() async throws {
        let (service, obs) = try await demarrerServeur(reglerObservateur: { $0.suspendreLesVerdicts = true })
        defer { service.arreterEcoute() }
        let c = ClientAttaquant(port: obs.port)
        _ = await obs.attendre { c.pret }
        let trame = try TramesAttaque.trameDemandeAppairage()
        c.envoyer(trame)
        c.envoyer(trame)
        try await Task.sleep(nanoseconds: 700_000_000)
        #expect(obs.tramesRecues == 1, "La seconde trame ne doit pas être transmise avant le verdict de la première")
        obs.libererVerdicts()
        #expect(await obs.attendre { obs.tramesRecues == 2 })
        c.couper()
    }

    @Test("§9 : fenêtre de débit par connexion : l'inondeur est coupé, l'autre connexion n'est pas touchée")
    func debitParConnexion() async throws {
        let (service, obs) = try await demarrerServeur(nombreMaxTramesParFenetre: 5, dureeFenetreDebitSecondes: 5.0)
        defer { service.arreterEcoute() }
        let sage = ClientAttaquant(port: obs.port)
        let inondeur = ClientAttaquant(port: obs.port)
        _ = await obs.attendre { sage.pret && inondeur.pret }
        let trame = try TramesAttaque.trameDemandeAppairage()
        for _ in 0..<8 { inondeur.envoyer(trame) }
        #expect(await obs.attendre { inondeur.ferme })
        #expect(obs.rejets.contains(.debitConnexionDepasse))
        #expect(obs.tramesRecues == 5, "Exactement 5 trames passent avant la coupure")
        // L'autre connexion a sa propre fenêtre : ses 5 trames passent.
        for _ in 0..<5 { sage.envoyer(trame) }
        #expect(await obs.attendre { obs.tramesRecues == 10 })
        #expect(!sage.ferme)
        sage.couper()
    }

    // MARK: - Réponses du Mac (0x02, 0x04) et mode local (PR D)

    @Test("PROTOCOLE §5 : un verdict avec réponse envoie [taille][type][corps] sur la même connexion, puis la lecture continue")
    func reponseEnvoyeeSurLaConnexion() async throws {
        let corpsReponse = Data("{\"reponse\":true}".utf8)
        let (service, obs) = try await demarrerServeur(reglerObservateur: {
            $0.verdictPour = { type in
                type == .demandeAppairage
                    ? .accepteeAvecReponse(type: .reponseAppairage, corps: corpsReponse)
                    : .acceptee
            }
        })
        defer { service.arreterEcoute() }
        let c = ClientAttaquant(port: obs.port)
        _ = await obs.attendre { c.pret }
        c.envoyer(try TramesAttaque.trameDemandeAppairage())
        let attendu = try CadrageTrameTCP.encapsuler(type: .reponseAppairage, corps: corpsReponse)
        #expect(await obs.attendre { c.recu == attendu }, "Réponse reçue : \(c.recu.count) octets")
        // La connexion reste utilisable : une seconde trame est lue.
        c.envoyer(try TramesAttaque.trameDemandeAppairage())
        #expect(await obs.attendre { obs.tramesRecues == 2 })
        c.couper()
    }

    @Test("PROTOCOLE §3.2 : une réponse d'un type du sens iPhone → Mac est une erreur interne : connexion coupée, rien envoyé")
    func reponseDeMauvaisTypeCoupe() async throws {
        let (service, obs) = try await demarrerServeur(reglerObservateur: {
            $0.verdictPour = { _ in .accepteeAvecReponse(type: .blocChiffre, corps: Data([1, 2, 3])) }
        })
        defer { service.arreterEcoute() }
        let c = ClientAttaquant(port: obs.port)
        _ = await obs.attendre { c.pret }
        c.envoyer(try TramesAttaque.trameDemandeAppairage())
        #expect(await obs.attendre { c.ferme })
        #expect(c.recu.isEmpty)
        #expect(obs.rejets.contains(.trameRefusee))
    }

    @Test("PROTOCOLE §9 (mode local) : seules les connexions du bouclage sont acceptées")
    func modeLocalRefuseLesConnexionsDuReseau() async throws {
        let (service, obs) = try await demarrerServeur()
        defer { service.arreterEcoute() }
        service.accepterSeulementLeBouclage = true

        // Depuis le bouclage : accepté et servi.
        #expect(try await clientLegitimeServi(obs, attendus: 1))

        // Depuis l'adresse réseau du Mac (si le Mac en a une) : l'origine n'est pas le bouclage, refusé.
        // Sans réseau (ex. machine isolée), cette partie ne peut pas être exercée : elle est alors ignorée.
        guard let adresseReseau = AdresseReseauLocale.adresseIPv4Principale() else { return }
        let depuisLeReseau = ClientAttaquant(port: obs.port, hote: adresseReseau)
        #expect(await obs.attendre { depuisLeReseau.ferme }, "Une connexion hors bouclage doit être coupée en mode local")
        #expect(obs.tramesRecues == 1)

        // Mode normal : la même connexion est acceptée.
        service.accepterSeulementLeBouclage = false
        #expect(try await clientLegitimeServi(obs, attendus: 2))
    }
}
#endif
