#if canImport(Testing)
import Foundation
import Testing
@testable import CentraleMacCore

/// Bouchon (*mock*) du service de réception d'alertes pour tester `CentraleMacViewModel` en isolation.
///
/// Conforme à `CLAUDE.md` (§7) : chaque service est derrière un `protocol` pour pouvoir être remplacé
/// par un faux dans les tests unitaires.
final class FauxServiceReceptionAlertes: ServiceReceptionAlertesProtocol {
    var surChangementEtat: ((EtatServeurCentrale) -> Void)?
    var surReceptionTrame: ((TypeTrameTCP, Data, @escaping (VerdictTrame) -> Void) -> Void)?
    var typesAcceptes: Set<TypeTrameTCP> = []
    var accepterSeulementLeBouclage = false
    var surRejetTrame: ((ErreurTransportCentrale) -> Void)?

    private(set) var nombreAppelsDemarrer = 0
    private(set) var nombreAppelsArreter = 0

    func demarrerEcoute() {
        nombreAppelsDemarrer += 1
        surChangementEtat?(.enEcoute(port: 54321))
    }

    func arreterEcoute() {
        nombreAppelsArreter += 1
        surChangementEtat?(.arrete)
    }

    /// Simule la réception d'une trame qui a passé le cadrage et retourne le verdict rendu par le vue-modèle
    /// (`nil` si aucun récepteur n'est branché ou si le verdict n'est pas rendu tout de suite).
    @discardableResult
    func simulerTrameRecue(_ type: TypeTrameTCP, corps: Data) -> VerdictTrame? {
        var verdictRendu: VerdictTrame?
        surReceptionTrame?(type, corps) { verdictRendu = $0 }
        return verdictRendu
    }

    /// Simule le rejet en sécurité d'une trame réseau malformée ou surdimensionnée.
    func simulerRejetTrame(_ erreur: ErreurTransportCentrale) {
        surRejetTrame?(erreur)
    }
}

/// La suite s'exécute sur le thread principal (`@MainActor`) : `CentraleMacViewModel` applique les rappels du
/// service réseau tout de suite quand il est déjà sur le thread principal, et les reporte sur `DispatchQueue.main`
/// sinon. Sans `@MainActor`, Swift Testing lance les tests sur un autre thread et les assertions s'exécutent
/// avant la mise à jour (échecs intermittents constatés le 09/12, hypothèse A de la fiche `TESTS_PAR_PR.md`).
@MainActor
@Suite("Tests unitaires MAC-1 : Réception des alertes, cadrage TCP et historique en RAM")
struct CentraleMacTests {

    // MARK: - Utilitaire de création de données fictives (aucune donnée réelle, CLAUDE.md §5)

    /// Génère un condensat HMAC-SHA256 fictif de 32 octets.
    private func creerIdHacheFictif(octet: UInt8 = 0xAB) -> Data {
        Data(repeating: octet, count: Alerte.tailleAttendueIdHache)
    }

    // MARK: - 1. Tests de validation du modèle Alerte (ARCH-3, I5, D3)

    @Test("Une alerte avec un idHache de 32 octets et au moins un balayage est valide")
    func validationAlerteValide() throws {
        let alerte = Alerte(
            niveau: .alerte,
            idHache: creerIdHacheFictif(),
            balayagesRefs: [UUID()]
        )
        try alerte.validerFormat()
        #expect(alerte.empreinteCourteAffichage == "abababab")
    }

    @Test("Une alerte avec un idHache de taille différente de 32 octets est rejetée (I5, D3)")
    func rejetIdHacheTailleInvalide() {
        let alerteTropCourte = Alerte(
            niveau: .info,
            idHache: Data([0x01, 0x02, 0x03]),
            balayagesRefs: [UUID()]
        )
        #expect(throws: ErreurValidationAlerte.tailleIdHacheInvalide(3)) {
            try alerteTropCourte.validerFormat()
        }
    }

    @Test("Une alerte sans balayage de référence ou dépassant le plafond est rejetée (D3)")
    func rejetBalayagesRefsInvalides() {
        let alerteSansBalayage = Alerte(
            niveau: .info,
            idHache: creerIdHacheFictif(),
            balayagesRefs: []
        )
        #expect(throws: ErreurValidationAlerte.nombreBalayagesRefsInvalide(0)) {
            try alerteSansBalayage.validerFormat()
        }

        let tropDeBalayages = (0...Alerte.nombreMaxBalayagesRefs).map { _ in UUID() }
        let alerteSaturee = Alerte(
            niveau: .critique,
            idHache: creerIdHacheFictif(),
            balayagesRefs: tropDeBalayages
        )
        #expect(throws: ErreurValidationAlerte.nombreBalayagesRefsInvalide(Alerte.nombreMaxBalayagesRefs + 1)) {
            try alerteSaturee.validerFormat()
        }
    }

    // MARK: - 2. Tests du cadrage TCP sur 4 octets (ARCH-2, D2, D3)

    @Test("Encapsulation d'une trame typée [taille][type][corps] : la taille couvre le type et le corps")
    func cadrageTrameValide() throws {
        let corps = Data("test-corps".utf8)
        let trame = try CadrageTrameTCP.encapsuler(type: .demandeAppairage, corps: corps)

        #expect(trame.count == CadrageTrameTCP.tailleEntete + 1 + corps.count)
        let entete = trame.prefix(CadrageTrameTCP.tailleEntete)
        let tailleLue = try CadrageTrameTCP.validerEnteteTaille(Data(entete))
        #expect(tailleLue == corps.count + 1)
        #expect(trame[trame.startIndex + CadrageTrameTCP.tailleEntete] == 0x01)
        #expect(trame.suffix(corps.count) == corps)
    }

    @Test("Encapsulation : corps vide ou trame qui dépasserait 64 Ko refusés")
    func encapsulationBornes() throws {
        #expect(throws: ErreurTransportCentrale.trameVide) {
            _ = try CadrageTrameTCP.encapsuler(type: .blocChiffre, corps: Data())
        }
        // Corps de 65 535 octets + 1 octet de type = 65 536 : accepté.
        _ = try CadrageTrameTCP.encapsuler(type: .blocChiffre, corps: Data(repeating: 0, count: 65_535))
        #expect(throws: ErreurTransportCentrale.trameTropGrande(65_537)) {
            _ = try CadrageTrameTCP.encapsuler(type: .blocChiffre, corps: Data(repeating: 0, count: 65_536))
        }
    }

    @Test("Rejet immédiat d'un en-tête de taille 0 ou supérieure à 64 Ko contre la saturation mémoire (D2, D3)")
    func rejetEnteteTailleExcesOuZero() throws {
        // En-tête annonçant 0 octet, puis 1 octet (type sans corps) : il faut au moins 2 octets.
        for petite in [Data([0x00, 0x00, 0x00, 0x00]), Data([0x00, 0x00, 0x00, 0x01])] {
            #expect(throws: ErreurTransportCentrale.trameVide) {
                _ = try CadrageTrameTCP.validerEnteteTaille(petite)
            }
        }
        #expect(try CadrageTrameTCP.validerEnteteTaille(Data([0x00, 0x00, 0x00, 0x02])) == 2)

        // En-tête malveillant annonçant 4 Go (0xFFFFFFFF) pour tenter un DoS mémoire
        let enteteGeant = Data([0xFF, 0xFF, 0xFF, 0xFF])
        #expect(throws: ErreurTransportCentrale.trameTropGrande(0xFFFF_FFFF)) {
            _ = try CadrageTrameTCP.validerEnteteTaille(enteteGeant)
        }

        // En-tête juste au-dessus de la limite de 64 Ko (65 537 octets = 0x00010001)
        let enteteDepassementUn = Data([0x00, 0x01, 0x00, 0x01])
        #expect(throws: ErreurTransportCentrale.trameTropGrande(65_537)) {
            _ = try CadrageTrameTCP.validerEnteteTaille(enteteDepassementUn)
        }
    }

    @Test("Validation du type avant lecture du corps : inconnu, sens Mac → iPhone, hors séquence, bornes")
    func validationDuType() throws {
        let tous = Set(TypeTrameTCP.allCases)
        #expect(throws: ErreurTransportCentrale.typeInconnu(0x09)) {
            _ = try CadrageTrameTCP.validerType(0x09, taille: 10, typesAcceptes: tous)
        }
        #expect(throws: ErreurTransportCentrale.typeSensInterdit(.reponseAppairage)) {
            _ = try CadrageTrameTCP.validerType(0x02, taille: 10, typesAcceptes: tous)
        }
        #expect(throws: ErreurTransportCentrale.typeSensInterdit(.reponseECDHMac)) {
            _ = try CadrageTrameTCP.validerType(0x04, taille: 10, typesAcceptes: tous)
        }
        #expect(throws: ErreurTransportCentrale.typeHorsSequence(.blocChiffre)) {
            _ = try CadrageTrameTCP.validerType(0x05, taille: 100, typesAcceptes: [.demandeAppairage])
        }
        // Bornes : JSON 1 à 1 024 octets de corps (taille = corps + 1), bloc chiffré 29 à 65 535.
        #expect(try CadrageTrameTCP.validerType(0x01, taille: 1_025, typesAcceptes: tous) == .demandeAppairage)
        #expect(throws: ErreurTransportCentrale.corpsHorsBornes(type: .demandeAppairage, tailleCorps: 1_025)) {
            _ = try CadrageTrameTCP.validerType(0x01, taille: 1_026, typesAcceptes: tous)
        }
        #expect(try CadrageTrameTCP.validerType(0x05, taille: 30, typesAcceptes: tous) == .blocChiffre)
        #expect(throws: ErreurTransportCentrale.corpsHorsBornes(type: .blocChiffre, tailleCorps: 28)) {
            _ = try CadrageTrameTCP.validerType(0x05, taille: 29, typesAcceptes: tous)
        }
        #expect(try CadrageTrameTCP.validerType(0x05, taille: 65_536, typesAcceptes: tous) == .blocChiffre)
    }

    @Test("Types acceptés selon l'état d'appairage et de canal (PROTOCOLE §5)")
    func typesAcceptesSelonEtat() {
        let qr = ChargeUtileQRAppairage(
            nomService: "C", adresseHote: "172.20.10.2", port: 1,
            empreinteClePubliqueMac: Data(repeating: 1, count: 32), nonceAppairage: Data(repeating: 2, count: 16))
        #expect(TypeTrameTCP.typesAcceptes(appairage: .nonAppaire, canal: .ferme).isEmpty)
        #expect(TypeTrameTCP.typesAcceptes(appairage: .qrCodeAffiche(chargeQR: qr, donneesQR: Data()), canal: .ferme) == [.demandeAppairage])
        #expect(TypeTrameTCP.typesAcceptes(appairage: .attenteConfirmationEmpreinte(codeCourt: "", empreinteMutuelleHex: ""), canal: .ferme).isEmpty)
        #expect(TypeTrameTCP.typesAcceptes(appairage: .appaire(empreinteIPhoneHex: ""), canal: .ferme) == [.echangeECDHIPhone])
        #expect(TypeTrameTCP.typesAcceptes(appairage: .appaire(empreinteIPhoneHex: ""), canal: .verrouille(raison: "")) == [.echangeECDHIPhone])
        #expect(TypeTrameTCP.typesAcceptes(appairage: .appaire(empreinteIPhoneHex: ""), canal: .ouvert(empreinteSessionHex: "")) == [.blocChiffre, .echangeECDHIPhone])
        #expect(TypeTrameTCP.typesAcceptes(appairage: .rejete(raison: ""), canal: .ferme).isEmpty)
    }

    // MARK: - 3. Tests du Vue-Modèle et de l'historique en mémoire vive (MAC-1, MAC-7, I4, D2)

    @Test("Contre S2 et T1 : une trame reçue n'est jamais enregistrée tant qu'elle n'est pas authentifiée (câblage en PR D)")
    func trameRecueNonEnregistree() {
        let fauxService = FauxServiceReceptionAlertes()
        let viewModel = CentraleMacViewModel(serviceReception: fauxService)
        viewModel.demarrerCentrale()

        // Tant que le câblage n'est pas fait (PR D), le vue-modèle refuse toute trame : la connexion serait coupée.
        for type in [TypeTrameTCP.demandeAppairage, .echangeECDHIPhone, .blocChiffre] {
            #expect(fauxService.simulerTrameRecue(type, corps: Data(repeating: 0x66, count: 100)) == .refusee)
        }

        #expect(viewModel.alertesRecues.isEmpty)
        #expect(viewModel.nombreEntreesHistoriqueChiffre == 0)
    }

    @Test("Le vue-modèle donne au service les types autorisés par l'état : aucun au départ, 0x01 une fois le QR affiché")
    func vueModeleSynchroniseLesTypes() {
        let fauxService = FauxServiceReceptionAlertes()
        let viewModel = CentraleMacViewModel(
            serviceReception: fauxService,
            fournisseurAdresseHote: { "172.20.10.2" }
        )
        #expect(fauxService.typesAcceptes.isEmpty)
        viewModel.genererQRCodeAppairage()
        #expect(fauxService.typesAcceptes == [.demandeAppairage])
        viewModel.purgerLorsDeLaFermeture()
        #expect(fauxService.typesAcceptes.isEmpty)
    }

    @Test("Historique en mémoire vive : tri décroissant, doublon ignoré, filtrage et purge")
    func cycleDeVieViewModelEtPurge() {
        let fauxService = FauxServiceReceptionAlertes()
        let viewModel = CentraleMacViewModel(serviceReception: fauxService)

        #expect(viewModel.etatServeur == .arrete)
        viewModel.demarrerCentrale()
        #expect(viewModel.etatServeur == .enEcoute(port: 54321))

        let alerteInfo = Alerte(
            niveau: .info,
            idHache: creerIdHacheFictif(octet: 0x11),
            balayagesRefs: [UUID()]
        )
        let alerteCritique = Alerte(
            niveau: .critique,
            idHache: creerIdHacheFictif(octet: 0x22),
            balayagesRefs: [UUID(), UUID()]
        )

        viewModel.enregistrerAlerteEnMemoire(alerteInfo)
        viewModel.enregistrerAlerteEnMemoire(alerteCritique)
        // L'envoi d'un doublon (même UUID) doit être ignoré
        viewModel.enregistrerAlerteEnMemoire(alerteCritique)

        #expect(viewModel.alertesRecues.count == 2)
        // La plus récente est en tête (index 0)
        #expect(viewModel.alertesRecues.first?.id == alerteCritique.id)
        #expect(viewModel.alertesFiltrees(par: .critique).count == 1)
        #expect(viewModel.alertesFiltrees(par: .info).count == 1)
        #expect(viewModel.alertesFiltrees(par: .alerte).isEmpty)

        // Simulation d'une attaque par trame malformée rejetée
        fauxService.simulerRejetTrame(.trameTropGrande(999_999))
        #expect(viewModel.nombreTramesRejetees == 1)

        // Purge de fin de séance (MAC-7 / I4)
        viewModel.purgerHistoriqueSession()
        #expect(viewModel.alertesRecues.isEmpty)
        #expect(viewModel.nombreTramesRejetees == 0)
        #expect(viewModel.derniereErreurTransport == nil)
    }
}
#endif
