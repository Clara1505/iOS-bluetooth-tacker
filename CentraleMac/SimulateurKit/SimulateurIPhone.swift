#if canImport(Network)
import Foundation
import Network
import CryptoKit
import CentraleMacCore

/// Erreurs du simulateur d'iPhone (client de démonstration).
public enum ErreurSimulateurIPhone: Error, Equatable, CustomStringConvertible {
    /// La connexion TCP vers la centrale n'a pas pu être établie.
    case connexionImpossible
    /// La connexion a été coupée par la centrale (par exemple après 10 s sans trame authentifiée).
    case connexionCoupee
    /// La réponse de la centrale n'a pas la forme attendue (taille, type ou JSON).
    case reponseInvalide
    /// La vérification cryptographique de la réponse de la centrale a échoué (empreinte, signature ou clés).
    case verificationEchouee
    /// Une étape a été demandée dans le mauvais ordre (par exemple le canal avant l'appairage).
    case etapeHorsSequence

    /// Message en français pour le terminal de la démonstration (pas de clé ni de donnée sensible).
    public var description: String {
        switch self {
        case .connexionImpossible:
            return "aucune centrale n'écoute à l'adresse et au port du QR. Dans la centrale, cliquer sur « Démarrer » (automatique avec --demo), puis régénérer le QR code, et relancer le simulateur."
        case .connexionCoupee:
            return "la centrale a coupé la connexion (10 s sans trame valide, ou trame refusée)."
        case .reponseInvalide:
            return "réponse de la centrale illisible ou hors format."
        case .verificationEchouee:
            return "la vérification cryptographique a échoué (QR expiré ou différent ?)."
        case .etapeHorsSequence:
            return "étape demandée dans le mauvais ordre."
        }
    }
}

/// Reprend une continuation au plus une fois (l'état de la connexion peut changer plusieurs fois).
private final class ReprisePourUneFois: @unchecked Sendable {
    private let verrou = NSLock()
    private var dejaRepris = false
    private let suite: CheckedContinuation<Void, Error>
    init(_ suite: CheckedContinuation<Void, Error>) { self.suite = suite }
    func reprendre(_ resultat: Result<Void, Error>) {
        verrou.lock(); defer { verrou.unlock() }
        guard !dejaRepris else { return }
        dejaRepris = true
        suite.resume(with: resultat)
    }
}

/// Liaison TCP minimale et asynchrone vers la centrale (envoi, lecture exacte, état de fermeture).
final class LiaisonTCPSimulateur: @unchecked Sendable {
    private let connexion: NWConnection
    private let verrou = NSLock()
    private var _fermee = false

    var estFermee: Bool { verrou.lock(); defer { verrou.unlock() }; return _fermee }

    init(hote: String, port: UInt16) throws {
        guard let portReseau = NWEndpoint.Port(rawValue: port) else { throw ErreurSimulateurIPhone.connexionImpossible }
        connexion = NWConnection(host: NWEndpoint.Host(hote), port: portReseau, using: .tcp)
    }

    /// Ouvre la connexion et attend qu'elle soit prête (erreur si elle échoue ou est annulée).
    func ouvrir() async throws {
        try await withCheckedThrowingContinuation { (suite: CheckedContinuation<Void, Error>) in
            let unique = ReprisePourUneFois(suite)
            connexion.stateUpdateHandler = { [weak self] etat in
                switch etat {
                case .ready: unique.reprendre(.success(()))
                // `.waiting` : le système attend un réseau (ex. port fermé, connexion refusée) ; en démonstration locale,
                // c'est un échec : on annule au lieu d'attendre sans fin.
                case .failed, .cancelled, .waiting:
                    self?.marquerFermee()
                    self?.connexion.cancel()
                    unique.reprendre(.failure(ErreurSimulateurIPhone.connexionImpossible))
                default: break
                }
            }
            connexion.start(queue: DispatchQueue(label: "simulateur-iphone"))
        }
    }

    private func marquerFermee() { verrou.lock(); _fermee = true; verrou.unlock() }

    /// Envoie des octets ; coupe la liaison et lève `connexionCoupee` en cas d'échec.
    func envoyer(_ donnees: Data) async throws {
        try await withCheckedThrowingContinuation { (suite: CheckedContinuation<Void, Error>) in
            connexion.send(content: donnees, completion: .contentProcessed { [weak self] erreur in
                if erreur != nil {
                    self?.marquerFermee()
                    suite.resume(throwing: ErreurSimulateurIPhone.connexionCoupee)
                } else {
                    suite.resume()
                }
            })
        }
    }

    /// Lit exactement `n` octets ; `connexionCoupee` si la centrale ferme avant.
    func lire(exactement n: Int) async throws -> Data {
        try await withCheckedThrowingContinuation { (suite: CheckedContinuation<Data, Error>) in
            connexion.receive(minimumIncompleteLength: n, maximumLength: n) { [weak self] donnees, _, _, erreur in
                if let donnees = donnees, donnees.count == n, erreur == nil {
                    suite.resume(returning: donnees)
                } else {
                    self?.marquerFermee()
                    suite.resume(throwing: ErreurSimulateurIPhone.connexionCoupee)
                }
            }
        }
    }

    /// Surveille la fermeture par la centrale une fois la poignée de main finie : la centrale n'envoie plus rien après
    /// `0x04`, donc toute fin de flux ou erreur signifie « connexion coupée » (délai d'inactivité, trame refusée…).
    func surveillerFermeture() {
        connexion.receive(minimumIncompleteLength: 1, maximumLength: 1) { [weak self] donnees, _, termine, erreur in
            if termine || erreur != nil {
                self?.marquerFermee()
            } else if donnees != nil {
                self?.surveillerFermeture() // octet inattendu ignoré : on continue de surveiller
            }
        }
    }

    func annuler() { marquerFermee(); connexion.cancel() }
}

/// Simulateur d'iPhone pour la démonstration : joue, depuis le Mac, le rôle de l'iPhone contre la vraie centrale.
///
/// **Ce n'est pas du code iPhone** : l'iPhone n'a aucun code d'envoi réseau (à dire à l'oral). Le simulateur n'utilise que
/// les fonctions « côté iPhone » déjà publiques du paquet (CryptoKit uniquement) et des données fictives. Il suit
/// `docs/securite/PROTOCOLE.md` :
/// 1. `appairer()` : trame `0x01` (demande signée) puis `0x02` ; vérifie l'empreinte du QR et la preuve du Mac (S1) ;
/// 2. `ouvrirCanal()` : trame `0x03` (clé éphémère signée) puis `0x04` ; dérive les clés de session ;
/// 3. `envoyerAlerte(niveau:)` : trame `0x05` (événement signé, chiffré AES-GCM, compteur strictement croissant).
/// 4. `reconnecter()` : nouvelle connexion et nouveau canal si la centrale a coupé (le compteur repart de 1).
///
/// Les niveaux `info` et `alerte` sont acceptés par la centrale ; `critique` est refusé (PROTOCOLE.md).
public final class SimulateurIPhone: @unchecked Sendable {
    private let charge: ChargeUtileQRAppairage
    private let cleIdentite = P256.Signing.PrivateKey()
    private var liaison: LiaisonTCPSimulateur?
    private var cleIdentiteMac: P256.Signing.PublicKey?
    private var cleSessionVersMac: SymmetricKey?
    private var compteur: UInt64 = 0

    /// - Parameter charge: La charge validée du QR de la centrale (`ExportQRDemo.lire`).
    public init(charge: ChargeUtileQRAppairage) {
        self.charge = charge
    }

    /// Vrai si la connexion existe et n'a pas été coupée.
    public var connexionOuverte: Bool {
        guard let liaison = liaison else { return false }
        return !liaison.estFermee
    }

    /// Ouvre la connexion TCP vers l'adresse et le port du QR.
    private func ouvrirConnexion() async throws -> LiaisonTCPSimulateur {
        liaison?.annuler()
        let nouvelle = try LiaisonTCPSimulateur(hote: charge.adresseHote, port: charge.port)
        try await nouvelle.ouvrir()
        liaison = nouvelle
        return nouvelle
    }

    /// Envoie une trame et lit la réponse attendue (taille validée avant lecture du corps, corps ≤ 1 024 octets).
    private func echanger(type: TypeTrameTCP, corps: Data, reponseAttendue: TypeTrameTCP) async throws -> Data {
        guard let liaison = liaison else { throw ErreurSimulateurIPhone.etapeHorsSequence }
        try await liaison.envoyer(try CadrageTrameTCP.encapsuler(type: type, corps: corps))
        let entete = try await liaison.lire(exactement: CadrageTrameTCP.tailleEntete)
        let taille: Int
        do { taille = try CadrageTrameTCP.validerEnteteTaille(entete) } catch { throw ErreurSimulateurIPhone.reponseInvalide }
        guard taille >= 2, taille - 1 <= 1_024 else { throw ErreurSimulateurIPhone.reponseInvalide }
        let contenu = try await liaison.lire(exactement: taille)
        guard contenu.first == reponseAttendue.rawValue else { throw ErreurSimulateurIPhone.reponseInvalide }
        return Data(contenu.dropFirst())
    }

    private func encoder<T: Encodable>(_ valeur: T) throws -> Data {
        let encodeur = JSONEncoder()
        encodeur.outputFormatting = [.sortedKeys]
        do { return try encodeur.encode(valeur) } catch { throw ErreurSimulateurIPhone.reponseInvalide }
    }

    /// Étape 1 : appairage (`0x01` / `0x02`).
    ///
    /// - Returns: Le code court à 6 chiffres à comparer avec celui affiché par la centrale (S4).
    /// - Throws: `ErreurSimulateurIPhone` si la connexion échoue ou si la réponse du Mac n'est pas authentique.
    public func appairer() async throws -> String {
        _ = try await ouvrirConnexion()
        let cleBrute = cleIdentite.publicKey.rawRepresentation
        let preuve: P256.Signing.ECDSASignature
        do {
            preuve = try cleIdentite.signature(for: ServiceAppairageCrypto.construireDonneesPreuveIPhone(
                nonceAppairage: charge.nonceAppairage,
                empreinteClePubliqueMac: charge.empreinteClePubliqueMac,
                clePubliqueIPhoneBrute: cleBrute
            ))
        } catch { throw ErreurSimulateurIPhone.verificationEchouee }
        let demande = DemandeAppairageIPhone(
            clePubliqueIPhoneBrute: cleBrute,
            nonceAppairage: charge.nonceAppairage,
            signaturePreuveIPhone: preuve.rawRepresentation
        )
        let corps = try await echanger(type: .demandeAppairage, corps: try encoder(demande), reponseAttendue: .reponseAppairage)
        guard let reponse = try? JSONDecoder().decode(ReponseAppairageMac.self, from: corps) else {
            throw ErreurSimulateurIPhone.reponseInvalide
        }
        do {
            let verification = try ServiceAppairageCrypto.verifierReponseMacCoteIPhone(
                reponse: reponse, chargeQR: charge, clePubliqueIPhoneBrute: cleBrute
            )
            cleIdentiteMac = verification.clePubliqueMac
            return verification.codeCourt
        } catch { throw ErreurSimulateurIPhone.verificationEchouee }
    }

    /// Étape 2 : ouverture du canal chiffré (`0x03` / `0x04`), sur la connexion courante. À appeler **après** la
    /// confirmation du code court sur le Mac (sinon la centrale coupe la connexion).
    public func ouvrirCanal() async throws {
        guard let cleMac = cleIdentiteMac else { throw ErreurSimulateurIPhone.etapeHorsSequence }
        let cleEphemere = P256.KeyAgreement.PrivateKey()
        let cleBrute = cleIdentite.publicKey.rawRepresentation
        let signature: P256.Signing.ECDSASignature
        do {
            signature = try cleIdentite.signature(for: ServiceCanalChiffreCrypto.construireDonneesSignatureECDHIPhone(
                clePubliqueEphemeralIPhoneBrute: cleEphemere.publicKey.rawRepresentation,
                clePubliqueIdentiteMacBrute: cleMac.rawRepresentation
            ))
        } catch { throw ErreurSimulateurIPhone.verificationEchouee }
        let message = MessageEchangeECDHIPhone(
            clePubliqueEphemeralIPhoneBrute: cleEphemere.publicKey.rawRepresentation,
            signatureIdentiteIPhone: signature.rawRepresentation
        )
        let corps = try await echanger(type: .echangeECDHIPhone, corps: try encoder(message), reponseAttendue: .reponseECDHMac)
        guard let reponse = try? JSONDecoder().decode(ReponseEchangeECDHMac.self, from: corps) else {
            throw ErreurSimulateurIPhone.reponseInvalide
        }
        do {
            let cles = try ServiceCanalChiffreCrypto.finaliserCanalCoteIPhone(
                reponseMac: reponse,
                clePriveeEphemeralIPhone: cleEphemere,
                clePubliqueIdentiteMac: cleMac,
                clePubliqueIdentiteIPhoneBrute: cleBrute
            )
            cleSessionVersMac = cles.cleIPhoneVersMac
            compteur = 0 // nouvelle session : l'anti-rejeu de la centrale repart de zéro
            liaison?.surveillerFermeture()
        } catch { throw ErreurSimulateurIPhone.verificationEchouee }
    }

    /// Étape 3 : envoie une alerte fictive signée et chiffrée (`0x05`). La centrale ne répond pas à cette trame.
    ///
    /// - Parameter niveau: `info` ou `alerte` (`critique` serait refusé par la centrale).
    /// - Throws: `ErreurSimulateurIPhone.connexionCoupee` si la centrale a coupé la connexion.
    public func envoyerAlerte(niveau: NiveauAlerte) async throws {
        guard let liaison = liaison, let cleSession = cleSessionVersMac else { throw ErreurSimulateurIPhone.etapeHorsSequence }
        guard !liaison.estFermee else { throw ErreurSimulateurIPhone.connexionCoupee }
        // Données fictives : identifiant haché aléatoire, aucune donnée réelle.
        let alerte = Alerte(
            niveau: niveau,
            idHache: Data((0..<Alerte.tailleAttendueIdHache).map { _ in UInt8.random(in: 0...255) }),
            balayagesRefs: [UUID(), UUID()]
        )
        compteur += 1
        do {
            let evenement = try ServiceEvenementsSignesCrypto.creerEvenementSigne(
                alerte: alerte, compteur: compteur, signataire: SignataireMemoireP256(clePrivee: cleIdentite)
            )
            let bloc = try ServiceEvenementsSignesCrypto.encoderEtChiffrerEvenementCoteIPhone(
                evenement: evenement, cleSessionIPhoneVersMac: cleSession
            )
            try await liaison.envoyer(try CadrageTrameTCP.encapsuler(type: .blocChiffre, corps: bloc))
        } catch let erreur as ErreurSimulateurIPhone {
            throw erreur
        } catch { throw ErreurSimulateurIPhone.verificationEchouee }
    }

    /// Reconnexion après une coupure : nouvelle connexion TCP, nouveau canal (clés de session neuves, compteur remis à 1).
    /// L'appairage doit avoir été fait et confirmé avant.
    public func reconnecter() async throws {
        guard cleIdentiteMac != nil else { throw ErreurSimulateurIPhone.etapeHorsSequence }
        _ = try await ouvrirConnexion()
        try await ouvrirCanal()
    }

    /// Ferme la connexion.
    public func arreter() {
        liaison?.annuler()
        liaison = nil
    }
}
#endif
