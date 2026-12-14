//
//  SessionCentrale.swift
//  IOSBluetoothTracker
//

import AntiTraceurPartage
import CryptoKit
import Foundation

/// Erreurs d'une session iPhone → centrale.
enum ErreurSessionCentrale: Error, Equatable {
    /// L'étape demandée n'est pas possible maintenant (par exemple le canal avant l'appairage).
    case etapeHorsSequence
    /// Le niveau `critique` est réservé à la centrale : l'iPhone n'envoie que `info` et `alerte`.
    case niveauInterdit
    /// La réponse de la centrale n'a pas le type ou le format attendu.
    case reponseInvalide
    /// La réponse de la centrale n'est pas authentique (empreinte du QR, nonce, preuve ou signature incorrects).
    case verificationEchouee
    /// La signature de l'iPhone a échoué (clé de la Secure Enclave inutilisable).
    case signatureImpossible
    /// La clé d'identité de l'iPhone n'a pas pu être créée (Secure Enclave ou Keychain indisponible).
    case identiteIndisponible
    /// Erreur de connexion avec la centrale (hors délai, coupée, injoignable).
    case transport(ErreurClientCentrale)
}

/// Session de l'iPhone avec la centrale Mac : appairage, canal chiffré, alertes signées (`docs/securite/PROTOCOLE.md`).
///
/// Ce code **n'invente aucune cryptographie** : il enchaîne les fonctions « côté iPhone » de la bibliothèque partagée
/// `AntiTraceurPartage` (relues par Aida) et le client TCP de `ClientCentrale`. L'ordre des étapes est celui du simulateur
/// de la centrale (`SimulateurIPhone`) :
/// 1. `appairer()` : `0x01` (demande signée par la clé d'identité), `0x02` (preuve du Mac) ; renvoie le code court ;
/// 2. l'utilisateur compare les codes et **confirme sur le Mac** ;
/// 3. `ouvrirCanal()` : nouvelle connexion, `0x03` (clé éphémère signée), `0x04` (clés de session) ;
/// 4. `envoyerAlerte(_:)` : `0x05` (événement signé, chiffré AES-GCM, compteur strictement croissant).
///
/// Rien n'est écrit sur le disque par cette classe : les clés de session et la clé publique du Mac restent en mémoire.
/// La clé d'identité (Secure Enclave) n'est elle aussi gardée qu'en mémoire (`ServiceIdentiteIPhone`) : rien de persistant.
@MainActor
final class SessionCentrale {
    /// Délai maximal d'attente d'une réponse de la centrale (elle répond tout de suite), en secondes.
    static let delaiReponseSecondes: TimeInterval = 5

    private let charge: ChargeUtileQRAppairage
    private let identite: ServiceIdentiteIPhone
    private let fabriqueClient: () -> ClientCentrale
    private let maintenant: () -> Date

    private var client: ClientCentrale?
    private var signataire: (any SignataireIdentite)?
    private var cleIdentiteMac: P256.Signing.PublicKey?
    private var cleSessionVersMac: SymmetricKey?
    private var compteur: UInt64 = 0
    /// Instant de la dernière trame authentifiée acceptée par la centrale (`0x03` ou `0x05`) : elle seule réarme son délai.
    private var derniereTrameEnvoyee: Date?

    /// - Parameters:
    ///   - charge: contenu validé du QR de la centrale (adresse, port, empreinte de la clé du Mac, nonce).
    ///   - identite: gestion de la clé d'identité de l'iPhone (Secure Enclave).
    ///   - fabriqueClient: crée un client TCP par connexion (le vrai en production, un faux dans les tests).
    ///   - maintenant: horloge (remplaçable dans les tests).
    init(
        charge: ChargeUtileQRAppairage,
        identite: ServiceIdentiteIPhone,
        fabriqueClient: @escaping () -> ClientCentrale = { ClientCentraleReseau() },
        maintenant: @escaping () -> Date = { Date() }
    ) {
        self.maintenant = maintenant
        self.charge = charge
        self.identite = identite
        self.fabriqueClient = fabriqueClient
    }

    /// Vrai si une connexion existe et n'a pas été coupée.
    var estConnectee: Bool {
        guard let client else { return false }
        return !client.estFermee
    }

    /// Vrai une fois le canal chiffré ouvert (les alertes peuvent partir).
    var canalOuvert: Bool { cleSessionVersMac != nil }

    // MARK: - Étape 1 : appairage

    /// Appairage : envoie la demande signée (`0x01`) et vérifie la réponse du Mac (`0x02`).
    ///
    /// Crée une **nouvelle clé d'identité** (l'ancienne est supprimée). Vérifie, dans l'ordre : nonce du QR,
    /// empreinte SHA-256 de la clé du Mac contre celle du QR (protection contre l'homme du milieu, S1), signature du Mac.
    /// - Returns: le code court à six chiffres, à comparer avec celui affiché par la centrale (S4).
    /// - Throws: `ErreurSessionCentrale` ; la connexion est fermée en cas d'échec.
    func appairer() async throws -> String {
        terminer()
        let nouvelleIdentite: any SignataireIdentite
        do {
            nouvelleIdentite = try identite.nouvelleIdentitePourAppairage()
        } catch {
            throw ErreurSessionCentrale.identiteIndisponible
        }
        let connexion = try await connecter()
        do {
            let cleBrute = nouvelleIdentite.clePublique.rawRepresentation
            let preuve = try signer(nouvelleIdentite, ServiceAppairageCrypto.construireDonneesPreuveIPhone(
                nonceAppairage: charge.nonceAppairage,
                empreinteClePubliqueMac: charge.empreinteClePubliqueMac,
                clePubliqueIPhoneBrute: cleBrute
            ))
            let demande = DemandeAppairageIPhone(
                clePubliqueIPhoneBrute: cleBrute,
                nonceAppairage: charge.nonceAppairage,
                signaturePreuveIPhone: preuve
            )
            let corps = try await echanger(
                connexion, type: .demandeAppairage, corps: encoder(demande), reponseAttendue: .reponseAppairage
            )
            guard let reponse = try? JSONDecoder().decode(ReponseAppairageMac.self, from: corps) else {
                throw ErreurSessionCentrale.reponseInvalide
            }
            let verification: (clePubliqueMac: P256.Signing.PublicKey, codeCourt: String, empreinteMutuelleHex: String)
            do {
                verification = try ServiceAppairageCrypto.verifierReponseMacCoteIPhone(
                    reponse: reponse, chargeQR: charge, clePubliqueIPhoneBrute: cleBrute
                )
            } catch {
                throw ErreurSessionCentrale.verificationEchouee
            }
            signataire = nouvelleIdentite
            cleIdentiteMac = verification.clePubliqueMac
            return verification.codeCourt
        } catch {
            fermerConnexion()
            throw error
        }
    }

    // MARK: - Étape 2 : canal chiffré

    /// Ouvre le canal chiffré sur une **nouvelle connexion** : `0x03` (clé éphémère signée) puis `0x04`.
    ///
    /// À appeler **après** la confirmation du code court sur le Mac (sinon la centrale coupe la connexion), et aussi
    /// pour se reconnecter après une coupure : les clés de session sont neuves et le compteur repart de 1.
    /// - Throws: `ErreurSessionCentrale` ; la connexion est fermée en cas d'échec.
    func ouvrirCanal() async throws {
        guard let cleMac = cleIdentiteMac, let signataire else { throw ErreurSessionCentrale.etapeHorsSequence }
        cleSessionVersMac = nil
        compteur = 0
        let connexion = try await connecter()
        do {
            let cleEphemere = P256.KeyAgreement.PrivateKey()
            let cleEphemereBrute = cleEphemere.publicKey.rawRepresentation
            let signature = try signer(signataire, ServiceCanalChiffreCrypto.construireDonneesSignatureECDHIPhone(
                clePubliqueEphemeralIPhoneBrute: cleEphemereBrute,
                clePubliqueIdentiteMacBrute: cleMac.rawRepresentation
            ))
            let message = MessageEchangeECDHIPhone(
                clePubliqueEphemeralIPhoneBrute: cleEphemereBrute,
                signatureIdentiteIPhone: signature
            )
            let corps = try await echanger(
                connexion, type: .echangeECDHIPhone, corps: encoder(message), reponseAttendue: .reponseECDHMac
            )
            guard let reponse = try? JSONDecoder().decode(ReponseEchangeECDHMac.self, from: corps) else {
                throw ErreurSessionCentrale.reponseInvalide
            }
            do {
                let cles = try ServiceCanalChiffreCrypto.finaliserCanalCoteIPhone(
                    reponseMac: reponse,
                    clePriveeEphemeralIPhone: cleEphemere,
                    clePubliqueIdentiteMac: cleMac,
                    clePubliqueIdentiteIPhoneBrute: signataire.clePublique.rawRepresentation
                )
                cleSessionVersMac = cles.cleIPhoneVersMac
            } catch {
                throw ErreurSessionCentrale.verificationEchouee
            }
            // Après `0x04` la centrale n'envoie plus rien : on surveille seulement sa fermeture.
            connexion.surveillerFermeture()
            derniereTrameEnvoyee = maintenant()
        } catch {
            fermerConnexion()
            throw error
        }
    }

    // MARK: - Étape 3 : alertes

    /// Envoie une alerte signée et chiffrée (`0x05`). La centrale ne répond pas à cette trame.
    ///
    /// Le compteur augmente de 1 à chaque alerte (anti-rejeu) ; il repart de 1 à chaque nouveau canal.
    /// - Parameter alerte: alerte de niveau `info` ou `alerte`.
    /// - Throws: `ErreurSessionCentrale.niveauInterdit` pour `critique`, `.etapeHorsSequence` si le canal n'est pas
    ///   ouvert, `.transport(.connexionCoupee)` si la centrale a coupé la connexion.
    func envoyerAlerte(_ alerte: Alerte) async throws {
        guard alerte.niveau != .critique else { throw ErreurSessionCentrale.niveauInterdit }
        guard let client, let signataire, let cleSession = cleSessionVersMac else {
            throw ErreurSessionCentrale.etapeHorsSequence
        }
        guard !client.estFermee else { throw ErreurSessionCentrale.transport(.connexionCoupee) }
        compteur += 1
        let bloc: Data
        do {
            let evenement = try ServiceEvenementsSignesCrypto.creerEvenementSigne(
                alerte: alerte, compteur: compteur, signataire: signataire
            )
            bloc = try ServiceEvenementsSignesCrypto.encoderEtChiffrerEvenementCoteIPhone(
                evenement: evenement, cleSessionIPhoneVersMac: cleSession
            )
        } catch {
            throw ErreurSessionCentrale.signatureImpossible
        }
        try await envoyer(client, type: .blocChiffre, corps: bloc)
        derniereTrameEnvoyee = maintenant()
    }

    /// Secondes écoulées depuis la dernière trame authentifiée envoyée, ou `nil` si aucun canal n'est ouvert.
    var secondesDepuisDerniereTrame: TimeInterval? {
        derniereTrameEnvoyee.map { maintenant().timeIntervalSince($0) }
    }

    /// Délai d'inactivité de la centrale : 10 s sans trame authentifiée et elle coupe la connexion (`PROTOCOLE.md`).
    /// On rouvre le canal dès 8 s, avec une marge pour la latence réseau.
    static let seuilInactiviteSecondes: TimeInterval = 8

    /// Rouvre le canal si la dernière trame date de plus de 8 s, **avant** un envoi.
    ///
    /// Sans cela, la centrale peut avoir coupé la connexion juste avant l'envoi : l'iPhone croirait avoir envoyé
    /// et l'alerte serait perdue sans erreur. Ne fait rien si le canal n'est pas ouvert ou si la trame est récente.
    /// - Throws: les erreurs de `ouvrirCanal()` (connexion impossible, vérification échouée…).
    func rafraichirCanalSiInactif() async throws {
        guard canalOuvert, let derniere = derniereTrameEnvoyee else { return }
        if maintenant().timeIntervalSince(derniere) > Self.seuilInactiviteSecondes {
            try await ouvrirCanal()
        }
    }

    // MARK: - Fin

    /// Ferme la connexion mais garde l'appairage : `ouvrirCanal()` peut se reconnecter.
    func fermerConnexion() {
        client?.fermer()
        client = nil
        cleSessionVersMac = nil
        compteur = 0
        derniereTrameEnvoyee = nil
    }

    /// Termine la session : ferme la connexion et oublie l'appairage, les clés de session et la clé d'identité.
    func terminer() {
        fermerConnexion()
        signataire = nil
        cleIdentiteMac = nil
        identite.supprimer()
    }

    // MARK: - Privé

    /// Ouvre une nouvelle connexion vers l'adresse et le port du QR (remplace la précédente).
    private func connecter() async throws -> ClientCentrale {
        client?.fermer()
        let nouveau = fabriqueClient()
        do {
            try await nouveau.ouvrir(hote: charge.adresseHote, port: charge.port)
        } catch let erreur as ErreurClientCentrale {
            throw ErreurSessionCentrale.transport(erreur)
        } catch {
            throw ErreurSessionCentrale.transport(.connexionImpossible)
        }
        client = nouveau
        return nouveau
    }

    /// Envoie une trame, en traduisant les erreurs du client.
    private func envoyer(_ connexion: ClientCentrale, type: TypeTrame, corps: Data) async throws {
        do {
            try await connexion.envoyer(type: type, corps: corps)
        } catch let erreur as ErreurClientCentrale {
            throw ErreurSessionCentrale.transport(erreur)
        } catch {
            // Corps hors des bornes du type : ne peut venir que d'un défaut interne, jamais d'une donnée externe.
            throw ErreurSessionCentrale.reponseInvalide
        }
    }

    /// Envoie une trame et lit la réponse attendue.
    private func echanger(
        _ connexion: ClientCentrale, type: TypeTrame, corps: Data, reponseAttendue: TypeTrame
    ) async throws -> Data {
        try await envoyer(connexion, type: type, corps: corps)
        let reponse: (type: TypeTrame, corps: Data)
        do {
            reponse = try await connexion.recevoir(delaiSecondes: Self.delaiReponseSecondes)
        } catch let erreur as ErreurClientCentrale {
            throw ErreurSessionCentrale.transport(erreur)
        } catch {
            throw ErreurSessionCentrale.reponseInvalide
        }
        guard reponse.type == reponseAttendue else { throw ErreurSessionCentrale.reponseInvalide }
        return reponse.corps
    }

    /// Signe avec la clé d'identité (Secure Enclave). Une erreur de signature est toujours `signatureImpossible`.
    private func signer(_ signataire: any SignataireIdentite, _ donnees: Data) throws -> Data {
        do {
            return try signataire.signer(donnees).rawRepresentation
        } catch {
            throw ErreurSessionCentrale.signatureImpossible
        }
    }

    /// JSON du protocole : clés triées (PROTOCOLE.md §1).
    private func encoder<T: Encodable>(_ valeur: T) throws -> Data {
        let encodeur = JSONEncoder()
        encodeur.outputFormatting = [.sortedKeys]
        do {
            return try encodeur.encode(valeur)
        } catch {
            throw ErreurSessionCentrale.reponseInvalide
        }
    }
}
