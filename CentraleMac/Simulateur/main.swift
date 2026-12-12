import Foundation
import CentraleMacCore
import SimulateurKit

// Simulateur d'iPhone pour la démonstration (PR E de MAC-8). Ce n'est PAS du code iPhone : il joue, depuis le Mac, le rôle
// de l'iPhone contre la vraie centrale. Données fictives uniquement. Voir `docs/securite/PROTOCOLE.md`.
//
// Usage : 1) lancer la centrale avec `swift run CentraleMacApp --demo` ; 2) afficher le QR code (bouton d'appairage) ;
//         3) lancer `swift run SimulateurIPhone` dans un autre terminal ; 4) suivre les instructions affichées.

/// Écrit une ligne de suivi dans le terminal (jamais de clé, ni de contenu d'alerte).
func dire(_ texte: String) {
    print(texte)
    fflush(stdout)
}

/// Attend une seconde (sans API postérieure à celles de la cible).
func pause(secondes: Double) async {
    try? await Task.sleep(nanoseconds: UInt64(secondes * 1_000_000_000))
}

/// Délai entre deux alertes : doit rester sous 10 s, sinon la centrale coupe la connexion inactive (PROTOCOLE.md §8).
let intervalleAlertesSecondes = 3.0

func executer() async {
    // 1. Lecture du QR depuis le fichier écrit par la centrale en mode --demo (attend jusqu'à 60 s).
    let url = CommandLine.arguments.count > 1 ? URL(fileURLWithPath: CommandLine.arguments[1]) : ExportQRDemo.urlParDefaut
    dire("Lecture du QR code de la centrale… (lancer la centrale avec --demo et afficher le QR)")
    var charge: ChargeUtileQRAppairage?
    for _ in 0..<60 {
        charge = ExportQRDemo.lire(depuis: url)
        if charge != nil { break }
        await pause(secondes: 1)
    }
    guard let chargeQR = charge else {
        dire("QR introuvable ou invalide : relancer la centrale avec --demo, puis afficher le QR code.")
        return
    }
    let simulateur = SimulateurIPhone(charge: chargeQR)

    // 2. Appairage : le code court doit être identique à celui de la centrale (étape humaine S4).
    do {
        let code = try await simulateur.appairer()
        dire("Appairage : code court de l'iPhone simulé = \(code)")
        dire("Comparer avec le code affiché par la centrale, cliquer sur « Confirmer » sur le Mac, puis appuyer sur Entrée ici.")
        _ = readLine()
        // La centrale coupe une connexion qui n'a pas envoyé de trame valide en 10 s (PROTOCOLE.md §8) : la comparaison
        // des codes par un humain dure plus longtemps. On ouvre donc une connexion neuve pour le canal, comme le ferait
        // un vrai iPhone après la confirmation.
        try await simulateur.reconnecter()
        dire("Canal chiffré ouvert. Envoi d'une alerte fictive toutes les \(Int(intervalleAlertesSecondes)) s (Ctrl-C pour arrêter).")
    } catch {
        dire("Échec de l'appairage ou du canal : \(error)")
        return
    }

    // 3. Alertes fictives en boucle, avec reconnexion si la centrale coupe (délai de 10 s, rejet, redémarrage).
    var numero = 0
    while true {
        numero += 1
        let niveau: NiveauAlerte = numero % 2 == 0 ? .alerte : .info
        do {
            try await simulateur.envoyerAlerte(niveau: niveau)
            dire("Alerte \(numero) envoyée (niveau \(niveau.rawValue)).")
        } catch {
            dire("Connexion perdue (\(error)). Reconnexion…")
            do {
                try await simulateur.reconnecter()
                dire("Reconnecté, nouveau canal ouvert.")
            } catch {
                dire("Reconnexion impossible : \(error). Nouvel essai dans 3 s.")
            }
        }
        await pause(secondes: intervalleAlertesSecondes)
    }
}

// Point d'entrée : `main.swift` exécute le code de premier niveau ; on attend la fin de la tâche asynchrone.
let sortie = DispatchSemaphore(value: 0)
Task {
    await executer()
    sortie.signal()
}
sortie.wait()
