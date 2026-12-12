//
//  ServicePositionCoreLocation.swift
//  IOSBluetoothTracker
//

import CoreLocation
import Foundation

/// Vrai service de position, basé sur CoreLocation (IOS-7).
///
/// - Une seule lecture par demande (`requestLocation`), jamais `startUpdatingLocation` : pas de suivi continu.
/// - Permission « quand l'app est utilisée » seulement, demandée au premier relevé, donc au moment du besoin.
/// - Précision demandée : 100 m, suffisante pour comparer des lieux et plus respectueuse de la vie privée.
/// - Aucune écriture, aucun log : la position n'est jamais affichée ni journalisée (I2).
///
/// Le gestionnaire est créé sur le thread principal : CoreLocation y appelle donc le délégué,
/// ce qui permet `MainActor.assumeIsolated` (même approche que `ServiceBalayageBluetooth`).
@MainActor
final class ServicePositionCoreLocation: NSObject, ServicePosition, CLLocationManagerDelegate {
    private let gestionnaire = CLLocationManager()
    /// Lecture en cours, ou `nil`. Une seule à la fois.
    private var attente: CheckedContinuation<PositionBalayage?, Never>?
    /// Tâche qui met fin à la lecture si le délai est dépassé.
    private var delai: Task<Void, Never>?
    /// `true` une fois `requestLocation()` appelé pour la lecture en cours (évite un double appel).
    private var lectureDemandee = false

    override init() {
        super.init()
        gestionnaire.delegate = self
        gestionnaire.desiredAccuracy = kCLLocationAccuracyHundredMeters
    }

    /// Relève la position une fois (voir `ServicePosition`).
    /// - Parameter delaiMax: durée maximale d'attente, en secondes (bornée par `Attente`).
    /// - Returns: la position, ou `nil` (permission refusée, échec, délai dépassé, annulation, ou lecture déjà en cours).
    func lireUnePosition(delaiMax: TimeInterval) async -> PositionBalayage? {
        guard attente == nil else { return nil }
        // Si la tâche est annulée (contrôle impossible), on libère tout de suite pour ne pas bloquer la lecture suivante.
        return await withTaskCancellationHandler {
            await withCheckedContinuation { continuation in
                attente = continuation
                lectureDemandee = false
                delai = Task { [weak self] in
                    try? await Attente.dormir(secondes: delaiMax)
                    self?.terminer(avec: nil)
                }
                demarrer()
            }
        } onCancel: {
            Task { @MainActor [weak self] in self?.terminer(avec: nil) }
        }
    }

    /// Selon la permission actuelle : demande la permission, lance la lecture, ou abandonne.
    private func demarrer() {
        switch gestionnaire.authorizationStatus {
        case .notDetermined:
            // La suite arrive dans `locationManagerDidChangeAuthorization`.
            gestionnaire.requestWhenInUseAuthorization()
        case .authorizedWhenInUse, .authorizedAlways:
            demanderLaLecture()
        case .denied, .restricted:
            terminer(avec: nil)
        @unknown default:
            // Échec en sécurité : un état inconnu n'autorise rien.
            terminer(avec: nil)
        }
    }

    /// Lance l'unique lecture de la demande en cours.
    private func demanderLaLecture() {
        guard attente != nil, !lectureDemandee else { return }
        lectureDemandee = true
        gestionnaire.requestLocation()
    }

    /// Termine la lecture en cours (une seule fois) et libère le délai.
    /// - Parameter position: résultat à renvoyer, `nil` en cas d'échec.
    private func terminer(avec position: PositionBalayage?) {
        guard let continuation = attente else { return }
        attente = nil
        lectureDemandee = false
        delai?.cancel()
        delai = nil
        continuation.resume(returning: position)
    }

    // MARK: - CLLocationManagerDelegate

    /// Appelé quand la permission change (réponse de l'utilisateur) et aussi à la création du gestionnaire.
    nonisolated func locationManagerDidChangeAuthorization(_ manager: CLLocationManager) {
        MainActor.assumeIsolated {
            guard attente != nil else { return }
            switch manager.authorizationStatus {
            case .authorizedWhenInUse, .authorizedAlways:
                demanderLaLecture()
            case .denied, .restricted:
                terminer(avec: nil)
            default:
                break // `.notDetermined` : on attend encore la réponse de l'utilisateur.
            }
        }
    }

    /// Reçoit la position. Une mesure sans précision valide (négative) est ignorée.
    nonisolated func locationManager(_ manager: CLLocationManager, didUpdateLocations locations: [CLLocation]) {
        MainActor.assumeIsolated {
            guard let derniere = locations.last, derniere.horizontalAccuracy >= 0 else {
                terminer(avec: nil)
                return
            }
            terminer(avec: PositionBalayage(
                latitude: derniere.coordinate.latitude,
                longitude: derniere.coordinate.longitude
            ))
        }
    }

    /// Échec de la lecture : aucune position, et surtout aucun détail dans les logs (I2).
    nonisolated func locationManager(_ manager: CLLocationManager, didFailWithError error: Error) {
        MainActor.assumeIsolated {
            terminer(avec: nil)
        }
    }
}
