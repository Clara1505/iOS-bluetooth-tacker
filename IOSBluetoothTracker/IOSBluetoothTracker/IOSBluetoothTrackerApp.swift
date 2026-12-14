//
//  IOSBluetoothTrackerApp.swift
//  IOSBluetoothTracker
//
//  Created by Guest User on 24/11/2026.
//

import SwiftUI

@main
struct IOSBluetoothTrackerApp: App {
    /// Construit une seule fois (TRU-6). `nil` si la liste ou la clé est inutilisable : tout appareil est alors inconnu,
    /// et les écrans de la liste de confiance ne sont pas proposés.
    private let services = CompositionApp.creerServices()
    /// Service de position (IOS-7) : une seule lecture au moment d'un contrôle.
    private let servicePosition = ServicePositionCoreLocation()
    /// Liaison avec la centrale Mac : appairage par QR code, envoi des alertes d'un contrôle. Rien n'est enregistré.
    @StateObject private var liaison = LiaisonCentraleVueModele()
    /// Fenêtre blanche posée quand l'app quitte le premier plan : couvre aussi les feuilles (TRU-4, menace I3).
    @StateObject private var masquage = MasquageApp()

    var body: some Scene {
        WindowGroup {
            BalayageVue(
                service: ServiceBalayageBluetooth(),
                verificateur: services?.verificateur,
                servicePosition: servicePosition,
                liaison: liaison,
                listeDeConfiance: services
            )
                .masquerApercuMultitache()
                .onAppear { masquage.fenetre.demarrer() }
        }
    }
}

/// Porte la `FenetreMasquage` de l'app (un `StateObject` garde la même instance pendant toute la vie de l'app).
final class MasquageApp: ObservableObject {
    let fenetre = FenetreMasquage()
}
