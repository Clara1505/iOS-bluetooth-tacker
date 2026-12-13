//
//  IOSBluetoothTrackerApp.swift
//  IOSBluetoothTracker
//
//  Created by Guest User on 24/11/2026.
//

import SwiftUI

@main
struct IOSBluetoothTrackerApp: App {
      /// Construit une seule fois (TRU-6). `nil` si la liste ou la clé est inutilisable : tout appareil est alors inconnu.
    private let verificateur = CompositionApp.creerVerificateur()
    /// Service de position (IOS-7) : une seule lecture au moment d'un contrôle.
    private let servicePosition = ServicePositionCoreLocation()
    /// Liaison avec la centrale Mac : appairage par QR code, envoi des alertes d'un contrôle. Rien n'est enregistré.
    @StateObject private var liaison = LiaisonCentraleVueModele()

    var body: some Scene {
        WindowGroup {
    // Liste de confiance pas encore passée : il manque le hacheur HMAC-SHA256 (TRU-6, relu par Aida).
            BalayageVue(
                service: ServiceBalayageBluetooth(),
                verificateur: verificateur,
                servicePosition: servicePosition,
                liaison: liaison
            )
                .masquerApercuMultitache()
        }
    }
}