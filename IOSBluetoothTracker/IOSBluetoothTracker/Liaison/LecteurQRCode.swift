//
//  LecteurQRCode.swift
//  IOSBluetoothTracker
//

import AVFoundation
import SwiftUI
import UIKit

/// Erreurs du lecteur de QR code.
enum ErreurLecteurQR: Error, Equatable {
    /// L'utilisateur a refusé l'accès à la caméra (ou il est restreint).
    case permissionRefusee
    /// Pas de caméra utilisable (par exemple dans le simulateur).
    case cameraIndisponible
}

/// Vue SwiftUI qui affiche la caméra et rend le contenu du premier QR code valide lu.
///
/// La permission caméra n'est demandée qu'à l'affichage de cette vue, au moment du scan (CLAUDE.md §5).
/// **Hypothèse non testée** : le scan fonctionne sur l'iPhone 7 (iOS 15.8.7). La caméra n'existe pas dans le simulateur.
struct LecteurQRCodeVue: UIViewControllerRepresentable {
    /// Appelé une seule fois, avec les octets du premier QR code de taille valide.
    let surCodeLu: (Data) -> Void
    /// Appelé si la caméra n'est pas utilisable.
    let surErreur: (ErreurLecteurQR) -> Void

    func makeUIViewController(context: Context) -> ControleurCameraQR {
        ControleurCameraQR(surCodeLu: surCodeLu, surErreur: surErreur)
    }

    func updateUIViewController(_ controleur: ControleurCameraQR, context: Context) {}
}

/// Contrôleur UIKit de la caméra (AVFoundation, disponible depuis iOS 7).
final class ControleurCameraQR: UIViewController, AVCaptureMetadataOutputObjectsDelegate {
    private let surCodeLu: (Data) -> Void
    private let surErreur: (ErreurLecteurQR) -> Void
    private let session = AVCaptureSession()
    private let fileSession = DispatchQueue(label: "camera-qr")
    private var couchePrevisualisation: AVCaptureVideoPreviewLayer?
    private var dejaLu = false

    init(surCodeLu: @escaping (Data) -> Void, surErreur: @escaping (ErreurLecteurQR) -> Void) {
        self.surCodeLu = surCodeLu
        self.surErreur = surErreur
        super.init(nibName: nil, bundle: nil)
    }

    required init?(coder: NSCoder) {
        // Ce contrôleur n'est jamais créé par un storyboard.
        return nil
    }

    override func viewDidLoad() {
        super.viewDidLoad()
        view.backgroundColor = .black
        demanderPermissionPuisConfigurer()
    }

    override func viewDidLayoutSubviews() {
        super.viewDidLayoutSubviews()
        couchePrevisualisation?.frame = view.bounds
    }

    override func viewWillDisappear(_ animated: Bool) {
        super.viewWillDisappear(animated)
        arreter()
    }

    /// Demande la permission caméra si elle ne l'a pas été, puis configure la session.
    private func demanderPermissionPuisConfigurer() {
        switch AVCaptureDevice.authorizationStatus(for: .video) {
        case .authorized:
            configurer()
        case .notDetermined:
            AVCaptureDevice.requestAccess(for: .video) { [weak self] accorde in
                DispatchQueue.main.async {
                    if accorde { self?.configurer() } else { self?.surErreur(.permissionRefusee) }
                }
            }
        default:
            surErreur(.permissionRefusee)
        }
    }

    /// Branche la caméra arrière sur un détecteur de QR codes et affiche l'aperçu.
    private func configurer() {
        guard let camera = AVCaptureDevice.default(for: .video),
              let entree = try? AVCaptureDeviceInput(device: camera),
              session.canAddInput(entree) else {
            surErreur(.cameraIndisponible)
            return
        }
        session.addInput(entree)
        let sortie = AVCaptureMetadataOutput()
        guard session.canAddOutput(sortie) else {
            surErreur(.cameraIndisponible)
            return
        }
        session.addOutput(sortie)
        sortie.setMetadataObjectsDelegate(self, queue: .main)
        // À définir après `addOutput` : seuls les QR codes nous intéressent.
        sortie.metadataObjectTypes = [.qr]

        let couche = AVCaptureVideoPreviewLayer(session: session)
        couche.videoGravity = .resizeAspectFill
        couche.frame = view.bounds
        view.layer.addSublayer(couche)
        couchePrevisualisation = couche

        // `startRunning` bloque : hors du fil principal.
        fileSession.async { [session] in session.startRunning() }
    }

    private func arreter() {
        fileSession.async { [session] in
            if session.isRunning { session.stopRunning() }
        }
    }

    func metadataOutput(
        _ output: AVCaptureMetadataOutput,
        didOutput metadataObjects: [AVMetadataObject],
        from connection: AVCaptureConnection
    ) {
        guard !dejaLu else { return }
        for objet in metadataObjects {
            guard let code = objet as? AVMetadataMachineReadableCodeObject,
                  let texte = code.stringValue,
                  let octets = ValidationTexteQR.valider(texte) else { continue }
            dejaLu = true // un seul QR est rendu, même si la caméra en voit plusieurs d'affilée
            arreter()
            surCodeLu(octets)
            return
        }
    }
}
