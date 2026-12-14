// Remplace `ErreurLecteurQR` de `LecteurQRCode.swift` (UIKit, caméra : non compilable sur le Mac). Même définition.
enum ErreurLecteurQR: Error, Equatable {
    case permissionRefusee
    case cameraIndisponible
}
