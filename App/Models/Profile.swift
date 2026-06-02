import Foundation

/// How the client validates the server's TLS certificate.
enum TrustMode: String, Codable, CaseIterable, Identifiable {
    case system          // standard CA validation
    case customCA        // trust a user-imported CA (typical for MikroTik)
    case pinnedLeaf      // pin the exact server certificate
    case allowAny        // accept any (insecure; first-use only)

    var id: String { rawValue }

    var label: String {
        switch self {
        case .system: return "Системный (доверенный CA)"
        case .customCA: return "Импортированный CA (MikroTik)"
        case .pinnedLeaf: return "Пиннинг сертификата"
        case .allowAny: return "Принимать любой (небезопасно)"
        }
    }
}

/// A connection profile. The password is never stored here — it lives in the
/// Keychain and is referenced from the VPN configuration.
struct Profile: Codable, Equatable {
    var name: String = "SSTP VPN"
    var server: String = ""
    var port: UInt16 = 443
    var username: String = ""
    var trustMode: TrustMode = .customCA
    /// DER bytes of the imported CA (customCA) or pinned leaf (pinnedLeaf).
    var certificateDER: Data?

    var isValid: Bool {
        !server.isEmpty && !username.isEmpty &&
        (trustMode == .system || trustMode == .allowAny || certificateDER != nil)
    }
}

/// Keys shared between the app and the tunnel provider via `providerConfiguration`.
enum ProviderKeys {
    static let host = "host"
    static let port = "port"
    static let username = "username"
    static let trustMode = "trustMode"
    static let certificateDER = "certificateDER"
}
