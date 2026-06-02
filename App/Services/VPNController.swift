import Foundation
import NetworkExtension
import Combine

/// Installs and controls the SSTP VPN configuration through the system VPN
/// machinery, so the profile appears in System Settings → VPN and can be
/// toggled like any native VPN.
@MainActor
final class VPNController: ObservableObject {
    /// Must match the Network Extension target's bundle identifier.
    static let providerBundleID = "com.sstpclient.app.tunnel"

    @Published private(set) var status: NEVPNStatus = .invalid
    @Published var lastError: String?

    private var manager: NETunnelProviderManager?
    private var statusObserver: NSObjectProtocol?

    init() {
        Task { await loadManager() }
    }

    // MARK: Loading

    func loadManager() async {
        do {
            let managers = try await NETunnelProviderManager.loadAllFromPreferences()
            let mgr = managers.first ?? NETunnelProviderManager()
            self.manager = mgr
            observe(mgr)
            self.status = mgr.connection.status
        } catch {
            lastError = error.localizedDescription
        }
    }

    private func observe(_ mgr: NETunnelProviderManager) {
        if let statusObserver { NotificationCenter.default.removeObserver(statusObserver) }
        statusObserver = NotificationCenter.default.addObserver(
            forName: .NEVPNStatusDidChange, object: mgr.connection, queue: .main) { [weak self] _ in
            Task { @MainActor in self?.status = mgr.connection.status }
        }
    }

    // MARK: Configuration

    /// Persist the profile into the system VPN configuration.
    func save(profile: Profile, password: String) async {
        guard profile.isValid else { lastError = "Профиль заполнен не полностью"; return }

        let mgr = manager ?? NETunnelProviderManager()
        Keychain.setPassword(password, account: profile.username)
        let passwordRef = Keychain.passwordReference(account: profile.username)

        let proto = NETunnelProviderProtocol()
        proto.providerBundleIdentifier = Self.providerBundleID
        proto.serverAddress = profile.server
        proto.passwordReference = passwordRef

        var providerConfig: [String: Any] = [
            ProviderKeys.host: profile.server,
            ProviderKeys.port: Int(profile.port),
            ProviderKeys.username: profile.username,
            ProviderKeys.trustMode: profile.trustMode.rawValue,
        ]
        if let der = profile.certificateDER {
            providerConfig[ProviderKeys.certificateDER] = der
        }
        proto.providerConfiguration = providerConfig

        mgr.protocolConfiguration = proto
        mgr.localizedDescription = profile.name
        mgr.isEnabled = true

        do {
            try await mgr.saveToPreferences()
            try await mgr.loadFromPreferences() // reload to get a valid connection
            self.manager = mgr
            observe(mgr)
            self.status = mgr.connection.status
            lastError = nil
        } catch {
            lastError = error.localizedDescription
        }
    }

    // MARK: Control

    func connect() {
        guard let mgr = manager else { lastError = "Сначала сохраните профиль"; return }
        do {
            try mgr.connection.startVPNTunnel()
        } catch {
            lastError = error.localizedDescription
        }
    }

    func disconnect() {
        manager?.connection.stopVPNTunnel()
    }

    var isConnected: Bool { status == .connected }
    var isBusy: Bool { status == .connecting || status == .disconnecting || status == .reasserting }
}
