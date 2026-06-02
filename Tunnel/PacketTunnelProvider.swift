import NetworkExtension
import SstpCore
import os.log

/// The Network Extension that implements SSTP. It establishes the TLS/SSTP/PPP
/// session via `SstpCore` and bridges IP packets between the negotiated tunnel
/// and the system `packetFlow`.
final class PacketTunnelProvider: NEPacketTunnelProvider, @unchecked Sendable {

    private let log = Logger(subsystem: "com.sstpclient.app.tunnel", category: "tunnel")
    private var session: SstpSession?
    private var runTask: Task<Void, Never>?
    private var startCompletion: ((Error?) -> Void)?

    override func startTunnel(options: [String: NSObject]?, completionHandler: @escaping (Error?) -> Void) {
        guard let proto = protocolConfiguration as? NETunnelProviderProtocol,
              let config = proto.providerConfiguration,
              let host = config[ProviderKeys.host] as? String,
              let username = config[ProviderKeys.username] as? String else {
            completionHandler(TunnelError.badConfiguration)
            return
        }

        let port = UInt16((config[ProviderKeys.port] as? Int) ?? 443)
        let trustRaw = (config[ProviderKeys.trustMode] as? String) ?? "customCA"
        let certDER = (config[ProviderKeys.certificateDER] as? Data).map { [UInt8]($0) }

        guard let passwordRef = proto.passwordReference,
              let password = Keychain.password(forReference: passwordRef) else {
            completionHandler(TunnelError.missingPassword)
            return
        }

        let trustMode = Self.trustMode(raw: trustRaw, certDER: certDER)
        let transport = TLSConnection(host: host, port: port, trustMode: trustMode)
        self.startCompletion = completionHandler

        let callbacks = SstpSessionCallbacks(
            onIPConfigured: { [weak self] cfg in self?.applyNetworkSettings(cfg, serverHost: host) },
            onInboundIP: { [weak self] packet in self?.writeInbound(packet) },
            onConnected: { [weak self] in self?.log.info("SSTP control connected") },
            onError: { [weak self] error in self?.fail(error) },
            onDisconnect: { [weak self] in self?.log.info("SSTP session disconnected") })

        let session = SstpSession(
            transport: transport,
            config: .init(host: host, userName: username, password: password,
                          correlationId: UUID().uuidString),
            callbacks: callbacks)
        self.session = session

        runTask = Task {
            do {
                try await transport.start()
                await session.run()
            } catch {
                self.fail(error)
            }
        }
    }

    override func stopTunnel(with reason: NEProviderStopReason, completionHandler: @escaping () -> Void) {
        log.info("stopTunnel reason=\(reason.rawValue, privacy: .public)")
        runTask?.cancel()
        Task { await session?.stop(); completionHandler() }
    }

    // MARK: Network settings + packet bridge

    private func applyNetworkSettings(_ cfg: IPCPConfig, serverHost: String) {
        let settings = NEPacketTunnelNetworkSettings(tunnelRemoteAddress: serverHost)

        let ip = IPCPConfig.ipString(cfg.address)
        let ipv4 = NEIPv4Settings(addresses: [ip], subnetMasks: ["255.255.255.255"])
        ipv4.includedRoutes = [NEIPv4Route.default()]
        settings.ipv4Settings = ipv4

        var dnsServers = [String]()
        if let p = cfg.primaryDNS { dnsServers.append(IPCPConfig.ipString(p)) }
        if let s = cfg.secondaryDNS { dnsServers.append(IPCPConfig.ipString(s)) }
        if !dnsServers.isEmpty { settings.dnsSettings = NEDNSSettings(servers: dnsServers) }

        settings.mtu = 1400

        setTunnelNetworkSettings(settings) { [weak self] error in
            guard let self else { return }
            if let error {
                self.fail(error)
                return
            }
            self.log.info("tunnel up, ip=\(ip, privacy: .public)")
            self.startCompletion?(nil)
            self.startCompletion = nil
            self.readOutboundPackets()
        }
    }

    private func readOutboundPackets() {
        packetFlow.readPackets { [weak self] packets, _ in
            guard let self else { return }
            Task {
                for packet in packets {
                    await self.session?.sendOutboundIP([UInt8](packet))
                }
            }
            self.readOutboundPackets()
        }
    }

    private func writeInbound(_ packet: [UInt8]) {
        packetFlow.writePackets([Data(packet)], withProtocols: [NSNumber(value: AF_INET)])
    }

    private func fail(_ error: Error) {
        log.error("tunnel error: \(error.localizedDescription, privacy: .public)")
        if let completion = startCompletion {
            completion(error)
            startCompletion = nil
        } else {
            cancelTunnelWithError(error)
        }
    }

    private static func trustMode(raw: String, certDER: [UInt8]?) -> TLSConnection.TrustMode {
        switch raw {
        case "system": return .system
        case "pinnedLeaf": return certDER.map { .pinnedLeaf(der: $0) } ?? .system
        case "allowAny": return .allowAny
        default: return certDER.map { .customCA(der: $0) } ?? .system
        }
    }
}

enum TunnelError: Error, LocalizedError {
    case badConfiguration
    case missingPassword

    var errorDescription: String? {
        switch self {
        case .badConfiguration: return "Неверная конфигурация туннеля"
        case .missingPassword: return "Не найден пароль в Keychain"
        }
    }
}
