import Foundation

/// Random byte source (injectable for deterministic tests).
public typealias RandomBytes = (_ count: Int) -> [UInt8]

public func systemRandomBytes(_ count: Int) -> [UInt8] {
    var rng = SystemRandomNumberGenerator()
    return (0..<count).map { _ in UInt8.random(in: 0...255, using: &rng) }
}

/// Drives the PPP session over SSTP data packets: LCP → MS-CHAPv2 → IPCP, then
/// passes IP packets through. I/O-free: it consumes inbound frames and emits
/// outbound frames and lifecycle events.
public final class PPPEngine {

    public struct Config {
        public let userName: String
        public let password: String
        public let mru: UInt16
        public init(userName: String, password: String, mru: UInt16 = 1400) {
            self.userName = userName
            self.password = password
            self.mru = mru
        }
    }

    public enum Output: Equatable {
        case sendFrame(PPPFrame)
        /// Auth succeeded; HLAK ready for the SSTP crypto binding.
        case authenticated(hlak: [UInt8])
        case ipConfigured(IPCPConfig)
        /// An inbound IP packet (protocol 0x0021) to deliver to the tunnel.
        case inboundIP([UInt8])
        case failed(PPPError)
    }

    private let config: Config
    private let random: RandomBytes

    private let lcp: LCPNegotiator
    private var ipcp: IPCPNegotiator?
    private var lcpWasOpen = false
    private var authenticated = false
    private var ipConfigured = false
    private var chapBundle: CHAP.ResponseBundle?

    public init(config: Config, random: @escaping RandomBytes = systemRandomBytes) {
        self.config = config
        self.random = random
        let magic = random(4).withUnsafeBytes { $0.load(as: UInt32.self) }
        self.lcp = LCPNegotiator(mru: config.mru, magic: magic)
    }

    /// Begin PPP by sending the initial LCP Configure-Request.
    public func start() -> [Output] {
        lcp.start().map { Output.sendFrame($0) }
    }

    /// Feed one inbound PPP frame (the payload of an SSTP data packet).
    public func receive(frameBytes: [UInt8]) -> [Output] {
        do {
            let frame = try PPPFrame.decode(frameBytes)
            return try route(frame)
        } catch {
            return [.failed((error as? PPPError) ?? .malformed("\(error)"))]
        }
    }

    private func route(_ frame: PPPFrame) throws -> [Output] {
        switch PPP.Proto(rawValue: frame.proto) {
        case .lcp:
            return try handleLCP(frame.info)
        case .chap:
            return try handleCHAP(frame.info)
        case .ipcp:
            return try handleIPCP(frame.info)
        case .ip:
            return [.inboundIP(frame.info)]
        default:
            return [] // ignore unsupported protocols (e.g. IPv6CP) — could send Protocol-Reject
        }
    }

    // MARK: LCP

    private func handleLCP(_ info: [UInt8]) throws -> [Output] {
        let packet = try PPPControlPacket.decode(info)
        let step = try lcp.process(packet)
        var outputs = step.frames.map { Output.sendFrame($0) }
        if step.terminated {
            outputs.append(.failed(.negotiationFailed("LCP terminated by server")))
            return outputs
        }
        if lcp.opened && !lcpWasOpen {
            lcpWasOpen = true
            // For MS-CHAPv2 the server is the authenticator and sends the
            // Challenge unprompted once LCP is open; nothing to send here.
        }
        return outputs
    }

    // MARK: CHAP (MS-CHAPv2)

    private func handleCHAP(_ info: [UInt8]) throws -> [Output] {
        let packet = try PPPControlPacket.decode(info)
        switch CHAP.Code(rawValue: packet.code) {
        case .challenge:
            let challenge = try CHAP.parseChallenge(info)
            let bundle = CHAP.buildResponse(challenge: challenge,
                                            userName: config.userName,
                                            password: config.password,
                                            peerChallenge: random(16))
            chapBundle = bundle
            return [.sendFrame(bundle.frame)]

        case .success:
            guard let bundle = chapBundle else {
                return [.failed(.unexpected("CHAP Success without a pending response"))]
            }
            // Verify the server's authenticator response when present.
            if case .success(let authResp) = try CHAP.parseResult(info) {
                let expected = bundle.expectedAuthenticatorResponse
                if authResp.uppercased() != expected.uppercased() && !authResp.isEmpty && authResp.hasPrefix("S=") {
                    return [.failed(.authenticationFailed("Server authenticator response mismatch"))]
                }
            }
            authenticated = true
            let hlak = SstpCryptoBinding.clientHLAK(masterSendKey: bundle.masterSendKey,
                                                    masterReceiveKey: bundle.masterReceiveKey)
            // After auth, start IPCP.
            let ipcp = IPCPNegotiator()
            self.ipcp = ipcp
            var outputs: [Output] = [.authenticated(hlak: hlak)]
            outputs.append(contentsOf: ipcp.start().map { Output.sendFrame($0) })
            return outputs

        case .failure:
            if case .failure(let message) = try CHAP.parseResult(info) {
                return [.failed(.authenticationFailed(message))]
            }
            return [.failed(.authenticationFailed("CHAP failure"))]

        default:
            return []
        }
    }

    // MARK: IPCP

    private func handleIPCP(_ info: [UInt8]) throws -> [Output] {
        guard let ipcp else { return [] }
        let packet = try PPPControlPacket.decode(info)
        let step = try ipcp.process(packet)
        var outputs = step.frames.map { Output.sendFrame($0) }
        if step.terminated {
            outputs.append(.failed(.negotiationFailed("IPCP terminated by server")))
            return outputs
        }
        if ipcp.opened && !ipConfigured {
            ipConfigured = true
            outputs.append(.ipConfigured(ipcp.config))
        }
        return outputs
    }

    /// Wrap an outbound IP packet (from the tunnel) into a PPP frame.
    public func encapsulateOutboundIP(_ packet: [UInt8]) -> PPPFrame {
        PPPFrame(proto: .ip, info: packet)
    }
}
