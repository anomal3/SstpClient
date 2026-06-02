import Foundation

/// Negotiated IP configuration produced by IPCP.
public struct IPCPConfig: Equatable {
    public let address: [UInt8]        // 4 bytes
    public let primaryDNS: [UInt8]?    // 4 bytes
    public let secondaryDNS: [UInt8]?  // 4 bytes

    public var addressString: String { IPCPConfig.ipString(address) }

    public static func ipString(_ b: [UInt8]) -> String {
        b.map(String.init).joined(separator: ".")
    }
}

/// IPCP negotiation (RFC 1332). We request an address and DNS servers (0.0.0.0)
/// and let the server assign them via Configure-Nak.
public final class IPCPNegotiator {

    enum OptionType: UInt8 {
        case ipAddress = 3
        case primaryDNS = 129
        case secondaryDNS = 131
    }

    private var reqId: UInt8
    private var requestedIP: [UInt8] = [0, 0, 0, 0]
    private var primaryDNS: [UInt8] = [0, 0, 0, 0]
    private var secondaryDNS: [UInt8] = [0, 0, 0, 0]
    private var omitPrimaryDNS = false
    private var omitSecondaryDNS = false

    public private(set) var sentRequestAcked = false
    public private(set) var ackedPeerRequest = false

    public var opened: Bool { sentRequestAcked && ackedPeerRequest }

    public var config: IPCPConfig {
        IPCPConfig(address: requestedIP,
                   primaryDNS: primaryDNS == [0, 0, 0, 0] ? nil : primaryDNS,
                   secondaryDNS: secondaryDNS == [0, 0, 0, 0] ? nil : secondaryDNS)
    }

    public init(startId: UInt8 = 1) {
        self.reqId = startId
    }

    private func requestOptions() -> [PPPOption] {
        var options = [PPPOption(type: OptionType.ipAddress.rawValue, value: requestedIP)]
        if !omitPrimaryDNS {
            options.append(PPPOption(type: OptionType.primaryDNS.rawValue, value: primaryDNS))
        }
        if !omitSecondaryDNS {
            options.append(PPPOption(type: OptionType.secondaryDNS.rawValue, value: secondaryDNS))
        }
        return options
    }

    private func makeRequest() -> PPPFrame {
        let data = PPPOption.encodeList(requestOptions())
        let packet = PPPControlPacket(code: .configureRequest, identifier: reqId, data: data)
        return PPPFrame(proto: .ipcp, info: packet.encode())
    }

    public func start() -> [PPPFrame] { [makeRequest()] }

    public struct Step {
        public var frames: [PPPFrame] = []
        public var terminated = false
    }

    public func process(_ packet: PPPControlPacket) throws -> Step {
        var step = Step()
        switch PPP.Code(rawValue: packet.code) {
        case .configureRequest:
            // Accept whatever address the server proposes for its own end.
            ackedPeerRequest = true
            let ack = PPPControlPacket(code: .configureAck, identifier: packet.identifier, data: packet.data)
            step.frames.append(PPPFrame(proto: .ipcp, info: ack.encode()))

        case .configureAck:
            if packet.identifier == reqId { sentRequestAcked = true }

        case .configureNak:
            applyValues(from: packet.data)
            reqId &+= 1
            step.frames.append(makeRequest())

        case .configureReject:
            // Drop DNS options the server doesn't grok but keep requesting the address.
            applyReject(packet.data)
            reqId &+= 1
            step.frames.append(makeRequest())

        case .terminateRequest:
            let ack = PPPControlPacket(code: .terminateAck, identifier: packet.identifier, data: [])
            step.frames.append(PPPFrame(proto: .ipcp, info: ack.encode()))
            step.terminated = true

        default:
            break
        }
        return step
    }

    private func applyValues(from data: [UInt8]) {
        guard let options = try? PPPOption.parseList(data) else { return }
        for opt in options where opt.value.count == 4 {
            switch OptionType(rawValue: opt.type) {
            case .ipAddress: requestedIP = opt.value
            case .primaryDNS: primaryDNS = opt.value
            case .secondaryDNS: secondaryDNS = opt.value
            case .none: break
            }
        }
    }

    private func applyReject(_ data: [UInt8]) {
        guard let options = try? PPPOption.parseList(data) else { return }
        for opt in options {
            if opt.type == OptionType.primaryDNS.rawValue { omitPrimaryDNS = true }
            if opt.type == OptionType.secondaryDNS.rawValue { omitSecondaryDNS = true }
        }
    }
}
