import Foundation

/// LCP negotiation (RFC 1661) for the client side. We propose a minimal set of
/// options (MRU, Magic-Number) and acknowledge the server's request, learning
/// which authentication protocol it requires.
public final class LCPNegotiator {

    enum OptionType: UInt8 {
        case mru = 1
        case authProtocol = 3
        case magicNumber = 5
        case pfc = 7
        case acfc = 8
    }

    public enum AuthProtocol: Equatable {
        case chapMSv2
        case pap
        case other(UInt16)
    }

    private let mru: UInt16
    private let magic: UInt32
    private var reqId: UInt8

    public private(set) var sentRequestAcked = false
    public private(set) var ackedPeerRequest = false
    public private(set) var peerAuthProtocol: AuthProtocol?

    public var opened: Bool { sentRequestAcked && ackedPeerRequest }

    public init(mru: UInt16 = 1400, magic: UInt32, startId: UInt8 = 1) {
        self.mru = mru
        self.magic = magic
        self.reqId = startId
    }

    private func configureRequestOptions() -> [PPPOption] {
        var w = ByteWriter(); w.writeU16(mru)
        let mruOpt = PPPOption(type: OptionType.mru.rawValue, value: w.bytes)
        var m = ByteWriter(); m.writeU32(magic)
        let magicOpt = PPPOption(type: OptionType.magicNumber.rawValue, value: m.bytes)
        return [mruOpt, magicOpt]
    }

    public func start() -> [PPPFrame] {
        [makeRequest()]
    }

    private func makeRequest() -> PPPFrame {
        let data = PPPOption.encodeList(configureRequestOptions())
        let packet = PPPControlPacket(code: .configureRequest, identifier: reqId, data: data)
        return PPPFrame(proto: .lcp, info: packet.encode())
    }

    public struct Step {
        public var frames: [PPPFrame] = []
        public var terminated = false
    }

    public func process(_ packet: PPPControlPacket) throws -> Step {
        var step = Step()
        switch PPP.Code(rawValue: packet.code) {
        case .configureRequest:
            step.frames.append(try handlePeerRequest(packet))
        case .configureAck:
            if packet.identifier == reqId { sentRequestAcked = true }
        case .configureNak, .configureReject:
            // We only send MRU+Magic; if the server objects, drop to its terms by
            // resending without the rejected options.
            reqId &+= 1
            step.frames.append(makeRequest())
        case .terminateRequest:
            let ack = PPPControlPacket(code: .terminateAck, identifier: packet.identifier, data: [])
            step.frames.append(PPPFrame(proto: .lcp, info: ack.encode()))
            step.terminated = true
        case .echoRequest:
            var w = ByteWriter(); w.writeU32(magic)
            let reply = PPPControlPacket(code: .echoReply, identifier: packet.identifier, data: w.bytes)
            step.frames.append(PPPFrame(proto: .lcp, info: reply.encode()))
        default:
            break
        }
        return step
    }

    private func handlePeerRequest(_ packet: PPPControlPacket) throws -> PPPFrame {
        let options = try PPPOption.parseList(packet.data)
        var rejected = [PPPOption]()

        for opt in options {
            switch OptionType(rawValue: opt.type) {
            case .mru, .magicNumber, .pfc, .acfc:
                continue // acceptable
            case .authProtocol:
                peerAuthProtocol = parseAuthProtocol(opt.value)
                continue
            case .none:
                rejected.append(opt) // unknown ⇒ reject
            }
        }

        if !rejected.isEmpty {
            let data = PPPOption.encodeList(rejected)
            let rej = PPPControlPacket(code: .configureReject, identifier: packet.identifier, data: data)
            return PPPFrame(proto: .lcp, info: rej.encode())
        }

        ackedPeerRequest = true
        let ack = PPPControlPacket(code: .configureAck, identifier: packet.identifier, data: packet.data)
        return PPPFrame(proto: .lcp, info: ack.encode())
    }

    private func parseAuthProtocol(_ value: [UInt8]) -> AuthProtocol {
        guard value.count >= 2 else { return .other(0) }
        let proto = (UInt16(value[0]) << 8) | UInt16(value[1])
        switch proto {
        case PPP.Proto.chap.rawValue:
            // value[2] is the algorithm; 0x81 = MS-CHAPv2.
            if value.count >= 3 && value[2] == 0x81 { return .chapMSv2 }
            return .other(proto)
        case PPP.Proto.pap.rawValue:
            return .pap
        default:
            return .other(proto)
        }
    }
}
