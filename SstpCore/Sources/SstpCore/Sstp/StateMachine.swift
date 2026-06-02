import Foundation

/// Client-side SSTP control-plane state machine ([MS-SSTP] §3.2). This is pure
/// logic: it consumes events and emits actions, with no I/O, so the handshake
/// sequencing can be unit-tested deterministically. The transport layer and the
/// PPP engine drive it via `handle(_:)`.
public final class SstpControlStateMachine {

    public enum State: Equatable {
        case idle
        case connectRequestSent   // sent Call Connect Request, awaiting Ack
        case awaitingPPP          // got Ack + crypto binding request, PPP running
        case connected            // sent Call Connected
        case disconnected
    }

    public enum Event {
        case start
        case received(SstpControlMessage)
        /// PPP authentication finished; HLAK derived from the negotiated keys.
        case pppAuthenticated(hlak: [UInt8])
        case disconnect
    }

    public enum Action: Equatable {
        case send(SstpControlMessage)
        case startPPP
        case connected
        case failed(String)
        case terminate
    }

    public private(set) var state: State = .idle

    /// DER bytes of the server's TLS leaf certificate (for crypto binding).
    private let serverCertificateDER: [UInt8]

    // Captured from the Call Connect Ack.
    private var nonce: [UInt8]?
    private var hashProtocol: Sstp.HashProtocol?

    public init(serverCertificateDER: [UInt8]) {
        self.serverCertificateDER = serverCertificateDER
    }

    public func handle(_ event: Event) -> [Action] {
        switch (state, event) {

        case (.idle, .start):
            state = .connectRequestSent
            return [.send(SstpControl.callConnectRequest())]

        case (.connectRequestSent, .received(let msg)):
            return handleInConnectRequestSent(msg)

        case (.awaitingPPP, .received(let msg)):
            return handleControlWhileConnected(msg)

        case (.awaitingPPP, .pppAuthenticated(let hlak)):
            return completeWithCryptoBinding(hlak: hlak)

        case (.connected, .received(let msg)):
            return handleControlWhileConnected(msg)

        case (_, .disconnect):
            state = .disconnected
            return [.send(SstpControl.callDisconnect()), .terminate]

        default:
            return []
        }
    }

    private func handleInConnectRequestSent(_ msg: SstpControlMessage) -> [Action] {
        guard msg.messageType == Sstp.MessageType.callConnectAck.rawValue else {
            if msg.messageType == Sstp.MessageType.callConnectNak.rawValue {
                state = .disconnected
                return [.failed("Server rejected Call Connect Request (NAK)"), .terminate]
            }
            return []
        }
        guard let attr = msg.attribute(.cryptoBindingRequest),
              let req = try? CryptoBindingRequest(attributeValue: attr.value) else {
            state = .disconnected
            return [.failed("Call Connect Ack missing crypto binding request"), .terminate]
        }
        nonce = req.nonce
        hashProtocol = req.preferredHash
        state = .awaitingPPP
        return [.startPPP]
    }

    private func completeWithCryptoBinding(hlak: [UInt8]) -> [Action] {
        guard let nonce, let hashProtocol else {
            state = .disconnected
            return [.failed("Internal: missing nonce/hash before crypto binding"), .terminate]
        }
        let binding = SstpCryptoBinding.makeBinding(hash: hashProtocol,
                                                    hlak: hlak,
                                                    nonce: nonce,
                                                    certificateDER: serverCertificateDER)
        state = .connected
        return [.send(SstpControl.callConnected(cryptoBinding: binding)), .connected]
    }

    private func handleControlWhileConnected(_ msg: SstpControlMessage) -> [Action] {
        switch msg.messageType {
        case Sstp.MessageType.echoRequest.rawValue:
            return [.send(SstpControl.echoResponse())]
        case Sstp.MessageType.callDisconnect.rawValue,
             Sstp.MessageType.callAbort.rawValue:
            state = .disconnected
            return [.terminate]
        default:
            return []
        }
    }
}
