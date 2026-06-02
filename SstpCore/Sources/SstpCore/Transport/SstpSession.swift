import Foundation

/// Abstracts the TLS byte transport so the session logic is testable with a mock
/// and reusable with a real `NWConnection` in the Network Extension.
public protocol SstpTransport: Sendable {
    /// DER bytes of the server's TLS leaf certificate (available post-handshake).
    var serverCertificateDER: [UInt8] { get }
    func send(_ bytes: [UInt8]) async throws
    /// Next chunk of bytes from the server. Throws on close/error.
    func receive() async throws -> [UInt8]
    func close()
}

public struct SstpSessionConfig: Sendable {
    public let host: String
    public let userName: String
    public let password: String
    public let correlationId: String
    public let mru: UInt16

    public init(host: String, userName: String, password: String,
                correlationId: String, mru: UInt16 = 1400) {
        self.host = host
        self.userName = userName
        self.password = password
        self.correlationId = correlationId
        self.mru = mru
    }
}

public struct SstpSessionCallbacks: Sendable {
    public var onIPConfigured: @Sendable (IPCPConfig) -> Void
    public var onInboundIP: @Sendable ([UInt8]) -> Void
    public var onConnected: @Sendable () -> Void
    public var onError: @Sendable (Error) -> Void
    public var onDisconnect: @Sendable () -> Void

    public init(onIPConfigured: @escaping @Sendable (IPCPConfig) -> Void,
                onInboundIP: @escaping @Sendable ([UInt8]) -> Void,
                onConnected: @escaping @Sendable () -> Void = {},
                onError: @escaping @Sendable (Error) -> Void = { _ in },
                onDisconnect: @escaping @Sendable () -> Void = {}) {
        self.onIPConfigured = onIPConfigured
        self.onInboundIP = onInboundIP
        self.onConnected = onConnected
        self.onError = onError
        self.onDisconnect = onDisconnect
    }
}

public enum SstpSessionError: Error, Equatable {
    case handshakeFailed(String)
    case terminated(String)
}

/// Orchestrates one SSTP session: HTTP handshake → SSTP control negotiation →
/// PPP (LCP/MS-CHAPv2/IPCP) → data phase, bridging IP packets to the tunnel.
public actor SstpSession {
    private let transport: SstpTransport
    private let config: SstpSessionConfig
    private let callbacks: SstpSessionCallbacks
    private let random: RandomBytes

    private var parser = SstpStreamParser()
    private var stateMachine: SstpControlStateMachine!
    private var pppEngine: PPPEngine!
    private var finished = false

    public init(transport: SstpTransport,
                config: SstpSessionConfig,
                callbacks: SstpSessionCallbacks,
                random: @escaping RandomBytes = systemRandomBytes) {
        self.transport = transport
        self.config = config
        self.callbacks = callbacks
        self.random = random
    }

    /// Run the full session until it terminates or throws.
    public func run() async {
        do {
            try await handshakeHTTP()
            try await startNegotiation()
            try await receiveLoop()
        } catch {
            callbacks.onError(error)
            transport.close()
            callbacks.onDisconnect()
        }
    }

    /// Encapsulate an outbound IP packet from the tunnel and send it.
    public func sendOutboundIP(_ packet: [UInt8]) async {
        guard !finished, pppEngine != nil else { return }
        let frame = pppEngine.encapsulateOutboundIP(packet)
        try? await sendData(frame.encode())
    }

    public func stop() {
        finished = true
        transport.close()
    }

    // MARK: HTTP

    private func handshakeHTTP() async throws {
        let request = SstpHTTP.duplexPostRequest(host: config.host, correlationId: config.correlationId)
        try await transport.send(request)

        var buffer = [UInt8]()
        while true {
            let scan = SstpHTTP.scanForHeaderEnd(buffer)
            if scan.isComplete {
                try SstpHTTP.validate(responseHeaders: Array(buffer[0..<scan.headerByteCount]))
                // Any bytes past the headers belong to the SSTP stream.
                let leftover = Array(buffer[scan.headerByteCount...])
                if !leftover.isEmpty { parser.append(leftover) }
                return
            }
            let chunk = try await transport.receive()
            if chunk.isEmpty { throw SstpHTTP.HandshakeError.incompleteResponse }
            buffer.append(contentsOf: chunk)
        }
    }

    // MARK: SSTP negotiation

    private func startNegotiation() async throws {
        stateMachine = SstpControlStateMachine(serverCertificateDER: transport.serverCertificateDER)
        pppEngine = PPPEngine(config: .init(userName: config.userName,
                                            password: config.password,
                                            mru: config.mru),
                              random: random)
        try await execute(stateMachine.handle(.start))
    }

    private func receiveLoop() async throws {
        while !finished {
            let chunk = try await transport.receive()
            if chunk.isEmpty { throw SstpSessionError.terminated("connection closed") }
            parser.append(chunk)
            for packet in try parser.drain() {
                try await handlePacket(packet)
            }
        }
    }

    private func handlePacket(_ packet: SstpPacket) async throws {
        switch packet {
        case .control(let message):
            try await execute(stateMachine.handle(.received(message)))
        case .data(let payload):
            try await handlePPP(pppEngine.receive(frameBytes: payload))
        }
    }

    // MARK: Action / output execution

    private func execute(_ actions: [SstpControlStateMachine.Action]) async throws {
        for action in actions {
            switch action {
            case .send(let message):
                try await sendControl(message)
            case .startPPP:
                try await handlePPP(pppEngine.start())
            case .connected:
                callbacks.onConnected()
            case .failed(let reason):
                throw SstpSessionError.handshakeFailed(reason)
            case .terminate:
                finished = true
                throw SstpSessionError.terminated("server disconnect")
            }
        }
    }

    private func handlePPP(_ outputs: [PPPEngine.Output]) async throws {
        for output in outputs {
            switch output {
            case .sendFrame(let frame):
                try await sendData(frame.encode())
            case .authenticated(let hlak):
                try await execute(stateMachine.handle(.pppAuthenticated(hlak: hlak)))
            case .ipConfigured(let cfg):
                callbacks.onIPConfigured(cfg)
            case .inboundIP(let pkt):
                callbacks.onInboundIP(pkt)
            case .failed(let error):
                throw error
            }
        }
    }

    private func sendControl(_ message: SstpControlMessage) async throws {
        try await transport.send(SstpCodec.encode(.control(message)))
    }

    private func sendData(_ frameBytes: [UInt8]) async throws {
        try await transport.send(SstpCodec.encode(.data(frameBytes)))
    }
}
