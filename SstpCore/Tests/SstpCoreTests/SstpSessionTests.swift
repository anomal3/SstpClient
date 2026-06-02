import XCTest
@testable import SstpCore

/// Drives the whole stack in-process: a scripted server delivers the SSTP/PPP
/// messages a MikroTik server would send, and we assert the client reaches the
/// IP-configured state.
final class SstpSessionTests: XCTestCase {

    /// Scripted transport: replays a queue of server→client byte blobs and
    /// records what the client sent.
    actor MockTransport: SstpTransport {
        nonisolated let serverCertificateDER: [UInt8] = Array("server-cert-DER".utf8)
        private var inbound: [[UInt8]]
        private(set) var sent: [[UInt8]] = []

        init(inbound: [[UInt8]]) { self.inbound = inbound }

        func send(_ bytes: [UInt8]) async throws { sent.append(bytes) }

        func receive() async throws -> [UInt8] {
            guard !inbound.isEmpty else { throw SstpSessionError.terminated("script exhausted") }
            return inbound.removeFirst()
        }

        nonisolated func close() {}
    }

    final class Recorder: @unchecked Sendable {
        private let lock = NSLock()
        private var _config: IPCPConfig?
        var config: IPCPConfig? { lock.lock(); defer { lock.unlock() }; return _config }
        func set(_ c: IPCPConfig) { lock.lock(); _config = c; lock.unlock() }
    }

    // Server-frame builders.
    private func sstpControl(_ m: SstpControlMessage) -> [UInt8] { SstpCodec.encode(.control(m)) }
    private func sstpData(_ frame: PPPFrame) -> [UInt8] { SstpCodec.encode(.data(frame.encode())) }
    private func ctrl(_ proto: PPP.Proto, _ code: UInt8, _ id: UInt8, _ data: [UInt8]) -> PPPFrame {
        PPPFrame(proto: proto, info: PPPControlPacket(code: code, identifier: id, data: data).encode())
    }
    private func opts(_ o: [PPPOption]) -> [UInt8] { PPPOption.encodeList(o) }

    func testEndToEndReachesIPConfigured() async throws {
        // Call Connect Ack with a crypto binding request (SHA-256, fixed nonce).
        let nonce = (0..<32).map { UInt8($0) }
        let cbReq = SstpAttribute(id: .cryptoBindingRequest, value: [0, 0, 0] + [0x03] + nonce)
        let ack = SstpControlMessage(type: .callConnectAck, attributes: [cbReq])

        let auth = Bytes.fromHex("5B 5D 7C 7D 7B 3F 2F 3E 3C 2C 60 21 32 26 26 28")
        let chapChallenge: [UInt8] = [16] + auth + Array("mikrotik".utf8)

        let script: [[UInt8]] = [
            Array("HTTP/1.1 200\r\n\r\n".utf8),
            sstpControl(ack),
            // LCP: server's request, then ack of ours (id 1)
            sstpData(ctrl(.lcp, PPP.Code.configureRequest.rawValue, 1, opts([
                PPPOption(type: 1, value: [0x05, 0xDC]),
                PPPOption(type: 3, value: [0xC2, 0x23, 0x81]),
                PPPOption(type: 5, value: [9, 9, 9, 9]),
            ]))),
            sstpData(ctrl(.lcp, PPP.Code.configureAck.rawValue, 1, opts([
                PPPOption(type: 1, value: [0x05, 0x78]),
                PPPOption(type: 5, value: [0xAB, 0xAB, 0xAB, 0xAB]),
            ]))),
            // CHAP challenge then success
            sstpData(ctrl(.chap, CHAP.Code.challenge.rawValue, 9, chapChallenge)),
            sstpData(ctrl(.chap, CHAP.Code.success.rawValue, 9, Array("M=OK".utf8))),
            // IPCP: nak assigning address/DNS (id 1), ack resend (id 2), server's own request
            sstpData(ctrl(.ipcp, PPP.Code.configureNak.rawValue, 1, opts([
                PPPOption(type: 3, value: [10, 8, 0, 42]),
                PPPOption(type: 129, value: [8, 8, 8, 8]),
                PPPOption(type: 131, value: [1, 1, 1, 1]),
            ]))),
            sstpData(ctrl(.ipcp, PPP.Code.configureAck.rawValue, 2, opts([
                PPPOption(type: 3, value: [10, 8, 0, 42]),
                PPPOption(type: 129, value: [8, 8, 8, 8]),
                PPPOption(type: 131, value: [1, 1, 1, 1]),
            ]))),
            sstpData(ctrl(.ipcp, PPP.Code.configureRequest.rawValue, 1, opts([
                PPPOption(type: 3, value: [10, 8, 0, 1]),
            ]))),
        ]

        let transport = MockTransport(inbound: script)
        let recorder = Recorder()
        let configured = expectation(description: "ipConfigured")

        let callbacks = SstpSessionCallbacks(
            onIPConfigured: { cfg in recorder.set(cfg); configured.fulfill() },
            onInboundIP: { _ in },
            onConnected: {},
            onError: { _ in },
            onDisconnect: {})

        let det: RandomBytes = { Array(repeating: 0xAB, count: $0) }
        let session = SstpSession(
            transport: transport,
            config: .init(host: "vpn.example.com", userName: "User",
                          password: "clientPass", correlationId: "TEST"),
            callbacks: callbacks,
            random: det)

        Task { await session.run() }
        await fulfillment(of: [configured], timeout: 5)

        XCTAssertEqual(recorder.config?.addressString, "10.8.0.42")
        XCTAssertEqual(recorder.config?.primaryDNS, [8, 8, 8, 8])
    }
}
