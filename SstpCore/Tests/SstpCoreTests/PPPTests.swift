import XCTest
@testable import SstpCore

final class PPPTests: XCTestCase {

    // MARK: Wire formats

    func testPPPFrameRoundTrip() throws {
        let frame = PPPFrame(proto: .lcp, info: [0x01, 0x02, 0x00, 0x04])
        let encoded = frame.encode()
        XCTAssertEqual(Array(encoded.prefix(4)), [0xFF, 0x03, 0xC0, 0x21])
        let decoded = try PPPFrame.decode(encoded)
        XCTAssertEqual(decoded, frame)
    }

    func testPPPFrameDecodeWithCompression() throws {
        // ACFC (no FF 03) + PFC (single-octet protocol 0x21 == IP).
        let decoded = try PPPFrame.decode([0x21, 0xDE, 0xAD])
        XCTAssertEqual(decoded.proto, PPP.Proto.ip.rawValue)
        XCTAssertEqual(decoded.info, [0xDE, 0xAD])
    }

    func testOptionsRoundTrip() throws {
        let opts = [PPPOption(type: 1, value: [0x05, 0xDC]), PPPOption(type: 5, value: [1, 2, 3, 4])]
        let encoded = PPPOption.encodeList(opts)
        XCTAssertEqual(try PPPOption.parseList(encoded), opts)
    }

    // MARK: MS-CHAPv2 over CHAP — RFC 2759 vector

    func testCHAPResponseStructure() throws {
        let auth = Bytes.fromHex("5B 5D 7C 7D 7B 3F 2F 3E 3C 2C 60 21 32 26 26 28")
        let peer = Bytes.fromHex("21 40 23 24 25 5E 26 2A 28 29 5F 2B 3A 33 7C 7E")
        let challenge = CHAP.Challenge(identifier: 7, authenticatorChallenge: auth, name: "server")

        let bundle = CHAP.buildResponse(challenge: challenge, userName: "User",
                                        password: "clientPass", peerChallenge: peer)

        // NT-Response must match the RFC 2759 §9.2 vector.
        XCTAssertEqual(bundle.ntResponse.hexString,
                       "82309ecd8d708b5ea08faa3981cd8354423311 4a3d85d6df".replacingOccurrences(of: " ", with: ""))

        // Decode the response frame and check the 49-byte value layout.
        let packet = try PPPControlPacket.decode(bundle.frame.info)
        XCTAssertEqual(packet.code, CHAP.Code.response.rawValue)
        XCTAssertEqual(packet.identifier, 7)
        XCTAssertEqual(Int(packet.data[0]), 49) // Value-Size
        let value = Array(packet.data[1..<50])
        XCTAssertEqual(Array(value[0..<16]), peer)                 // PeerChallenge
        XCTAssertEqual(Array(value[16..<24]), [UInt8](repeating: 0, count: 8)) // Reserved
        XCTAssertEqual(Array(value[24..<48]), bundle.ntResponse)   // NT-Response
        XCTAssertEqual(value[48], 0x00)                            // Flags
        XCTAssertEqual(String(decoding: packet.data[50...], as: UTF8.self), "User")
    }

    // MARK: Full negotiation simulation

    private func lcpFrame(code: PPP.Code, id: UInt8, options: [PPPOption]) -> [UInt8] {
        let pkt = PPPControlPacket(code: code, identifier: id, data: PPPOption.encodeList(options))
        return PPPFrame(proto: .lcp, info: pkt.encode()).encode()
    }

    private func ipcpFrame(code: PPP.Code, id: UInt8, options: [PPPOption]) -> [UInt8] {
        let pkt = PPPControlPacket(code: code, identifier: id, data: PPPOption.encodeList(options))
        return PPPFrame(proto: .ipcp, info: pkt.encode()).encode()
    }

    private func chapFrame(code: CHAP.Code, id: UInt8, data: [UInt8]) -> [UInt8] {
        let pkt = PPPControlPacket(code: code.rawValue, identifier: id, data: data)
        return PPPFrame(proto: .chap, info: pkt.encode()).encode()
    }

    func testFullNegotiation() throws {
        let det: RandomBytes = { Array(repeating: 0xAB, count: $0) }
        let engine = PPPEngine(config: .init(userName: "User", password: "clientPass"), random: det)

        // start → LCP Configure-Request
        let started = engine.start()
        XCTAssertEqual(started.count, 1)

        // Server LCP Configure-Request (MRU, Auth=MS-CHAPv2, Magic)
        let serverLCPReq = lcpFrame(code: .configureRequest, id: 1, options: [
            PPPOption(type: 1, value: [0x05, 0xDC]),
            PPPOption(type: 3, value: [0xC2, 0x23, 0x81]),
            PPPOption(type: 5, value: [1, 2, 3, 4]),
        ])
        let o1 = engine.receive(frameBytes: serverLCPReq)
        XCTAssertTrue(o1.contains(where: { if case .sendFrame = $0 { return true }; return false }))

        // Server Acks our LCP request (id 1) → LCP opens
        _ = engine.receive(frameBytes: lcpFrame(code: .configureAck, id: 1, options: [
            PPPOption(type: 1, value: [0x05, 0x78]),
            PPPOption(type: 5, value: [0xAB, 0xAB, 0xAB, 0xAB]),
        ]))

        // Server CHAP Challenge
        let auth = Bytes.fromHex("5B 5D 7C 7D 7B 3F 2F 3E 3C 2C 60 21 32 26 26 28")
        var chalData: [UInt8] = [16]; chalData += auth; chalData += Array("server".utf8)
        let oChap = engine.receive(frameBytes: chapFrame(code: .challenge, id: 9, data: chalData))
        guard case .sendFrame(let respFrame)? = oChap.first else { return XCTFail("expected CHAP response") }
        let respPkt = try PPPControlPacket.decode(respFrame.info)
        XCTAssertEqual(respPkt.code, CHAP.Code.response.rawValue)
        XCTAssertEqual(respPkt.identifier, 9)

        // Server CHAP Success (no S= token → verification skipped)
        let oSucc = engine.receive(frameBytes: chapFrame(code: .success, id: 9, data: Array("M=Welcome".utf8)))
        XCTAssertTrue(oSucc.contains(where: { if case .authenticated = $0 { return true }; return false }))
        XCTAssertTrue(oSucc.contains(where: { if case .sendFrame = $0 { return true }; return false })) // IPCP req

        // Server IPCP Configure-Nak assigning IP + DNS (engine's req id was 1)
        _ = engine.receive(frameBytes: ipcpFrame(code: .configureNak, id: 1, options: [
            PPPOption(type: 3, value: [10, 8, 0, 42]),
            PPPOption(type: 129, value: [8, 8, 8, 8]),
            PPPOption(type: 131, value: [1, 1, 1, 1]),
        ]))
        // Server Acks our resent request (id 2)
        _ = engine.receive(frameBytes: ipcpFrame(code: .configureAck, id: 2, options: [
            PPPOption(type: 3, value: [10, 8, 0, 42]),
            PPPOption(type: 129, value: [8, 8, 8, 8]),
            PPPOption(type: 131, value: [1, 1, 1, 1]),
        ]))
        // Server's own IPCP Configure-Request (its gateway address)
        let oIP = engine.receive(frameBytes: ipcpFrame(code: .configureRequest, id: 1, options: [
            PPPOption(type: 3, value: [10, 8, 0, 1]),
        ]))

        guard let cfg = oIP.compactMap({ out -> IPCPConfig? in
            if case .ipConfigured(let c) = out { return c }; return nil
        }).first else { return XCTFail("expected ipConfigured") }

        XCTAssertEqual(cfg.addressString, "10.8.0.42")
        XCTAssertEqual(cfg.primaryDNS, [8, 8, 8, 8])
        XCTAssertEqual(cfg.secondaryDNS, [1, 1, 1, 1])
    }
}
