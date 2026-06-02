import XCTest
@testable import SstpCore

final class StateMachineTests: XCTestCase {

    private func makeAck(nonce: [UInt8], hashBitmask: UInt8) -> SstpControlMessage {
        var value = [UInt8](repeating: 0, count: 3)
        value.append(hashBitmask)
        value.append(contentsOf: nonce)
        let attr = SstpAttribute(id: .cryptoBindingRequest, value: value)
        return SstpControlMessage(type: .callConnectAck, attributes: [attr])
    }

    func testHappyPath() {
        let sm = SstpControlStateMachine(serverCertificateDER: Array("cert".utf8))

        // start → Call Connect Request
        let a1 = sm.handle(.start)
        XCTAssertEqual(sm.state, .connectRequestSent)
        guard case .send(let req)? = a1.first,
              req.messageType == Sstp.MessageType.callConnectRequest.rawValue else {
            return XCTFail("expected Call Connect Request")
        }

        // Ack → startPPP
        let nonce = (0..<32).map { UInt8($0) }
        let a2 = sm.handle(.received(makeAck(nonce: nonce, hashBitmask: 0x03)))
        XCTAssertEqual(a2, [.startPPP])
        XCTAssertEqual(sm.state, .awaitingPPP)

        // PPP authenticated → Call Connected + connected
        let hlak = [UInt8](repeating: 0x5A, count: 32)
        let a3 = sm.handle(.pppAuthenticated(hlak: hlak))
        XCTAssertEqual(sm.state, .connected)
        guard case .send(let connected)? = a3.first,
              connected.messageType == Sstp.MessageType.callConnected.rawValue else {
            return XCTFail("expected Call Connected")
        }
        XCTAssertTrue(a3.contains(.connected))

        // Echo request → echo response
        let echo = SstpControlMessage(type: .echoRequest)
        let a4 = sm.handle(.received(echo))
        guard case .send(let resp)? = a4.first,
              resp.messageType == Sstp.MessageType.echoResponse.rawValue else {
            return XCTFail("expected Echo Response")
        }
    }

    func testNakFails() {
        let sm = SstpControlStateMachine(serverCertificateDER: [])
        _ = sm.handle(.start)
        let nak = SstpControlMessage(type: .callConnectNak)
        let actions = sm.handle(.received(nak))
        XCTAssertEqual(sm.state, .disconnected)
        XCTAssertTrue(actions.contains(where: {
            if case .failed = $0 { return true }; return false
        }))
    }

    func testServerDisconnectTerminates() {
        let sm = SstpControlStateMachine(serverCertificateDER: [])
        _ = sm.handle(.start)
        _ = sm.handle(.received(makeAck(nonce: [UInt8](repeating: 0, count: 32), hashBitmask: 0x01)))
        _ = sm.handle(.pppAuthenticated(hlak: [UInt8](repeating: 0, count: 32)))
        let disconnect = SstpControlMessage(type: .callDisconnect)
        let actions = sm.handle(.received(disconnect))
        XCTAssertEqual(sm.state, .disconnected)
        XCTAssertTrue(actions.contains(.terminate))
    }
}
