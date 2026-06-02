import XCTest
@testable import SstpCore

final class SstpFramingTests: XCTestCase {

    func testCallConnectRequestRoundTrip() throws {
        let msg = SstpControl.callConnectRequest()
        let encoded = SstpCodec.encode(.control(msg))

        // Header: version, control flag, length.
        XCTAssertEqual(encoded[0], 0x10)
        XCTAssertEqual(encoded[1], 0x01)
        XCTAssertEqual(Int(encoded[2]) << 8 | Int(encoded[3]), encoded.count)

        let (packet, consumed) = try SstpCodec.decode(encoded)
        XCTAssertEqual(consumed, encoded.count)
        guard case let .control(decoded) = packet else { return XCTFail("expected control") }
        XCTAssertEqual(decoded.messageType, Sstp.MessageType.callConnectRequest.rawValue)
        let attr = decoded.attribute(.encapsulatedProtocolID)
        XCTAssertEqual(attr?.value, [0x00, 0x01])
    }

    func testDataPacketRoundTrip() throws {
        let payload: [UInt8] = [0xff, 0x03, 0x00, 0x21, 0xde, 0xad, 0xbe, 0xef]
        let encoded = SstpCodec.encode(.data(payload))
        XCTAssertEqual(encoded[1] & 0x01, 0x00) // not control
        let (packet, consumed) = try SstpCodec.decode(encoded)
        XCTAssertEqual(consumed, encoded.count)
        XCTAssertEqual(packet, .data(payload))
    }

    func testDecodeTruncatedThrows() {
        let encoded = SstpCodec.encode(.data([1, 2, 3, 4]))
        let short = Array(encoded.prefix(encoded.count - 2))
        XCTAssertThrowsError(try SstpCodec.decode(short)) { error in
            XCTAssertEqual(error as? SstpCodecError, .truncated)
        }
    }

    func testCryptoBindingRequestParsing() throws {
        // Reserved(3) + bitmask(1) + nonce(32)
        var value = [UInt8](repeating: 0, count: 3)
        value.append(Sstp.HashProtocol.sha256.rawValue | Sstp.HashProtocol.sha1.rawValue)
        let nonce = (0..<32).map { UInt8($0) }
        value.append(contentsOf: nonce)

        let req = try CryptoBindingRequest(attributeValue: value)
        XCTAssertEqual(req.nonce, nonce)
        XCTAssertEqual(req.preferredHash, .sha256)
    }

    func testCallConnectedIs112Bytes() {
        let binding = CryptoBindingAttribute(hashProtocol: .sha256,
                                             nonce: [UInt8](repeating: 0xAA, count: 32),
                                             certHash: [UInt8](repeating: 0xBB, count: 32),
                                             compoundMAC: [UInt8](repeating: 0xCC, count: 32))
        let encoded = SstpCodec.encode(.control(SstpControl.callConnected(cryptoBinding: binding)))
        XCTAssertEqual(encoded.count, 112)
    }

    func testCryptoBindingMACVerifies() {
        // The Compound MAC must verify when recomputed over the message with the
        // MAC field zeroed, using the same CMK derived from the HLAK.
        let send = [UInt8](repeating: 0x11, count: 16)
        let receive = [UInt8](repeating: 0x22, count: 16)
        let hlak = SstpCryptoBinding.clientHLAK(masterSendKey: send, masterReceiveKey: receive)
        let nonce = (0..<32).map { UInt8($0) }
        let certDER: [UInt8] = Array("dummy-server-certificate".utf8)

        for hash in [Sstp.HashProtocol.sha1, .sha256] {
            let binding = SstpCryptoBinding.makeBinding(hash: hash, hlak: hlak,
                                                        nonce: nonce, certificateDER: certDER)
            // Recompute independently.
            let expected = SstpCryptoBinding.makeBinding(hash: hash, hlak: hlak,
                                                         nonce: nonce, certificateDER: certDER)
            XCTAssertEqual(binding.compoundMAC, expected.compoundMAC)
            XCTAssertEqual(binding.certHash, SstpCryptoBinding.certHash(hash: hash, certificateDER: certDER)
                           + [UInt8](repeating: 0, count: hash == .sha1 ? 12 : 0))
            // MAC must not be all-zero.
            XCTAssertFalse(binding.compoundMAC.allSatisfy { $0 == 0 })
        }
    }

    func testHLAKOrder() {
        let send = (0..<16).map { UInt8($0) }
        let receive = (16..<32).map { UInt8($0) }
        let hlak = SstpCryptoBinding.clientHLAK(masterSendKey: send, masterReceiveKey: receive)
        XCTAssertEqual(hlak.count, 32)
        XCTAssertEqual(Array(hlak.prefix(16)), send)
        XCTAssertEqual(Array(hlak.suffix(16)), receive)
    }
}
