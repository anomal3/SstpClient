import Foundation

/// Builders and parsers for the specific SSTP control messages used during
/// connection setup.
public enum SstpControl {

    /// SSTP_MSG_CALL_CONNECT_REQUEST with the Encapsulated Protocol ID = PPP.
    public static func callConnectRequest() -> SstpControlMessage {
        var value = ByteWriter()
        value.writeU16(Sstp.encapsulatedProtocolPPP)
        let attr = SstpAttribute(id: .encapsulatedProtocolID, value: value.bytes)
        return SstpControlMessage(type: .callConnectRequest, attributes: [attr])
    }

    /// SSTP_MSG_CALL_CONNECTED carrying the computed Crypto Binding attribute.
    public static func callConnected(cryptoBinding: CryptoBindingAttribute) -> SstpControlMessage {
        let attr = SstpAttribute(id: .cryptoBinding, value: cryptoBinding.encode())
        return SstpControlMessage(type: .callConnected, attributes: [attr])
    }

    /// SSTP_MSG_ECHO_RESPONSE (no attributes).
    public static func echoResponse() -> SstpControlMessage {
        SstpControlMessage(type: .echoResponse)
    }

    /// SSTP_MSG_CALL_DISCONNECT (no attributes).
    public static func callDisconnect() -> SstpControlMessage {
        SstpControlMessage(type: .callDisconnect)
    }
}

/// Parsed SSTP_ATTRIB_CRYPTO_BINDING_REQ value:
/// Reserved(3) ‖ HashProtocolBitmask(1) ‖ Nonce(32).
public struct CryptoBindingRequest: Equatable {
    public let hashProtocolBitmask: UInt8
    public let nonce: [UInt8]

    public init(hashProtocolBitmask: UInt8, nonce: [UInt8]) {
        self.hashProtocolBitmask = hashProtocolBitmask
        self.nonce = nonce
    }

    public init(attributeValue: [UInt8]) throws {
        var reader = ByteReader(attributeValue)
        try reader.skip(3) // Reserved
        hashProtocolBitmask = try reader.readU8()
        nonce = try reader.readBytes(32)
    }

    /// Highest hash protocol the server offered (prefer SHA-256).
    public var preferredHash: Sstp.HashProtocol {
        (hashProtocolBitmask & Sstp.HashProtocol.sha256.rawValue) != 0 ? .sha256 : .sha1
    }
}

/// SSTP_ATTRIB_CRYPTO_BINDING value:
/// Reserved(3) ‖ HashProtocol(1) ‖ Nonce(32) ‖ CertHash(32) ‖ CompoundMAC(32).
/// SHA-1 hashes/MACs occupy the first 20 bytes and are zero-padded to 32.
public struct CryptoBindingAttribute: Equatable {
    public let hashProtocol: Sstp.HashProtocol
    public let nonce: [UInt8]      // 32
    public let certHash: [UInt8]   // 32 (zero-padded if SHA-1)
    public let compoundMAC: [UInt8] // 32 (zero-padded if SHA-1)

    public init(hashProtocol: Sstp.HashProtocol, nonce: [UInt8], certHash: [UInt8], compoundMAC: [UInt8]) {
        self.hashProtocol = hashProtocol
        self.nonce = nonce
        self.certHash = Self.pad32(certHash)
        self.compoundMAC = Self.pad32(compoundMAC)
    }

    private static func pad32(_ bytes: [UInt8]) -> [UInt8] {
        precondition(bytes.count <= 32)
        return bytes + [UInt8](repeating: 0, count: 32 - bytes.count)
    }

    public func encode() -> [UInt8] {
        var w = ByteWriter()
        w.writeBytes([0, 0, 0])            // Reserved
        w.writeU8(hashProtocol.rawValue)
        w.writeBytes(nonce)
        w.writeBytes(certHash)
        w.writeBytes(compoundMAC)
        return w.bytes
    }
}
