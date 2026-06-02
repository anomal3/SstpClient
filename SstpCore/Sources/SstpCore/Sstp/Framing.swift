import Foundation

/// Wire-level constants and packet codec for SSTP ([MS-SSTP]).
public enum Sstp {
    /// SSTP version 1.0 (major 1, minor 0) carried in the first header byte.
    public static let version: UInt8 = 0x10

    /// Maximum SSTP packet length (12-bit length field in the header).
    public static let maxPacketLength = 0x0FFF

    // MARK: Control message types

    public enum MessageType: UInt16, Equatable {
        case callConnectRequest = 0x0001
        case callConnectAck = 0x0002
        case callConnectNak = 0x0003
        case callConnected = 0x0004
        case callAbort = 0x0005
        case callDisconnect = 0x0006
        case callDisconnectAck = 0x0007
        case echoRequest = 0x0008
        case echoResponse = 0x0009
    }

    // MARK: Attribute IDs

    public enum AttributeID: UInt8, Equatable {
        case noError = 0x00
        case encapsulatedProtocolID = 0x01
        case statusInfo = 0x02
        case cryptoBinding = 0x03
        case cryptoBindingRequest = 0x04
    }

    /// Encapsulated protocol identifier — only PPP is defined.
    public static let encapsulatedProtocolPPP: UInt16 = 0x0001

    /// Certificate hash protocol bitmask values.
    public enum HashProtocol: UInt8, Equatable {
        case sha1 = 0x01
        case sha256 = 0x02
    }
}

/// A single SSTP control attribute (Reserved + ID + Length + Value on the wire).
public struct SstpAttribute: Equatable {
    public let id: UInt8
    public let value: [UInt8]

    public init(id: UInt8, value: [UInt8]) {
        self.id = id
        self.value = value
    }

    public init(id: Sstp.AttributeID, value: [UInt8]) {
        self.id = id.rawValue
        self.value = value
    }

    /// Total on-wire length: 4-byte attribute header + value.
    var encodedLength: Int { 4 + value.count }
}

/// A decoded SSTP control message.
public struct SstpControlMessage: Equatable {
    public let messageType: UInt16
    public let attributes: [SstpAttribute]

    public init(messageType: UInt16, attributes: [SstpAttribute]) {
        self.messageType = messageType
        self.attributes = attributes
    }

    public init(type: Sstp.MessageType, attributes: [SstpAttribute] = []) {
        self.messageType = type.rawValue
        self.attributes = attributes
    }

    public func attribute(_ id: Sstp.AttributeID) -> SstpAttribute? {
        attributes.first { $0.id == id.rawValue }
    }
}

/// Either a control message or a raw data payload (PPP frame).
public enum SstpPacket: Equatable {
    case control(SstpControlMessage)
    case data([UInt8])
}

public enum SstpCodecError: Error, Equatable {
    case truncated
    case badVersion(UInt8)
    case lengthMismatch(declared: Int, actual: Int)
    case unknownMessageType(UInt16)
}

public enum SstpCodec {

    // MARK: Encoding

    public static func encode(_ packet: SstpPacket) -> [UInt8] {
        switch packet {
        case .data(let payload):
            return encodeWithHeader(control: false, body: payload)
        case .control(let message):
            var body = ByteWriter()
            body.writeU16(message.messageType)
            body.writeU16(UInt16(message.attributes.count))
            for attr in message.attributes {
                body.writeU8(0) // Reserved
                body.writeU8(attr.id)
                // AttributeLength occupies 12 bits; reserved high nibble is 0.
                body.writeU16(UInt16(attr.encodedLength))
                body.writeBytes(attr.value)
            }
            return encodeWithHeader(control: true, body: body.bytes)
        }
    }

    private static func encodeWithHeader(control: Bool, body: [UInt8]) -> [UInt8] {
        let total = 4 + body.count
        var out = ByteWriter()
        out.writeU8(Sstp.version)
        out.writeU8(control ? 0x01 : 0x00) // C flag in bit 0
        out.writeU16(UInt16(total))
        out.writeBytes(body)
        return out.bytes
    }

    // MARK: Decoding

    /// Decode a single SSTP packet from the front of `bytes`.
    /// Returns the packet and the number of bytes consumed.
    public static func decode(_ bytes: [UInt8]) throws -> (packet: SstpPacket, consumed: Int) {
        var reader = ByteReader(bytes)
        guard bytes.count >= 4 else { throw SstpCodecError.truncated }

        let version = try reader.readU8()
        guard version == Sstp.version else { throw SstpCodecError.badVersion(version) }
        let flags = try reader.readU8()
        let isControl = (flags & 0x01) != 0
        let length = Int(try reader.readU16() & 0x0FFF)

        guard length >= 4 else { throw SstpCodecError.lengthMismatch(declared: length, actual: bytes.count) }
        guard bytes.count >= length else { throw SstpCodecError.truncated }

        let body = try reader.readBytes(length - 4)

        if !isControl {
            return (.data(body), length)
        }

        var bodyReader = ByteReader(body)
        let messageType = try bodyReader.readU16()
        let numAttributes = Int(try bodyReader.readU16())

        var attributes = [SstpAttribute]()
        attributes.reserveCapacity(numAttributes)
        for _ in 0..<numAttributes {
            _ = try bodyReader.readU8() // Reserved
            let id = try bodyReader.readU8()
            let attrLength = Int(try bodyReader.readU16() & 0x0FFF)
            guard attrLength >= 4 else { throw SstpCodecError.truncated }
            let value = try bodyReader.readBytes(attrLength - 4)
            attributes.append(SstpAttribute(id: id, value: value))
        }

        return (.control(SstpControlMessage(messageType: messageType, attributes: attributes)), length)
    }
}
