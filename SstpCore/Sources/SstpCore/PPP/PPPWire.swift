import Foundation

/// PPP framing and control-packet codecs (RFC 1661), as carried inside SSTP
/// data packets. Over SSTP the async-HDLC delimiters, byte-stuffing and FCS are
/// not used — each data packet contains exactly one PPP frame:
/// `[Address 0xFF][Control 0x03][Protocol(2)][Information…]`.
public enum PPP {

    public enum Proto: UInt16, Equatable {
        case lcp = 0xC021
        case pap = 0xC023
        case chap = 0xC223
        case ipcp = 0x8021
        case ip = 0x0021
        case ipv6cp = 0x8057
        case ipv6 = 0x0057
    }

    /// Control-protocol codes shared by LCP and IPCP (RFC 1661 §5).
    public enum Code: UInt8, Equatable {
        case configureRequest = 1
        case configureAck = 2
        case configureNak = 3
        case configureReject = 4
        case terminateRequest = 5
        case terminateAck = 6
        case codeReject = 7
        case protocolReject = 8
        case echoRequest = 9
        case echoReply = 10
        case discardRequest = 11
    }
}

/// A PPP frame: a protocol identifier plus its information payload.
public struct PPPFrame: Equatable {
    public let proto: UInt16
    public let info: [UInt8]

    public init(proto: UInt16, info: [UInt8]) {
        self.proto = proto
        self.info = info
    }

    public init(proto: PPP.Proto, info: [UInt8]) {
        self.proto = proto.rawValue
        self.info = info
    }

    /// Encode with full Address/Control field and a 2-octet protocol (no compression).
    public func encode() -> [UInt8] {
        var w = ByteWriter()
        w.writeU8(0xFF) // Address
        w.writeU8(0x03) // Control
        w.writeU16(proto)
        w.writeBytes(info)
        return w.bytes
    }

    /// Decode a PPP frame, tolerating ACFC (missing 0xFF 0x03) and PFC
    /// (single-octet protocol) that a peer may apply.
    public static func decode(_ bytes: [UInt8]) throws -> PPPFrame {
        var reader = ByteReader(bytes)
        guard bytes.count >= 2 else { throw ByteReader.Error.underflow(needed: 2, available: bytes.count) }

        // Strip Address/Control if present.
        if bytes.count >= 2 && bytes[0] == 0xFF && bytes[1] == 0x03 {
            try reader.skip(2)
        }

        // Protocol field: odd low bit on the first octet ⇒ compressed single octet.
        let first = try reader.readU8()
        let proto: UInt16
        if first & 0x01 == 0x01 {
            proto = UInt16(first)
        } else {
            let second = try reader.readU8()
            proto = (UInt16(first) << 8) | UInt16(second)
        }
        let info = try reader.readBytes(reader.remaining)
        return PPPFrame(proto: proto, info: info)
    }
}

/// A PPP control packet: `[Code][Identifier][Length(2)][Data…]` (RFC 1661 §5).
public struct PPPControlPacket: Equatable {
    public let code: UInt8
    public let identifier: UInt8
    public let data: [UInt8] // excludes the 4-byte header

    public init(code: UInt8, identifier: UInt8, data: [UInt8]) {
        self.code = code
        self.identifier = identifier
        self.data = data
    }

    public init(code: PPP.Code, identifier: UInt8, data: [UInt8]) {
        self.code = code.rawValue
        self.identifier = identifier
        self.data = data
    }

    public func encode() -> [UInt8] {
        var w = ByteWriter()
        w.writeU8(code)
        w.writeU8(identifier)
        w.writeU16(UInt16(4 + data.count))
        w.writeBytes(data)
        return w.bytes
    }

    public static func decode(_ info: [UInt8]) throws -> PPPControlPacket {
        var reader = ByteReader(info)
        let code = try reader.readU8()
        let id = try reader.readU8()
        let length = Int(try reader.readU16())
        guard length >= 4, length <= info.count else { throw SstpCodecError.truncated }
        let data = try reader.readBytes(length - 4)
        return PPPControlPacket(code: code, identifier: id, data: data)
    }
}

/// A PPP configuration option in TLV form: `[Type][Length][Value…]`.
public struct PPPOption: Equatable {
    public let type: UInt8
    public let value: [UInt8]

    public init(type: UInt8, value: [UInt8]) {
        self.type = type
        self.value = value
    }

    public func encode() -> [UInt8] {
        var w = ByteWriter()
        w.writeU8(type)
        w.writeU8(UInt8(2 + value.count))
        w.writeBytes(value)
        return w.bytes
    }

    public static func encodeList(_ options: [PPPOption]) -> [UInt8] {
        options.flatMap { $0.encode() }
    }

    /// Parse a concatenated list of options.
    public static func parseList(_ bytes: [UInt8]) throws -> [PPPOption] {
        var reader = ByteReader(bytes)
        var options = [PPPOption]()
        while reader.remaining >= 2 {
            let type = try reader.readU8()
            let length = Int(try reader.readU8())
            guard length >= 2 else { throw SstpCodecError.truncated }
            let value = try reader.readBytes(length - 2)
            options.append(PPPOption(type: type, value: value))
        }
        return options
    }
}
