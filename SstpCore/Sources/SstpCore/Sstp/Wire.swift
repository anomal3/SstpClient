import Foundation

/// Sequential big-endian reader over a byte buffer.
public struct ByteReader {
    public let bytes: [UInt8]
    public private(set) var offset: Int

    public init(_ bytes: [UInt8]) {
        self.bytes = bytes
        self.offset = 0
    }

    public var remaining: Int { bytes.count - offset }

    public enum Error: Swift.Error, Equatable {
        case underflow(needed: Int, available: Int)
    }

    public mutating func readU8() throws -> UInt8 {
        guard remaining >= 1 else { throw Error.underflow(needed: 1, available: remaining) }
        defer { offset += 1 }
        return bytes[offset]
    }

    public mutating func readU16() throws -> UInt16 {
        guard remaining >= 2 else { throw Error.underflow(needed: 2, available: remaining) }
        defer { offset += 2 }
        return (UInt16(bytes[offset]) << 8) | UInt16(bytes[offset + 1])
    }

    public mutating func readU32() throws -> UInt32 {
        guard remaining >= 4 else { throw Error.underflow(needed: 4, available: remaining) }
        defer { offset += 4 }
        return (UInt32(bytes[offset]) << 24) | (UInt32(bytes[offset + 1]) << 16)
            | (UInt32(bytes[offset + 2]) << 8) | UInt32(bytes[offset + 3])
    }

    public mutating func readBytes(_ count: Int) throws -> [UInt8] {
        guard remaining >= count else { throw Error.underflow(needed: count, available: remaining) }
        defer { offset += count }
        return Array(bytes[offset..<(offset + count)])
    }

    public mutating func skip(_ count: Int) throws {
        guard remaining >= count else { throw Error.underflow(needed: count, available: remaining) }
        offset += count
    }
}

/// Big-endian byte writer.
public struct ByteWriter {
    public private(set) var bytes: [UInt8] = []

    public init() {}

    public mutating func writeU8(_ value: UInt8) { bytes.append(value) }

    public mutating func writeU16(_ value: UInt16) {
        bytes.append(UInt8((value >> 8) & 0xff))
        bytes.append(UInt8(value & 0xff))
    }

    public mutating func writeU32(_ value: UInt32) {
        bytes.append(UInt8((value >> 24) & 0xff))
        bytes.append(UInt8((value >> 16) & 0xff))
        bytes.append(UInt8((value >> 8) & 0xff))
        bytes.append(UInt8(value & 0xff))
    }

    public mutating func writeBytes(_ value: [UInt8]) { bytes.append(contentsOf: value) }
}
