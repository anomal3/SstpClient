import Foundation

/// Reassembles a TLS byte stream into discrete SSTP packets using the 16-bit
/// length field in each packet header.
public struct SstpStreamParser {
    private var buffer: [UInt8] = []

    public init() {}

    public mutating func append(_ bytes: [UInt8]) {
        buffer.append(contentsOf: bytes)
    }

    /// Pull all complete packets currently buffered.
    public mutating func drain() throws -> [SstpPacket] {
        var packets = [SstpPacket]()
        while buffer.count >= 4 {
            // Peek the declared length (12-bit field).
            let length = (Int(buffer[2]) << 8 | Int(buffer[3])) & 0x0FFF
            guard length >= 4 else {
                // Malformed; drop one byte to resync rather than spin forever.
                buffer.removeFirst()
                continue
            }
            guard buffer.count >= length else { break }
            let (packet, consumed) = try SstpCodec.decode(Array(buffer[0..<length]))
            packets.append(packet)
            buffer.removeFirst(consumed)
        }
        return packets
    }
}
