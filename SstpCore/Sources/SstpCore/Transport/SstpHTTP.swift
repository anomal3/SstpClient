import Foundation

/// The SSTP HTTP layer: the `SSTP_DUPLEX_POST` request and its `HTTP 200` reply
/// that precede the binary SSTP negotiation ([MS-SSTP] §3.2.4.1).
public enum SstpHTTP {

    /// The fixed SSTP request URI.
    public static let uri = "/sra_{BA195980-CD49-458b-9E23-C84EE0ADCD75}/"

    /// Build the `SSTP_DUPLEX_POST` request line and headers (terminated by CRLFCRLF).
    /// - Parameters:
    ///   - host: the server host for the `Host` header.
    ///   - correlationId: a GUID string used as `SSTPCORRELATIONID` (braced).
    public static func duplexPostRequest(host: String, correlationId: String) -> [UInt8] {
        let lines = [
            "SSTP_DUPLEX_POST \(uri) HTTP/1.1",
            "Host: \(host)",
            "Content-Length: 18446744073709551615",
            "SSTPCORRELATIONID: {\(correlationId)}",
            "",
            "",
        ]
        return Array(lines.joined(separator: "\r\n").utf8)
    }

    public enum HandshakeError: Error, Equatable {
        case incompleteResponse
        case notOK(statusLine: String)
    }

    /// Result of scanning the buffered server bytes for the end of HTTP headers.
    public struct ResponseScan: Equatable {
        public let isComplete: Bool
        public let headerByteCount: Int // bytes consumed by headers incl. CRLFCRLF
    }

    /// Locate the end of the HTTP response headers (CRLFCRLF) in `buffer`.
    public static func scanForHeaderEnd(_ buffer: [UInt8]) -> ResponseScan {
        let terminator: [UInt8] = [0x0D, 0x0A, 0x0D, 0x0A]
        guard buffer.count >= terminator.count else {
            return ResponseScan(isComplete: false, headerByteCount: 0)
        }
        for i in 0...(buffer.count - terminator.count) where Array(buffer[i..<(i + 4)]) == terminator {
            return ResponseScan(isComplete: true, headerByteCount: i + 4)
        }
        return ResponseScan(isComplete: false, headerByteCount: 0)
    }

    /// Validate that the response status is `HTTP/1.1 200`.
    public static func validate(responseHeaders bytes: [UInt8]) throws {
        let text = String(decoding: bytes, as: UTF8.self)
        let statusLine = text.split(separator: "\r\n", maxSplits: 1).first.map(String.init) ?? text
        // Expect "HTTP/1.1 200 ..." (some servers reply 200 with varying reason phrases).
        let okPrefixes = ["HTTP/1.1 200", "HTTP/1.0 200"]
        guard okPrefixes.contains(where: { statusLine.hasPrefix($0) }) else {
            throw HandshakeError.notOK(statusLine: statusLine)
        }
    }
}
