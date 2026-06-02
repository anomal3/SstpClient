import Foundation

public enum Bytes {
    /// Parse a hex string (whitespace and separators ignored) into bytes.
    public static func fromHex(_ string: String) -> [UInt8] {
        let cleaned = string.unicodeScalars.filter { CharacterSet(charactersIn: "0123456789abcdefABCDEF").contains($0) }
        let chars = Array(String(String.UnicodeScalarView(cleaned)))
        precondition(chars.count % 2 == 0, "Hex string must have even length")
        var out = [UInt8]()
        out.reserveCapacity(chars.count / 2)
        var i = 0
        while i < chars.count {
            let byte = UInt8(String(chars[i...(i + 1)]), radix: 16)!
            out.append(byte)
            i += 2
        }
        return out
    }

    /// UTF-16 little-endian encoding (used for MS-CHAPv2 password hashing).
    public static func utf16LE(_ string: String) -> [UInt8] {
        var out = [UInt8]()
        for unit in string.utf16 {
            out.append(UInt8(unit & 0xff))
            out.append(UInt8((unit >> 8) & 0xff))
        }
        return out
    }
}

public extension Array where Element == UInt8 {
    var hexString: String {
        map { String(format: "%02x", $0) }.joined()
    }
}

public extension Data {
    var hexString: String {
        map { String(format: "%02x", $0) }.joined()
    }
}
