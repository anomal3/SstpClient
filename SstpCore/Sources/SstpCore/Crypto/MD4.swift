import Foundation

/// Pure-Swift MD4 (RFC 1320). CryptoKit does not provide MD4, but MS-CHAPv2
/// requires it to hash the UTF-16LE password. This is a self-contained
/// implementation so `SstpCore` has no dependency on the deprecated
/// CommonCrypto `CC_MD4` symbol.
public enum MD4 {
    public static func hash(_ message: [UInt8]) -> [UInt8] {
        var a: UInt32 = 0x6745_2301
        var b: UInt32 = 0xefcd_ab89
        var c: UInt32 = 0x98ba_dcfe
        var d: UInt32 = 0x1032_5476

        // Pre-processing: padding.
        var msg = message
        let originalBitLength = UInt64(message.count) * 8
        msg.append(0x80)
        while msg.count % 64 != 56 {
            msg.append(0x00)
        }
        // Append length as 64-bit little-endian.
        for i in 0..<8 {
            msg.append(UInt8((originalBitLength >> (8 * UInt64(i))) & 0xff))
        }

        func rotl(_ x: UInt32, _ s: UInt32) -> UInt32 {
            (x << s) | (x >> (32 - s))
        }

        // Process each 512-bit chunk.
        var i = 0
        while i < msg.count {
            var x = [UInt32](repeating: 0, count: 16)
            for j in 0..<16 {
                let base = i + j * 4
                x[j] = UInt32(msg[base])
                    | (UInt32(msg[base + 1]) << 8)
                    | (UInt32(msg[base + 2]) << 16)
                    | (UInt32(msg[base + 3]) << 24)
            }

            let aa = a, bb = b, cc = c, dd = d

            func ff(_ a: inout UInt32, _ b: UInt32, _ c: UInt32, _ d: UInt32, _ k: Int, _ s: UInt32) {
                let f = (b & c) | (~b & d)
                a = rotl(a &+ f &+ x[k], s)
            }
            func gg(_ a: inout UInt32, _ b: UInt32, _ c: UInt32, _ d: UInt32, _ k: Int, _ s: UInt32) {
                let g = (b & c) | (b & d) | (c & d)
                a = rotl(a &+ g &+ x[k] &+ 0x5a82_7999, s)
            }
            func hh(_ a: inout UInt32, _ b: UInt32, _ c: UInt32, _ d: UInt32, _ k: Int, _ s: UInt32) {
                let h = b ^ c ^ d
                a = rotl(a &+ h &+ x[k] &+ 0x6ed9_eba1, s)
            }

            // Round 1
            ff(&a, b, c, d, 0, 3);  ff(&d, a, b, c, 1, 7);  ff(&c, d, a, b, 2, 11); ff(&b, c, d, a, 3, 19)
            ff(&a, b, c, d, 4, 3);  ff(&d, a, b, c, 5, 7);  ff(&c, d, a, b, 6, 11); ff(&b, c, d, a, 7, 19)
            ff(&a, b, c, d, 8, 3);  ff(&d, a, b, c, 9, 7);  ff(&c, d, a, b, 10, 11); ff(&b, c, d, a, 11, 19)
            ff(&a, b, c, d, 12, 3); ff(&d, a, b, c, 13, 7); ff(&c, d, a, b, 14, 11); ff(&b, c, d, a, 15, 19)

            // Round 2
            gg(&a, b, c, d, 0, 3);  gg(&d, a, b, c, 4, 5);  gg(&c, d, a, b, 8, 9);  gg(&b, c, d, a, 12, 13)
            gg(&a, b, c, d, 1, 3);  gg(&d, a, b, c, 5, 5);  gg(&c, d, a, b, 9, 9);  gg(&b, c, d, a, 13, 13)
            gg(&a, b, c, d, 2, 3);  gg(&d, a, b, c, 6, 5);  gg(&c, d, a, b, 10, 9); gg(&b, c, d, a, 14, 13)
            gg(&a, b, c, d, 3, 3);  gg(&d, a, b, c, 7, 5);  gg(&c, d, a, b, 11, 9); gg(&b, c, d, a, 15, 13)

            // Round 3
            hh(&a, b, c, d, 0, 3);  hh(&d, a, b, c, 8, 9);  hh(&c, d, a, b, 4, 11); hh(&b, c, d, a, 12, 15)
            hh(&a, b, c, d, 2, 3);  hh(&d, a, b, c, 10, 9); hh(&c, d, a, b, 6, 11); hh(&b, c, d, a, 14, 15)
            hh(&a, b, c, d, 1, 3);  hh(&d, a, b, c, 9, 9);  hh(&c, d, a, b, 5, 11); hh(&b, c, d, a, 13, 15)
            hh(&a, b, c, d, 3, 3);  hh(&d, a, b, c, 11, 9); hh(&c, d, a, b, 7, 11); hh(&b, c, d, a, 15, 15)

            a = a &+ aa
            b = b &+ bb
            c = c &+ cc
            d = d &+ dd

            i += 64
        }

        var out = [UInt8]()
        for word in [a, b, c, d] {
            out.append(UInt8(word & 0xff))
            out.append(UInt8((word >> 8) & 0xff))
            out.append(UInt8((word >> 16) & 0xff))
            out.append(UInt8((word >> 24) & 0xff))
        }
        return out
    }

    public static func hash(_ data: Data) -> [UInt8] {
        hash([UInt8](data))
    }
}
