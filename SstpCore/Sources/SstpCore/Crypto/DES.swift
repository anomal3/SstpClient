import Foundation
import CommonCrypto

/// Single-DES ECB helper used by MS-CHAPv2 (RFC 2759 `DesEncrypt`).
public enum DES {
    /// Expand a 7-byte key into an 8-byte DES key by inserting parity bits,
    /// per the MS-CHAP key schedule (RFC 2759, `DesEncrypt`).
    static func expandKey(_ key7: [UInt8]) -> [UInt8] {
        precondition(key7.count == 7, "DES MS-CHAP key must be 7 bytes")
        var k = [UInt8](repeating: 0, count: 8)
        k[0] = key7[0] >> 1
        k[1] = ((key7[0] & 0x01) << 6) | (key7[1] >> 2)
        k[2] = ((key7[1] & 0x03) << 5) | (key7[2] >> 3)
        k[3] = ((key7[2] & 0x07) << 4) | (key7[3] >> 4)
        k[4] = ((key7[3] & 0x0f) << 3) | (key7[4] >> 5)
        k[5] = ((key7[4] & 0x1f) << 2) | (key7[5] >> 6)
        k[6] = ((key7[5] & 0x3f) << 1) | (key7[6] >> 7)
        k[7] = key7[6] & 0x7f
        // Shift each into the high 7 bits; the low bit is parity (ignored by DES).
        for i in 0..<8 {
            k[i] = k[i] << 1
        }
        return k
    }

    /// Encrypt one 8-byte block under a 7-byte MS-CHAP key.
    public static func encrypt(block clear: [UInt8], key7: [UInt8]) -> [UInt8] {
        precondition(clear.count == 8, "DES block must be 8 bytes")
        let key8 = expandKey(key7)
        var out = [UInt8](repeating: 0, count: 8)
        var numBytesEncrypted = 0
        let status = key8.withUnsafeBytes { keyPtr in
            clear.withUnsafeBytes { dataPtr in
                out.withUnsafeMutableBytes { outPtr in
                    CCCrypt(
                        CCOperation(kCCEncrypt),
                        CCAlgorithm(kCCAlgorithmDES),
                        CCOptions(kCCOptionECBMode), // no padding
                        keyPtr.baseAddress, 8,
                        nil,
                        dataPtr.baseAddress, 8,
                        outPtr.baseAddress, 8,
                        &numBytesEncrypted
                    )
                }
            }
        }
        precondition(status == kCCSuccess && numBytesEncrypted == 8, "DES encrypt failed: \(status)")
        return out
    }
}
