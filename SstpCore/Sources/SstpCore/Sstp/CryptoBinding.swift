import Foundation
import CryptoKit

/// SSTP crypto binding ([MS-SSTP] §3.2.5.2). Derives the Compound MAC Key from
/// the higher-layer authentication keys and computes the Compound MAC over the
/// Call Connected message, binding the PPP authentication to the TLS channel.
public enum SstpCryptoBinding {

    /// 29-byte ASCII seed for the PRF+ that derives the CMK.
    static let cmkSeed: [UInt8] = Array("SSTP inner method derived CMK".utf8)

    /// Client HLAK for MS-CHAPv2: MasterSendKey ‖ MasterReceiveKey, 32 bytes.
    public static func clientHLAK(masterSendKey: [UInt8], masterReceiveKey: [UInt8]) -> [UInt8] {
        precondition(masterSendKey.count == 16 && masterReceiveKey.count == 16)
        var hlak = masterSendKey + masterReceiveKey
        if hlak.count > 32 { hlak = Array(hlak.prefix(32)) }
        while hlak.count < 32 { hlak.append(0) }
        return hlak
    }

    // MARK: PRF+ (IKEv2-style, [MS-SSTP] §3.2.5.2.2 / §3.2.5.2.4)

    /// `LEN` field: the requested output length as a little-endian UInt16.
    private static func lenField(_ length: Int) -> [UInt8] {
        [UInt8(length & 0xff), UInt8((length >> 8) & 0xff)]
    }

    /// PRF+ using HMAC-SHA256, returning `length` bytes.
    static func prfPlusSHA256(key: [UInt8], seed: [UInt8], length: Int) -> [UInt8] {
        let symKey = SymmetricKey(data: Data(key))
        let len = lenField(length)
        var out = [UInt8]()
        var t = [UInt8]()
        var counter: UInt8 = 1
        while out.count < length {
            var input = [UInt8]()
            input.append(contentsOf: t)      // empty for T1
            input.append(contentsOf: seed)
            input.append(contentsOf: len)
            input.append(counter)
            let mac = HMAC<SHA256>.authenticationCode(for: Data(input), using: symKey)
            t = Array(mac)
            out.append(contentsOf: t)
            counter &+= 1
        }
        return Array(out.prefix(length))
    }

    /// PRF+ using HMAC-SHA1, returning `length` bytes.
    static func prfPlusSHA1(key: [UInt8], seed: [UInt8], length: Int) -> [UInt8] {
        let symKey = SymmetricKey(data: Data(key))
        let len = lenField(length)
        var out = [UInt8]()
        var t = [UInt8]()
        var counter: UInt8 = 1
        while out.count < length {
            var input = [UInt8]()
            input.append(contentsOf: t)
            input.append(contentsOf: seed)
            input.append(contentsOf: len)
            input.append(counter)
            let mac = HMAC<Insecure.SHA1>.authenticationCode(for: Data(input), using: symKey)
            t = Array(mac)
            out.append(contentsOf: t)
            counter &+= 1
        }
        return Array(out.prefix(length))
    }

    /// Compound MAC Key. SHA-1 → 20 bytes, SHA-256 → 32 bytes.
    static func compoundMACKey(hash: Sstp.HashProtocol, hlak: [UInt8]) -> [UInt8] {
        switch hash {
        case .sha1:
            return prfPlusSHA1(key: hlak, seed: cmkSeed, length: 20)
        case .sha256:
            return prfPlusSHA256(key: hlak, seed: cmkSeed, length: 32)
        }
    }

    // MARK: Certificate hash

    /// Hash of the DER-encoded server certificate, per the chosen hash protocol.
    public static func certHash(hash: Sstp.HashProtocol, certificateDER: [UInt8]) -> [UInt8] {
        switch hash {
        case .sha1:
            return Array(Insecure.SHA1.hash(data: Data(certificateDER)))
        case .sha256:
            return Array(SHA256.hash(data: Data(certificateDER)))
        }
    }

    // MARK: Compound MAC

    /// Build the Crypto Binding attribute for the Call Connected message.
    ///
    /// - Parameters:
    ///   - hash: hash protocol chosen from the server's Crypto Binding Request.
    ///   - hlak: 32-byte client HLAK (see `clientHLAK`).
    ///   - nonce: the 32-byte nonce echoed from the Call Connect Ack.
    ///   - certificateDER: DER bytes of the server's TLS leaf certificate.
    public static func makeBinding(hash: Sstp.HashProtocol,
                                   hlak: [UInt8],
                                   nonce: [UInt8],
                                   certificateDER: [UInt8]) -> CryptoBindingAttribute {
        let ch = certHash(hash: hash, certificateDER: certificateDER)
        let cmk = compoundMACKey(hash: hash, hlak: hlak)

        // 1. Construct Call Connected with the Compound MAC field zeroed.
        let zeroMAC = [UInt8](repeating: 0, count: 32)
        let zeroBinding = CryptoBindingAttribute(hashProtocol: hash, nonce: nonce,
                                                 certHash: ch, compoundMAC: zeroMAC)
        let message = SstpControl.callConnected(cryptoBinding: zeroBinding)
        let packet = SstpCodec.encode(.control(message)) // exactly 112 bytes
        assert(packet.count == 112, "Call Connected must be 112 bytes, got \(packet.count)")

        // 2. Compound MAC = HMAC over the whole 112-byte packet.
        let mac: [UInt8]
        switch hash {
        case .sha1:
            mac = Array(HMAC<Insecure.SHA1>.authenticationCode(for: Data(packet),
                                                               using: SymmetricKey(data: Data(cmk))))
        case .sha256:
            mac = Array(HMAC<SHA256>.authenticationCode(for: Data(packet),
                                                        using: SymmetricKey(data: Data(cmk))))
        }

        return CryptoBindingAttribute(hashProtocol: hash, nonce: nonce, certHash: ch, compoundMAC: mac)
    }
}
