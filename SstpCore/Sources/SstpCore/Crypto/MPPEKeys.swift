import Foundation
import CryptoKit

/// MPPE key derivation per RFC 3079. These keys are required by SSTP even when
/// MPPE is not used for data encryption, because the SSTP crypto binding
/// (Higher-Layer Authentication Key) is derived from them for MS-CHAPv2.
public enum MPPEKeys {

    private static let magic1: [UInt8] = Array("This is the MPPE Master Key".utf8)
    private static let magic2: [UInt8] = Array(
        "On the client side, this is the send key; on the server side, it is the receive key.".utf8)
    private static let magic3: [UInt8] = Array(
        "On the client side, this is the receive key; on the server side, it is the send key.".utf8)

    /// `GetMasterKey` (RFC 3079 §4.5.1) — 16-byte master key.
    public static func masterKey(passwordHashHash: [UInt8], ntResponse: [UInt8]) -> [UInt8] {
        precondition(passwordHashHash.count == 16 && ntResponse.count == 24)
        var input = [UInt8]()
        input.append(contentsOf: passwordHashHash)
        input.append(contentsOf: ntResponse)
        input.append(contentsOf: magic1)
        let digest = Insecure.SHA1.hash(data: Data(input))
        return Array(digest.prefix(16))
    }

    /// `GetAsymmetricStartKey` (RFC 3079 §4.5.2).
    /// - Parameters:
    ///   - isSend: true for the send key, false for the receive key.
    ///   - isServer: false for a client (this client is always false).
    public static func asymmetricStartKey(masterKey: [UInt8],
                                          keyLength: Int = 16,
                                          isSend: Bool,
                                          isServer: Bool) -> [UInt8] {
        precondition(masterKey.count == 16)
        let shsPad1 = [UInt8](repeating: 0x00, count: 40)
        let shsPad2 = [UInt8](repeating: 0xf2, count: 40)

        // Branch verified against the RFC 3079 §3.5.3 published vector:
        // GetAsymmetricStartKey(IsSend=TRUE, IsServer=FALSE) reproduces
        // SendStartKey128 = 8B7CDC149B993A1BA118CB153F56DCCB, which is the
        // hash of Magic3 (the "…receive key…/…send key" string).
        let s: [UInt8]
        if isSend {
            s = isServer ? magic2 : magic3
        } else {
            s = isServer ? magic3 : magic2
        }

        var input = [UInt8]()
        input.append(contentsOf: masterKey)
        input.append(contentsOf: shsPad1)
        input.append(contentsOf: s)
        input.append(contentsOf: shsPad2)
        let digest = Insecure.SHA1.hash(data: Data(input))
        return Array(digest.prefix(keyLength))
    }

    /// Convenience: the client's send and receive master keys for MS-CHAPv2.
    public static func clientKeys(passwordHashHash: [UInt8], ntResponse: [UInt8]) -> (send: [UInt8], receive: [UInt8]) {
        let mk = masterKey(passwordHashHash: passwordHashHash, ntResponse: ntResponse)
        let send = asymmetricStartKey(masterKey: mk, isSend: true, isServer: false)
        let receive = asymmetricStartKey(masterKey: mk, isSend: false, isServer: false)
        return (send, receive)
    }
}
