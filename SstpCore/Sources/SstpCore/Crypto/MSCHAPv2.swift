import Foundation
import CryptoKit

/// MS-CHAPv2 per RFC 2759. All routines mirror the pseudo-code in the RFC so
/// the published test vectors (§9.2) can be reproduced exactly.
public enum MSCHAPv2 {

    // MARK: Password hashing

    /// `NtPasswordHash` — MD4 of the UTF-16LE password (16 bytes).
    public static func ntPasswordHash(password: String) -> [UInt8] {
        MD4.hash(Bytes.utf16LE(password))
    }

    /// `HashNtPasswordHash` — MD4 of the password hash (a.k.a. PasswordHashHash, 16 bytes).
    public static func hashNtPasswordHash(_ passwordHash: [UInt8]) -> [UInt8] {
        MD4.hash(passwordHash)
    }

    // MARK: Challenge derivation

    /// `ChallengeHash` — SHA1(PeerChallenge ‖ AuthenticatorChallenge ‖ UserName)[0..7].
    public static func challengeHash(peerChallenge: [UInt8],
                                     authenticatorChallenge: [UInt8],
                                     userName: String) -> [UInt8] {
        precondition(peerChallenge.count == 16 && authenticatorChallenge.count == 16)
        var input = [UInt8]()
        input.append(contentsOf: peerChallenge)
        input.append(contentsOf: authenticatorChallenge)
        input.append(contentsOf: Array(userName.utf8))
        let digest = Insecure.SHA1.hash(data: Data(input))
        return Array(digest.prefix(8))
    }

    /// `ChallengeResponse` — three DES encryptions of the 8-byte challenge under
    /// the 21-byte zero-padded password hash (24-byte NT-Response).
    public static func challengeResponse(challenge: [UInt8], passwordHash: [UInt8]) -> [UInt8] {
        precondition(challenge.count == 8 && passwordHash.count == 16)
        var z = passwordHash
        z.append(contentsOf: [UInt8](repeating: 0, count: 5)) // pad to 21

        var response = [UInt8]()
        response.append(contentsOf: DES.encrypt(block: challenge, key7: Array(z[0..<7])))
        response.append(contentsOf: DES.encrypt(block: challenge, key7: Array(z[7..<14])))
        response.append(contentsOf: DES.encrypt(block: challenge, key7: Array(z[14..<21])))
        return response
    }

    /// `GenerateNTResponse` — the 24-byte NT-Response sent in the CHAP response.
    public static func generateNTResponse(authenticatorChallenge: [UInt8],
                                          peerChallenge: [UInt8],
                                          userName: String,
                                          password: String) -> [UInt8] {
        let challenge = challengeHash(peerChallenge: peerChallenge,
                                      authenticatorChallenge: authenticatorChallenge,
                                      userName: userName)
        let passwordHash = ntPasswordHash(password: password)
        return challengeResponse(challenge: challenge, passwordHash: passwordHash)
    }

    // MARK: Authenticator response (server signature verification)

    private static let magic1: [UInt8] = Array("Magic server to client signing constant".utf8)
    private static let magic2: [UInt8] = Array("Pad to make it do more than one iteration".utf8)

    /// `GenerateAuthenticatorResponse` — returns the 20-byte digest and the
    /// "S=…" string the server is expected to send (RFC 2759 §8.7).
    public static func generateAuthenticatorResponse(password: String,
                                                     ntResponse: [UInt8],
                                                     peerChallenge: [UInt8],
                                                     authenticatorChallenge: [UInt8],
                                                     userName: String) -> (digest: [UInt8], string: String) {
        let passwordHash = ntPasswordHash(password: password)
        let passwordHashHash = hashNtPasswordHash(passwordHash)

        var d1 = [UInt8]()
        d1.append(contentsOf: passwordHashHash)
        d1.append(contentsOf: ntResponse)
        d1.append(contentsOf: magic1)
        let digest1 = Array(Insecure.SHA1.hash(data: Data(d1)))

        let challenge = challengeHash(peerChallenge: peerChallenge,
                                      authenticatorChallenge: authenticatorChallenge,
                                      userName: userName)

        var d2 = [UInt8]()
        d2.append(contentsOf: digest1)
        d2.append(contentsOf: challenge)
        d2.append(contentsOf: magic2)
        let digest = Array(Insecure.SHA1.hash(data: Data(d2)))

        let string = "S=" + digest.map { String(format: "%02X", $0) }.joined()
        return (digest, string)
    }
}
