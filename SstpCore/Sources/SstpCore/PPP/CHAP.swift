import Foundation

/// MS-CHAPv2 carried over PPP CHAP (protocol 0xC223, algorithm 0x81).
public enum CHAP {

    public enum Code: UInt8 {
        case challenge = 1
        case response = 2
        case success = 3
        case failure = 4
    }

    public struct Challenge: Equatable {
        public let identifier: UInt8
        public let authenticatorChallenge: [UInt8] // 16
        public let name: String
    }

    /// Parse a CHAP Challenge packet (the Information after the PPP protocol field).
    public static func parseChallenge(_ info: [UInt8]) throws -> Challenge {
        let packet = try PPPControlPacket.decode(info)
        guard packet.code == Code.challenge.rawValue else {
            throw PPPError.unexpected("CHAP code \(packet.code), expected Challenge")
        }
        var reader = ByteReader(packet.data)
        let valueSize = Int(try reader.readU8())
        let value = try reader.readBytes(valueSize)
        guard value.count == 16 else { throw PPPError.malformed("MS-CHAPv2 challenge value must be 16 bytes") }
        let nameBytes = try reader.readBytes(reader.remaining)
        let name = String(decoding: nameBytes, as: UTF8.self)
        return Challenge(identifier: packet.identifier, authenticatorChallenge: value, name: name)
    }

    /// The result of building a response: the PPP frame to send plus the keys
    /// needed for crypto binding and the authenticator-response check.
    public struct ResponseBundle {
        public let frame: PPPFrame
        public let ntResponse: [UInt8]        // 24
        public let peerChallenge: [UInt8]      // 16
        public let masterSendKey: [UInt8]      // 16
        public let masterReceiveKey: [UInt8]   // 16
        /// The "S=…" string the server must return in CHAP Success.
        public let expectedAuthenticatorResponse: String
    }

    /// Build the MS-CHAPv2 Response (49-byte value) and derive MPPE keys.
    public static func buildResponse(challenge: Challenge,
                                     userName: String,
                                     password: String,
                                     peerChallenge: [UInt8]) -> ResponseBundle {
        precondition(peerChallenge.count == 16)
        let auth = challenge.authenticatorChallenge

        let ntResponse = MSCHAPv2.generateNTResponse(authenticatorChallenge: auth,
                                                     peerChallenge: peerChallenge,
                                                     userName: userName,
                                                     password: password)

        // MS-CHAPv2 response value: PeerChallenge(16) ‖ Reserved(8) ‖ NTResponse(24) ‖ Flags(1).
        var value = [UInt8]()
        value.append(contentsOf: peerChallenge)
        value.append(contentsOf: [UInt8](repeating: 0, count: 8))
        value.append(contentsOf: ntResponse)
        value.append(0x00) // Flags

        var data = [UInt8]()
        data.append(UInt8(value.count)) // Value-Size = 49
        data.append(contentsOf: value)
        data.append(contentsOf: Array(userName.utf8)) // Name

        let packet = PPPControlPacket(code: Code.response.rawValue, identifier: challenge.identifier, data: data)
        let frame = PPPFrame(proto: .chap, info: packet.encode())

        // Derive MPPE keys for the crypto binding HLAK.
        let passwordHash = MSCHAPv2.ntPasswordHash(password: password)
        let passwordHashHash = MSCHAPv2.hashNtPasswordHash(passwordHash)
        let keys = MPPEKeys.clientKeys(passwordHashHash: passwordHashHash, ntResponse: ntResponse)

        let expected = MSCHAPv2.generateAuthenticatorResponse(password: password,
                                                              ntResponse: ntResponse,
                                                              peerChallenge: peerChallenge,
                                                              authenticatorChallenge: auth,
                                                              userName: userName).string

        return ResponseBundle(frame: frame,
                              ntResponse: ntResponse,
                              peerChallenge: peerChallenge,
                              masterSendKey: keys.send,
                              masterReceiveKey: keys.receive,
                              expectedAuthenticatorResponse: expected)
    }

    public enum AuthResult: Equatable {
        case success(authenticatorResponse: String)
        case failure(message: String)
    }

    /// Parse CHAP Success/Failure.
    public static func parseResult(_ info: [UInt8]) throws -> AuthResult {
        let packet = try PPPControlPacket.decode(info)
        let message = String(decoding: packet.data, as: UTF8.self)
        switch packet.code {
        case Code.success.rawValue:
            // Message looks like "S=<40 hex> M=<text>". Extract the S= token.
            let token = message.split(separator: " ").first(where: { $0.hasPrefix("S=") })
            return .success(authenticatorResponse: token.map(String.init) ?? message)
        case Code.failure.rawValue:
            return .failure(message: message)
        default:
            throw PPPError.unexpected("CHAP code \(packet.code), expected Success/Failure")
        }
    }
}

public enum PPPError: Error, Equatable {
    case unexpected(String)
    case malformed(String)
    case authenticationFailed(String)
    case negotiationFailed(String)
}
