import XCTest
@testable import SstpCore

/// Test vectors from RFC 1320 (MD4), RFC 2759 (MS-CHAPv2 §9.2) and RFC 3079 (MPPE §4.5.4).
final class CryptoTests: XCTestCase {

    // MARK: MD4 (RFC 1320 Appendix A.5)

    func testMD4KnownAnswers() {
        XCTAssertEqual(MD4.hash([UInt8]("".utf8)).hexString,
                       "31d6cfe0d16ae931b73c59d7e0c089c0")
        XCTAssertEqual(MD4.hash([UInt8]("a".utf8)).hexString,
                       "bde52cb31de33e46245e05fbdbd6fb24")
        XCTAssertEqual(MD4.hash([UInt8]("abc".utf8)).hexString,
                       "a448017aaf21d8525fc10ae87aa6729d")
        XCTAssertEqual(MD4.hash([UInt8]("message digest".utf8)).hexString,
                       "d9130a8164549fe818874806e1c7014b")
        XCTAssertEqual(MD4.hash([UInt8]("abcdefghijklmnopqrstuvwxyz".utf8)).hexString,
                       "d79e1c308aa5bbcdeea8ed63df412da9")
    }

    // MARK: MS-CHAPv2 (RFC 2759 §9.2)

    let userName = "User"
    let password = "clientPass"
    let authChallenge = Bytes.fromHex("5B 5D 7C 7D 7B 3F 2F 3E 3C 2C 60 21 32 26 26 28")
    let peerChallenge = Bytes.fromHex("21 40 23 24 25 5E 26 2A 28 29 5F 2B 3A 33 7C 7E")

    func testNtPasswordHash() {
        let hash = MSCHAPv2.ntPasswordHash(password: password)
        XCTAssertEqual(hash.hexString, "44ebba8d5312b8d6114744 11f56989ae".replacingOccurrences(of: " ", with: ""))
    }

    func testPasswordHashHash() {
        let hash = MSCHAPv2.ntPasswordHash(password: password)
        let hh = MSCHAPv2.hashNtPasswordHash(hash)
        XCTAssertEqual(hh.hexString, "41c00c584bd2d91c4017a2a12fa59f3f")
    }

    func testChallengeHash() {
        let c = MSCHAPv2.challengeHash(peerChallenge: peerChallenge,
                                       authenticatorChallenge: authChallenge,
                                       userName: userName)
        XCTAssertEqual(c.hexString, "d02e4386bce91226")
    }

    func testGenerateNTResponse() {
        let r = MSCHAPv2.generateNTResponse(authenticatorChallenge: authChallenge,
                                            peerChallenge: peerChallenge,
                                            userName: userName,
                                            password: password)
        XCTAssertEqual(r.hexString,
                       "82309ecd8d708b5ea08faa3981cd8354423311 4a3d85d6df".replacingOccurrences(of: " ", with: ""))
    }

    func testAuthenticatorResponse() {
        let nt = MSCHAPv2.generateNTResponse(authenticatorChallenge: authChallenge,
                                             peerChallenge: peerChallenge,
                                             userName: userName,
                                             password: password)
        let resp = MSCHAPv2.generateAuthenticatorResponse(password: password,
                                                          ntResponse: nt,
                                                          peerChallenge: peerChallenge,
                                                          authenticatorChallenge: authChallenge,
                                                          userName: userName)
        XCTAssertEqual(resp.string, "S=407A5589115FD0D6209F510FE9C04566932CDA56")
    }

    // MARK: MPPE (RFC 3079 §4.5.4)

    func testMPPEMasterKey() {
        let pwh = MSCHAPv2.ntPasswordHash(password: password)
        let phh = MSCHAPv2.hashNtPasswordHash(pwh)
        let nt = MSCHAPv2.generateNTResponse(authenticatorChallenge: authChallenge,
                                             peerChallenge: peerChallenge,
                                             userName: userName,
                                             password: password)
        let mk = MPPEKeys.masterKey(passwordHashHash: phh, ntResponse: nt)
        XCTAssertEqual(mk.hexString, "fdece3717a8c838cb388e527ae3cdd31")
    }

    func testMPPEAsymmetricKeys() {
        let pwh = MSCHAPv2.ntPasswordHash(password: password)
        let phh = MSCHAPv2.hashNtPasswordHash(pwh)
        let nt = MSCHAPv2.generateNTResponse(authenticatorChallenge: authChallenge,
                                             peerChallenge: peerChallenge,
                                             userName: userName,
                                             password: password)
        let keys = MPPEKeys.clientKeys(passwordHashHash: phh, ntResponse: nt)
        // RFC 3079 §3.5.3 publishes only SendStartKey128 = 8B7CDC… (client send key).
        XCTAssertEqual(keys.send.hexString, "8b7cdc149b993a1ba118cb153f56dccb")
        // The receive key has no RFC vector; pinned here as a regression guard.
        XCTAssertEqual(keys.receive.hexString, "d5f0e9521e3ea9589645e86051c82226")
    }
}
