import Foundation
import Network
import Security

/// A TLS transport over `NWConnection` that captures the server's leaf
/// certificate (for the SSTP crypto binding) and supports custom trust policies
/// needed for MikroTik's typically self-signed certificate.
public final class TLSConnection: SstpTransport, @unchecked Sendable {

    public enum TrustMode: Sendable {
        /// Standard system trust evaluation.
        case system
        /// Trust a chain anchored at this CA certificate (DER). Use this with the
        /// CA the user exported from the MikroTik router.
        case customCA(der: [UInt8])
        /// Accept only this exact leaf certificate (DER) — certificate pinning.
        case pinnedLeaf(der: [UInt8])
        /// Accept any certificate (INSECURE — only for an explicit first-use
        /// "trust on first use" flow where the user then pins the result).
        case allowAny
    }

    private let connection: NWConnection
    private let queue = DispatchQueue(label: "com.sstpclient.tls")
    private let trustMode: TrustMode

    private let certLock = NSLock()
    private var capturedCertDER: [UInt8] = []

    public var serverCertificateDER: [UInt8] {
        certLock.lock(); defer { certLock.unlock() }
        return capturedCertDER
    }

    public init(host: String, port: UInt16, trustMode: TrustMode) {
        self.trustMode = trustMode

        let tlsOptions = NWProtocolTLS.Options()
        let params = NWParameters(tls: tlsOptions, tcp: NWProtocolTCP.Options())

        self.connection = NWConnection(
            host: NWEndpoint.Host(host),
            port: NWEndpoint.Port(rawValue: port)!,
            using: params)

        // Capture the leaf certificate and apply the trust policy.
        sec_protocol_options_set_verify_block(
            tlsOptions.securityProtocolOptions,
            { [weak self] _, trustRef, complete in
                guard let self else { complete(false); return }
                let secTrust = sec_trust_copy_ref(trustRef).takeRetainedValue()
                self.captureLeaf(from: secTrust)
                complete(self.evaluate(secTrust))
            },
            queue)
    }

    private func captureLeaf(from trust: SecTrust) {
        guard let chain = SecTrustCopyCertificateChain(trust) as? [SecCertificate],
              let leaf = chain.first else { return }
        let der = SecCertificateCopyData(leaf) as Data
        certLock.lock(); capturedCertDER = [UInt8](der); certLock.unlock()
    }

    private func evaluate(_ trust: SecTrust) -> Bool {
        switch trustMode {
        case .allowAny:
            return true

        case .pinnedLeaf(let der):
            guard let chain = SecTrustCopyCertificateChain(trust) as? [SecCertificate],
                  let leaf = chain.first else { return false }
            return [UInt8](SecCertificateCopyData(leaf) as Data) == der

        case .customCA(let der):
            guard let ca = SecCertificateCreateWithData(nil, Data(der) as CFData) else { return false }
            SecTrustSetAnchorCertificates(trust, [ca] as CFArray)
            SecTrustSetAnchorCertificatesOnly(trust, true)
            return SecTrustEvaluateWithError(trust, nil)

        case .system:
            return SecTrustEvaluateWithError(trust, nil)
        }
    }

    /// Establish the connection and wait until TLS is ready.
    public func start() async throws {
        try await withCheckedThrowingContinuation { (cont: CheckedContinuation<Void, Error>) in
            let resumed = ResumeOnce()
            connection.stateUpdateHandler = { state in
                switch state {
                case .ready:
                    if resumed.tryResume() { cont.resume() }
                case .failed(let error):
                    if resumed.tryResume() { cont.resume(throwing: error) }
                case .cancelled:
                    if resumed.tryResume() {
                        cont.resume(throwing: SstpSessionError.terminated("connection cancelled"))
                    }
                default:
                    break
                }
            }
            connection.start(queue: queue)
        }
    }

    public func send(_ bytes: [UInt8]) async throws {
        try await withCheckedThrowingContinuation { (cont: CheckedContinuation<Void, Error>) in
            connection.send(content: Data(bytes), completion: .contentProcessed { error in
                if let error { cont.resume(throwing: error) } else { cont.resume() }
            })
        }
    }

    public func receive() async throws -> [UInt8] {
        try await withCheckedThrowingContinuation { (cont: CheckedContinuation<[UInt8], Error>) in
            connection.receive(minimumIncompleteLength: 1, maximumLength: 65536) { data, _, isComplete, error in
                if let error { cont.resume(throwing: error); return }
                if let data, !data.isEmpty { cont.resume(returning: [UInt8](data)); return }
                if isComplete { cont.resume(returning: []); return }
                cont.resume(returning: [])
            }
        }
    }

    public func close() {
        connection.cancel()
    }
}

/// Guards a continuation so it is resumed exactly once across state callbacks.
private final class ResumeOnce: @unchecked Sendable {
    private let lock = NSLock()
    private var done = false
    func tryResume() -> Bool {
        lock.lock(); defer { lock.unlock() }
        if done { return false }
        done = true
        return true
    }
}
