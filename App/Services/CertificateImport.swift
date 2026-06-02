import Foundation
import Security

/// Normalizes an imported certificate file (PEM or DER) into raw DER bytes.
enum CertificateImport {
    static func derBytes(from raw: Data) -> Data? {
        // If it parses directly as DER, keep it.
        if SecCertificateCreateWithData(nil, raw as CFData) != nil {
            return raw
        }
        // Otherwise try to decode a PEM block.
        guard let text = String(data: raw, encoding: .utf8) else { return nil }
        let base64 = text
            .replacingOccurrences(of: "-----BEGIN CERTIFICATE-----", with: "")
            .replacingOccurrences(of: "-----END CERTIFICATE-----", with: "")
            .components(separatedBy: .whitespacesAndNewlines)
            .joined()
        guard let der = Data(base64Encoded: base64),
              SecCertificateCreateWithData(nil, der as CFData) != nil else { return nil }
        return der
    }
}
