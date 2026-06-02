import Foundation
import SystemExtensions
import Combine
import os.log

/// Activates the bundled Network Extension **system extension**. Developer ID
/// distribution requires the packet tunnel provider to ship as a system
/// extension (app extensions are Mac App Store only), and a system extension
/// must be explicitly activated and approved by the user before the VPN
/// configuration can be created.
@MainActor
final class SystemExtensionManager: NSObject, ObservableObject {
    enum State: Equatable {
        case unknown
        case activating
        case needsApproval
        case active
        case needsReboot
        case failed(String)
    }

    /// Must match the system extension target's bundle identifier.
    let extensionIdentifier = "com.sstpclient.app.tunnel"

    @Published private(set) var state: State = .unknown

    private let log = Logger(subsystem: "com.sstpclient.app", category: "sysext")

    var isActive: Bool { state == .active }

    func activate() {
        state = .activating
        let request = OSSystemExtensionRequest.activationRequest(
            forExtensionWithIdentifier: extensionIdentifier, queue: .main)
        request.delegate = self
        OSSystemExtensionManager.shared.submitRequest(request)
    }

    func deactivate() {
        let request = OSSystemExtensionRequest.deactivationRequest(
            forExtensionWithIdentifier: extensionIdentifier, queue: .main)
        request.delegate = self
        OSSystemExtensionManager.shared.submitRequest(request)
    }
}

extension SystemExtensionManager: OSSystemExtensionRequestDelegate {
    nonisolated func request(_ request: OSSystemExtensionRequest,
                             actionForReplacingExtension existing: OSSystemExtensionProperties,
                             withExtension ext: OSSystemExtensionProperties) -> OSSystemExtensionRequest.ReplacementAction {
        // Always replace with the version we ship (handles upgrades/downgrades).
        .replace
    }

    nonisolated func requestNeedsUserApproval(_ request: OSSystemExtensionRequest) {
        Task { @MainActor in
            self.log.info("system extension needs user approval")
            self.state = .needsApproval
        }
    }

    nonisolated func request(_ request: OSSystemExtensionRequest,
                             didFinishWithResult result: OSSystemExtensionRequest.Result) {
        Task { @MainActor in
            switch result {
            case .completed:
                self.state = .active
            case .willCompleteAfterReboot:
                self.state = .needsReboot
            @unknown default:
                self.state = .active
            }
        }
    }

    nonisolated func request(_ request: OSSystemExtensionRequest, didFailWithError error: Error) {
        Task { @MainActor in
            self.log.error("system extension failed: \(error.localizedDescription, privacy: .public)")
            self.state = .failed(error.localizedDescription)
        }
    }
}
