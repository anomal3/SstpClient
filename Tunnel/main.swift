import Foundation
import NetworkExtension

// Entry point for the Network Extension system extension. `startSystemExtensionMode`
// reads `NEProviderClasses` from Info.plist and instantiates `PacketTunnelProvider`
// when the system starts the tunnel.
autoreleasepool {
    NEProvider.startSystemExtensionMode()
}

dispatchMain()
