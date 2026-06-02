import SwiftUI

@main
struct SstpClientApp: App {
    @StateObject private var store = ProfileStore()
    @StateObject private var vpn = VPNController()
    @StateObject private var sysext = SystemExtensionManager()

    var body: some Scene {
        MenuBarExtra("SSTP VPN", systemImage: menuIcon) {
            MenuView()
                .environmentObject(store)
                .environmentObject(vpn)
                .environmentObject(sysext)
        }
        .menuBarExtraStyle(.window)
    }

    private var menuIcon: String {
        switch vpn.status {
        case .connected: return "lock.shield.fill"
        case .connecting, .reasserting, .disconnecting: return "lock.shield"
        default: return "shield.slash"
        }
    }
}
