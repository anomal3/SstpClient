import SwiftUI

@main
struct SstpClientApp: App {
    @StateObject private var store = ProfileStore()
    @StateObject private var vpn = VPNController()

    var body: some Scene {
        MenuBarExtra("SSTP VPN", systemImage: menuIcon) {
            MenuView()
                .environmentObject(store)
                .environmentObject(vpn)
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
