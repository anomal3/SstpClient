import SwiftUI
import NetworkExtension

struct MenuView: View {
    @EnvironmentObject var store: ProfileStore
    @EnvironmentObject var vpn: VPNController
    @State private var showEditor = false

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            HStack {
                Circle().fill(statusColor).frame(width: 10, height: 10)
                Text(statusText).font(.headline)
                Spacer()
            }

            if !store.profile.server.isEmpty {
                Text("\(store.profile.username)@\(store.profile.server)")
                    .font(.caption).foregroundStyle(.secondary)
            }

            if let error = vpn.lastError {
                Text(error).font(.caption).foregroundStyle(.red).lineLimit(3)
            }

            Divider()

            if vpn.isConnected {
                Button("Отключиться", action: vpn.disconnect)
            } else {
                Button("Подключиться") { vpn.connect() }
                    .disabled(!store.profile.isValid || vpn.isBusy)
            }

            Button("Настройки профиля…") { showEditor = true }

            Divider()
            Button("Выход") { NSApplication.shared.terminate(nil) }
        }
        .padding(16)
        .frame(width: 280)
        .sheet(isPresented: $showEditor) {
            ProfileEditorView().environmentObject(store).environmentObject(vpn)
        }
    }

    private var statusText: String {
        switch vpn.status {
        case .connected: return "Подключено"
        case .connecting: return "Подключение…"
        case .disconnecting: return "Отключение…"
        case .reasserting: return "Переподключение…"
        case .disconnected, .invalid: return "Отключено"
        @unknown default: return "Неизвестно"
        }
    }

    private var statusColor: Color {
        switch vpn.status {
        case .connected: return .green
        case .connecting, .reasserting, .disconnecting: return .orange
        default: return .secondary
        }
    }
}
