import SwiftUI
import NetworkExtension

struct MenuView: View {
    @EnvironmentObject var store: ProfileStore
    @EnvironmentObject var vpn: VPNController
    @EnvironmentObject var sysext: SystemExtensionManager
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

            extensionSection

            if vpn.isConnected {
                Button("Отключиться", action: vpn.disconnect)
            } else {
                Button("Подключиться") { vpn.connect() }
                    .disabled(!store.profile.isValid || vpn.isBusy || !sysext.isActive)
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

    @ViewBuilder
    private var extensionSection: some View {
        switch sysext.state {
        case .active:
            EmptyView()
        case .needsApproval:
            VStack(alignment: .leading, spacing: 6) {
                Text("Разрешите системное расширение в Системных настройках → «Основные» → «Элементы входа и расширения» (или «Конфиденциальность и безопасность»), затем повторите.")
                    .font(.caption).foregroundStyle(.orange)
                Button("Открыть Системные настройки") {
                    if let url = URL(string: "x-apple.systempreferences:com.apple.LoginItems-Settings.extension") {
                        NSWorkspace.shared.open(url)
                    }
                }
                Divider()
            }
        case .needsReboot:
            Text("Расширение установлено — требуется перезагрузка.")
                .font(.caption).foregroundStyle(.orange)
        case .activating:
            HStack { ProgressView().controlSize(.small); Text("Установка расширения…").font(.caption) }
        case .failed(let message):
            VStack(alignment: .leading, spacing: 6) {
                Text("Не удалось установить расширение: \(message)").font(.caption).foregroundStyle(.red)
                Button("Повторить") { sysext.activate() }
                Divider()
            }
        case .unknown:
            VStack(alignment: .leading, spacing: 6) {
                Text("Для работы VPN нужно установить системное расширение.")
                    .font(.caption).foregroundStyle(.secondary)
                Button("Установить расширение") { sysext.activate() }
                Divider()
            }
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
