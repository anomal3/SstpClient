import SwiftUI
import UniformTypeIdentifiers

struct ProfileEditorView: View {
    @EnvironmentObject var store: ProfileStore
    @EnvironmentObject var vpn: VPNController
    @Environment(\.dismiss) private var dismiss

    @State private var password = ""
    @State private var importStatus: String?
    @State private var saving = false

    var body: some View {
        VStack(alignment: .leading, spacing: 14) {
            Text("Профиль SSTP").font(.title2).bold()

            Form {
                TextField("Имя", text: $store.profile.name)
                TextField("Сервер (адрес)", text: $store.profile.server)
                portField
                TextField("Логин", text: $store.profile.username)
                SecureField("Пароль", text: $password)

                Picker("Проверка сертификата", selection: $store.profile.trustMode) {
                    ForEach(TrustMode.allCases) { Text($0.label).tag($0) }
                }

                if store.profile.trustMode == .customCA || store.profile.trustMode == .pinnedLeaf {
                    HStack {
                        Button("Импортировать сертификат…") { importCertificate() }
                        if store.profile.certificateDER != nil {
                            Image(systemName: "checkmark.circle.fill").foregroundStyle(.green)
                        }
                    }
                    if let importStatus {
                        Text(importStatus).font(.caption).foregroundStyle(.secondary)
                    }
                }
            }

            HStack {
                Spacer()
                Button("Отмена") { dismiss() }
                Button(saving ? "Сохранение…" : "Сохранить") { save() }
                    .keyboardShortcut(.defaultAction)
                    .disabled(saving)
            }
        }
        .padding(20)
        .frame(width: 420)
    }

    private var portField: some View {
        TextField("Порт", value: $store.profile.port, format: .number)
    }

    private func importCertificate() {
        let panel = NSOpenPanel()
        panel.allowedContentTypes = [
            UTType(filenameExtension: "crt") ?? .data,
            UTType(filenameExtension: "cer") ?? .data,
            UTType(filenameExtension: "pem") ?? .data,
            UTType(filenameExtension: "der") ?? .data,
        ]
        panel.allowsOtherFileTypes = true
        guard panel.runModal() == .OK, let url = panel.url,
              let raw = try? Data(contentsOf: url) else { return }

        if let der = CertificateImport.derBytes(from: raw) {
            store.profile.certificateDER = der
            importStatus = "Импортирован сертификат (\(der.count) байт)"
        } else {
            importStatus = "Не удалось распознать сертификат"
        }
    }

    private func save() {
        saving = true
        Task {
            await vpn.save(profile: store.profile, password: password)
            saving = false
            if vpn.lastError == nil { dismiss() }
        }
    }
}
