// "Move to Another Mac": pick keys, paste the other Mac's code, and get one
// file (or copied text) that only that Mac can open. See core/src/transfer.rs.

import AppKit
import SwiftUI

struct MoveKeysSheet: View {
    @ObservedObject var model: AppModel
    @Environment(\.dismiss) private var dismiss
    @ViewState private var code = ""
    @ViewState private var selected: Set<String>
    @ViewState private var working = false

    init(model: AppModel, preselected: Set<String>) {
        self.model = model
        _selected = ViewState(wrappedValue: preselected)
    }

    /// Cloud KMS keys stay in Cloud KMS; the other Mac creates its own.
    private var movable: [KeyInfo] { model.keys.filter { $0.hardware?.kind != HardwareKeyKind.gcpKms } }
    private var chosen: [KeyInfo] { movable.filter { selected.contains($0.id) } }
    private var ready: Bool { !chosen.isEmpty && !code.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty && !working }

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            Text("Move to Another Mac").font(.title2.bold())
            Text("On the other Mac, open SSHush → Keys → Add Key → Import from Another Mac… to see its code, and paste it here. Only that Mac can open the file this makes.")
                .foregroundStyle(.secondary)
                .fixedSize(horizontal: false, vertical: true)
            TextField("The other Mac's code (age1tagpq1…)", text: $code)
                .font(.system(.body, design: .monospaced))
                .textFieldStyle(.roundedBorder)

            HStack {
                Text("Keys").font(.headline)
                Spacer()
                Button("All") { selected = Set(movable.map(\.id)) }.buttonStyle(.link)
                Button("None") { selected = [] }.buttonStyle(.link)
            }
            List(movable) { key in
                Toggle(isOn: Binding(
                    get: { selected.contains(key.id) },
                    set: { if $0 { selected.insert(key.id) } else { selected.remove(key.id) } })) {
                    VStack(alignment: .leading, spacing: 2) {
                        Text(key.name)
                        Text(Self.whatMoves(key)).font(.caption).foregroundStyle(.secondary)
                    }
                }
            }
            .frame(minHeight: 160)

            if chosen.contains(where: \.exportable) {
                Text("Touch ID once to send \(chosen.filter(\.exportable).count == 1 ? "the key" : "these keys"). Each is recorded as exported.")
                    .font(.caption).foregroundStyle(.secondary)
            }

            HStack {
                Spacer()
                Button("Cancel") { dismiss() }
                Button("Copy as Text") { run(save: false) }.disabled(!ready)
                Button("Save File…") { run(save: true) }
                    .buttonStyle(.borderedProminent)
                    .disabled(!ready)
            }
        }
        .padding(20)
        .frame(width: 480, height: 520)
    }

    static func whatMoves(_ key: KeyInfo) -> String {
        if key.exportable { return "The key, with its servers and rules" }
        if key.hardware?.kind == HardwareKeyKind.piv {
            return "Servers and rules. The key stays on \(key.hardware?.device ?? "your YubiKey"); plug it in on the other Mac"
        }
        return "Servers and rules only. This key can't leave this Mac; the other Mac makes a new one"
    }

    private func run(save: Bool) {
        working = true
        model.moveKeys(chosen, to: code) { text in
            working = false
            guard let text else { return }
            if save {
                let panel = NSSavePanel()
                panel.nameFieldStringValue = "SSHush keys from \(AppModel.macName).age"
                NSApp.activate(ignoringOtherApps: true)
                guard panel.runModal() == .OK, let url = panel.url else { return }
                do { try Data(text.utf8).write(to: url, options: .atomic) } catch {
                    Prompts.message(title: "Couldn't save the file", message: error.localizedDescription)
                    return
                }
            } else {
                copy(text)
                Prompts.message(title: "Copied",
                                message: "Paste it on the other Mac with Import from Another Mac… → Use Copied Text. With Universal Clipboard it's already there.")
            }
            dismiss()
        }
    }
}
