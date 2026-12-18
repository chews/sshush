// "Open at login" via SMAppService, so the agent is there whenever ssh asks.
//
// macOS remembers the login item by the app's location, so it's best turned
// on once SSHush lives in /Applications (`scripts/build-app.sh --install`).

import ServiceManagement
import SwiftUI

struct LoginItemSection: View {
    @ViewState private var status = SMAppService.mainApp.status
    @ViewState private var error: String?

    private var isOn: Bool { status == .enabled || status == .requiresApproval }

    var body: some View {
        Section {
            Toggle("Open SSHush at login", isOn: Binding(get: { isOn }, set: set))
            if status == .requiresApproval {
                Label("Allow SSHush in System Settings → General → Login Items.", systemImage: "exclamationmark.triangle.fill")
                    .foregroundStyle(.orange)
                Button("Open Login Items Settings") { SMAppService.openSystemSettingsLoginItems() }
            }
            if let error {
                Text(error).font(.caption).foregroundStyle(.red)
            }
        } header: {
            Text("Startup")
        } footer: {
            Text(Self.inApplications
                 ? "ssh and git can only use your keys while SSHush is running."
                 : "ssh and git can only use your keys while SSHush is running. SSHush isn't in /Applications, so if you move or rebuild it elsewhere, turn this off and on again.")
                .font(.caption).foregroundStyle(.secondary)
        }
        .onAppear { status = SMAppService.mainApp.status }
    }

    private func set(_ on: Bool) {
        error = nil
        // A settings change like any other: behind Touch ID.
        AppModel.shared.changeSettings("Couldn't change “Open SSHush at login”", { _ in
            if on { try SMAppService.mainApp.register() } else { try SMAppService.mainApp.unregister() }
        }) {
            status = SMAppService.mainApp.status
        }
    }

    static var inApplications: Bool {
        Bundle.main.bundlePath.hasPrefix("/Applications/")
    }
}
