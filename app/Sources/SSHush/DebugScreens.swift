// Dev aid: a hidden "Debug" submenu in the menu bar menu that opens SSHush's
// real windows (approval prompt, YubiKey panels and setup prompts) with
// sample data, so their look and behaviour can be checked without signing
// anything. Nothing here talks to the agent: answers are thrown away and no
// key is used or changed.
//
// Turn it on with
//     defaults write dev.sshush.SSHush debugMenu -bool YES
// (or launch with SSHUSH_DEBUG set), then reopen the menu.

import AppKit
import SwiftUI

enum DebugScreens {
    static var enabled: Bool {
        UserDefaults.standard.bool(forKey: "debugMenu") || ProcessInfo.processInfo.environment["SSHUSH_DEBUG"] != nil
    }

    // MARK: Approval prompt

    enum Asker { case terminal, aiAgent, forwarded, noRepo }

    /// The real approval prompt with a sample request. Touch ID works; the
    /// answer is ignored.
    static func approval(_ asker: Asker) {
        var request = SampleData.request()
        switch asker {
        case .terminal: break
        case .aiAgent:
            request.caller.aiAgent = "Claude Code"
            request.caller.sessionId = "ai:Claude Code:4242"
            request.caller.appName = "Claude"
        case .forwarded:
            request.destination?.forwarded = true
            request.destination?.hostName = "devbox.internal"
        case .noRepo:
            request.caller.repo = nil
        }
        ask(.approve(request))
    }

    /// "Touch ID to unlock" (already approved, key locked).
    static func unlock() {
        ask(.unlock(reason: "use your SSH key “CF work laptop” to sign in to github.com"))
    }

    private static func ask(_ kind: PromptKind) {
        // ask() blocks its thread until answered; never the main thread.
        DispatchQueue.global(qos: .userInitiated).async {
            let outcome = ApprovalPrompt.ask(kind, needsTouchID: true)
            outcome.context?.invalidate()
        }
    }

    // MARK: YubiKey panels

    /// "Touch YubiKey…": closes itself after a few seconds, like a touch would.
    @MainActor
    static func touchPanel(gitCommit: Bool) {
        TouchHint.show(.touch, for: SampleData.yubiKeyEvent("touch_device", gitCommit: gitCommit))
        DispatchQueue.main.asyncAfter(deadline: .now() + 6) { TouchHint.hide() }
    }

    /// "Plug in YubiKey…": stays until Cancel, or 60 s like the real wait.
    @MainActor
    static func plugInPanel() {
        TouchHint.show(.plugIn, for: SampleData.yubiKeyEvent("plug_in_device", gitCommit: true)) {}
        DispatchQueue.main.asyncAfter(deadline: .now() + 60) { TouchHint.hide() }
    }

    // MARK: YubiKey setup prompts (same code as the real flow, sample YubiKeys)

    enum Setup { case oneKey, severalKeys, wrongPinFirst, nothingPluggedIn, noUsableKey }

    @MainActor
    static func yubiKeySetup(_ setup: Setup) {
        let cards: [PivCard] = switch setup {
        case .oneKey, .wrongPinFirst: [SampleData.card(slots: [SampleData.slot("9a")])]
        case .severalKeys: [SampleData.card(slots: [SampleData.slot("9a"), SampleData.slot("82", touch: "never")])]
        case .nothingPluggedIn: []
        case .noUsableKey: [SampleData.card(slots: [SampleData.slot("9a", algorithm: "rsa")])]
        }
        var tries = 0
        let id = AppModel.yubiKeySetup(cards: cards) { name, serial, slot, pin, save in
            tries += 1
            if setup == .wrongPinFirst && tries == 1 {
                throw CoreError(message: "wrong PIN (2 tries left before the YubiKey locks its PIV keys)")
            }
            return "debug: “\(name)”, YubiKey \(serial) slot \(slot), PIN \(pin == nil ? "none" : save ? "saved" : "asked each session")"
        }
        if let id { Prompts.message(title: "Debug: would have added the key", message: id) }
    }

    /// "PIN for YubiKey …" for a key set to ask each session.
    @MainActor
    static func askPin(retry: Bool) {
        let event = SampleData.yubiKeyEvent("touch_device", gitCommit: true)
        let request = SecretRequest(
            keyId: "debug", keyName: event.keyName ?? "", device: event.device ?? "",
            reason: "", previousError: retry ? "wrong PIN (2 tries left before the YubiKey locks its PIV keys)" : nil,
            operation: event.operation, destination: event.destination, caller: event.caller)
        let pin = PlatformBridge.askPin(request)
        Prompts.message(title: "Debug", message: pin == nil ? "Cancelled." : "Would have tried the PIN.")
    }

    /// "Update PIN…": wrong once, then saved.
    @MainActor
    static func pinUpdate() {
        var tries = 0
        let saved = AppModel.pinUpdate(keyName: "CF large key") { _ in
            tries += 1
            if tries == 1 { throw CoreError(message: "wrong PIN (1 try left before the YubiKey locks its PIV keys)") }
        }
        Prompts.message(title: "Debug", message: saved ? "Would have saved the new PIN." : "Cancelled.")
    }
}

/// The submenu itself, shown in `MenuContent` when `DebugScreens.enabled`.
struct DebugMenu: View {
    var body: some View {
        Menu("Debug: Preview Screens") {
            Section("Approval prompt") {
                Button("Terminal: git push") { DebugScreens.approval(.terminal) }
                Button("AI agent (Claude Code)") { DebugScreens.approval(.aiAgent) }
                Button("Forwarded agent") { DebugScreens.approval(.forwarded) }
                Button("No repo") { DebugScreens.approval(.noRepo) }
                Button("Touch ID unlock only") { DebugScreens.unlock() }
            }
            Section("YubiKey panels") {
                Button("Touch: git commit") { DebugScreens.touchPanel(gitCommit: true) }
                Button("Touch: ssh login") { DebugScreens.touchPanel(gitCommit: false) }
                Button("Plug in") { DebugScreens.plugInPanel() }
            }
            Section("YubiKey setup") {
                Button("One key") { DebugScreens.yubiKeySetup(.oneKey) }
                Button("Several keys (slot picker)") { DebugScreens.yubiKeySetup(.severalKeys) }
                Button("Wrong PIN, then right") { DebugScreens.yubiKeySetup(.wrongPinFirst) }
                Button("No YubiKey plugged in") { DebugScreens.yubiKeySetup(.nothingPluggedIn) }
                Button("No usable key (RSA only)") { DebugScreens.yubiKeySetup(.noUsableKey) }
                Button("Update PIN (wrong, then right)") { DebugScreens.pinUpdate() }
            }
            Section("YubiKey PIN, asked each session") {
                Button("PIN prompt") { DebugScreens.askPin(retry: false) }
                Button("PIN prompt after a wrong PIN") { DebugScreens.askPin(retry: true) }
            }
        }
    }
}

/// Sample data shared by the debug menu and `PromptPreviews`.
enum SampleData {
    static func request() -> ApprovalRequest {
        PromptPreviews.sampleRequest(repoDir: URL(fileURLWithPath: NSHomeDirectory()).appendingPathComponent("code/example-repo"))
    }

    /// A `touch_device` / `plug_in_device` event for the YubiKey panels:
    /// `git commit` signing, or an ssh login (`git push`).
    static func yubiKeyEvent(_ event: String, gitCommit: Bool) -> CoreEvent {
        var request = request()
        if gitCommit {
            let repo = request.caller.processes[1].cwd
            request.caller.processes[0] = ProcessEntry(
                pid: 1840, name: "ssh-keygen", path: "/usr/bin/ssh-keygen",
                args: ["ssh-keygen", "-Y", "sign", "-n", "git", "-f", "/Users/me/.sshush/keys/yk.pub"], cwd: repo,
                bundleId: nil, teamId: nil, signer: "apple", uniqueId: 1840, pidVersion: 1, requirement: nil)
            request.caller.processes[1].args = ["git", "commit", "-m", "Fix the YubiKey panel layout"]
            request.caller.chain = request.caller.processes.map(\.name)
        }
        return CoreEvent(
            event: event, device: "YubiKey 5 (12345678)", keyName: "CF large key",
            operation: gitCommit ? Operation(kind: "sshsig", user: nil, namespace: "git") : request.operation,
            destination: gitCommit ? nil : request.destination, caller: request.caller)
    }

    static func card(slots: [PivSlot]) -> PivCard {
        PivCard(serial: 12345678, version: "5.4.3", reader: "Yubico YubiKey FIDO+CCID",
                label: "YubiKey 5 (12345678)", slots: slots, pinRetries: 3)
    }

    static func slot(_ slot: String, algorithm: String = "ecc_p256", touch: String = "always") -> PivSlot {
        PivSlot(slot: slot, label: slot == "9a" ? "Authentication" : "Retired Key Management",
                algorithm: algorithm, sshAlgorithm: algorithm == "ecc_p256" ? "ecdsa-sha2-nistp256" : nil,
                publicKey: "", pinPolicy: "once", touchPolicy: touch, policiesKnown: true)
    }
}
