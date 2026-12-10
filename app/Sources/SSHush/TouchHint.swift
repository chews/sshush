// A small floating panel for hardware keys that need the user at the device:
// - "Touch your YubiKey" while it waits for a touch (core events
//   touch_device / touch_done);
// - "Plug in your YubiKey" while a signature waits for it to be plugged in
//   (plug_in_device / plug_in_done), with Cancel.
// It never takes focus, so typing in the terminal carries on.

import AppKit
import SwiftUI

extension CallerInfo {
    /// The command the user (or agent) actually ran: the outermost process
    /// below the shell or app, e.g. `git push origin main` rather than the
    /// `ssh` it spawned.
    var command: ProcessEntry? {
        guard !processes.isEmpty else { return nil }
        let shells: Set<String> = ["zsh", "bash", "sh", "fish", "dash", "tcsh", "login", "nu", "xonsh"]
        var best = processes[0]
        for p in processes {
            if shells.contains(p.name.lowercased().trimmingCharacters(in: CharacterSet(charactersIn: "-")))
                || NSRunningApplication(processIdentifier: p.pid)?.bundleURL != nil {
                break
            }
            best = p
        }
        return best
    }
}

@MainActor
enum TouchHint {
    enum Kind {
        case touch
        case plugIn
    }

    private static var panel: NSPanel?

    /// For a `touch_device` / `plug_in_device` event. `onCancel`: shows a
    /// Cancel button (plug-in only).
    static func show(_ kind: Kind, for event: CoreEvent, onCancel: (() -> Void)? = nil) {
        hide()
        let view = view(kind, for: event, onCancel: onCancel.map { cancel in { cancel(); hide() } })
        let host = NSHostingController(rootView: view)
        host.sizingOptions = .preferredContentSize
        let panel = NSPanel(
            contentRect: NSRect(x: 0, y: 0, width: 280, height: 140),
            styleMask: [.nonactivatingPanel, .hudWindow, .utilityWindow, .titled, .fullSizeContentView],
            backing: .buffered, defer: false)
        panel.titlebarAppearsTransparent = true
        panel.titleVisibility = .hidden
        panel.level = .statusBar
        panel.collectionBehavior = [.canJoinAllSpaces, .fullScreenAuxiliary]
        panel.hidesOnDeactivate = false
        panel.isMovableByWindowBackground = true
        panel.contentViewController = host
        panel.center()
        panel.orderFrontRegardless()
        self.panel = panel
    }

    /// The panel's content (also drawn by PromptPreviews).
    static func view(_ kind: Kind, for event: CoreEvent, onCancel: (() -> Void)?) -> some View {
        // A short form of the approval prompt: who, what, where.
        let who = event.caller?.displayName ?? "Something"
        let what = describe(event.operation, event.destination)
        return HintView(
            kind: kind, device: event.device ?? "your security key", keyName: event.keyName,
            summary: "\(who) wants \(what)", repo: event.caller?.repo?.name,
            command: event.caller?.command?.shortCommandLine, onCancel: onCancel)
    }

    static func hide() {
        panel?.orderOut(nil)
        panel = nil
    }
}

private struct HintView: View {
    let kind: TouchHint.Kind
    let device: String
    let keyName: String?
    /// "Claude Code wants to sign a git commit".
    let summary: String
    let repo: String?
    /// What was run, e.g. `git commit -m …`.
    let command: String?
    let onCancel: (() -> Void)?

    var body: some View {
        VStack(spacing: 8) {
            Image(systemName: kind == .touch ? "hand.point.up.left.fill" : "cable.connector")
                .font(.system(size: 30))
                .foregroundStyle(.tint)
                .symbolEffect(.pulse)
            Text(kind == .touch ? "Touch \(device)" : "Plug in \(device)").font(.headline)
            if let keyName {
                Text("to use “\(keyName)”").font(.callout).foregroundStyle(.secondary)
            }
            Divider().padding(.vertical, 2)
            Text(summary).font(.callout).multilineTextAlignment(.center)
            if let repo {
                Text("in \(repo)").font(.caption).foregroundStyle(.secondary)
            }
            if let command {
                Text(command)
                    .font(.system(.caption, design: .monospaced))
                    .foregroundStyle(.secondary)
                    .lineLimit(1).truncationMode(.middle)
            }
            if kind == .plugIn {
                Text("Waiting up to a minute…").font(.caption).foregroundStyle(.secondary)
            }
            if let onCancel {
                Button("Cancel", action: onCancel).padding(.top, 4)
            }
        }
        .padding(20)
        .frame(minWidth: 280, maxWidth: 360)
    }
}
