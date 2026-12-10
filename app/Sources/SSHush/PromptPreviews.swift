// Dev aid: `SSHush --render-prompt-previews DIR` draws the approval prompt,
// the process-chain popover, a process's details and the YubiKey panels from
// sample data into PNGs, then quits (without starting the agent). For
// checking layout without triggering real requests. The live versions are in
// the debug menu (DebugScreens.swift).

import AppKit
import SwiftUI

enum PromptPreviews {
    @MainActor
    static func renderIfRequested() {
        let args = CommandLine.arguments
        guard let i = args.firstIndex(of: "--render-prompt-previews"), i + 1 < args.count else { return }
        let dir = URL(fileURLWithPath: args[i + 1])
        try? FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)

        let request = sampleRequest(repoDir: URL(fileURLWithPath: NSHomeDirectory()).appendingPathComponent("code/example-repo"))
        let model = PromptModel(kind: .approve(request), needsTouchID: true, embeddedTouchID: true)
        let touch = AnyView(Image(systemName: "touchid").font(.system(size: 22)).foregroundStyle(.pink))
        render(PromptView(model: model, touchIDView: touch), to: dir.appendingPathComponent("prompt.png"))

        var detached = request
        detached.caller.detached = true
        detached.caller.aiAgent = nil
        detached.caller.processes = Array(request.caller.processes.prefix(2))
        let model2 = PromptModel(kind: .approve(detached), needsTouchID: true, embeddedTouchID: false)
        render(PromptView(model: model2, touchIDView: nil), to: dir.appendingPathComponent("prompt-detached.png"))

        var agent = request
        agent.caller.aiAgent = "Claude Code"
        agent.caller.sessionId = "ai:Claude Code:4242"
        agent.caller.appName = "Claude"
        let model3 = PromptModel(kind: .approve(agent), needsTouchID: true, embeddedTouchID: true)
        model3.duration = .hour1
        render(PromptView(model: model3, touchIDView: touch), to: dir.appendingPathComponent("prompt-agent.png"))

        // Plain ssh, not a git operation: no repository anywhere.
        var plain = request
        plain.caller.repo = nil
        let model4 = PromptModel(kind: .approve(plain), needsTouchID: true, embeddedTouchID: true)
        render(PromptView(model: model4, touchIDView: touch), to: dir.appendingPathComponent("prompt-norepo.png"))

        // A YubiKey key; the command run by full path, with a home-folder path argument.
        var yubikey = request
        yubikey.keyName = "CF large key"
        yubikey.keyHardware = HardwareKeyKind.piv
        yubikey.keyDevice = "YubiKey 5 (12345678)"
        yubikey.caller.processes[1].args = ["/opt/homebrew/bin/git", "-C", NSHomeDirectory() + "/code/example-repo", "push", "origin", "main"]
        let model5 = PromptModel(kind: .approve(yubikey), needsTouchID: true, embeddedTouchID: true)
        render(PromptView(model: model5, touchIDView: touch), to: dir.appendingPathComponent("prompt-yubikey.png"))

        var enclave = plain
        enclave.keyHardware = HardwareKeyKind.secureEnclave
        let model6 = PromptModel(kind: .approve(enclave), needsTouchID: true, embeddedTouchID: true)
        render(PromptView(model: model6, touchIDView: touch), to: dir.appendingPathComponent("prompt-enclave.png"))

        render(ProcessChainPopover(caller: request.caller, scrolls: false), to: dir.appendingPathComponent("chain.png"))
        render(ProcessChainPopover(caller: detached.caller, scrolls: false), to: dir.appendingPathComponent("chain-detached.png"))
        render(ProcessDetailView(process: request.caller.processes[1], isPeer: false, scrolls: false, back: {}).frame(width: 400),
               to: dir.appendingPathComponent("detail.png"))

        // YubiKey "Touch" / "Plug in" panels (TouchHint).
        for (name, kind, event) in [
            ("hint-touch", TouchHint.Kind.touch, SampleData.yubiKeyEvent("touch_device", gitCommit: true)),
            ("hint-touch-ssh", .touch, SampleData.yubiKeyEvent("touch_device", gitCommit: false)),
            ("hint-plugin", .plugIn, SampleData.yubiKeyEvent("plug_in_device", gitCommit: true)),
        ] {
            render(TouchHint.view(kind, for: event, onCancel: kind == .plugIn ? {} : nil), to: dir.appendingPathComponent("\(name).png"))
        }
        exit(0)
    }

    @MainActor
    private static func render<V: View>(_ view: V, to url: URL) {
        let renderer = ImageRenderer(content: view.background(Color(nsColor: .windowBackgroundColor)))
        renderer.scale = 2
        guard let image = renderer.nsImage, let tiff = image.tiffRepresentation,
              let png = NSBitmapImageRep(data: tiff)?.representation(using: .png, properties: [:]) else {
            print("couldn't render \(url.lastPathComponent)")
            return
        }
        try? png.write(to: url)
        print("wrote \(url.path)")
    }

    static func sampleRequest(repoDir: URL) -> ApprovalRequest {
        func p(_ pid: Int32, _ name: String, _ path: String, _ args: [String], signer: String?, team: String? = nil,
               id: String? = nil, req: String? = nil) -> ProcessEntry {
            ProcessEntry(pid: pid, name: name, path: path, args: args, cwd: repoDir.path, bundleId: id, teamId: team,
                         signer: signer, uniqueId: UInt64(pid), pidVersion: 1, requirement: req)
        }
        let procs = [
            p(1839, "ssh", "/usr/bin/ssh", ["/usr/bin/ssh", "-o", "SendEnv=GIT_PROTOCOL", "git@github.com", "git-receive-pack 'example-org/example-repo.git'"],
              signer: "apple", id: "com.apple.openssh", req: "identifier \"com.apple.openssh\" and anchor apple"),
            p(1837, "git", "/Library/Developer/CommandLineTools/usr/bin/git", ["git", "push", "origin", "main"],
              signer: "apple", id: "com.apple.git", req: "identifier \"com.apple.git\" and anchor apple"),
            p(92945, "zsh", "/bin/zsh", ["-zsh"], signer: "apple", id: "com.apple.zsh"),
            p(68616, "login", "/usr/bin/login", ["login", "-pf", NSUserName()], signer: "apple", id: "com.apple.login"),
            p(68610, "Terminal", "/System/Applications/Utilities/Terminal.app/Contents/MacOS/Terminal", [],
              signer: "apple", id: "com.apple.Terminal", req: "identifier \"com.apple.Terminal\" and anchor apple"),
        ]
        let caller = CallerInfo(pid: 1839, sessionId: "sid:92945", appName: "Terminal", bundleId: "com.apple.Terminal",
                                teamId: "Apple", chain: procs.map(\.name), aiAgent: nil, processes: procs,
                                appKey: "dr:identifier \"com.apple.Terminal\" and anchor apple", appPid: 68610,
                                repo: RepoRef(key: "github.com/example-org/example-repo", name: "example-org/example-repo",
                                              host: "github.com", branch: "main", fromCommand: true))
        return ApprovalRequest(keyId: "k", keyName: "CF work laptop", keyFingerprint: "SHA256:n5+oFiDF…",
                               operation: Operation(kind: "auth", user: "git", namespace: nil),
                               destination: Destination(hostKeyFingerprint: "SHA256:+DiY3wvvV6TuJJhbpZisF/zLDA0zPMSvHdkr4UvCOqU",
                                                        hostName: "github.com", forwarded: false),
                               caller: caller)
    }
}
