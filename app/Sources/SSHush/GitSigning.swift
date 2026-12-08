// Git commit signing through SSHush, set up from the app.
//
// git signs SSH-format commits by running `ssh-keygen -Y sign`, which talks to
// $SSH_AUTH_SOCK, not to ssh_config's IdentityAgent. So we install a tiny
// helper (~/.sshush/git-sign) that points ssh-keygen at SSHush's socket, and
// set git's global config to use it with the chosen key. Previous values are
// saved and restored on undo.

import Foundation

struct GitSigningState {
    /// The key git signs with, if it's set up to use SSHush.
    var keyId: String?
    var enabled: Bool { keyId != nil }
    /// user.email, used in allowed_signers so `git log --show-signature` verifies.
    var email: String?
}

enum GitSigning {
    static let dir = FileManager.default.homeDirectoryForCurrentUser.appendingPathComponent(".sshush")
    static let helper = dir.appendingPathComponent("git-sign")
    static let allowedSigners = dir.appendingPathComponent("allowed_signers")
    static let savedConfig = dir.appendingPathComponent("git-config-before-sshush.json")

    /// What we set, in order.
    static func settings(for key: KeyInfo) -> [(String, String)] {
        [
            ("gpg.format", "ssh"),
            ("gpg.ssh.program", helper.path),
            ("user.signingkey", "key::" + publicKeyWithoutComment(key)),
            ("gpg.ssh.allowedSignersFile", allowedSigners.path),
            ("commit.gpgsign", "true"),
            ("tag.gpgsign", "true"),
        ]
    }

    static func publicKeyWithoutComment(_ key: KeyInfo) -> String {
        key.publicKey.split(separator: " ").prefix(2).joined(separator: " ")
    }

    static func state(keys: [KeyInfo]) -> GitSigningState {
        let email = get("user.email")
        guard get("gpg.ssh.program") == helper.path, let signing = get("user.signingkey") else {
            return GitSigningState(keyId: nil, email: email)
        }
        let key = keys.first { "key::" + publicKeyWithoutComment($0) == signing }
        return GitSigningState(keyId: key?.id, email: email)
    }

    static func enable(with key: KeyInfo) throws {
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true,
                                                attributes: [.posixPermissions: 0o700])
        try writeHelper()

        // Save what was there before, the first time only.
        if !FileManager.default.fileExists(atPath: savedConfig.path) {
            var before: [String: String] = [:]
            for (name, _) in settings(for: key) { before[name] = get(name) }
            try JSONEncoder().encode(before).write(to: savedConfig, options: .atomic)
        }

        let email = get("user.email") ?? NSUserName()
        let line = "\(email) namespaces=\"git\" \(publicKeyWithoutComment(key))\n"
        try Data(line.utf8).write(to: allowedSigners, options: .atomic)

        for (name, value) in settings(for: key) {
            try set(name, value)
        }
    }

    static func disable() throws {
        let before = (try? JSONDecoder().decode([String: String?].self, from: Data(contentsOf: savedConfig))) ?? [:]
        for name in ["gpg.format", "gpg.ssh.program", "user.signingkey", "gpg.ssh.allowedSignersFile",
                     "commit.gpgsign", "tag.gpgsign"] {
            if let old = before[name] ?? nil {
                try set(name, old)
            } else {
                try unset(name)
            }
        }
        try? FileManager.default.removeItem(at: savedConfig)
    }

    /// If git signs through the helper from when the app was called Keyward,
    /// point it at the current one.
    static func migrate(fromDir oldDir: URL) {
        guard get("gpg.ssh.program") == oldDir.appendingPathComponent("git-sign").path else { return }
        do {
            try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true,
                                                    attributes: [.posixPermissions: 0o700])
            try writeHelper()
            try set("gpg.ssh.program", helper.path)
            if get("gpg.ssh.allowedSignersFile") == oldDir.appendingPathComponent("allowed_signers").path {
                try set("gpg.ssh.allowedSignersFile", allowedSigners.path)
            }
            NSLog("SSHush: git signing now uses \(helper.path)")
        } catch {
            NSLog("SSHush: couldn't update git signing config: \(error.localizedDescription)")
        }
    }

    private static func writeHelper() throws {
        let script = """
        #!/bin/sh
        # Installed by SSHush: git runs this to sign commits (gpg.ssh.program).
        # It's ssh-keygen, pointed at SSHush's agent.
        SSH_AUTH_SOCK="$HOME/.sshush/agent.sock" exec /usr/bin/ssh-keygen "$@"

        """
        try Data(script.utf8).write(to: helper, options: .atomic)
        try FileManager.default.setAttributes([.posixPermissions: 0o755], ofItemAtPath: helper.path)
    }

    // MARK: git config --global

    private static func get(_ name: String) -> String? {
        let (status, out) = git(["config", "--global", "--get", name])
        let value = out.trimmingCharacters(in: .whitespacesAndNewlines)
        return status == 0 && !value.isEmpty ? value : nil
    }

    private static func set(_ name: String, _ value: String) throws {
        let (status, out) = git(["config", "--global", name, value])
        if status != 0 { throw CoreError(message: "git config \(name) failed: \(out)") }
    }

    private static func unset(_ name: String) throws {
        let (status, out) = git(["config", "--global", "--unset-all", name])
        // 5 = the key wasn't set, which is fine.
        if status != 0 && status != 5 { throw CoreError(message: "git config --unset \(name) failed: \(out)") }
    }

    private static func git(_ args: [String]) -> (Int32, String) {
        let p = Process()
        p.executableURL = URL(fileURLWithPath: "/usr/bin/git")
        p.arguments = args
        let pipe = Pipe()
        p.standardOutput = pipe
        p.standardError = pipe
        do { try p.run() } catch { return (-1, error.localizedDescription) }
        let data = pipe.fileHandleForReading.readDataToEndOfFile()
        p.waitUntilExit()
        return (p.terminationStatus, String(decoding: data, as: UTF8.self))
    }
}
