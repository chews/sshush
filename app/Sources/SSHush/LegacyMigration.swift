// One-time move from the app's working name, Keyward, to SSHush.
//
// Moves the key store and device key (~/Library/Application Support/Keyward)
// and the ssh/git helper folder (~/.keyward), points git's signing config at
// the new helper, and carries over prompt preferences. The ssh config
// Include is swapped by the core when the agent starts. Each step runs only
// if the old item exists and the new one doesn't, so it never overwrites.

import AppKit

enum LegacyMigration {
    static let oldBundleId = "dev.keyward.Keyward"
    /// Earlier bundle ids, newest first, for carrying over preferences.
    static let oldPreferenceDomains = ["sh.sshu.SSHush", oldBundleId]

    static func run() {
        migratePreferences()
        let fm = FileManager.default
        let home = fm.homeDirectoryForCurrentUser
        let oldData = fm.urls(for: .applicationSupportDirectory, in: .userDomainMask)[0]
            .appendingPathComponent("Keyward", isDirectory: true)
        let oldDir = home.appendingPathComponent(".keyward", isDirectory: true)
        guard fm.fileExists(atPath: oldData.path) || fm.fileExists(atPath: oldDir.path) else { return }

        // The old app holds its socket in ~/.keyward; stop it first.
        for app in NSRunningApplication.runningApplications(withBundleIdentifier: oldBundleId) {
            app.terminate()
            let deadline = Date().addingTimeInterval(5)
            while !app.isTerminated && Date() < deadline { Thread.sleep(forTimeInterval: 0.1) }
        }

        move(oldData, to: AppModel.dataDir)

        let newDir = GitSigning.dir
        if move(oldDir, to: newDir) {
            // Leftovers from the old agent; the new one makes its own.
            for name in ["agent.sock", "agent.lock"] {
                try? fm.removeItem(at: newDir.appendingPathComponent(name))
            }
            let oldSaved = newDir.appendingPathComponent("git-config-before-keyward.json")
            if fm.fileExists(atPath: oldSaved.path), !fm.fileExists(atPath: GitSigning.savedConfig.path) {
                try? fm.moveItem(at: oldSaved, to: GitSigning.savedConfig)
            }
        }
        GitSigning.migrate(fromDir: oldDir)
    }

    /// Prompt preferences live under the bundle id, which changed.
    private static func migratePreferences() {
        for domain in oldPreferenceDomains {
            guard let old = UserDefaults(suiteName: domain) else { continue }
            for key in ["approvalTimed", "approvalDuration"] where UserDefaults.standard.object(forKey: key) == nil {
                if let value = old.string(forKey: key) { UserDefaults.standard.set(value, forKey: key) }
            }
        }
    }

    @discardableResult
    private static func move(_ old: URL, to new: URL) -> Bool {
        let fm = FileManager.default
        guard fm.fileExists(atPath: old.path) else { return false }
        guard !fm.fileExists(atPath: new.path) else {
            NSLog("SSHush: not moving \(old.path): \(new.path) already exists")
            return false
        }
        do {
            try fm.createDirectory(at: new.deletingLastPathComponent(), withIntermediateDirectories: true)
            try fm.moveItem(at: old, to: new)
            NSLog("SSHush: moved \(old.path) to \(new.path)")
            return true
        } catch {
            NSLog("SSHush: couldn't move \(old.path): \(error.localizedDescription)")
            return false
        }
    }
}
