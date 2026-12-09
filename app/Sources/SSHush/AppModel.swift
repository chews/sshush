// App state, and the platform side of the core: Touch ID, approvals, events.

import AppKit
import LocalAuthentication
import os
import SwiftUI

struct ActivityItem: Identifiable {
    /// How a request turned out.
    enum Outcome: String, CaseIterable, Identifiable {
        case remembered, asked, denied
        var id: String { rawValue }
        var label: String {
            switch self {
            case .remembered: "Allowed without asking"
            case .asked: "Allowed after asking"
            case .denied: "Denied"
            }
        }
    }

    /// What the key was used for.
    enum Kind: String, CaseIterable, Identifiable {
        case signIn, commitSigning, otherSigning
        var id: String { rawValue }
        var label: String {
            switch self {
            case .signIn: "Sign-ins"
            case .commitSigning: "Commit signing"
            case .otherSigning: "Other signing"
            }
        }
    }

    let id = UUID()
    let date = Date()
    let text: String
    let isDenial: Bool
    /// Who asked, with which key, for what: for filtering.
    var caller: CallerInfo? = nil
    var keyName: String? = nil
    var outcome: Outcome? = nil
    var operation: Operation? = nil
    var destination: Destination? = nil

    var kind: Kind? {
        guard let op = operation else { return nil }
        switch op.kind {
        case "auth": return .signIn
        case "sshsig" where op.namespace == "git": return .commitSigning
        default: return .otherSigning
        }
    }

    /// "github.com", or the server's fingerprint when it isn't a named host.
    var host: String? { destination.map { $0.hostName ?? "server \($0.hostKeyFingerprint.prefix(19))…" } }

    /// "Claude Code (in Claude)", "Terminal", …
    var app: String? { caller?.displayName }

    /// Where it came from, to tell sessions apart: "Claude Code session 53193
    /// · in Claude · dmno-dev/varlock", "Terminal tab 9214", "Claude (the app
    /// itself)".
    var source: String? {
        guard let c = caller else { return nil }
        var parts: [String] = []
        if let ai = c.aiAgent {
            let pid = c.sessionId.flatMap { $0.split(separator: ":").last }.map(String.init)
            parts.append("\(ai) session\(pid.map { " \($0)" } ?? "")")
            if let app = c.appName { parts.append("in \(app)") }
        } else if let sid = c.sessionId, sid.hasPrefix("sid:") {
            parts.append("\(c.appName ?? "Terminal") tab \(sid.dropFirst(4))")
        } else if c.detached {
            parts.append("\(c.chain.last ?? c.appName ?? "background process") (background)")
        } else {
            parts.append(c.appName.map { "\($0) (the app itself)" } ?? "pid \(c.pid)")
        }
        if let repo = c.repo { parts.append(repo.name) }
        if c.unverified != nil { parts.append("unverified") }
        return parts.joined(separator: " · ")
    }
}

extension ApprovalInfo {
    /// Whether this approved session is the one `item` came from: same key,
    /// same session or app, and the same repository if it's limited to one.
    /// (Mirrors `Approved::covers` in the core.)
    func matches(_ item: ActivityItem) -> Bool {
        guard let c = item.caller, let whoKey, item.keyName == keyName else { return false }
        guard (who == .app ? c.trustedAppKey : c.trustedSessionId) == whoKey else { return false }
        guard let repoKey else { return true }
        return c.repo?.key == repoKey
    }
}

/// An approved session that has ended (lock, revoke or time limit). Kept
/// while SSHush runs so its activity can still be looked up.
struct PastSession: Identifiable {
    var approval: ApprovalInfo
    var ended: Date
    /// "locked", "revoked", "expired"
    var reason: String
    var id: UInt64 { approval.id }
}

/// Activity filters. They combine; nil = any.
struct ActivityFilter: Equatable {
    var session: UInt64?
    var key: String?
    var app: String?
    var host: String?
    var outcome: ActivityItem.Outcome?
    var kind: ActivityItem.Kind?

    var isActive: Bool { self != ActivityFilter() }
}

@MainActor
final class AppModel: ObservableObject {
    static let shared = AppModel()

    @Published private(set) var keys: [KeyInfo] = []
    @Published private(set) var status = AgentStatus(approvedSessions: 0)
    @Published private(set) var isUnlocked = false
    @Published private(set) var activity: [ActivityItem] = []
    /// Remembered approvals that are still active.
    @Published private(set) var approvals: [ApprovalInfo] = []
    @Published private(set) var startupError: String?
    @Published private(set) var deviceRecipient: String?
    @Published private(set) var sshSetup: SSHSetupStatus?
    @Published private(set) var gitSigning = GitSigningState()

    private(set) var agent: CoreAgent?
    private let bridge = PlatformBridge()
    private var observers: [NSObjectProtocol] = []

    nonisolated static let dataDir: URL = FileManager.default
        .urls(for: .applicationSupportDirectory, in: .userDomainMask)[0]
        .appendingPathComponent("SSHush", isDirectory: true)

    /// Short, space-free path so it's easy to use in ~/.ssh/config.
    nonisolated static let socketPath = FileManager.default.homeDirectoryForCurrentUser
        .appendingPathComponent(".sshush/agent.sock").path


    func start() {
        guard agent == nil else { return }
        LegacyMigration.run()
        do {
            let device = try loadOrCreateDeviceKey(in: Self.dataDir.appendingPathComponent("device"))
            bridge.device = device
            // Public half only (ML-KEM ek ‖ P-256 point). Lets tools encrypt
            // to this Mac, e.g. sshush-dev's --device-pub for testing.
            try? device.publicKey.write(
                to: Self.dataDir.appendingPathComponent("device/public.bin"), options: .atomic)
            bridge.model = self
            agent = try CoreAgent(
                dataDir: Self.dataDir.appendingPathComponent("store"),
                socketPath: Self.socketPath,
                devicePublicKey: device.publicKey,
                platform: bridge)
            deviceRecipient = CoreAgent.recipient(for: device.publicKey)
            startupError = nil
            refresh()
        } catch {
            startupError = error.localizedDescription
        }
        installLockTriggers()
    }

    // MARK: Main window navigation

    /// The main window's selected pane. Lives here so the menu can open the
    /// window at the right place.
    @Published var pane: Pane = .keys
    /// Filters for the activity log. `filter.session` is also the approved
    /// session selected in the Sessions pane.
    @Published var filter = ActivityFilter()
    /// Sessions that ended while SSHush was running, newest first.
    @Published private(set) var pastSessions: [PastSession] = []
    /// Why the approvals that disappear on the next refresh ended.
    private var endReason: String?
    /// When `approvals` was fetched (their `expiresIn` counts from then).
    private(set) var approvalsFetchedAt = Date()
    private var expiryTimer: Timer?

    /// Has a key, and ssh or git signing uses SSHush.
    var isSetUp: Bool { !keys.isEmpty && (sshEnabled || gitSigning.enabled) }

    /// Where the window opens: Sessions once you're set up, else the next
    /// setup step.
    var defaultPane: Pane { keys.isEmpty ? .keys : isSetUp ? .sessions : .setup }

    /// When an approval ends; nil = when the keys lock.
    func expiry(of approval: ApprovalInfo) -> Date? {
        approval.expiresIn.map { approvalsFetchedAt.addingTimeInterval(TimeInterval($0)) }
    }

    /// A current or past approved session.
    func session(_ id: UInt64?) -> ApprovalInfo? {
        guard let id else { return nil }
        return approvals.first { $0.id == id } ?? pastSessions.first { $0.id == id }?.approval
    }

    /// The activity log with `filter` applied.
    var filteredActivity: [ActivityItem] {
        let f = filter
        guard f.isActive else { return activity }
        let session = session(f.session)
        return activity.filter { item in
            (f.session == nil || session?.matches(item) == true)
                && (f.key == nil || item.keyName == f.key)
                && (f.app == nil || item.app == f.app)
                && (f.host == nil || item.host == f.host)
                && (f.outcome == nil || item.outcome == f.outcome)
                && (f.kind == nil || item.kind == f.kind)
        }
    }

    func refresh() {
        guard let agent else { return }
        keys = (try? agent.keys()) ?? []
        status = (try? agent.status()) ?? status
        let now = Date()
        let fresh = (try? agent.approvals()) ?? []
        // Approvals that disappeared have ended: keep them as past sessions.
        let ended = approvals.filter { old in !fresh.contains { $0.id == old.id } }
        if !ended.isEmpty {
            let reason = endReason
            pastSessions.insert(contentsOf: ended.map { a in
                PastSession(approval: a, ended: now, reason: reason ?? (a.expiresIn != nil ? "expired" : "ended"))
            }, at: 0)
            if pastSessions.count > 200 { pastSessions.removeLast(pastSessions.count - 200) }
        }
        endReason = nil
        approvals = fresh
        approvalsFetchedAt = now
        // Timed approvals end on their own: keep the menu's list current.
        if approvals.contains(where: { $0.expiresIn != nil }) {
            if expiryTimer == nil {
                expiryTimer = Timer.scheduledTimer(withTimeInterval: 30, repeats: true) { _ in
                    Task { @MainActor in AppModel.shared.refresh() }
                }
            }
        } else {
            expiryTimer?.invalidate()
            expiryTimer = nil
        }
        isUnlocked = bridge.isUnlocked
        sshSetup = try? agent.sshSetupStatus()
        gitSigning = GitSigning.state(keys: keys)
    }

    func signCommits(with key: KeyInfo) {
        do {
            if !key.policy.allowGitSigning {
                var p = key.policy
                p.allowGitSigning = true
                try agent?.updateKey(key.id, policy: p)
            }
            try GitSigning.enable(with: key)
        } catch {
            showError("Couldn't set up git commit signing", error)
        }
        refresh()
    }

    func stopSigningCommits() {
        do { try GitSigning.disable() } catch { showError("Couldn't change your git config", error) }
        refresh()
    }

    var sshEnabled: Bool { sshSetup?.include == .installed }

    /// One click: put SSHush's Include at the top of ~/.ssh/config. From then
    /// on, servers added to keys in the app apply to ssh immediately.
    func enableSSH() {
        perform("Couldn't update your ssh config") { try $0.setSSHSetup(enabled: true) }
    }

    func disableSSH() {
        perform("Couldn't update your ssh config") { try $0.setSSHSetup(enabled: false) }
    }

    func lockAll() {
        endReason = "locked"
        agent?.lockAll()
        refresh()
    }

    // MARK: Key management (Keys pane)

    func importKey(from url: URL) {
        guard let agent else { return }
        let pem: String
        do { pem = try String(contentsOf: url, encoding: .utf8) } catch {
            return showError("Couldn't read \(url.lastPathComponent)", error)
        }
        let name = url.deletingPathExtension().lastPathComponent
        var passphrase: String? = nil
        while true {
            do {
                try agent.importOpenSSH(pem: pem, passphrase: passphrase, name: name, source: url.path)
                refresh()
                return
            } catch let e as CoreError where e.message.contains("passphrase") {
                guard let p = Prompts.secureText(
                    title: "Passphrase for \(url.lastPathComponent)",
                    message: passphrase == nil ? "This key is protected by a passphrase." : "Wrong passphrase. Try again.",
                    confirm: "Import")
                else { return }
                passphrase = p
            } catch {
                return showError("Couldn't import \(url.lastPathComponent)", error)
            }
        }
    }

    /// Lists SSH keys in 1Password, lets the user pick one, and imports it.
    /// Returns the new key's id. 1Password asks the user to approve each `op`
    /// call, so this awaits rather than blocking the main thread.
    func importFrom1Password() async -> String? {
        guard agent != nil else { return nil }
        let items: [OnePassword.Item]
        do { items = try await OnePassword.listSSHKeys() } catch {
            showError("Couldn't list keys in 1Password", error)
            return nil
        }
        guard !items.isEmpty else {
            Prompts.message(title: "No SSH keys in 1Password",
                            message: "None of the vaults you can access have an SSH Key item.")
            return nil
        }
        guard let i = Prompts.choose(
            title: "Import from 1Password",
            message: "Pick a key. SSHush keeps its own encrypted copy; the original stays in 1Password. Only Ed25519 keys are supported.",
            options: items.map(\.label), confirm: "Import")
        else { return nil }
        let item = items[i]
        do {
            let pem = try await OnePassword.privateKey(item)
            guard let agent else { return nil }
            let info = try agent.importOpenSSH(pem: pem, passphrase: nil, name: item.title, source: item.source)
            refresh()
            return info.id
        } catch {
            showError("Couldn't import \(item.title)", error)
            return nil
        }
    }

    /// Asks for a name and a kind (portable Ed25519 or hardware-bound
    /// Secure Enclave P-256), creates the key, returns its id.
    func generateKey() -> String? {
        guard let agent, let choice = Prompts.newKey() else { return nil }
        let host = ProcessInfo.processInfo.hostName.replacingOccurrences(of: ".local", with: "")
        do {
            let info: KeyInfo
            switch choice.kind {
            case .portable:
                info = try agent.generateKey(name: choice.name, comment: "\(NSUserName())@\(host) (SSHush)")
            case .secureEnclave(let everySignature):
                let (publicKey, ref) = try EnclaveSigningKey.create(everySignature: everySignature)
                info = try agent.addHardwareKey(
                    name: choice.name, comment: "\(NSUserName())@\(host) (SSHush, Secure Enclave)",
                    algorithm: EnclaveSigningKey.algorithm, publicKey: publicKey, hardware: ref)
            }
            refresh()
            return info.id
        } catch {
            showError("Couldn't create the key", error)
            return nil
        }
    }

    func rename(_ key: KeyInfo, to name: String) {
        perform("Couldn't rename the key") { try $0.updateKey(key.id, name: name) }
    }

    func setPolicy(_ key: KeyInfo, _ policy: KeyPolicy) {
        let addedFirstServer = policy.hosts.count > key.policy.hosts.count
        perform("Couldn't save the key's settings") { try $0.updateKey(key.id, policy: policy) }
        if addedFirstServer, !sshEnabled, !askedToEnableSSH {
            askedToEnableSSH = true
            let names = hostSummary(policy.hosts)
            if Prompts.confirm(
                title: "Use SSHush when you ssh to \(names)?",
                message: "SSHush will add one Include line at the top of ~/.ssh/config (the original is backed up). Only servers you assign to keys here are affected; you can undo it in Setup.",
                confirm: "Use SSHush")
            {
                enableSSH()
            }
        }
    }

    private var askedToEnableSSH = false

    func delete(_ key: KeyInfo) {
        guard Prompts.confirm(
            title: "Delete “\(key.name)”?",
            message: key.isHardware
                ? "The key lives only in this Mac's Secure Enclave, so it will be destroyed for good. Servers that use it will need a new key."
                : "SSHush's encrypted copy will be removed. This can't be undone unless you have another copy of the key.",
            confirm: "Delete", destructive: true)
        else { return }
        if gitSigning.keyId == key.id { stopSigningCommits() }
        perform("Couldn't delete the key") { try $0.deleteKey(key.id) }
    }

    func export(_ key: KeyInfo) {
        guard key.exportable else { return }  // hardware keys can't leave their device
        guard let agent,
              let pass = Prompts.secureText(
                title: "Export “\(key.name)”",
                message: "The exported file will be protected with this passphrase. Exports are recorded on the key.",
                confirm: "Continue", confirmTwice: true)
        else { return }
        let panel = NSSavePanel()
        panel.nameFieldStringValue = key.name.replacingOccurrences(of: " ", with: "_")
        panel.directoryURL = FileManager.default.homeDirectoryForCurrentUser.appendingPathComponent(".ssh")
        NSApp.activate(ignoringOtherApps: true)
        guard panel.runModal() == .OK, let url = panel.url else { return }
        DispatchQueue.global(qos: .userInitiated).async {
            let outcome = Result { try agent.exportOpenSSH(keyId: key.id, passphrase: pass) }
            DispatchQueue.main.async {
                do {
                    let pem = try outcome.get()
                    try Data(pem.utf8).write(to: url, options: .atomic)
                    try FileManager.default.setAttributes([.posixPermissions: 0o600], ofItemAtPath: url.path)
                } catch {
                    self.showError("Couldn't export the key", error)
                }
                self.refresh()
            }
        }
    }

    private func perform(_ what: String, _ body: (CoreAgent) throws -> Void) {
        guard let agent else { return }
        do { try body(agent) } catch { showError(what, error) }
        refresh()
    }

    private func showError(_ title: String, _ error: Error) {
        Prompts.message(title: title, message: error.localizedDescription)
    }

    // MARK: Events from the core

    /// Forget one remembered approval, or all of them (nil). The next request
    /// asks again; unlocked keys stay unlocked.
    func revoke(_ approval: ApprovalInfo?) {
        endReason = "revoked"
        agent?.revokeApproval(approval?.id)
        refresh()
    }

    fileprivate func record(_ event: CoreEvent) {
        let who = event.caller?.displayName ?? "unknown app"
        let item: ActivityItem
        if event.event == "locked" { endReason = "locked" }
        if ["approvals_changed", "signed", "locked"].contains(event.event) { refresh() }
        switch event.event {
        case "signed":
            item = ActivityItem(text: "\(who) used “\(event.keyName ?? "key")” \(describe(event.operation, event.destination))", isDenial: false,
                                caller: event.caller, keyName: event.keyName,
                                outcome: event.prompted == true ? .asked : .remembered,
                                operation: event.operation, destination: event.destination)
        case "denied":
            item = ActivityItem(text: "Denied \(who): \(event.reason ?? "")", isDenial: true,
                                caller: event.caller, keyName: event.keyName, outcome: .denied)
        case "refused":
            item = ActivityItem(text: "Refused \(event.request ?? "request") from \(who)", isDenial: true,
                                caller: event.caller, outcome: .denied)
        case "locked":
            item = ActivityItem(text: "Locked all keys", isDenial: false)
        default:
            return
        }
        activity.insert(item, at: 0)
        if activity.count > 2000 { activity.removeLast(activity.count - 2000) }
        refresh()
    }

    // MARK: Lock on screen lock / sleep / fast user switch

    private func installLockTriggers() {
        guard observers.isEmpty else { return }
        let lock: (Notification) -> Void = { _ in Task { @MainActor in AppModel.shared.lockAll() } }
        let dnc = DistributedNotificationCenter.default()
        observers.append(dnc.addObserver(forName: .init("com.apple.screenIsLocked"), object: nil, queue: .main, using: lock))
        let ws = NSWorkspace.shared.notificationCenter
        for name in [NSWorkspace.willSleepNotification, NSWorkspace.sessionDidResignActiveNotification] {
            observers.append(ws.addObserver(forName: name, object: nil, queue: .main, using: lock))
        }
    }
}

func describe(_ op: Operation?, _ dest: Destination?) -> String {
    let host = dest.map { $0.hostName ?? "a server (\($0.hostKeyFingerprint.prefix(19))…)" }
    switch op?.kind {
    case "auth":
        return "to sign in\(host.map { " to \($0)" } ?? "")\(dest?.forwarded == true ? " (forwarded)" : "")"
    case "sshsig":
        return op?.namespace == "git" ? "to sign a git commit" : "to sign data (\(op?.namespace ?? "?"))"
    default:
        return "to sign something unrecognised\(host.map { " for \($0)" } ?? "")"
    }
}

/// The core calls these on its connection threads. They block that thread
/// (never the main thread) while the user answers.
final class PlatformBridge: CorePlatform {
    var device: DeviceKey?
    weak var model: AppModel?

    /// In-memory Secure Enclave session key (see `SessionKey`). Exists from
    /// the first Touch ID unlock until the keys lock, at most `maxSession`.
    private var sessionKey: AnyObject?
    private let sessionLock = NSLock()
    static let maxSession: TimeInterval = 12 * 60 * 60
    /// Set once a key has been unlocked with Touch ID in this session.
    private var unlocked = false
    /// When an unsealed hardware key was unlocked with Touch ID in this
    /// session (sealed ones unlock through `decapsulate`, like software keys).
    private var hardwareUnlockedAt: Date?

    var isUnlocked: Bool {
        sessionLock.withLock { (unlocked && liveSession() != nil) || liveHardwareUnlock() }
    }

    func lock() {
        sessionLock.withLock {
            sessionKey = nil  // the Secure Enclave key is gone; wrapped copies are now unreadable
            unlocked = false
            hardwareUnlockedAt = nil
        }
    }

    /// Call with sessionLock held.
    private func liveHardwareUnlock() -> Bool {
        guard let t = hardwareUnlockedAt else { return false }
        if Date().timeIntervalSince(t) < Self.maxSession { return true }
        hardwareUnlockedAt = nil
        return false
    }

    /// Call with sessionLock held.
    private func liveSession() -> AnyObject? {
        #if compiler(>=6.2)
        if #available(macOS 26.0, *), let k = sessionKey as? SessionKey {
            if Date().timeIntervalSince(k.created) < Self.maxSession { return k }
            sessionKey = nil
            unlocked = false
        }
        #endif
        return nil
    }

    func sessionPublicKey() -> Data? {
        #if compiler(>=6.2)
        if #available(macOS 26.0, *) {
            return sessionLock.withLock {
                if let k = liveSession() as? SessionKey { return k.publicKey }
                guard let k = try? SessionKey() else { return nil }
                sessionKey = k
                return k.publicKey
            }
        }
        #endif
        return nil
    }

    func sessionDecapsulate(mlKemCiphertext: Data, p256Point: Data) throws -> (Data, Data) {
        #if compiler(>=6.2)
        if #available(macOS 26.0, *), let k = sessionLock.withLock({ liveSession() as? SessionKey }) {
            return try k.decapsulate(mlKemCiphertext: mlKemCiphertext, p256Point: p256Point)
        }
        #endif
        throw DeviceKeyError.failed("no session key")
    }

    private static let contextKey = "sshush.authenticatedContext"

    /// False while the screen is locked or this user's session isn't the one
    /// on the console (fast user switching, login window).
    static func userCanAnswer() -> Bool {
        guard let info = CGSessionCopyCurrentDictionary() as? [String: Any] else { return true }
        if info["CGSSessionScreenIsLocked"] as? Bool == true { return false }
        if info[kCGSessionOnConsoleKey as String] as? Bool == false { return false }
        return true
    }

    func approve(_ request: ApprovalRequest) -> ApprovalAnswer {
        Thread.current.threadDictionary.removeObject(forKey: Self.contextKey)
        // Nobody could see or answer a prompt; don't leave one waiting behind
        // the lock screen.
        if !Self.userCanAnswer() { return .unavailable }
        // SSHush's own prompt; approving always takes Touch ID (or the password).
        let outcome = ApprovalPrompt.ask(.approve(request), needsTouchID: true)
        if let context = outcome.context {
            if outcome.answer != .deny {
                // If the key has to be unlocked next (on this same thread), reuse
                // this touch rather than prompting again.
                Thread.current.threadDictionary[Self.contextKey] = context
            }
            // Often it isn't needed (the key is already unlocked). Don't leave
            // an authenticated context open: it stalls the next prompt's
            // Touch ID. Unlocking happens right after this, well within 3s.
            DispatchQueue.global().asyncAfter(deadline: .now() + 3) { context.invalidate() }
        }
        return outcome.answer
    }

    /// The context the approval prompt just authenticated on this thread, or
    /// a fresh Touch ID prompt. Nil = cancelled / nobody can answer.
    private func takeOrAskContext(reason: String) -> LAContext? {
        let dict = Thread.current.threadDictionary
        if let c = dict[Self.contextKey] as? LAContext {
            dict.removeObject(forKey: Self.contextKey)
            return c
        }
        guard Self.userCanAnswer() else { return nil }
        let outcome = ApprovalPrompt.ask(.unlock(reason: reason), needsTouchID: true)
        guard outcome.answer != .deny else { return nil }
        return outcome.context
    }

    /// Hardware key signature. Sealed keys (the default) already had their
    /// Touch ID unlock when the core opened the handle, so this doesn't
    /// prompt. Otherwise Touch ID when the core says it's the first use since
    /// the keys locked (`unlock`), or every time for keys whose Secure Enclave
    /// ACL wants user presence on each signature.
    func hardwareSign(_ request: HardwareSignRequest) throws -> Data {
        let everySignature = request.key.interaction.perSignature.contains("user_presence")
        let needsTouch = request.unlock || everySignature
        var context: LAContext?
        if needsTouch {
            guard let c = takeOrAskContext(reason: request.reason) else { throw HardwareKeyError.cancelled }
            context = c
        } else {
            Thread.current.threadDictionary.removeObject(forKey: Self.contextKey)
        }
        defer { context?.invalidate() }  // one use; nothing long-lived
        let signature = try HardwareKeys.sign(request, context: context)
        if needsTouch {
            sessionLock.withLock { hardwareUnlockedAt = Date() }
            DispatchQueue.main.async { [weak self] in self?.model?.refresh() }
        }
        return signature
    }

    func hardwareAvailable(_ key: HardwareKeyRef) -> Bool { HardwareKeys.isAvailable(key) }

    /// Device-key decapsulation: the Touch ID unlock. Only happens when there's
    /// no session copy of the key yet (first use after locking, or exports).
    func decapsulate(mlKemCiphertext: Data, p256Point: Data, reason: String) throws -> (Data, Data) {
        guard let device else { throw DeviceKeyError.failed("no device key") }
        guard let context = takeOrAskContext(reason: reason) else { throw DeviceKeyError.cancelled }
        defer { context.invalidate() }  // one use; nothing long-lived
        let secrets = try device.decapsulate(mlKemCiphertext: mlKemCiphertext, p256Point: p256Point, context: context)
        sessionLock.withLock { unlocked = true }
        DispatchQueue.main.async { [weak self] in self?.model?.refresh() }
        return secrets
    }

    func notify(_ event: CoreEvent) {
        if event.event == "locked" { lock() }
        DispatchQueue.main.async { [weak self] in self?.model?.record(event) }
    }

    private let callerLog = Logger(subsystem: "dev.sshush.SSHush", category: "caller")

    func callerInfo(pid: Int32, base: CallerInfo) -> CallerInfo? {
        let info = CodeSigning.enrich(base)
        callerLog.info("""
            caller pid=\(info.pid, privacy: .public) session=\(info.sessionId ?? "none", privacy: .public) \
            ai=\(info.aiAgent ?? "none", privacy: .public) detached=\(info.detached, privacy: .public) \
            unverified=\(info.unverified ?? "no", privacy: .public) \
            chain=\(info.processes.map { "\($0.name)[\($0.pid)]" }.joined(separator: " < "), privacy: .public)
            """)
        return info
    }

}
