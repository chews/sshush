// "Create a New Key… → Google Cloud KMS": the key is made in the user's
// Google Cloud project (software or HSM protection) and never leaves Google.
// The core speaks to Google (core/src/gcp.rs, sshush_gcp); this file walks
// the user through the choices: sign in, project, billing, location, key
// ring, protection level. Each network step runs behind Prompts.waiting.

import AppKit
import UniformTypeIdentifiers

extension AppModel {
    /// Creates a Cloud KMS key named `name`. Returns its id, or nil if
    /// cancelled or failed (the error is shown).
    func addGoogleCloudKey(name: String) -> String? {
        guard let agent else { return nil }
        do {
            guard let login = try Self.googleLogin() else { return nil }
            let credential = login.credential
            guard let project = try Self.pickProject(credential, account: login.account),
                  try Self.readyForKms(credential, project: project)
            else { return nil }

            let locations = try Prompts.waiting("Loading Cloud KMS locations…") {
                try GoogleCloud.locations(credential, project: project)
            }
            // us-central1 first: HSM keys and every algorithm are available there.
            let ordered = locations.filter { $0 == "us-central1" } + locations.filter { $0 != "us-central1" }
            guard let li = Prompts.choose(
                title: "Where should the key live?",
                message: "The Cloud KMS location of the key. It can't be moved later.",
                options: ordered, confirm: "Continue")
            else { return nil }
            let location = ordered[li]

            let rings = try Prompts.waiting("Loading key rings…") {
                try GoogleCloud.keyRings(credential, project: project, location: location)
            }
            let ring: String
            if let ri = Prompts.choose(title: "Key ring", message: "The key ring in \(project), \(location), that holds the key.",
                                       options: rings + ["New key ring…"], confirm: "Continue") {
                if ri < rings.count {
                    ring = rings[ri]
                } else {
                    guard let typed = Prompts.text(
                        title: "New key ring",
                        message: "Letters, digits, '_' and '-'. Google never deletes or renames key rings.",
                        placeholder: "sshush", confirm: "Continue")
                    else { return nil }
                    ring = typed
                }
            } else {
                return nil
            }

            guard let ti = Prompts.choose(
                title: "Key type",
                message: "ML-DSA-65 is post-quantum (FIPS 204, draft-sfluhrer-ssh-mldsa), but today's OpenSSH ssh and git can't use it, and few servers accept it. Cloud KMS keeps ML-DSA keys in software protection only. Pick P-256 for keys you need now.",
                options: ["P-256 (works with ssh and git today)", "ML-DSA-65, post-quantum (few SSH clients and servers yet)"],
                confirm: "Continue")
            else { return nil }
            let algorithm = ti == 1 ? "ssh-mldsa-65" : "ecdsa-sha2-nistp256"

            // shortcut: Cloud KMS refused HSM for ML-DSA-65 when this was written (2026-12); offer it once Google does.
            var hsm = false
            if algorithm == "ecdsa-sha2-nistp256" {
                guard let pi = Prompts.choose(
                    title: "Protection level",
                    message: "Software: the key is kept by Cloud KMS in software. HSM: the key is made and used only inside Google's FIPS 140-2 Level 3 hardware security modules.",
                    options: ["Software (about $0.06 a month)", "HSM (about $1–2.50 a month)"], confirm: "Create Key")
                else { return nil }
                hsm = pi == 1
            }

            let info = try Prompts.waiting("Creating the key in Cloud KMS…", hsm ? "An HSM key can take a minute." : "") {
                try agent.addKmsKey(name: name, credential: credential, project: project, location: location,
                                    keyRing: ring, hsm: hsm, algorithm: algorithm)
            }
            // The new key signs its settings, so SSHush will use it.
            approveSettings([info.id], reason: "finish setting up “\(info.name)”")
            return info.id
        } catch is Prompts.Cancelled {
            return nil
        } catch {
            Prompts.message(title: "Couldn't create the Cloud KMS key", message: error.localizedDescription)
            return nil
        }
    }

    /// Replace a Cloud KMS key's saved Google sign-in (Google refused the old
    /// one, e.g. after a password change). The core checks the new one reaches the key.
    func signInToGoogleAgain(_ key: KeyInfo) {
        guard let agent else { return }
        do {
            guard let login = try Self.googleLogin() else { return }
            _ = try Prompts.waiting("Checking the new sign-in…") {
                try agent.setHardwareSecret(keyId: key.id, secret: login.credential)
            }
            refresh()
        } catch is Prompts.Cancelled {
            return
        } catch {
            Prompts.message(title: "Couldn't update the Google sign-in", message: error.localizedDescription)
        }
    }

    /// Google sign-in in the browser, or a service-account key file. Nil if cancelled.
    static func googleLogin() throws -> GoogleCloud.Login? {
        guard let i = Prompts.choose(
            title: "Sign in to Google Cloud",
            message: "SSHush keeps the sign-in sealed to this Mac's Secure Enclave and opens it with Touch ID once until the keys lock.",
            options: ["Sign in with Google (opens your browser)", "Use a service-account key file…"],
            confirm: "Continue")
        else { return nil }
        if i == 0 {
            return try Prompts.waiting("Signing in to Google…", "Finish the sign-in in your browser, then come back here.") {
                try GoogleCloud.signIn()
            }
        }
        let panel = NSOpenPanel()
        panel.allowedContentTypes = [.json]
        panel.message = "Choose a Google Cloud service-account key file (JSON)."
        NSApp.activate(ignoringOtherApps: true)
        guard panel.runModal() == .OK, let url = panel.url else { return nil }
        let json = try String(contentsOf: url, encoding: .utf8)
        return try Prompts.waiting("Checking the key file…") { try GoogleCloud.login(file: json) }
    }

    /// An existing project, or a new one. Nil if cancelled.
    static func pickProject(_ credential: String, account: String?) throws -> String? {
        let projects = try Prompts.waiting("Loading your Google Cloud projects…") { try GoogleCloud.projects(credential) }
        let who = account.map { "Signed in as \($0). " } ?? ""
        guard let i = Prompts.choose(
            title: "Google Cloud project",
            message: "\(who)The key is made in this project.",
            options: projects.map { "\($0.name) (\($0.id))" } + ["New project…"], confirm: "Continue")
        else { return nil }
        if i < projects.count { return projects[i].id }
        let suggestion = "sshush-keys-" + String(UUID().uuidString.prefix(6)).lowercased()
        guard let id = Prompts.text(
            title: "New Google Cloud project",
            message: "A project id: 6 to 30 lowercase letters, digits or hyphens, starting with a letter. It can't be changed later.",
            placeholder: suggestion, confirm: "Create Project")
        else { return nil }
        return try Prompts.waiting("Creating the project…", "This can take a minute.") {
            try GoogleCloud.createProject(credential, id: id, name: "SSHush keys")
        }.id
    }

    /// Billing on the project (linked if it has none) and the Cloud KMS API.
    /// False if cancelled or there's no billing account to use.
    static func readyForKms(_ credential: String, project: String) throws -> Bool {
        let ready = try Prompts.waiting("Checking the project…") { try GoogleCloud.prepare(credential, project: project) }
        if ready { return true }
        let accounts = try Prompts.waiting("Loading billing accounts…") { try GoogleCloud.billingAccounts(credential) }
        guard !accounts.isEmpty else {
            Prompts.message(
                title: "\(project) needs a billing account",
                message: "Cloud KMS keys cost a little each month, so Google requires billing on the project. Add a billing account at console.cloud.google.com/billing, then try again.")
            return false
        }
        guard let i = Prompts.choose(
            title: "Turn on billing for \(project)?",
            message: "Cloud KMS needs billing on the project. A software key costs about $0.06 a month, an HSM key about $1–2.50 a month, plus a small charge per 10,000 signatures.",
            options: accounts.map { "\($0.displayName) (\($0.name.replacingOccurrences(of: "billingAccounts/", with: "")))" },
            confirm: "Use This Account")
        else { return false }
        return try Prompts.waiting("Turning on billing and Cloud KMS…") {
            try GoogleCloud.prepare(credential, project: project, billingAccount: accounts[i].name)
        }
    }
}
