// Hardware-resident SSH keys: the private key lives in a device and never
// enters SSHush. The core forwards each signature here (`hardware_sign` in
// sshush.h) and dispatches nothing itself; this file picks the backend by
// `HardwareKeyRef.kind`.
//
// Backends:
// - "secure_enclave": a CryptoKit `SecureEnclave.P256.Signing` key on this Mac
//   (an `ecdsa-sha2-nistp256` SSH key). Below.
// - Next: YubiKey PIV / FIDO2. Each one adds a `kind`, a creation path that
//   calls `CoreAgent.addHardwareKey`, and a case in `HardwareKeys.sign` /
//   `HardwareKeys.isAvailable`.

import CryptoKit
import Foundation
import LocalAuthentication
import Security

enum HardwareKeyKind {
    static let secureEnclave = "secure_enclave"
    /// YubiKey PIV. Signed by the core itself over PC/SC; never reaches
    /// `HardwareKeys.sign`.
    static let piv = "piv"
    /// Google Cloud KMS (software or HSM). Signed by the core itself over
    /// HTTPS; never reaches `HardwareKeys.sign`. Set up in GoogleCloudKeys.swift.
    static let gcpKms = "gcp_kms"
}

enum HardwareKeyError: LocalizedError {
    /// The key's device isn't here (unplugged, or the key is gone).
    case unavailable(String)
    case cancelled
    case failed(String)

    var errorDescription: String? {
        switch self {
        case .unavailable(let why): return why
        case .cancelled: return "Cancelled"
        case .failed(let why): return why
        }
    }

    /// Answer for the core's `hardware_sign` callback.
    var json: String {
        let (kind, message): (String, String) = switch self {
        case .unavailable(let why): ("unavailable", why)
        case .cancelled: ("cancelled", "cancelled")
        case .failed(let why): ("failed", why)
        }
        let body = (try? JSONSerialization.data(withJSONObject: ["error": message, "kind": kind])) ?? Data()
        return String(decoding: body, as: UTF8.self)
    }
}

enum HardwareKeys {
    /// Whether the key's device is here. Called while ssh lists keys: quick.
    static func isAvailable(_ key: HardwareKeyRef) -> Bool {
        switch key.kind {
        case HardwareKeyKind.secureEnclave:
            // A sealed key's handle is empty here; it's decrypted only to sign.
            return SecureEnclave.isAvailable
        default:
            return false
        }
    }

    /// Sign `data` with the key. `context`, if given, is an authenticated
    /// LAContext (needed for keys whose ACL wants user presence).
    static func sign(_ request: HardwareSignRequest, context: LAContext?) throws -> Data {
        switch request.key.kind {
        case HardwareKeyKind.secureEnclave:
            return try EnclaveSigningKey.sign(request, context: context)
        default:
            throw HardwareKeyError.unavailable("SSHush can't use \(request.key.kind) keys yet")
        }
    }
}

/// An `ecdsa-sha2-nistp256` SSH key created in and never leaving this Mac's
/// Secure Enclave. Its `dataRepresentation` (an encrypted blob only this
/// Secure Enclave can use) is the handle the core stores in the key's
/// metadata; there's no keychain item.
///
/// Access control (`everySignature`):
/// - false (default): `.privateKeyUsage` only, so the Secure Enclave signs
///   without prompting. That makes the blob a capability: any process of
///   this user that has it can sign on this Mac, no prompt (checked
///   2026-12-09 with two separate unsigned binaries; design Q3). So the
///   handle is `sealed`: the core stores it encrypted to the device key like a
///   software key, and it opens with Touch ID on the first use after the keys
///   lock, then lives only as a session-key copy. Same prompts as software
///   keys, and the key itself can never leave the Secure Enclave.
/// - true: `.privateKeyUsage` + `.userPresence`. The Secure Enclave itself
///   requires Touch ID (or the password) for every signature; the handle is
///   stored as is (the ACL protects it).
enum EnclaveSigningKey {
    static let algorithm = "ecdsa-sha2-nistp256"

    static func accessControl(everySignature: Bool) throws -> SecAccessControl {
        var error: Unmanaged<CFError>?
        let flags: SecAccessControlCreateFlags = everySignature ? [.privateKeyUsage, .userPresence] : [.privateKeyUsage]
        guard let ac = SecAccessControlCreateWithFlags(nil, kSecAttrAccessibleWhenUnlockedThisDeviceOnly, flags, &error)
        else { throw HardwareKeyError.failed("access control: \(error!.takeRetainedValue())") }
        return ac
    }

    /// Makes a new key. Returns the uncompressed public point (65 bytes) and
    /// the key reference to register with the core.
    static func create(everySignature: Bool) throws -> (publicKey: Data, ref: HardwareKeyRef) {
        guard SecureEnclave.isAvailable else { throw HardwareKeyError.unavailable("This Mac has no Secure Enclave.") }
        let key = try SecureEnclave.P256.Signing.PrivateKey(accessControl: accessControl(everySignature: everySignature))
        let presence = ["user_presence"]
        let ref = HardwareKeyRef(
            kind: HardwareKeyKind.secureEnclave,
            handle: key.dataRepresentation.base64EncodedString(),
            sealed: !everySignature,
            device: Host.current().localizedName.map { "\($0)'s Secure Enclave" } ?? "This Mac's Secure Enclave",
            interaction: everySignature
                ? .init(perUnlock: [], perSignature: presence)
                : .init(perUnlock: presence, perSignature: []))
        return (key.publicKey.x963Representation, ref)
    }

    /// Raw `r ‖ s` (64 bytes), as the core expects. CryptoKit hashes `data`
    /// with SHA-256, which is what ecdsa-sha2-nistp256 signs.
    static func sign(_ request: HardwareSignRequest, context: LAContext?) throws -> Data {
        guard request.algorithm == algorithm else {
            throw HardwareKeyError.failed("the Secure Enclave can't sign \(request.algorithm)")
        }
        guard SecureEnclave.isAvailable else { throw HardwareKeyError.unavailable("This Mac has no Secure Enclave.") }
        // Sealed keys: the core passes the decrypted blob as the secret.
        guard let blob = Data(base64Encoded: request.secret ?? request.key.handle) else {
            throw HardwareKeyError.unavailable("the key reference is damaged")
        }
        let key: SecureEnclave.P256.Signing.PrivateKey
        do {
            key = try SecureEnclave.P256.Signing.PrivateKey(dataRepresentation: blob, authenticationContext: context)
        } catch {
            // A blob from another Mac (restored backup, migrated account).
            throw HardwareKeyError.unavailable("this key belongs to another Mac's Secure Enclave")
        }
        do {
            return try key.signature(for: request.data).rawRepresentation
        } catch let e as LAError where [.userCancel, .appCancel, .systemCancel].contains(e.code) {
            throw HardwareKeyError.cancelled
        } catch {
            throw HardwareKeyError.failed(error.localizedDescription)
        }
    }
}
