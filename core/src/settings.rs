//! Signed settings: a key's name and policy only count if the key itself
//! signed them.
//!
//! Any program running as the user can edit `keys/<id>.json`, and nothing
//! short of root or a sandbox can stop that. So the settings carry an SSHSIG
//! signature made *by the SSH key they describe*, in a namespace only SSHush
//! uses ([`NAMESPACE`]; the agent refuses to sign it for anyone else). Making
//! one means using the key: Touch ID for software and Secure Enclave keys,
//! PIN and touch for a YubiKey. Checking one needs only the public key, so it
//! happens on every load, before any policy decision.
//!
//! Each `<id>.json` keeps the last approved copy (`signed`): its name, policy
//! and signature. Compared with the current name and policy that gives
//! [`SettingsState`]: approved, changed outside SSHush (the approved copy is
//! intact, so it can be restored), or never approved. The agent only signs
//! with approved keys.
//!
//! Not covered: rolling back to an earlier approved copy (restoring an old
//! `<id>.json` whole), and hardware details that the device enforces itself
//! (PIN and touch requirements).

use serde::{Deserialize, Serialize};
use ssh_key::{HashAlg, PrivateKey, PublicKey, SshSig};

use crate::policy::KeyPolicy;

/// SSHSIG namespace for settings signatures.
pub const NAMESPACE: &str = "settings@sshu.sh";
pub const HASH: HashAlg = HashAlg::Sha512;

/// The last settings the user approved, with the key's signature over them.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedSettings {
    pub name: String,
    pub policy: KeyPolicy,
    /// Armored SSHSIG (`-----BEGIN SSH SIGNATURE-----`).
    pub signature: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SettingsState {
    /// Signed by the key, and the current settings are the signed ones.
    Approved,
    /// The signed copy is intact but differs from the current settings:
    /// something edited `<id>.json` outside SSHush.
    Changed,
    /// No valid signature (never approved, or the signature was tampered with).
    Unapproved,
}

/// What gets signed. Field order is fixed, so the JSON is canonical.
#[derive(Serialize)]
struct Message<'a> {
    format: &'static str,
    fingerprint: String,
    name: &'a str,
    policy: &'a KeyPolicy,
}

pub fn message(public: &PublicKey, name: &str, policy: &KeyPolicy) -> Vec<u8> {
    serde_json::to_vec(&Message {
        format: "sshush-settings-v1",
        fingerprint: public.fingerprint(HashAlg::Sha256).to_string(),
        name,
        policy,
    })
    .expect("settings serialize")
}

/// The data a device signs for an SSHSIG over these settings (hardware keys).
pub fn signed_data(public: &PublicKey, name: &str, policy: &KeyPolicy) -> Vec<u8> {
    SshSig::signed_data(NAMESPACE, HASH, &message(public, name, policy)).expect("sshsig data")
}

/// Wrap a device's signature over [`signed_data`].
pub fn from_device(
    public: &PublicKey,
    name: &str,
    policy: &KeyPolicy,
    signature: ssh_key::Signature,
) -> Result<SignedSettings, String> {
    let sig = SshSig::new(public.key_data().clone(), NAMESPACE, HASH, signature).map_err(|e| e.to_string())?;
    finish(public, name, policy, sig)
}

/// Sign with a software key in hand.
pub fn sign(key: &PrivateKey, name: &str, policy: &KeyPolicy) -> Result<SignedSettings, String> {
    let public = key.public_key();
    let sig = key.sign(NAMESPACE, HASH, &message(public, name, policy)).map_err(|e| e.to_string())?;
    finish(public, name, policy, sig)
}

fn finish(public: &PublicKey, name: &str, policy: &KeyPolicy, sig: SshSig) -> Result<SignedSettings, String> {
    let signed = SignedSettings {
        name: name.to_string(),
        policy: policy.clone(),
        signature: sig.to_pem(ssh_key::LineEnding::LF).map_err(|e| e.to_string())?,
    };
    if !verify(public, &signed) {
        return Err("the key's signature over its settings doesn't verify".into());
    }
    Ok(signed)
}

/// The signature is the key's, over exactly these settings, in our namespace.
pub fn verify(public: &PublicKey, signed: &SignedSettings) -> bool {
    let Ok(sig) = SshSig::from_pem(&signed.signature) else { return false };
    sig.namespace() == NAMESPACE
        && public.verify(NAMESPACE, &message(public, &signed.name, &signed.policy), &sig).is_ok()
}

pub fn state(public: &PublicKey, name: &str, policy: &KeyPolicy, signed: Option<&SignedSettings>) -> SettingsState {
    match signed {
        Some(s) if verify(public, s) => {
            if s.name == name && &s.policy == policy {
                SettingsState::Approved
            } else {
                SettingsState::Changed
            }
        }
        _ => SettingsState::Unapproved,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::policy::AssignedHost;
    use ssh_key::Algorithm;

    fn key() -> PrivateKey {
        PrivateKey::random(&mut rand_core::UnwrapErr(getrandom::SysRng), Algorithm::Ed25519).unwrap()
    }

    #[test]
    fn detects_edits_forgeries_and_other_keys() {
        let k = key();
        let public = k.public_key();
        let mut policy = KeyPolicy {
            hosts: vec![AssignedHost { name: "github.com".into(), host_key_fingerprint: "SHA256:x".into() }],
            ..KeyPolicy::default()
        };
        let signed = sign(&k, "work", &policy).unwrap();
        assert_eq!(state(public, "work", &policy, Some(&signed)), SettingsState::Approved);
        assert_eq!(state(public, "work", &policy, None), SettingsState::Unapproved);

        // Edited outside SSHush: the approved copy is still there to restore.
        assert_eq!(state(public, "renamed", &policy, Some(&signed)), SettingsState::Changed);
        policy.allow_forwarded = true;
        assert_eq!(state(public, "work", &policy, Some(&signed)), SettingsState::Changed);

        // Editing the approved copy too breaks its signature.
        let mut forged = signed.clone();
        forged.policy = policy.clone();
        assert_eq!(state(public, "work", &policy, Some(&forged)), SettingsState::Unapproved);

        // Signed by another key, or in another namespace: not approved.
        let other = sign(&key(), "work", &policy).unwrap();
        assert_eq!(state(public, "work", &policy, Some(&other)), SettingsState::Unapproved);
        let git = k.sign("git", HASH, &message(public, "work", &policy)).unwrap();
        let git = SignedSettings { name: "work".into(), policy: policy.clone(), signature: git.to_pem(ssh_key::LineEnding::LF).unwrap() };
        assert_eq!(state(public, "work", &policy, Some(&git)), SettingsState::Unapproved);
    }
}
