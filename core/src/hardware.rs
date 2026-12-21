//! Hardware-resident keys: the private key lives in a device (this Mac's
//! Secure Enclave today; YubiKey PIV and FIDO2 security keys next) and never
//! enters the agent. The core forwards each signature to the platform and
//! only turns the device's raw output into SSH wire format.
//!
//! Every stored key has a [`KeyBackend`]:
//! - [`KeyBackend::Software`]: an OpenSSH private key in an age file
//!   encrypted to the device key, decrypted in the agent to sign (`store.rs`,
//!   `agent.rs`). Exportable.
//! - [`KeyBackend::Hardware`]: a [`HardwareKey`] (which backend, an opaque
//!   handle, what the device asks for). Never exportable.
//!
//! Adding a backend (e.g. YubiKey PIV) means: a new [`HardwareKind`]
//! variant, a creation path that calls [`crate::store::Store::add_hardware`]
//! with the device's public key, and the platform answering
//! [`crate::platform::Platform::hardware_sign`] /
//! [`crate::platform::Platform::hardware_available`] for that kind. Nothing
//! in the agent or policy is backend-specific.

use serde::{Deserialize, Serialize};
use ssh_key::public::{EcdsaPublicKey, Ed25519PublicKey, KeyData, MlDsaPublicKey};
use ssh_key::{Algorithm, EcdsaCurve, PublicKey, Signature};
use thiserror::Error;

/// Which kind of device holds the key.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HardwareKind {
    /// A CryptoKit `SecureEnclave.P256.Signing` key on this Mac. The handle
    /// is its `dataRepresentation` (base64): a blob only this Mac's Secure
    /// Enclave can use.
    SecureEnclave,
    /// A YubiKey PIV slot (see `piv.rs`). The handle is `"<serial>/<slot>"`;
    /// the slot's PIN, if it needs one, is the sealed secret. Handled by the
    /// core itself over PC/SC, not by the app.
    Piv,
    /// A Google Cloud KMS key version (software or HSM protection; see
    /// `gcp.rs`). The handle is the version's resource name; the Google
    /// credential is the sealed secret. Handled by the core itself over HTTPS.
    GcpKms,
    // Next: `Fido2` (`sk-*` keys; handle = credential id + application).
    /// A software stand-in used by tests and `sshush-dev` (see
    /// `softplatform.rs`). Never created by the app.
    SoftwareTest,
    /// The same stand-in, behaving like a device you plug in (YubiKey).
    SoftwareTestToken,
}

impl HardwareKind {
    /// A device you plug in (and can forget to). Its keys are still offered
    /// when it's missing, and signing asks the user to plug it in. Built-in
    /// devices (the Secure Enclave) are either there or not.
    pub fn removable(self) -> bool {
        matches!(self, HardwareKind::Piv | HardwareKind::SoftwareTestToken)
    }

    /// What the sealed secret is, for "… refused the saved …" messages.
    pub fn secret_label(self) -> &'static str {
        match self {
            HardwareKind::GcpKms => "Google sign-in",
            _ => "PIN",
        }
    }

    /// For the UI and logs.
    pub fn label(self) -> &'static str {
        match self {
            HardwareKind::SecureEnclave => "this Mac's Secure Enclave",
            HardwareKind::Piv => "a YubiKey",
            HardwareKind::GcpKms => "Google Cloud KMS",
            HardwareKind::SoftwareTest => "a test device",
            HardwareKind::SoftwareTestToken => "a test token",
        }
    }
}

/// Something the user has to do or provide for the device to sign.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Factor {
    /// Touch ID, Apple Watch or the login password.
    UserPresence,
    /// A device PIN (YubiKey PIV / FIDO2).
    Pin,
    /// A physical touch on the device.
    Touch,
}

/// When a hardware key needs the user. Lets the UI and the approval prompt
/// say what will happen, whatever the device.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Interaction {
    /// Asked on the first use after the keys lock, then remembered until the
    /// next lock (by the agent, or by the device: a PIV PIN cached per
    /// session). This is the agent-enforced model software keys use.
    pub per_unlock: Vec<Factor>,
    /// Enforced by the device itself on every signature (a Secure Enclave
    /// key created with `.userPresence`, PIV touch policy "always", FIDO2
    /// without `no-touch-required`).
    pub per_signature: Vec<Factor>,
}

/// A key whose private half lives in a device. Stored in the key's
/// metadata; the public key is in `<id>.pub` like any other key.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HardwareKey {
    pub kind: HardwareKind,
    /// Stable, backend-defined reference to the key on the device. Opaque
    /// to the core. Empty for sealed Secure Enclave keys, whose handle *is*
    /// the sealed secret (see `sealed`).
    ///
    /// For the Secure Enclave it's the key's `dataRepresentation`: not the
    /// private key, and useless on any other Mac, but on *this* Mac any
    /// process of the user that has the blob can sign with a key created
    /// without a `.userPresence` ACL, with no prompt (checked 2026-12-09 with
    /// two separate unsigned binaries; design Q3). Hence `sealed`.
    pub handle: String,
    /// The key has a *sealed secret*: something that lets it sign without
    /// asking the user, stored like a software key: encrypted to the device
    /// key in `<id>.age`, opened with Touch ID on the first use after the
    /// keys lock and then kept only as a session-key copy (`agent.rs`). It's
    /// passed to the platform as [`HardwareSignRequest::secret`].
    /// - Secure Enclave: the key's blob, which is a capability on this Mac
    ///   (see `handle`).
    /// - YubiKey PIV: the slot's PIN, so it's typed once, at setup.
    #[serde(default)]
    pub sealed: bool,
    /// The device rejected the sealed secret (a wrong YubiKey PIN). The agent
    /// won't use the key again until the secret is entered anew
    /// ([`crate::store::Store::set_hardware_secret`]): retrying a wrong PIN
    /// would lock the YubiKey.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub secret_rejected: bool,
    /// Human label of the device, e.g. "This Mac" or "YubiKey 5C (12345678)".
    #[serde(default)]
    pub device: Option<String>,
    #[serde(default)]
    pub interaction: Interaction,
}

/// Where a key's private half lives.
pub enum KeyBackend<'a> {
    /// Encrypted to the device key; decrypted in the agent to sign.
    Software,
    /// In a device; signing is forwarded to it.
    Hardware(&'a HardwareKey),
}

/// What the platform gets asked to sign.
#[derive(Debug, Clone, Serialize)]
pub struct HardwareSignRequest<'a> {
    pub key_id: &'a str,
    pub key_name: &'a str,
    pub key: &'a HardwareKey,
    /// SSH signature algorithm, e.g. "ecdsa-sha2-nistp256". Says which hash
    /// the device must use (here SHA-256 over `data`).
    pub algorithm: String,
    /// The full message to sign (not a digest): the device or its API
    /// hashes it as `algorithm` says.
    #[serde(serialize_with = "b64")]
    pub data: &'a [u8],
    /// For the Touch ID / PIN prompt: "use your SSH key “x” to …".
    pub reason: &'a str,
    /// First use since the keys locked: the platform must do the
    /// `per_unlock` interaction now (Touch ID, PIN) before signing. Always
    /// false for sealed keys: opening the secret was that interaction.
    pub unlock: bool,
    /// The decrypted sealed secret (see [`HardwareKey::sealed`]), or None.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub secret: Option<&'a str>,
}

fn b64<S: serde::Serializer>(data: &&[u8], s: S) -> Result<S::Ok, S::Error> {
    use base64::Engine;
    s.serialize_str(&base64::prelude::BASE64_STANDARD.encode(data))
}

#[derive(Debug, Error, PartialEq, Eq)]
pub enum HardwareError {
    /// The device isn't there (YubiKey unplugged) or the key is gone.
    #[error("the key's device isn't available: {0}")]
    Unavailable(String),
    #[error("cancelled")]
    Cancelled,
    /// The device refused the sealed secret (wrong PIN). Not retried.
    #[error("{0}")]
    SecretRejected(String),
    #[error("{0}")]
    Failed(String),
}

#[derive(Debug, Error)]
pub enum EncodeError {
    #[error("unsupported hardware key type: {0}")]
    Unsupported(String),
    #[error("bad key or signature from the device: {0}")]
    Malformed(String),
}

/// Build an SSH public key from the device's native public key encoding:
/// a SEC1 point for ECDSA (65 bytes uncompressed for P-256, what CryptoKit's
/// `x963Representation` gives), 32 bytes for Ed25519, the FIPS 204 encoding
/// for ML-DSA (draft-sfluhrer-ssh-mldsa: `ssh-mldsa-65`, 1952 bytes).
pub fn public_key_from_device(algorithm: &str, raw: &[u8], comment: &str) -> Result<PublicKey, EncodeError> {
    let data = match algorithm {
        "ecdsa-sha2-nistp256" | "ecdsa-sha2-nistp384" | "ecdsa-sha2-nistp521" => {
            let pk = EcdsaPublicKey::from_sec1_bytes(raw).map_err(|e| EncodeError::Malformed(e.to_string()))?;
            if pk.algorithm().as_str() != algorithm {
                return Err(EncodeError::Malformed(format!("point is for {}, not {algorithm}", pk.algorithm())));
            }
            KeyData::Ecdsa(pk)
        }
        "ssh-ed25519" => {
            let bytes: [u8; 32] = raw.try_into().map_err(|_| EncodeError::Malformed("Ed25519 key must be 32 bytes".into()))?;
            KeyData::Ed25519(Ed25519PublicKey(bytes))
        }
        "ssh-mldsa-44" | "ssh-mldsa-65" | "ssh-mldsa-87" => {
            let pk = MlDsaPublicKey::new(raw).map_err(|e| EncodeError::Malformed(e.to_string()))?;
            if pk.algorithm().as_str() != algorithm {
                return Err(EncodeError::Malformed(format!("key is {}, not {algorithm}", pk.algorithm())));
            }
            KeyData::MlDsa(pk)
        }
        other => return Err(EncodeError::Unsupported(other.into())),
    };
    Ok(PublicKey::new(data, comment.replace(['\n', '\r'], " ")))
}

/// Field size in bytes for an ECDSA curve.
fn field_size(curve: EcdsaCurve) -> usize {
    match curve {
        EcdsaCurve::NistP256 => 32,
        EcdsaCurve::NistP384 => 48,
        EcdsaCurve::NistP521 => 66,
    }
}

/// An unsigned big-endian integer as an SSH `mpint` (RFC 4251 §5): no
/// leading zero bytes, plus one zero byte if the top bit is set.
fn mpint(out: &mut Vec<u8>, be: &[u8]) {
    let trimmed = &be[be.iter().position(|&b| b != 0).unwrap_or(be.len())..];
    let pad = trimmed.first().is_some_and(|&b| b & 0x80 != 0);
    let len = trimmed.len() + pad as usize;
    out.extend_from_slice(&(len as u32).to_be_bytes());
    if pad {
        out.push(0);
    }
    out.extend_from_slice(trimmed);
}

/// Turn the device's raw signature into an SSH signature for `public`.
///
/// Raw formats (what the platform returns):
/// - ECDSA: `r ‖ s`, each big-endian and zero-padded to the field size
///   (CryptoKit's `rawRepresentation`, PIV after DER decoding).
/// - Ed25519: the 64-byte signature.
/// - ML-DSA: the FIPS 204 signature (3309 bytes for ML-DSA-65), pure, empty context.
pub fn signature_from_device(public: &PublicKey, raw: &[u8]) -> Result<Signature, EncodeError> {
    let malformed = |e: ssh_key::Error| EncodeError::Malformed(e.to_string());
    match public.algorithm() {
        Algorithm::Ecdsa { curve } => {
            let n = field_size(curve);
            if raw.len() != 2 * n {
                return Err(EncodeError::Malformed(format!(
                    "ECDSA signature must be {} bytes (r ‖ s), got {}",
                    2 * n,
                    raw.len()
                )));
            }
            let mut blob = Vec::with_capacity(2 * n + 10);
            mpint(&mut blob, &raw[..n]);
            mpint(&mut blob, &raw[n..]);
            Signature::new(Algorithm::Ecdsa { curve }, blob).map_err(malformed)
        }
        Algorithm::Ed25519 => Signature::new(Algorithm::Ed25519, raw.to_vec()).map_err(malformed),
        alg @ (Algorithm::MlDsa44 | Algorithm::MlDsa65 | Algorithm::MlDsa87) => Signature::new(alg, raw.to_vec()).map_err(malformed),
        other => Err(EncodeError::Unsupported(other.to_string())),
    }
}

/// The SSH signature algorithm a key signs with. `flags` are the
/// sign request's (they pick rsa-sha2-256/512 for RSA keys, once a backend
/// offers RSA).
pub fn signature_algorithm(public: &PublicKey, _flags: u32) -> String {
    public.algorithm().as_str().to_string()
}

#[cfg(test)]
mod tests {
    use super::*;
    use p256::ecdsa::{SigningKey, signature::Signer as _};
    use signature::Verifier;

    fn p256_key() -> (SigningKey, PublicKey) {
        let mut seed = [0u8; 32];
        getrandom::fill(&mut seed).unwrap();
        seed[0] = 1; // keep it below the group order
        let sk = SigningKey::from_slice(&seed).unwrap();
        let point = sk.verifying_key().to_sec1_point(false);
        let pk = public_key_from_device("ecdsa-sha2-nistp256", point.as_bytes(), "me@mac").unwrap();
        (sk, pk)
    }

    #[test]
    fn mpint_encoding() {
        let enc = |b: &[u8]| {
            let mut v = vec![];
            mpint(&mut v, b);
            v
        };
        assert_eq!(enc(&[0, 0, 0x12]), [0, 0, 0, 1, 0x12]);
        assert_eq!(enc(&[0x80, 1]), [0, 0, 0, 3, 0, 0x80, 1]);
        assert_eq!(enc(&[0, 0]), [0, 0, 0, 0]);
    }

    #[test]
    fn p256_public_key_blob_is_openssh_format() {
        let (sk, pk) = p256_key();
        let line = pk.to_openssh().unwrap();
        assert!(line.starts_with("ecdsa-sha2-nistp256 AAAAE2VjZHNhLXNoYTItbmlzdHAyNTYAAAAIbmlzdHAyNTYAAABB"));
        assert!(line.ends_with(" me@mac"));
        // string "ecdsa-sha2-nistp256", string "nistp256", string Q (65 bytes).
        use ssh_key::encoding::Encode;
        let blob = pk.key_data().encode_vec().unwrap();
        let mut expected = crate::wire::Writer::new();
        expected
            .string(b"ecdsa-sha2-nistp256")
            .string(b"nistp256")
            .string(sk.verifying_key().to_sec1_point(false).as_bytes());
        assert_eq!(blob, expected.into_inner());
    }

    #[test]
    fn rejects_wrong_curve_and_sizes() {
        let (_, pk) = p256_key();
        assert!(signature_from_device(&pk, &[1u8; 63]).is_err());
        assert!(public_key_from_device("ecdsa-sha2-nistp384", &[4u8; 65], "").is_err());
        assert!(public_key_from_device("ssh-rsa", &[0u8; 10], "").is_err());
    }

    #[test]
    fn raw_p256_signature_becomes_a_verifiable_ssh_signature() {
        let (sk, pk) = p256_key();
        // Many messages, so r or s with a leading zero or the top bit set are covered.
        for i in 0u32..64 {
            let msg = format!("message {i}");
            let sig: p256::ecdsa::Signature = sk.sign(msg.as_bytes());
            let ssh_sig = signature_from_device(&pk, &sig.to_bytes()).unwrap();
            assert_eq!(ssh_sig.algorithm().as_str(), "ecdsa-sha2-nistp256");
            Verifier::verify(&pk, msg.as_bytes(), &ssh_sig).unwrap();
            // Same bytes as ssh-key's own encoding of a p256 signature.
            let reference = Signature::try_from(sig).unwrap();
            assert_eq!(ssh_sig.as_bytes(), reference.as_bytes());
            assert!(Verifier::verify(&pk, b"other", &ssh_sig).is_err());
        }
    }

    #[test]
    fn mldsa65_from_device() {
        use ssh_key::private::MlDsaKeypair;
        let keypair = MlDsaKeypair::random(&mut rand_core::UnwrapErr(getrandom::SysRng), Algorithm::MlDsa65).unwrap();
        let raw_pub = keypair.public().as_bytes().to_vec();
        assert_eq!(raw_pub.len(), 1952);
        let pk = public_key_from_device("ssh-mldsa-65", &raw_pub, "pq").unwrap();
        assert!(pk.to_openssh().unwrap().starts_with("ssh-mldsa-65 "));
        assert_eq!(signature_algorithm(&pk, 0), "ssh-mldsa-65");
        let sig: Signature = signature::Signer::try_sign(&keypair, b"hi").unwrap();
        let back = signature_from_device(&pk, sig.as_bytes()).unwrap();
        assert_eq!(back.as_bytes().len(), 3309);
        Verifier::verify(&pk, b"hi", &back).unwrap();
        assert!(Verifier::verify(&pk, b"other", &back).is_err());
        assert!(signature_from_device(&pk, &[0u8; 64]).is_err());
        assert!(public_key_from_device("ssh-mldsa-87", &raw_pub, "").is_err());
    }

    #[test]
    fn ed25519_from_device() {
        let key = ssh_key::PrivateKey::random(&mut rand_core::UnwrapErr(getrandom::SysRng), Algorithm::Ed25519).unwrap();
        let raw_pub = key.public_key().key_data().ed25519().unwrap().0;
        let pk = public_key_from_device("ssh-ed25519", &raw_pub, "").unwrap();
        let sig: Signature = signature::Signer::try_sign(&key, b"hi").unwrap();
        let back = signature_from_device(&pk, sig.as_bytes()).unwrap();
        Verifier::verify(&pk, b"hi", &back).unwrap();
    }
}
