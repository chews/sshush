//! Keys on disk.
//!
//! Layout under the data directory:
//! - `keys/<id>.age`  — the private key (unencrypted OpenSSH format) inside an
//!   age file encrypted to this device's hybrid Secure Enclave recipient.
//! - `keys/<id>.pub`  — the public key in OpenSSH format (for `IdentityFile`
//!   in ssh config, and so listing keys never needs an unlock).
//! - `keys/<id>.json` — name, policy and history. Not secret.

use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use ssh_key::{Algorithm, HashAlg, LineEnding, PrivateKey, PublicKey};
use thiserror::Error;
use zeroize::Zeroizing;

use crate::hybrid::{self, DeviceIdentity, DevicePublicKey};
use crate::policy::KeyPolicy;

#[derive(Debug, Error)]
pub enum StoreError {
    #[error("io: {0}")]
    Io(#[from] std::io::Error),
    #[error("key file: {0}")]
    Key(#[from] ssh_key::Error),
    #[error("metadata: {0}")]
    Json(#[from] serde_json::Error),
    #[error("this key is protected by a passphrase; enter it to import")]
    PassphraseRequired,
    #[error("wrong passphrase")]
    WrongPassphrase,
    #[error("only Ed25519 keys are supported for now (got {0})")]
    UnsupportedAlgorithm(String),
    #[error("a key with this fingerprint is already imported ({0})")]
    Duplicate(String),
    #[error("no key with id {0}")]
    NotFound(String),
    #[error("encryption failed: {0}")]
    Encrypt(String),
    #[error("couldn't decrypt the key (cancelled, or the Secure Enclave key doesn't match)")]
    Decrypt,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct KeyMeta {
    pub id: String,
    pub name: String,
    pub algorithm: String,
    pub fingerprint: String,
    pub comment: String,
    pub created_at: u64,
    #[serde(default)]
    pub imported_from: Option<String>,
    #[serde(default)]
    pub policy: KeyPolicy,
    #[serde(default)]
    pub exports: Vec<ExportRecord>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExportRecord {
    pub at: u64,
    pub format: String,
}

/// When a key was last used, kept apart from `KeyMeta` (its own file) so
/// frequent updates never race with settings edits.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default)]
pub struct Usage {
    pub last_used: Option<u64>,
    /// By assigned server name (as in `AssignedHost::name`).
    pub hosts: std::collections::BTreeMap<String, u64>,
    pub git_signing: Option<u64>,
}

#[derive(Debug, Clone, Serialize)]
pub struct KeyInfo {
    #[serde(flatten)]
    pub meta: KeyMeta,
    pub public_key: String,
    pub public_key_path: String,
    pub usage: Usage,
}

pub struct Store {
    dir: PathBuf,
    device: DevicePublicKey,
    usage_lock: std::sync::Mutex<()>,
}

fn now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn new_id() -> String {
    let mut b = [0u8; 8];
    getrandom::fill(&mut b).expect("system RNG");
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// Write via a temp file + fsync + rename, so a crash never leaves a
/// half-written key file.
fn write_atomic(path: &Path, data: &[u8], mode: u32) -> std::io::Result<()> {
    use std::os::unix::fs::OpenOptionsExt;
    let tmp = path.with_extension(format!("tmp-{}", new_id()));
    {
        let mut f = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(mode)
            .open(&tmp)?;
        f.write_all(data)?;
        f.sync_all()?;
    }
    fs::rename(&tmp, path)?;
    Ok(())
}

impl Store {
    pub fn open(dir: impl Into<PathBuf>, device: DevicePublicKey) -> Result<Self, StoreError> {
        use std::os::unix::fs::PermissionsExt;
        let dir = dir.into();
        let keys = dir.join("keys");
        fs::create_dir_all(&keys)?;
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o700))?;
        fs::set_permissions(&keys, fs::Permissions::from_mode(0o700))?;
        Ok(Self { dir, device, usage_lock: Default::default() })
    }

    fn keys_dir(&self) -> PathBuf {
        self.dir.join("keys")
    }

    fn path(&self, id: &str, ext: &str) -> PathBuf {
        self.keys_dir().join(format!("{id}.{ext}"))
    }

    pub fn list(&self) -> Result<Vec<KeyInfo>, StoreError> {
        let mut out = vec![];
        for entry in fs::read_dir(self.keys_dir())? {
            let path = entry?.path();
            if path.extension().and_then(|e| e.to_str()) != Some("json") {
                continue;
            }
            let meta: KeyMeta = serde_json::from_slice(&fs::read(&path)?)?;
            let pub_path = self.path(&meta.id, "pub");
            let public_key = fs::read_to_string(&pub_path)?.trim().to_string();
            let usage = self.usage(&meta.id);
            out.push(KeyInfo {
                meta,
                public_key,
                public_key_path: pub_path.to_string_lossy().into_owned(),
                usage,
            });
        }
        out.sort_by(|a, b| a.meta.created_at.cmp(&b.meta.created_at));
        Ok(out)
    }

    pub fn public_key(&self, id: &str) -> Result<PublicKey, StoreError> {
        let s = fs::read_to_string(self.path(id, "pub")).map_err(|_| StoreError::NotFound(id.into()))?;
        Ok(PublicKey::from_openssh(s.trim())?)
    }

    pub fn meta(&self, id: &str) -> Result<KeyMeta, StoreError> {
        let raw = fs::read(self.path(id, "json")).map_err(|_| StoreError::NotFound(id.into()))?;
        Ok(serde_json::from_slice(&raw)?)
    }

    pub fn save_meta(&self, meta: &KeyMeta) -> Result<(), StoreError> {
        write_atomic(&self.path(&meta.id, "json"), &serde_json::to_vec_pretty(meta)?, 0o600)?;
        Ok(())
    }

    /// Import an OpenSSH private key. The plaintext only exists in memory and
    /// is written to disk solely inside the device-encrypted age file.
    pub fn import_openssh(
        &self,
        pem: &str,
        passphrase: Option<&str>,
        name: &str,
        imported_from: Option<String>,
    ) -> Result<KeyInfo, StoreError> {
        let mut key = PrivateKey::from_openssh(pem)?;
        if key.is_encrypted() {
            let pass = passphrase.ok_or(StoreError::PassphraseRequired)?;
            key = key.decrypt(pass).map_err(|_| StoreError::WrongPassphrase)?;
        }
        if key.algorithm() != Algorithm::Ed25519 {
            return Err(StoreError::UnsupportedAlgorithm(key.algorithm().to_string()));
        }
        self.add(key, name, imported_from)
    }

    /// Create a new Ed25519 key. Its private half only ever exists encrypted
    /// to the device (and in memory while unlocked) unless the user exports it.
    pub fn generate(&self, name: &str, comment: &str) -> Result<KeyInfo, StoreError> {
        let mut key = PrivateKey::random(&mut rand_core::UnwrapErr(getrandom::SysRng), Algorithm::Ed25519)?;
        key.set_comment(comment.replace(['\n', '\r'], " "));
        self.add(key, name, None)
    }

    fn add(&self, key: PrivateKey, name: &str, imported_from: Option<String>) -> Result<KeyInfo, StoreError> {
        let name = name.trim();
        let name = if name.is_empty() { "SSH key" } else { name };
        let fingerprint = key.fingerprint(HashAlg::Sha256).to_string();
        if let Some(existing) = self.list()?.into_iter().find(|k| k.meta.fingerprint == fingerprint) {
            return Err(StoreError::Duplicate(existing.meta.name));
        }

        let id = new_id();
        let plaintext = key.to_openssh(LineEnding::LF)?;
        let encrypted =
            hybrid::encrypt_to_device(&self.device, plaintext.as_bytes()).map_err(StoreError::Encrypt)?;
        drop(plaintext);

        let meta = KeyMeta {
            id: id.clone(),
            name: name.to_string(),
            algorithm: key.algorithm().to_string(),
            fingerprint,
            comment: key.comment().to_string(),
            created_at: now(),
            imported_from,
            policy: KeyPolicy::default(),
            exports: vec![],
        };
        write_atomic(&self.path(&id, "age"), &encrypted, 0o600)?;
        write_atomic(&self.path(&id, "pub"), format!("{}\n", key.public_key().to_openssh()?).as_bytes(), 0o644)?;
        self.save_meta(&meta)?;
        let info = self
            .list()?
            .into_iter()
            .find(|k| k.meta.id == id)
            .expect("just written");
        Ok(info)
    }

    /// Decrypt a key through the device identity (Touch ID on macOS).
    pub fn unlock(&self, id: &str, identity: &DeviceIdentity<'_>) -> Result<PrivateKey, StoreError> {
        let encrypted = fs::read(self.path(id, "age")).map_err(|_| StoreError::NotFound(id.into()))?;
        let plaintext = Zeroizing::new(age::decrypt(identity, &encrypted).map_err(|_| StoreError::Decrypt)?);
        let pem = std::str::from_utf8(&plaintext).map_err(|_| StoreError::Decrypt)?;
        Ok(PrivateKey::from_openssh(pem)?)
    }

    /// Export as a passphrase-protected OpenSSH key (bcrypt-pbkdf + AES-256),
    /// readable by `ssh` and `ssh-keygen`. Records the export in the metadata.
    pub fn export_openssh(
        &self,
        id: &str,
        identity: &DeviceIdentity<'_>,
        passphrase: &str,
    ) -> Result<Zeroizing<String>, StoreError> {
        if passphrase.is_empty() {
            return Err(StoreError::PassphraseRequired);
        }
        let key = self.unlock(id, identity)?;
        let encrypted = key.encrypt(&mut rand_core::UnwrapErr(getrandom::SysRng), passphrase)?;
        let pem = encrypted.to_openssh(LineEnding::LF)?;
        let mut meta = self.meta(id)?;
        meta.exports.push(ExportRecord {
            at: now(),
            format: "openssh-passphrase".into(),
        });
        self.save_meta(&meta)?;
        Ok(pem)
    }

    pub fn usage(&self, id: &str) -> Usage {
        fs::read(self.path(id, "usage"))
            .ok()
            .and_then(|b| serde_json::from_slice(&b).ok())
            .unwrap_or_default()
    }

    /// Note a successful signature. `host` is the assigned server it was for, if any.
    pub fn record_use(&self, id: &str, host: Option<&str>, git_signing: bool) -> Result<(), StoreError> {
        let _guard = self.usage_lock.lock().unwrap_or_else(|e| e.into_inner());
        let mut usage = self.usage(id);
        let t = now();
        usage.last_used = Some(t);
        if let Some(h) = host {
            usage.hosts.insert(h.to_string(), t);
        }
        if git_signing {
            usage.git_signing = Some(t);
        }
        write_atomic(&self.path(id, "usage"), &serde_json::to_vec(&usage)?, 0o600)?;
        Ok(())
    }

    pub fn delete(&self, id: &str) -> Result<(), StoreError> {
        for ext in ["age", "pub", "json", "usage"] {
            let p = self.path(id, ext);
            if p.exists() {
                fs::remove_file(p)?;
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hybrid::software::SoftwareDevice;

    fn sample_key(pass: Option<&str>) -> String {
        let key = PrivateKey::random(&mut rand_core::UnwrapErr(getrandom::SysRng), Algorithm::Ed25519).unwrap();
        let key = match pass {
            Some(p) => key.encrypt(&mut rand_core::UnwrapErr(getrandom::SysRng), p).unwrap(),
            None => key,
        };
        key.to_openssh(LineEnding::LF).unwrap().to_string()
    }

    #[test]
    fn import_unlock_export_round_trip() {
        let dir = tempfile::tempdir().unwrap();
        let device = SoftwareDevice::generate();
        let store = Store::open(dir.path(), device.public_key()).unwrap();

        let pem = sample_key(Some("hunter2"));
        assert!(matches!(
            store.import_openssh(&pem, None, "work", None),
            Err(StoreError::PassphraseRequired)
        ));
        assert!(matches!(
            store.import_openssh(&pem, Some("nope"), "work", None),
            Err(StoreError::WrongPassphrase)
        ));
        let info = store.import_openssh(&pem, Some("hunter2"), "work", None).unwrap();
        assert_eq!(store.list().unwrap().len(), 1);

        // Nothing on disk contains the private key in the clear.
        let original = PrivateKey::from_openssh(&pem).unwrap().decrypt("hunter2").unwrap();
        let secret = original.key_data().ed25519().unwrap().private.to_bytes();
        for entry in fs::read_dir(dir.path().join("keys")).unwrap() {
            let bytes = fs::read(entry.unwrap().path()).unwrap();
            assert!(!bytes.windows(32).any(|w| w == secret), "plaintext key found on disk");
        }

        let identity = DeviceIdentity {
            public: device.public_key(),
            decapsulator: &device,
            reason: "test".into(),
        };
        let unlocked = store.unlock(&info.meta.id, &identity).unwrap();
        assert_eq!(unlocked.fingerprint(HashAlg::Sha256), original.fingerprint(HashAlg::Sha256));

        let exported = store.export_openssh(&info.meta.id, &identity, "newpass").unwrap();
        let back = PrivateKey::from_openssh(exported.as_str()).unwrap();
        assert!(back.is_encrypted());
        assert_eq!(
            back.decrypt("newpass").unwrap().fingerprint(HashAlg::Sha256),
            original.fingerprint(HashAlg::Sha256)
        );
        assert_eq!(store.meta(&info.meta.id).unwrap().exports.len(), 1);
    }

    #[test]
    fn generated_key_is_stored_encrypted_and_unlocks() {
        let dir = tempfile::tempdir().unwrap();
        let device = SoftwareDevice::generate();
        let store = Store::open(dir.path(), device.public_key()).unwrap();

        let info = store.generate("  ", "me@mac").unwrap();
        assert_eq!(info.meta.name, "SSH key");
        assert_eq!(info.meta.algorithm, "ssh-ed25519");
        assert!(info.meta.imported_from.is_none());
        assert!(info.public_key.starts_with("ssh-ed25519 ") && info.public_key.ends_with(" me@mac"));

        let identity = DeviceIdentity { public: device.public_key(), decapsulator: &device, reason: "test".into() };
        let key = store.unlock(&info.meta.id, &identity).unwrap();
        assert_eq!(key.fingerprint(HashAlg::Sha256).to_string(), info.meta.fingerprint);
        let secret = key.key_data().ed25519().unwrap().private.to_bytes();
        for entry in fs::read_dir(dir.path().join("keys")).unwrap() {
            let bytes = fs::read(entry.unwrap().path()).unwrap();
            assert!(!bytes.windows(32).any(|w| w == secret), "plaintext key found on disk");
        }
        // Each call makes a different key.
        assert_ne!(store.generate("b", "").unwrap().meta.fingerprint, info.meta.fingerprint);
    }

    #[test]
    fn usage_is_recorded_per_host() {
        let dir = tempfile::tempdir().unwrap();
        let device = SoftwareDevice::generate();
        let store = Store::open(dir.path(), device.public_key()).unwrap();
        let id = store.generate("k", "").unwrap().meta.id;
        assert_eq!(store.usage(&id), Usage::default());
        store.record_use(&id, Some("github.com"), false).unwrap();
        store.record_use(&id, None, true).unwrap();
        let info = store.list().unwrap().into_iter().find(|k| k.meta.id == id).unwrap();
        assert!(info.usage.hosts.contains_key("github.com"));
        assert!(info.usage.git_signing.is_some() && info.usage.last_used.is_some());
        store.delete(&id).unwrap();
        assert_eq!(fs::read_dir(dir.path().join("keys")).unwrap().count(), 0);
    }

    #[test]
    fn duplicate_import_is_rejected() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(dir.path(), SoftwareDevice::generate().public_key()).unwrap();
        let pem = sample_key(None);
        store.import_openssh(&pem, None, "a", None).unwrap();
        assert!(matches!(store.import_openssh(&pem, None, "b", None), Err(StoreError::Duplicate(_))));
    }
}
