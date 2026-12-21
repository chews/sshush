//! Software platform for tests and the development binary.
//!
//! Uses [`SoftwareDevice`] instead of the Secure Enclave and answers approval
//! prompts automatically or on the terminal. **Not for real keys**: the
//! "device" private keys are stored in a plain file.

use std::fs;
use std::io::{BufRead, Write};
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use zeroize::Zeroizing;

use crate::hardware::{Factor, HardwareError, HardwareKey, HardwareKind, HardwareSignRequest, Interaction};
use crate::hybrid::software::SoftwareDevice;
use crate::hybrid::{DeviceDecapsulator, SharedSecrets};
use crate::platform::{Approval, ApprovalRequest, CallerInfo, Event, Grant, Peer, Platform, Who};
use crate::procinfo;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ApproveMode {
    AllowForSession,
    /// The whole app, until locked.
    AllowForApp,
    AllowOnce,
    /// This session for N seconds.
    AllowFor(u64),
    Deny,
    /// Ask on this process's terminal.
    Interactive,
}

pub struct SoftPlatform {
    pub device: SoftwareDevice,
    mode: ApproveMode,
    prompt_lock: Mutex<()>,
    pub log: Mutex<Vec<String>>,
    /// Software stand-in for the in-memory session key.
    session: Mutex<Option<SoftwareDevice>>,
    /// Software stand-in for a hardware device: handle → P-256 secret scalar.
    hardware: Mutex<HashMap<String, Zeroizing<[u8; 32]>>>,
    /// If set, the stand-in device keeps its keys here (one file per
    /// handle), so `sshush-dev` keeps them across runs.
    hardware_dir: Option<PathBuf>,
    /// Pretend the device is unplugged.
    pub hardware_present: std::sync::atomic::AtomicBool,
    /// Make the stand-in device want this PIN (the sealed secret), like a
    /// YubiKey PIV slot. Unset: Secure Enclave-style keys.
    pub pin: Mutex<Option<String>>,
    /// What the user "types" when asked for a PIN (`ask_secret`). None =
    /// cancel.
    pub typed_pin: Mutex<Option<String>>,
}

impl SoftPlatform {
    pub fn new(device: SoftwareDevice, mode: ApproveMode) -> Self {
        Self {
            device,
            mode,
            prompt_lock: Mutex::new(()),
            log: Mutex::new(vec![]),
            session: Mutex::new(None),
            hardware: Mutex::new(HashMap::new()),
            hardware_dir: None,
            hardware_present: std::sync::atomic::AtomicBool::new(true),
            pin: Mutex::new(None),
            typed_pin: Mutex::new(None),
        }
    }

    /// Keep the stand-in hardware device's keys in `dir`.
    pub fn with_hardware_dir(mut self, dir: PathBuf) -> Self {
        self.hardware_dir = Some(dir);
        self
    }

    /// Make a P-256 key on the stand-in device, like the app does in the
    /// Secure Enclave. Returns the SEC1 public point and the key reference
    /// to pass to `Store::add_hardware`.
    pub fn create_hardware_key(&self, per_signature_presence: bool) -> std::io::Result<(Vec<u8>, HardwareKey)> {
        let mut secret = Zeroizing::new([0u8; 32]);
        let sk = loop {
            getrandom::fill(secret.as_mut()).map_err(std::io::Error::other)?;
            if let Ok(sk) = p256::ecdsa::SigningKey::from_slice(secret.as_ref()) {
                break sk;
            }
        };
        let mut h = [0u8; 8];
        getrandom::fill(&mut h).map_err(std::io::Error::other)?;
        let handle: String = h.iter().map(|b| format!("{b:02x}")).collect();
        if let Some(dir) = &self.hardware_dir {
            use std::os::unix::fs::OpenOptionsExt;
            fs::create_dir_all(dir)?;
            fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(dir.join(&handle))?
                .write_all(secret.as_ref())?;
        }
        self.hardware.lock().unwrap().insert(handle.clone(), secret);
        let factors = vec![Factor::UserPresence];
        let interaction = if per_signature_presence {
            Interaction { per_unlock: vec![], per_signature: factors }
        } else {
            Interaction { per_unlock: factors, per_signature: vec![] }
        };
        // Like the app's Secure Enclave keys: sealed unless the device
        // itself checks every signature.
        let key = HardwareKey {
            kind: HardwareKind::SoftwareTest,
            handle,
            sealed: !per_signature_presence,
            secret_rejected: false,
            device: Some("Test device".into()),
            interaction,
        };
        Ok((sk.verifying_key().to_sec1_point(false).as_bytes().to_vec(), key))
    }

    /// Sign with a stand-in hardware key directly, skipping prompts and
    /// PINs (tests: approving a key's settings during setup).
    pub fn sign_with_handle(&self, handle: &str, data: &[u8]) -> Option<Vec<u8>> {
        use p256::ecdsa::signature::Signer as _;
        let secret = self.hardware_secret(handle)?;
        let sk = p256::ecdsa::SigningKey::from_slice(secret.as_ref()).ok()?;
        let sig: p256::ecdsa::Signature = sk.sign(data);
        Some(sig.to_bytes().to_vec())
    }

    fn hardware_secret(&self, handle: &str) -> Option<Zeroizing<[u8; 32]>> {
        if let Some(s) = self.hardware.lock().unwrap().get(handle) {
            return Some(s.clone());
        }
        let dir = self.hardware_dir.as_ref()?;
        if handle.is_empty() || !handle.bytes().all(|b| b.is_ascii_hexdigit()) {
            return None;
        }
        let bytes = Zeroizing::new(fs::read(dir.join(handle)).ok()?);
        let secret: [u8; 32] = bytes.as_slice().try_into().ok()?;
        Some(Zeroizing::new(secret))
    }

    /// Load or create the development device key file.
    pub fn load_or_create_device(path: &Path) -> std::io::Result<SoftwareDevice> {
        use std::os::unix::fs::OpenOptionsExt;
        if let Ok(bytes) = fs::read(path) {
            let bytes = Zeroizing::new(bytes);
            return SoftwareDevice::from_bytes(&bytes)
                .ok_or_else(|| std::io::Error::new(std::io::ErrorKind::InvalidData, "bad device file"));
        }
        let device = SoftwareDevice::generate();
        let mut f = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(path)?;
        f.write_all(&device.to_bytes())?;
        Ok(device)
    }
}

impl DeviceDecapsulator for SoftPlatform {
    fn decapsulate(&self, ct_pq: &[u8], ct_t: &[u8], reason: &str) -> Result<SharedSecrets, String> {
        self.log.lock().unwrap().push(format!("unlock: {reason}"));
        self.device.decapsulate(ct_pq, ct_t, reason)
    }
}

impl Platform for SoftPlatform {
    fn session_public_key(&self) -> Option<crate::hybrid::DevicePublicKey> {
        let mut s = self.session.lock().unwrap();
        Some(s.get_or_insert_with(SoftwareDevice::generate).public_key())
    }

    fn session_decapsulate(&self, ct_pq: &[u8], ct_t: &[u8]) -> Result<SharedSecrets, String> {
        match self.session.lock().unwrap().as_ref() {
            Some(d) => d.decapsulate(ct_pq, ct_t, ""),
            None => Err("no session key".into()),
        }
    }

    fn hardware_sign(&self, req: &HardwareSignRequest<'_>) -> Result<Vec<u8>, HardwareError> {
        use p256::ecdsa::signature::Signer as _;
        if req.key.kind == HardwareKind::Piv {
            // A real YubiKey (sshush-dev with one plugged in).
            return crate::piv::sign_request(req);
        }
        if req.key.kind == HardwareKind::GcpKms {
            // Real Cloud KMS (sshush-dev with a Google credential).
            return crate::gcp::sign_request(req);
        }
        if !matches!(req.key.kind, HardwareKind::SoftwareTest | HardwareKind::SoftwareTestToken) {
            return Err(HardwareError::Unavailable(format!("{} isn't on this platform", req.key.kind.label())));
        }
        if !self.hardware_available(req.key) {
            return Err(HardwareError::Unavailable("unplugged".into()));
        }
        if req.algorithm != "ecdsa-sha2-nistp256" {
            return Err(HardwareError::Failed(format!("can't sign {}", req.algorithm)));
        }
        if req.unlock || !req.key.interaction.per_signature.is_empty() {
            self.log.lock().unwrap().push(format!("hw-unlock: {}", req.reason));
            if self.mode == ApproveMode::Deny {
                return Err(HardwareError::Cancelled);
            }
        }
        // PIV-style: the handle names the key, the secret is a PIN.
        // Secure Enclave-style: the handle is empty and the secret is the handle.
        if let Some(pin) = self.pin.lock().unwrap().as_deref() {
            self.log.lock().unwrap().push("hw-pin".into());
            if req.secret != Some(pin) {
                return Err(HardwareError::SecretRejected("wrong PIN".into()));
            }
        }
        let handle = if req.key.handle.is_empty() { req.secret.unwrap_or_default() } else { &req.key.handle };
        let secret = self.hardware_secret(handle).ok_or_else(|| HardwareError::Unavailable("no such key".into()))?;
        let sk = p256::ecdsa::SigningKey::from_slice(secret.as_ref()).map_err(|e| HardwareError::Failed(e.to_string()))?;
        let sig: p256::ecdsa::Signature = sk.sign(req.data);
        self.log.lock().unwrap().push(format!("hw-sign: {}", req.key_name));
        Ok(sig.to_bytes().to_vec())
    }

    fn ask_secret(&self, req: &crate::platform::SecretRequest) -> Option<Zeroizing<String>> {
        self.log
            .lock()
            .unwrap()
            .push(format!("ask-pin: {}", req.previous_error.as_deref().unwrap_or("first")));
        self.typed_pin.lock().unwrap().clone().map(Zeroizing::new)
    }

    fn hardware_available(&self, key: &HardwareKey) -> bool {
        if key.kind == HardwareKind::Piv {
            return crate::piv::available(key);
        }
        if key.kind == HardwareKind::GcpKms {
            return true;
        }
        // A sealed key's handle isn't known until it's unlocked, so only
        // the device's presence can be checked.
        matches!(key.kind, HardwareKind::SoftwareTest | HardwareKind::SoftwareTestToken)
            && self.hardware_present.load(std::sync::atomic::Ordering::Relaxed)
            && (key.sealed || self.hardware_secret(&key.handle).is_some())
    }

    fn caller_info(&self, peer: Peer) -> CallerInfo {
        procinfo::caller_info(peer)
    }

    fn approve(&self, req: &ApprovalRequest) -> Approval {
        self.log
            .lock()
            .unwrap()
            .push(format!("approve: {} for {:?}", req.key_name, req.caller.app_name));
        match self.mode {
            ApproveMode::AllowForSession => Approval::Remember(Grant { who: Who::Session, this_repo: false, seconds: None }),
            ApproveMode::AllowForApp => Approval::Remember(Grant { who: Who::App, this_repo: false, seconds: None }),
            ApproveMode::AllowOnce => Approval::Once,
            ApproveMode::AllowFor(secs) => Approval::Remember(Grant { who: Who::Session, this_repo: false, seconds: Some(secs) }),
            ApproveMode::Deny => Approval::Deny,
            ApproveMode::Interactive => {
                let _one_at_a_time = self.prompt_lock.lock().unwrap();
                let who = req
                    .caller
                    .ai_agent
                    .clone()
                    .or_else(|| req.caller.app_name.clone())
                    .unwrap_or_else(|| format!("pid {}", req.caller.pid));
                let what = match &req.destination {
                    Some(d) => d.host_name.clone().unwrap_or_else(|| d.host_key_fingerprint.clone()),
                    None => "(no destination)".into(),
                };
                eprint!(
                    "\n{who} wants to use “{}” ({:?}) → {what}\n  chain: {}\n  [s]ession / [a]pp / [o]nce / [N]o? ",
                    req.key_name,
                    req.operation,
                    req.caller.chain.join(" ← ")
                );
                let mut line = String::new();
                if std::io::stdin().lock().read_line(&mut line).is_err() {
                    return Approval::Deny;
                }
                match line.trim() {
                    "s" | "S" => Approval::Remember(Grant { who: Who::Session, this_repo: false, seconds: None }),
                    "a" | "A" => Approval::Remember(Grant { who: Who::App, this_repo: false, seconds: None }),
                    "o" | "O" => Approval::Once,
                    _ => Approval::Deny,
                }
            }
        }
    }

    fn notify(&self, event: &Event) {
        let line = serde_json::to_string(event).unwrap_or_default();
        self.log.lock().unwrap().push(line.clone());
        if self.mode == ApproveMode::Interactive || std::env::var_os("SSHUSH_DEBUG").is_some() {
            eprintln!("event: {line}");
        }
    }
}
