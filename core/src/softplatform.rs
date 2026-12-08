//! Software platform for tests and the development binary.
//!
//! Uses [`SoftwareDevice`] instead of the Secure Enclave and answers approval
//! prompts automatically or on the terminal. **Not for real keys**: the
//! "device" private keys are stored in a plain file.

use std::fs;
use std::io::{BufRead, Write};
use std::path::Path;
use std::sync::Mutex;

use zeroize::Zeroizing;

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
}

impl SoftPlatform {
    pub fn new(device: SoftwareDevice, mode: ApproveMode) -> Self {
        Self {
            device,
            mode,
            prompt_lock: Mutex::new(()),
            log: Mutex::new(vec![]),
            session: Mutex::new(None),
        }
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
        if self.mode == ApproveMode::Interactive {
            eprintln!("event: {line}");
        }
    }
}
