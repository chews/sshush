//! Development binary: runs the agent with the software platform.
//!
//! **Not for real keys.** The "device" key is a plain file, so imported keys
//! are only as safe as that file. Use it to test protocol behaviour with real
//! `ssh`, `ssh-add` and `ssh-keygen`.
//!
//! ```text
//! sshush-dev --dir /tmp/kw import ~/.ssh/test_key "test key"
//! sshush-dev --dir /tmp/kw serve [--approve session|once|deny|ask]
//! sshush-dev --dir /tmp/kw create-hardware "hw key" [--every-signature]
//! sshush-dev --dir /tmp/kw list
//! sshush-dev --dir /tmp/kw piv-list
//! sshush-dev --dir /tmp/kw add-piv NAME SERIAL SLOT [--pin PIN]   (or SSHUSH_PIN=…)
//! ```
//!
//! `piv-list` / `add-piv` use a real YubiKey (PIV keys made with `ykman` or
//! `yubikey-agent`). The PIN is sealed to the *development* device key.

use std::path::PathBuf;
use std::sync::Arc;

use sshush_core::agent::{Agent, AgentConfig};
use sshush_core::server::Server;
use sshush_core::softplatform::{ApproveMode, SoftPlatform};
use sshush_core::store::Store;

fn usage() -> ! {
    eprintln!(
        "usage: sshush-dev --dir DIR [--device-pub FILE] <import FILE [NAME] [--passphrase P] | create-hardware NAME [--every-signature] | list | piv-list | add-piv NAME SERIAL SLOT [--pin PIN] | serve [--approve session|once|deny|ask]>"
    );
    std::process::exit(2)
}

fn main() {
    let mut args: Vec<String> = std::env::args().skip(1).collect();
    let mut take_opt = |name: &str| -> Option<String> {
        let i = args.iter().position(|a| a == name)?;
        args.remove(i);
        (i < args.len()).then(|| args.remove(i))
    };
    let dir = PathBuf::from(take_opt("--dir").unwrap_or_else(|| usage()));
    let approve = take_opt("--approve");
    let passphrase = take_opt("--passphrase");
    // --pin, or SSHUSH_PIN (keeps it out of shell history).
    let pin = take_opt("--pin").or_else(|| std::env::var("SSHUSH_PIN").ok().filter(|p| !p.is_empty()));

    let device_pub = take_opt("--device-pub");
    let every_signature = match args.iter().position(|a| a == "--every-signature") {
        Some(i) => {
            args.remove(i);
            true
        }
        None => false,
    };

    // Import into a real SSHush store, encrypting to the Mac's Secure
    // Enclave device key (public half written by the app). Testing only.
    if let Some(pub_file) = device_pub {
        let bytes = std::fs::read(&pub_file).expect("read device public key");
        let pk = sshush_core::hybrid::DevicePublicKey::from_bytes(&bytes).expect("device public key");
        let store = Store::open(&dir, pk).expect("open store");
        let (Some("import"), Some(file)) = (args.first().map(String::as_str), args.get(1)) else { usage() };
        let name = args.get(2).cloned().unwrap_or_else(|| "imported key".into());
        let pem = std::fs::read_to_string(file).expect("read key file");
        match store.import_openssh(&pem, passphrase.as_deref(), &name, Some(file.clone())) {
            Ok(info) => println!("{}", serde_json::to_string_pretty(&info).unwrap()),
            Err(e) => {
                eprintln!("import failed: {e}");
                std::process::exit(1)
            }
        }
        return;
    }

    std::fs::create_dir_all(&dir).expect("create data dir");
    let device = SoftPlatform::load_or_create_device(&dir.join("dev-device.key")).expect("device key");
    let store = Store::open(&dir, device.public_key()).expect("open store");

    // Stand-in for a hardware device (P-256 keys in plain files). Testing only.
    let hardware_dir = dir.join("dev-hardware");

    match args.first().map(String::as_str) {
        Some("create-hardware") => {
            let name = args.get(1).cloned().unwrap_or_else(|| "hardware key".into());
            let platform = SoftPlatform::new(device, ApproveMode::Deny).with_hardware_dir(hardware_dir);
            let (point, hw) = platform.create_hardware_key(every_signature).expect("create hardware key");
            match store.add_hardware(&name, "sshush-dev hardware key", "ecdsa-sha2-nistp256", &point, hw, None) {
                Ok(info) => println!("{}", serde_json::to_string_pretty(&info).unwrap()),
                Err(e) => {
                    eprintln!("create failed: {e}");
                    std::process::exit(1)
                }
            }
        }
        Some("import") => {
            let file = args.get(1).unwrap_or_else(|| usage());
            let name = args.get(2).cloned().unwrap_or_else(|| "imported key".into());
            let pem = std::fs::read_to_string(file).expect("read key file");
            match store.import_openssh(&pem, passphrase.as_deref(), &name, Some(file.clone())) {
                Ok(info) => println!("{}", serde_json::to_string_pretty(&info).unwrap()),
                Err(e) => {
                    eprintln!("import failed: {e}");
                    std::process::exit(1)
                }
            }
        }
        Some("piv-list") => match sshush_core::piv::list() {
            Ok(cards) => println!("{}", serde_json::to_string_pretty(&cards).unwrap()),
            Err(e) => {
                eprintln!("{e}");
                std::process::exit(1)
            }
        },
        Some("add-piv") => {
            let (Some(name), Some(serial), Some(slot)) = (args.get(1), args.get(2), args.get(3)) else { usage() };
            let serial: u32 = serial.parse().unwrap_or_else(|_| usage());
            let result = (|| -> Result<_, String> {
                let cards = sshush_core::piv::list().map_err(|e| e.to_string())?;
                let card = cards.iter().find(|c| c.serial == serial).ok_or("no YubiKey with that serial")?;
                let info = card.slots.iter().find(|s| &s.slot == slot).ok_or("no key in that slot")?;
                let algorithm = info.ssh_algorithm.ok_or("SSHush can't use that key type")?;
                let hw = sshush_core::piv::hardware_key(&card.label, serial, info, true);
                let public = sshush_core::hardware::public_key_from_device(algorithm, &info.public_key, "")
                    .map_err(|e| e.to_string())?;
                if let Some(name) = store.existing_name(&public).map_err(|e| e.to_string())? {
                    return Err(format!("this key is already in the store as {name:?}"));
                }
                if hw.sealed {
                    let pin = pin.as_deref().ok_or("this slot needs --pin")?;
                    let slot = u8::from_str_radix(slot, 16).map_err(|e| e.to_string())?;
                    sshush_core::piv::check(serial, slot, Some(pin)).map_err(|e| e.to_string())?;
                }
                let comment = format!("{} slot {}", card.label, info.slot);
                let secret = if hw.sealed { pin.as_deref() } else { None };
                store.add_hardware(name, &comment, algorithm, &info.public_key, hw, secret).map_err(|e| e.to_string())
            })();
            match result {
                Ok(info) => println!("{}", serde_json::to_string_pretty(&info).unwrap()),
                Err(e) => {
                    eprintln!("add-piv failed: {e}");
                    std::process::exit(1)
                }
            }
        }
        Some("list") => {
            println!("{}", serde_json::to_string_pretty(&store.list().expect("list")).unwrap());
        }
        Some("serve") => {
            let mode = match approve.as_deref() {
                None | Some("ask") => ApproveMode::Interactive,
                Some("session") => ApproveMode::AllowForSession,
                Some("once") => ApproveMode::AllowOnce,
                Some("deny") => ApproveMode::Deny,
                Some(_) => usage(),
            };
            let platform = Arc::new(SoftPlatform::new(device, mode).with_hardware_dir(hardware_dir));
            let agent = Arc::new(Agent::new(
                store,
                platform.device.public_key(),
                platform.clone(),
                AgentConfig::default(),
            ));
            let socket = dir.join("agent.sock");
            let _server = Server::start(agent, &socket).expect("start server");
            println!("SSH_AUTH_SOCK={}", socket.display());
            loop {
                std::thread::park();
            }
        }
        _ => usage(),
    }
}
