//! sshush core: an ssh-agent with hardware-gated keys and caller-aware policy.
//!
//! The core is platform-neutral. Everything that needs the OS (Secure Enclave,
//! Touch ID, identifying the calling app) goes through the [`platform::Platform`]
//! trait, implemented in Swift on macOS (via [`ffi`]) and in software for tests.

pub mod agent;
pub mod classify;
pub mod ffi;
pub mod gcp;
pub mod hardware;
pub mod hybrid;
pub mod piv;
pub mod platform;
pub mod policy;
pub mod procinfo;
pub mod proto;
pub mod repo;
pub mod server;
pub mod settings;
pub mod settingsfile;
pub mod sessionbind;
pub mod softplatform;
pub mod sshconfig;
pub mod store;
pub mod transfer;
pub mod wire;
