//! Per-request policy. A pure function so it can be pinned with JSON test
//! vectors (`tests/policy_vectors.json`) that every platform shares.
//!
//! Milestone 0 rules, in order:
//! 1. Forwarded requests are denied unless the key allows forwarding.
//! 2. If the key is assigned to specific hosts, a login must come with a
//!    verified `session-bind` for one of them; anything else is denied.
//! 3. If the caller's session already approved this key, allow (never for
//!    callers inside a VM or container, or AI agents set to ask every time).
//! 4. Otherwise ask (unless the key is set to never ask).

use serde::{Deserialize, Serialize};

use crate::classify::Operation;
use crate::platform::{CallerInfo, Destination};

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AssignedHost {
    /// Friendly name, e.g. "gitlab.cfdata.org".
    pub name: String,
    /// `SHA256:…` fingerprint of the host key, pinned when the host was added.
    pub host_key_fingerprint: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default)]
pub struct KeyPolicy {
    /// Empty = any host (no destination enforcement).
    pub hosts: Vec<AssignedHost>,
    pub allow_forwarded: bool,
    /// Ask for every request from an AI agent, instead of once per session.
    pub ai_agents_ask_every_time: bool,
    /// Allow commit signing (SSHSIG namespace "git").
    pub allow_git_signing: bool,
}

impl Default for KeyPolicy {
    fn default() -> Self {
        Self {
            hosts: vec![],
            allow_forwarded: false,
            ai_agents_ask_every_time: false,
            allow_git_signing: true,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "decision", content = "reason", rename_all = "snake_case")]
pub enum Decision {
    Allow,
    Ask,
    Deny(String),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PolicyInput {
    pub policy: KeyPolicy,
    pub operation: Operation,
    pub destination: Option<DestinationInput>,
    pub caller: CallerInfo,
    pub session_approved: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DestinationInput {
    pub host_key_fingerprint: String,
    pub forwarded: bool,
}

impl From<&Destination> for DestinationInput {
    fn from(d: &Destination) -> Self {
        Self {
            host_key_fingerprint: d.host_key_fingerprint.clone(),
            forwarded: d.forwarded,
        }
    }
}

pub fn decide(input: &PolicyInput) -> Decision {
    let p = &input.policy;

    if let Some(d) = &input.destination {
        if d.forwarded && !p.allow_forwarded {
            return Decision::Deny("forwarded requests are not allowed for this key".into());
        }
    }

    match &input.operation {
        Operation::Sshsig { namespace } if namespace == "git" && !p.allow_git_signing => {
            return Decision::Deny("commit signing is turned off for this key".into());
        }
        Operation::Sshsig { .. } | Operation::Unknown if !p.hosts.is_empty() => {
            // Host-restricted keys only sign what we can attribute to a host,
            // plus git commits.
            let is_git = matches!(&input.operation, Operation::Sshsig { namespace } if namespace == "git");
            if !(is_git && p.allow_git_signing) {
                return Decision::Deny("this key is restricted to specific hosts".into());
            }
        }
        Operation::Auth { .. } if !p.hosts.is_empty() => match &input.destination {
            None => {
                return Decision::Deny("can't verify which server this login is for".into());
            }
            Some(d) => {
                if !p.hosts.iter().any(|h| h.host_key_fingerprint == d.host_key_fingerprint) {
                    return Decision::Deny("this key isn't assigned to this server".into());
                }
            }
        },
        _ => {}
    }

    // Requests from inside a VM or container can't be tied to a session or
    // app, so they're asked every time.
    let ask_every_time = (input.caller.ai_agent.is_some() && p.ai_agents_ask_every_time) || input.caller.vm.is_some();
    // A remembered approval applies only to callers we could verify.
    if input.session_approved && !ask_every_time && input.caller.unverified.is_none() {
        Decision::Allow
    } else {
        Decision::Ask
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Deserialize)]
    struct Vector {
        name: String,
        input: PolicyInput,
        expected: Decision,
    }

    #[test]
    fn shared_policy_vectors() {
        let raw = include_str!("../tests/policy_vectors.json");
        let vectors: Vec<Vector> = serde_json::from_str(raw).expect("valid vectors file");
        assert!(!vectors.is_empty());
        for v in vectors {
            assert_eq!(decide(&v.input), v.expected, "vector: {}", v.name);
        }
    }
}
