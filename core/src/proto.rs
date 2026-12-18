//! ssh-agent protocol messages (draft-ietf-sshm-ssh-agent).
//!
//! Only the requests this agent supports are parsed in detail; everything
//! else is kept as `Other` so the agent can answer `SSH_AGENT_FAILURE`.

use crate::wire::{Reader, WireError, Writer};

pub const SSH_AGENT_FAILURE: u8 = 5;
pub const SSH_AGENT_SUCCESS: u8 = 6;
pub const SSH_AGENTC_REQUEST_IDENTITIES: u8 = 11;
pub const SSH_AGENT_IDENTITIES_ANSWER: u8 = 12;
pub const SSH_AGENTC_SIGN_REQUEST: u8 = 13;
pub const SSH_AGENT_SIGN_RESPONSE: u8 = 14;
pub const SSH_AGENTC_ADD_IDENTITY: u8 = 17;
pub const SSH_AGENTC_REMOVE_IDENTITY: u8 = 18;
pub const SSH_AGENTC_REMOVE_ALL_IDENTITIES: u8 = 19;
pub const SSH_AGENTC_ADD_SMARTCARD_KEY: u8 = 20;
pub const SSH_AGENTC_REMOVE_SMARTCARD_KEY: u8 = 21;
pub const SSH_AGENTC_LOCK: u8 = 22;
pub const SSH_AGENTC_UNLOCK: u8 = 23;
pub const SSH_AGENTC_ADD_ID_CONSTRAINED: u8 = 25;
pub const SSH_AGENTC_ADD_SMARTCARD_KEY_CONSTRAINED: u8 = 26;
pub const SSH_AGENTC_EXTENSION: u8 = 27;

/// Largest message we accept, matching OpenSSH's agent.
pub const MAX_MESSAGE: usize = 256 * 1024;

#[derive(Debug, PartialEq, Eq)]
pub enum Request {
    RequestIdentities,
    Sign {
        key_blob: Vec<u8>,
        data: Vec<u8>,
        flags: u32,
    },
    Extension {
        name: String,
        contents: Vec<u8>,
    },
    /// Key management requests (add/remove/lock). Always refused: keys are
    /// managed only in the app (design §4.4.4).
    Management(u8),
    Other(u8),
}

impl Request {
    pub fn parse(msg: &[u8]) -> Result<Self, WireError> {
        let mut r = Reader::new(msg);
        let kind = r.u8()?;
        Ok(match kind {
            SSH_AGENTC_REQUEST_IDENTITIES => Request::RequestIdentities,
            SSH_AGENTC_SIGN_REQUEST => {
                let key_blob = r.string()?.to_vec();
                let data = r.string()?.to_vec();
                let flags = r.u32()?;
                Request::Sign { key_blob, data, flags }
            }
            SSH_AGENTC_EXTENSION => {
                let name = String::from_utf8_lossy(r.string()?).into_owned();
                Request::Extension {
                    name,
                    contents: r.remaining().to_vec(),
                }
            }
            SSH_AGENTC_ADD_IDENTITY
            | SSH_AGENTC_REMOVE_IDENTITY
            | SSH_AGENTC_REMOVE_ALL_IDENTITIES
            | SSH_AGENTC_ADD_SMARTCARD_KEY
            | SSH_AGENTC_REMOVE_SMARTCARD_KEY
            | SSH_AGENTC_LOCK
            | SSH_AGENTC_UNLOCK
            | SSH_AGENTC_ADD_ID_CONSTRAINED
            | SSH_AGENTC_ADD_SMARTCARD_KEY_CONSTRAINED => Request::Management(kind),
            other => Request::Other(other),
        })
    }
}

pub fn failure() -> Vec<u8> {
    vec![SSH_AGENT_FAILURE]
}

pub fn success() -> Vec<u8> {
    vec![SSH_AGENT_SUCCESS]
}

/// `SSH_AGENT_SUCCESS` carrying an extension's reply.
pub fn success_with(data: &[u8]) -> Vec<u8> {
    let mut w = Writer::new();
    w.u8(SSH_AGENT_SUCCESS).string(data);
    w.into_inner()
}

pub fn identities_answer(keys: &[(Vec<u8>, String)]) -> Vec<u8> {
    let mut w = Writer::new();
    w.u8(SSH_AGENT_IDENTITIES_ANSWER).u32(keys.len() as u32);
    for (blob, comment) in keys {
        w.string(blob).string(comment.as_bytes());
    }
    w.into_inner()
}

pub fn sign_response(signature_blob: &[u8]) -> Vec<u8> {
    let mut w = Writer::new();
    w.u8(SSH_AGENT_SIGN_RESPONSE).string(signature_blob);
    w.into_inner()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_sign_request() {
        let mut w = Writer::new();
        w.u8(SSH_AGENTC_SIGN_REQUEST).string(b"key").string(b"data").u32(0);
        let req = Request::parse(&w.into_inner()).unwrap();
        assert_eq!(
            req,
            Request::Sign {
                key_blob: b"key".to_vec(),
                data: b"data".to_vec(),
                flags: 0
            }
        );
    }

    #[test]
    fn management_requests_are_recognised() {
        for kind in [SSH_AGENTC_ADD_IDENTITY, SSH_AGENTC_REMOVE_ALL_IDENTITIES, SSH_AGENTC_LOCK] {
            assert_eq!(Request::parse(&[kind]).unwrap(), Request::Management(kind));
        }
    }

    #[test]
    fn identities_answer_layout() {
        let out = identities_answer(&[(b"blob".to_vec(), "c".into())]);
        let mut r = Reader::new(&out);
        assert_eq!(r.u8().unwrap(), SSH_AGENT_IDENTITIES_ANSWER);
        assert_eq!(r.u32().unwrap(), 1);
        assert_eq!(r.string().unwrap(), b"blob");
        assert_eq!(r.string().unwrap(), b"c");
    }
}
