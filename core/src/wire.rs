//! Minimal SSH wire-format reader/writer (RFC 4251 §5): `byte`, `boolean`,
//! `uint32` and `string`. Only what the agent protocol needs.

use thiserror::Error;

#[derive(Debug, Error, PartialEq, Eq)]
pub enum WireError {
    #[error("unexpected end of message")]
    Truncated,
    #[error("length {0} exceeds the allowed maximum")]
    TooLong(usize),
}

/// Upper bound for any single field. The agent protocol caps whole messages at
/// 256 KiB (draft-miller-ssh-agent §3); no field can legitimately exceed that.
pub const MAX_FIELD: usize = 256 * 1024;

pub struct Reader<'a> {
    buf: &'a [u8],
}

impl<'a> Reader<'a> {
    pub fn new(buf: &'a [u8]) -> Self {
        Self { buf }
    }

    pub fn remaining(&self) -> &'a [u8] {
        self.buf
    }

    pub fn is_empty(&self) -> bool {
        self.buf.is_empty()
    }

    pub fn take(&mut self, n: usize) -> Result<&'a [u8], WireError> {
        if n > self.buf.len() {
            return Err(WireError::Truncated);
        }
        let (head, tail) = self.buf.split_at(n);
        self.buf = tail;
        Ok(head)
    }

    pub fn u8(&mut self) -> Result<u8, WireError> {
        Ok(self.take(1)?[0])
    }

    pub fn bool(&mut self) -> Result<bool, WireError> {
        Ok(self.u8()? != 0)
    }

    pub fn u32(&mut self) -> Result<u32, WireError> {
        let b = self.take(4)?;
        Ok(u32::from_be_bytes([b[0], b[1], b[2], b[3]]))
    }

    pub fn string(&mut self) -> Result<&'a [u8], WireError> {
        let len = self.u32()? as usize;
        if len > MAX_FIELD {
            return Err(WireError::TooLong(len));
        }
        self.take(len)
    }
}

#[derive(Default)]
pub struct Writer {
    buf: Vec<u8>,
}

impl Writer {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn u8(&mut self, v: u8) -> &mut Self {
        self.buf.push(v);
        self
    }

    pub fn u32(&mut self, v: u32) -> &mut Self {
        self.buf.extend_from_slice(&v.to_be_bytes());
        self
    }

    pub fn string(&mut self, v: &[u8]) -> &mut Self {
        self.u32(v.len() as u32);
        self.buf.extend_from_slice(v);
        self
    }

    pub fn raw(&mut self, v: &[u8]) -> &mut Self {
        self.buf.extend_from_slice(v);
        self
    }

    pub fn into_inner(self) -> Vec<u8> {
        self.buf
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trip() {
        let mut w = Writer::new();
        w.u8(7).u32(42).string(b"hello").u8(1);
        let bytes = w.into_inner();
        let mut r = Reader::new(&bytes);
        assert_eq!(r.u8().unwrap(), 7);
        assert_eq!(r.u32().unwrap(), 42);
        assert_eq!(r.string().unwrap(), b"hello");
        assert!(r.bool().unwrap());
        assert!(r.is_empty());
    }

    #[test]
    fn truncated_string_is_an_error() {
        let mut w = Writer::new();
        w.u32(10).raw(b"abc");
        let bytes = w.into_inner();
        assert_eq!(Reader::new(&bytes).string(), Err(WireError::Truncated));
    }

    #[test]
    fn oversized_length_is_rejected() {
        let mut w = Writer::new();
        w.u32(u32::MAX);
        let bytes = w.into_inner();
        assert!(matches!(Reader::new(&bytes).string(), Err(WireError::TooLong(_))));
    }
}
