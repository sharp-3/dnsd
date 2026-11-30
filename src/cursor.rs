//! Positions in a DNS message being read or written, with the label starts recorded so far.
//!
//! The label starts are the offsets a compression pointer may point to. They are only ever
//! recorded before the current position: moving back must go through `rewind`, which forgets the
//! ones at or after the new position.

use crate::error::{Error, Result};
use crate::label::POINTER_MAX;

const WORDS: usize = (POINTER_MAX + 1) / 64;

/// Offsets where a label starts (only those a compression pointer can reach).
#[derive(Clone)]
struct LabelSet {
    bits: Box<[u64; WORDS]>,
}

impl LabelSet {
    fn new() -> Self {
        LabelSet {
            bits: Box::new([0; WORDS]),
        }
    }

    fn mark(&mut self, off: usize) {
        if off <= POINTER_MAX {
            self.bits[off / 64] |= 1 << (off % 64);
        }
    }

    fn test(&self, off: usize) -> bool {
        off <= POINTER_MAX && 0 != self.bits[off / 64] & (1 << (off % 64))
    }

    fn clear_from(&mut self, from: usize) {
        if POINTER_MAX < from {
            return;
        }
        let word = from / 64;
        self.bits[word] &= (1u64 << (from % 64)) - 1;
        self.bits[word + 1..].fill(0);
    }
}

/// Reads a DNS message.
///
/// Items read from it (names, TXT data, ...) borrow the message buffer.
pub struct Reader<'a> {
    buf: &'a [u8],
    pos: usize,
    end: usize, // reading stops here (the end of the RDATA while reading one)
    labels: LabelSet,
}

impl<'a> Reader<'a> {
    pub fn new(buf: &'a [u8]) -> Self {
        Reader {
            buf,
            pos: 0,
            end: buf.len(),
            labels: LabelSet::new(),
        }
    }

    /// The whole message.
    pub fn buf(&self) -> &'a [u8] {
        self.buf
    }

    pub fn position(&self) -> usize {
        self.pos
    }

    /// Where reading stops.
    pub fn end(&self) -> usize {
        self.end
    }

    pub fn remaining(&self) -> usize {
        self.end - self.pos
    }

    /// Move forward `n` octets.
    pub fn skip(&mut self, n: usize) -> Result<()> {
        if self.remaining() < n {
            return Err(Error::Truncated);
        }
        self.pos += n;
        Ok(())
    }

    /// Move back to `pos`, forgetting the label starts at or after it.
    pub fn rewind(&mut self, pos: usize) {
        assert!(pos <= self.pos);
        self.pos = pos;
        self.labels.clear_from(pos);
    }

    pub fn mark_label(&mut self, off: usize) {
        self.labels.mark(off);
    }

    pub fn is_label(&self, off: usize) -> bool {
        self.labels.test(off)
    }

    pub fn bytes(&mut self, n: usize) -> Result<&'a [u8]> {
        let start = self.pos;
        self.skip(n)?;
        Ok(&self.buf[start..self.pos])
    }

    pub fn array<const N: usize>(&mut self) -> Result<[u8; N]> {
        Ok(self.bytes(N)?.try_into().expect("N octets"))
    }

    pub fn u8(&mut self) -> Result<u8> {
        Ok(self.bytes(1)?[0])
    }

    pub fn u16(&mut self) -> Result<u16> {
        Ok(u16::from_be_bytes(self.array()?))
    }

    pub fn u32(&mut self) -> Result<u32> {
        Ok(u32::from_be_bytes(self.array()?))
    }

    /// Stop reading at `end` (the end of an RDATA).
    pub(crate) fn set_end(&mut self, end: usize) {
        assert!(self.pos <= end && end <= self.buf.len());
        self.end = end;
    }

    /// Run `f`; if it fails, rewind to where it started.
    pub(crate) fn attempt<T>(&mut self, f: impl FnOnce(&mut Self) -> Result<T>) -> Result<T> {
        let start = self.pos;
        let result = f(self);
        if result.is_err() {
            self.rewind(start);
        }
        result
    }
}

/// Writes a DNS message into a fixed buffer.
pub struct Writer<'a> {
    buf: &'a mut [u8],
    pos: usize,
    labels: LabelSet,
}

impl<'a> Writer<'a> {
    pub fn new(buf: &'a mut [u8]) -> Self {
        Writer {
            buf,
            pos: 0,
            labels: LabelSet::new(),
        }
    }

    /// The whole buffer.
    pub fn buf(&self) -> &[u8] {
        self.buf
    }

    /// The octets written so far.
    pub fn written(&self) -> &[u8] {
        &self.buf[..self.pos]
    }

    pub fn position(&self) -> usize {
        self.pos
    }

    pub fn remaining(&self) -> usize {
        self.buf.len() - self.pos
    }

    /// Move forward `n` octets, leaving them as they are.
    pub fn skip(&mut self, n: usize) -> Result<()> {
        if self.remaining() < n {
            return Err(Error::NoSpace);
        }
        self.pos += n;
        Ok(())
    }

    /// Move back to `pos`, forgetting the label starts at or after it.
    pub fn rewind(&mut self, pos: usize) {
        assert!(pos <= self.pos);
        self.pos = pos;
        self.labels.clear_from(pos);
    }

    pub fn mark_label(&mut self, off: usize) {
        self.labels.mark(off);
    }

    pub fn is_label(&self, off: usize) -> bool {
        self.labels.test(off)
    }

    pub fn bytes(&mut self, data: &[u8]) -> Result<()> {
        let start = self.pos;
        self.skip(data.len())?;
        self.buf[start..self.pos].copy_from_slice(data);
        Ok(())
    }

    pub fn u8(&mut self, v: u8) -> Result<()> {
        self.bytes(&[v])
    }

    pub fn u16(&mut self, v: u16) -> Result<()> {
        self.bytes(&v.to_be_bytes())
    }

    pub fn u32(&mut self, v: u32) -> Result<()> {
        self.bytes(&v.to_be_bytes())
    }

    /// Overwrite two octets written earlier.
    pub(crate) fn patch_u16(&mut self, at: usize, v: u16) {
        assert!(at + 2 <= self.pos);
        self.buf[at..at + 2].copy_from_slice(&v.to_be_bytes());
    }

    /// Run `f`; if it fails, rewind to where it started.
    pub(crate) fn attempt<T>(&mut self, f: impl FnOnce(&mut Self) -> Result<T>) -> Result<T> {
        let start = self.pos;
        let result = f(self);
        if result.is_err() {
            self.rewind(start);
        }
        result
    }
}
