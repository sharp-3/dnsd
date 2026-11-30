//! Labels in wire format: a slice that starts with the length (or pointer) octet.

use std::fmt::Write as _;

use crate::error::{Error, Result};

pub const LABEL_MAX: usize = 63;
pub const POINTER_SIZE: usize = 2;
pub const POINTER_MAX: usize = 0x3FFF;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LabelType {
    /// length octet (0..63), then that many octets
    Normal,
    /// reserved (RFC 6891)
    Extended,
    /// reserved
    Unused,
    /// compression pointer to an earlier label
    Pointer,
}

/// The type of the label starting at `label[0]`.
pub fn label_type(label: &[u8]) -> LabelType {
    match label[0] >> 6 {
        0b00 => LabelType::Normal,
        0b01 => LabelType::Extended,
        0b10 => LabelType::Unused,
        _ => LabelType::Pointer,
    }
}

/// Octets taken by the label (0 for a reserved label type).
pub fn size(label: &[u8]) -> usize {
    match label_type(label) {
        LabelType::Normal => 1 + label[0] as usize,
        LabelType::Pointer => POINTER_SIZE,
        _ => 0,
    }
}

pub fn pointer_target(label: &[u8]) -> usize {
    (usize::from(label[0] & 0x3F) << 8) | usize::from(label[1])
}

pub fn write_pointer(out: &mut [u8], target: usize) {
    assert!(target <= POINTER_MAX);
    out[0] = 0xC0 | (target >> 8) as u8;
    out[1] = target as u8;
}

/// Two normal labels are equal, ignoring ASCII case.
pub fn equal(a: &[u8], b: &[u8]) -> bool {
    let n = usize::from(a[0]);
    a[0] == b[0] && a[1..=n].eq_ignore_ascii_case(&b[1..=n])
}

/// Append the text form of a normal label (without the trailing dot).
pub fn to_string(label: &[u8], out: &mut String) {
    for &c in &label[1..=usize::from(label[0])] {
        if !(0x21..=0x7e).contains(&c) {
            let _ = write!(out, "\\{c:03}");
        } else if b".\\\"();@$".contains(&c) {
            out.push('\\');
            out.push(char::from(c));
        } else {
            out.push(char::from(c));
        }
    }
}

/// Parse the text form of one label (no unescaped dots).
pub fn from_string(s: &str) -> Result<Vec<u8>> {
    let s = s.as_bytes();
    let mut label = vec![0u8];
    let mut i = 0;
    while i < s.len() {
        let mut c = s[i];
        if b'.' == c {
            return Err(Error::BadText);
        }
        if b'\\' == c {
            match s.get(i + 1) {
                Some(d) if d.is_ascii_digit() => {
                    c = parse_decimal_escape(&s[i + 1..]).ok_or(Error::BadText)?;
                    i += 3;
                }
                Some(&e) => {
                    c = e;
                    i += 1;
                }
                None => return Err(Error::BadText),
            }
        }
        if LABEL_MAX < label.len() {
            return Err(Error::NameLabelTooLong);
        }
        label.push(c);
        i += 1;
    }
    label[0] = (label.len() - 1) as u8;
    Ok(label)
}

/// `\DDD`: three decimal digits, at most 255.
fn parse_decimal_escape(s: &[u8]) -> Option<u8> {
    let digits = s.get(..3)?;
    if !digits.iter().all(u8::is_ascii_digit) {
        return None;
    }
    let v = digits
        .iter()
        .fold(0u32, |v, d| v * 10 + u32::from(d - b'0'));
    u8::try_from(v).ok()
}

/// Append a debug form: the text form of a normal label, `[pointer 0x....]` for a pointer.
pub fn debug<'s>(label: &[u8], out: &'s mut String) -> &'s mut String {
    match label_type(label) {
        LabelType::Normal => to_string(label, out),
        LabelType::Pointer => {
            let _ = write!(out, "[pointer 0x{:04X}]", pointer_target(label));
        }
        _ => {
            let _ = write!(out, "[reserved 0x{:02X}]", label[0]);
        }
    }
    out
}

/// Walks the labels of a name, yielding `(offset, label)` with `label` exactly one label long.
///
/// Stops after the root label or a pointer. If the walk stops before the name ended, `error`
/// says why: [`Error::NameTruncated`] or [`Error::NameReservedLabel`].
pub struct LabelIter<'a> {
    buf: &'a [u8],
    pos: usize,
    end: bool,
    err: Option<Error>,
}

impl<'a> LabelIter<'a> {
    pub fn new(buf: &'a [u8], pos: usize) -> Self {
        LabelIter {
            buf,
            pos,
            end: false,
            err: None,
        }
    }

    /// Offset of the next label (after the walk: just past the name).
    pub fn pos(&self) -> usize {
        self.pos
    }

    /// The name has ended (root label or pointer yielded).
    pub fn ended(&self) -> bool {
        self.end
    }

    pub fn error(&self) -> Option<Error> {
        self.err
    }
}

impl<'a> Iterator for LabelIter<'a> {
    type Item = (usize, &'a [u8]);

    fn next(&mut self) -> Option<Self::Item> {
        if self.end || self.err.is_some() {
            return None;
        }
        if self.buf.len() <= self.pos {
            self.err = Some(Error::NameTruncated);
            return None;
        }

        let rest = &self.buf[self.pos..];
        match label_type(rest) {
            LabelType::Normal => self.end = 0 == rest[0],
            LabelType::Pointer => self.end = true,
            _ => {
                self.err = Some(Error::NameReservedLabel);
                return None;
            }
        }
        let n = size(rest);
        if rest.len() < n {
            self.end = false;
            self.err = Some(Error::NameTruncated);
            return None;
        }

        let off = self.pos;
        self.pos += n;
        Some((off, &rest[..n]))
    }
}
