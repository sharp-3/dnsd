//! Domain names.
//!
//! [`NameRef`] borrows a name in wire format, usually inside a message; a name read from a
//! message may end with a compression pointer, which only means something in that message.
//! [`Name`] owns an uncompressed name. Conversions between the two are explicit
//! ([`Name::to_ref`], [`Name::from_ref`], [`NameRef::to_uncompressed`]).

use crate::cursor::{Reader, Writer};
use crate::error::{Error, Result, Status};
use crate::label::{self, LabelIter, LabelType, POINTER_MAX, POINTER_SIZE};
use crate::wire::{FromWire, ToWire};

pub const NAME_MAX: usize = 255;

/// A name in wire format, borrowed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NameRef<'a> {
    wire: &'a [u8],
}

/// An uncompressed name in wire format, owned.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Name {
    wire: Vec<u8>,
}

/// The pointer in `label` must point to a recorded label start before `bound`.
fn check_pointer(is_label: impl Fn(usize) -> bool, label: &[u8], bound: usize) -> Result<usize> {
    let target = label::pointer_target(label);
    if bound <= target || !is_label(target) {
        return Err(Error::NameBadPointer);
    }
    Ok(target)
}

/// Follow the pointers of the name at `src` within `buf[..limit]`. Each pointer must point
/// before the previous one, so the walk always ends. Appends the labels to `out` if given.
fn uncompress(
    buf: &[u8],
    is_label: impl Fn(usize) -> bool,
    src: &[u8],
    limit: usize,
    mut out: Option<&mut Vec<u8>>,
) -> Result<(usize, Status)> {
    let mut len = 0;
    let mut bound = limit;
    let mut it = LabelIter::new(src, 0);
    while let Some((_, l)) = it.next() {
        if LabelType::Pointer == label::label_type(l) {
            let target = check_pointer(&is_label, l, bound)?;
            bound = target;
            it = LabelIter::new(&buf[..limit], target);
            continue;
        }
        len += l.len();
        if let Some(out) = out.as_deref_mut() {
            out.extend_from_slice(l);
        }
    }
    if let Some(e) = it.error() {
        return Err(e);
    }
    Ok((len, Status::of_name_len(len)))
}

/// Two uncompressed names of the same length are equal, ignoring ASCII case.
fn labels_equal(a: &[u8], b: &[u8]) -> bool {
    let mut ib = LabelIter::new(b, 0);
    let mut ia = LabelIter::new(a, 0);
    for (_, la) in &mut ia {
        match ib.next() {
            Some((_, lb)) if label::equal(la, lb) => {}
            _ => return false,
        }
    }
    ia.error().is_none()
}

/// A label start before `start` where a name equal to `suffix` begins.
fn find_suffix(w: &Writer, start: usize, suffix: &[u8]) -> Option<usize> {
    let limit = start.min(POINTER_MAX + 1);
    let buf = w.buf();
    let mut name = Vec::new();
    (0..limit).find(|&t| {
        name.clear();
        w.is_label(t)
            && uncompress(
                buf,
                |o| w.is_label(o),
                &buf[t..start],
                start,
                Some(&mut name),
            )
            .is_ok()
            && name.len() == suffix.len()
            && labels_equal(&name, suffix)
    })
}

/// Length of `s` up to the first unescaped dot.
fn label_text_length(s: &str) -> usize {
    let s = s.as_bytes();
    let mut i = 0;
    while i < s.len() && b'.' != s[i] {
        if b'\\' == s[i] && i + 1 < s.len() {
            i += 1;
        }
        i += 1;
    }
    i
}

impl<'a> NameRef<'a> {
    /// A ref to `wire` as it is (not checked).
    pub fn new(wire: &'a [u8]) -> Self {
        NameRef { wire }
    }

    pub fn wire(&self) -> &'a [u8] {
        self.wire
    }

    pub fn len(&self) -> usize {
        self.wire.len()
    }

    pub fn is_empty(&self) -> bool {
        self.wire.is_empty()
    }

    /// The name is complete, has no pointer and nothing after the root label.
    pub fn check_uncompressed(&self) -> Result<Status> {
        let mut it = LabelIter::new(self.wire, 0);
        for (_, l) in &mut it {
            if LabelType::Pointer == label::label_type(l) {
                return Err(Error::NameCompressed);
            }
        }
        if let Some(e) = it.error() {
            return Err(e);
        }
        if it.pos() != self.wire.len() {
            return Err(Error::NameTrailingData);
        }
        Ok(Status::of_name_len(self.wire.len()))
    }

    /// Expand the pointers, which point into the message `r` reads.
    pub fn to_uncompressed(&self, r: &Reader) -> Result<(Name, Status)> {
        let mut wire = Vec::new();
        let (_, status) = uncompress(
            r.buf(),
            |o| r.is_label(o),
            self.wire,
            r.end(),
            Some(&mut wire),
        )?;
        Ok((Name { wire }, status))
    }

    /// The length [`NameRef::to_uncompressed`] would give.
    pub fn to_uncompressed_length(&self, r: &Reader) -> Result<(usize, Status)> {
        uncompress(r.buf(), |o| r.is_label(o), self.wire, r.end(), None)
    }

    /// Append the text form (always ends with a dot).
    pub fn to_string(&self, out: &mut String) -> Result<Status> {
        let status = self.check_uncompressed()?;
        for (off, l) in LabelIter::new(self.wire, 0) {
            if 0 == l[0] && 0 != off {
                break;
            }
            label::to_string(l, out);
            out.push('.');
        }
        Ok(status)
    }

    /// Append a debug form: like the text form, with a pointer shown as `[pointer 0x....]`.
    pub fn debug<'s>(&self, out: &'s mut String) -> &'s mut String {
        for (off, l) in LabelIter::new(self.wire, 0) {
            if 0 == l[0] && 0 != off {
                break;
            }
            label::debug(l, out);
            if LabelType::Normal == label::label_type(l) {
                out.push('.');
            }
        }
        out
    }
}

impl<'a> FromWire<'a> for NameRef<'a> {
    /// Read a name. Pointers are checked but not followed: the ref keeps them.
    fn from_wire(r: &mut Reader<'a>) -> Result<(Self, Status)> {
        let buf = r.buf();
        let start = r.position();

        let mut it = LabelIter::new(&buf[..r.end()], start);
        for (_, l) in &mut it {
            if LabelType::Pointer == label::label_type(l) {
                check_pointer(|o| r.is_label(o), l, start)?;
            }
        }
        if let Some(e) = it.error() {
            return Err(e);
        }

        let len = it.pos() - start;
        let wire = &buf[start..start + len];
        for (off, _) in LabelIter::new(wire, 0) {
            r.mark_label(start + off);
        }
        r.skip(len)?;
        Ok((NameRef { wire }, Status::of_name_len(len)))
    }
}

impl ToWire for NameRef<'_> {
    /// Write a name. A name with a pointer is refused ([`Error::NameCompressed`]); with
    /// `compress`, the longest suffix already in the message is replaced by a pointer.
    fn to_wire(&self, w: &mut Writer, compress: bool) -> Result<Status> {
        let status = self.check_uncompressed()?;
        let start = w.position();

        let mut i = self.wire.len();
        let mut target = None;
        if compress {
            for (off, l) in LabelIter::new(self.wire, 0) {
                if 0 == l[0] {
                    break;
                }
                if let Some(t) = find_suffix(w, start, &self.wire[off..]) {
                    i = off;
                    target = Some(t);
                    break;
                }
            }
        }

        let n = i + if target.is_some() { POINTER_SIZE } else { 0 };
        if w.remaining() < n {
            return Err(Error::NoSpace);
        }
        w.bytes(&self.wire[..i])?;
        if let Some(t) = target {
            let mut ptr = [0; POINTER_SIZE];
            label::write_pointer(&mut ptr, t);
            w.bytes(&ptr)?;
        }

        for (off, l) in LabelIter::new(&self.wire[..i], 0) {
            if 0 == l[0] {
                break;
            }
            w.mark_label(start + off);
        }
        Ok(status)
    }
}

/// Written as [`Name::to_ref`] would be.
impl ToWire for Name {
    fn to_wire(&self, w: &mut Writer, compress: bool) -> Result<Status> {
        self.to_ref().to_wire(w, compress)
    }
}

impl Name {
    /// Parse the text form. A trailing dot is optional; `.` is the root.
    pub fn from_string(s: &str) -> Result<(Name, Status)> {
        if s.is_empty() {
            return Err(Error::BadText);
        }
        let mut rest = if "." == s { "" } else { s };
        let mut wire = Vec::new();
        while !rest.is_empty() {
            let n = label_text_length(rest);
            let l = label::from_string(&rest[..n])?;
            if 0 == l[0] {
                return Err(Error::BadText);
            }
            wire.extend_from_slice(&l);
            rest = &rest[n..];
            rest = rest.strip_prefix('.').unwrap_or(rest);
        }
        wire.push(0);
        let status = Status::of_name_len(wire.len());
        Ok((Name { wire }, status))
    }

    /// Copy a ref (as it is: it is not checked or expanded).
    pub fn from_ref(value: &NameRef) -> (Name, Status) {
        (
            Name {
                wire: value.wire.to_vec(),
            },
            Status::of_name_len(value.wire.len()),
        )
    }

    pub fn to_ref(&self) -> NameRef<'_> {
        NameRef { wire: &self.wire }
    }

    pub fn wire(&self) -> &[u8] {
        &self.wire
    }

    pub fn len(&self) -> usize {
        self.wire.len()
    }

    pub fn is_empty(&self) -> bool {
        self.wire.is_empty()
    }
}
