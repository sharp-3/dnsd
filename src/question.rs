use crate::cursor::{Reader, Writer};
use crate::error::{Result, Status};
use crate::name::NameRef;
use crate::params::{Class, Type};
use crate::wire::{FromWire, ToWire};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Question<'a> {
    /// name being queried
    pub qname: NameRef<'a>,
    /// type being queried
    pub qtype: Type,
    /// class being queried
    pub qclass: Class,
}

impl<'a> Question<'a> {
    pub fn debug<'s>(&self, out: &'s mut String) -> &'s mut String {
        self.qname.debug(out);
        out.push('\t');
        self.qclass.to_string(out);
        out.push('\t');
        self.qtype.to_string(out);
        out
    }
}

impl<'a> FromWire<'a> for Question<'a> {
    fn from_wire(r: &mut Reader<'a>) -> Result<(Self, Status)> {
        r.attempt(|r| {
            let (qname, status) = NameRef::from_wire(r)?;
            let qtype = Type(r.u16()?);
            let qclass = Class(r.u16()?);
            Ok((
                Question {
                    qname,
                    qtype,
                    qclass,
                },
                status,
            ))
        })
    }
}

impl ToWire for Question<'_> {
    fn to_wire(&self, w: &mut Writer, compress: bool) -> Result<Status> {
        w.attempt(|w| {
            let status = self.qname.to_wire(w, compress)?;
            w.u16(self.qtype.0)?;
            w.u16(self.qclass.0)?;
            Ok(status)
        })
    }
}
