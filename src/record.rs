use std::fmt::Write as _;

use crate::cursor::{Reader, Writer};
use crate::error::{Error, Result, Status};
use crate::name::NameRef;
use crate::params::{Class, Type};
use crate::rdata::Rdata;
use crate::wire::{FromWire, ToWire};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Record<'a> {
    /// owner name
    pub name: NameRef<'a>,
    /// RR type
    pub rtype: Type,
    /// RR class
    pub class: Class,
    /// seconds the record may be cached
    pub ttl: u32,
    pub rdata: Rdata<'a>,
}

impl<'a> Record<'a> {
    pub fn debug<'s>(&self, out: &'s mut String) -> &'s mut String {
        self.name.debug(out);
        let _ = write!(out, "\t{}\t", self.ttl);
        self.class.to_string(out);
        out.push('\t');
        self.rtype.to_string(out);
        out.push('\t');
        self.rdata.debug(out)
    }
}

impl<'a> FromWire<'a> for Record<'a> {
    /// Read a record. The RDATA must take exactly RDLENGTH octets.
    fn from_wire(r: &mut Reader<'a>) -> Result<(Self, Status)> {
        r.attempt(|r| {
            let (name, status) = NameRef::from_wire(r)?;
            let rtype = Type(r.u16()?);
            let class = Class(r.u16()?);
            let ttl = r.u32()?;
            let rdlength = usize::from(r.u16()?);
            if r.remaining() < rdlength {
                return Err(Error::Truncated);
            }

            let rdata_start = r.position();
            let msg_end = r.end();
            r.set_end(rdata_start + rdlength);
            let result = Rdata::from_wire(r, rtype, class);
            r.set_end(msg_end);

            let (rdata, rstatus) = result.map_err(|e| match e {
                Error::Truncated | Error::NameTruncated => Error::BadRdata,
                e => e,
            })?;
            if r.position() - rdata_start != rdlength {
                return Err(Error::BadRdata);
            }
            Ok((
                Record {
                    name,
                    rtype,
                    class,
                    ttl,
                    rdata,
                },
                status.merge(rstatus),
            ))
        })
    }
}

impl ToWire for Record<'_> {
    /// Write a record; RDLENGTH is filled in from what the RDATA took.
    fn to_wire(&self, w: &mut Writer, compress: bool) -> Result<Status> {
        w.attempt(|w| {
            let status = self.name.to_wire(w, compress)?;
            w.u16(self.rtype.0)?;
            w.u16(self.class.0)?;
            w.u32(self.ttl)?;
            let rdlength_at = w.position();
            w.u16(0)?;

            let rdata_start = w.position();
            let rstatus = self.rdata.to_wire(w, compress)?;
            let rdlength =
                u16::try_from(w.position() - rdata_start).map_err(|_| Error::BadRdata)?;
            w.patch_u16(rdlength_at, rdlength);
            Ok(status.merge(rstatus))
        })
    }
}
