use std::fmt::Write as _;

use crate::cursor::{Reader, Writer};
use crate::error::{Result, Status};
use crate::params::{OPCODE_MAX, Opcode, RCODE_MAX, Rcode};
use crate::wire::{FromWire, ToWire};

pub const HEADER_SIZE: usize = 12;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Header {
    /// query identifier
    pub id: u16,
    /// false = query, true = response
    pub qr: bool,
    /// kind of query
    pub opcode: Opcode,
    /// authoritative answer
    pub aa: bool,
    /// truncated
    pub tc: bool,
    /// recursion desired
    pub rd: bool,
    /// recursion available
    pub ra: bool,
    /// reserved, must be 0
    pub z: bool,
    /// authentic data (RFC 4035)
    pub ad: bool,
    /// checking disabled (RFC 4035)
    pub cd: bool,
    /// response code
    pub rcode: Rcode,
    /// entries in the question section
    pub qdcount: u16,
    /// records in the answer section
    pub ancount: u16,
    /// records in the authority section
    pub nscount: u16,
    /// records in the additional section
    pub arcount: u16,
}

impl Default for Header {
    fn default() -> Self {
        Header {
            id: 0,
            qr: false,
            opcode: Opcode::QUERY,
            aa: false,
            tc: false,
            rd: false,
            ra: false,
            z: false,
            ad: false,
            cd: false,
            rcode: Rcode::NOERROR,
            qdcount: 0,
            ancount: 0,
            nscount: 0,
            arcount: 0,
        }
    }
}

fn bit(flags: u16, n: u16) -> bool {
    0 != flags & (1 << n)
}

impl Header {
    pub fn debug<'s>(&self, out: &'s mut String) -> &'s mut String {
        let _ = write!(out, "id=0x{:04X}", self.id);
        for (on, name) in [
            (self.qr, " qr"),
            (self.aa, " aa"),
            (self.tc, " tc"),
            (self.rd, " rd"),
            (self.ra, " ra"),
            (self.z, " z"),
            (self.ad, " ad"),
            (self.cd, " cd"),
        ] {
            if on {
                out.push_str(name);
            }
        }
        out.push_str(" opcode=");
        self.opcode.to_string(out);
        out.push_str(" rcode=");
        self.rcode.to_string(out);
        let _ = write!(
            out,
            " qdcount={} ancount={} nscount={} arcount={}",
            self.qdcount, self.ancount, self.nscount, self.arcount
        );
        out
    }
}

impl<'a> FromWire<'a> for Header {
    fn from_wire(r: &mut Reader<'a>) -> Result<(Self, Status)> {
        r.attempt(|r| {
            let id = r.u16()?;
            let flags = r.u16()?;
            Ok(Header {
                id,
                qr: bit(flags, 15),
                opcode: Opcode(((flags >> 11) & 0xF) as u8),
                aa: bit(flags, 10),
                tc: bit(flags, 9),
                rd: bit(flags, 8),
                ra: bit(flags, 7),
                z: bit(flags, 6),
                ad: bit(flags, 5),
                cd: bit(flags, 4),
                rcode: Rcode((flags & 0xF) as u8),
                qdcount: r.u16()?,
                ancount: r.u16()?,
                nscount: r.u16()?,
                arcount: r.u16()?,
            })
            .map(|h| (h, Status::Ok))
        })
    }
}

impl ToWire for Header {
    /// `compress` is unused: the header has no names.
    fn to_wire(&self, w: &mut Writer, _compress: bool) -> Result<Status> {
        assert!(self.opcode.0 <= OPCODE_MAX);
        assert!(self.rcode.0 <= RCODE_MAX);
        let flags = (u16::from(self.qr) << 15)
            | (u16::from(self.opcode.0) << 11)
            | (u16::from(self.aa) << 10)
            | (u16::from(self.tc) << 9)
            | (u16::from(self.rd) << 8)
            | (u16::from(self.ra) << 7)
            | (u16::from(self.z) << 6)
            | (u16::from(self.ad) << 5)
            | (u16::from(self.cd) << 4)
            | u16::from(self.rcode.0);
        w.attempt(|w| {
            w.u16(self.id)?;
            w.u16(flags)?;
            w.u16(self.qdcount)?;
            w.u16(self.ancount)?;
            w.u16(self.nscount)?;
            w.u16(self.arcount)?;
            Ok(Status::Ok)
        })
    }
}
