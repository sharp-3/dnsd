//! RDATA.
//!
//! [`Rdata::from_wire`] is the only place that decides, from TYPE and CLASS, how RDATA is read.
//! It takes them as arguments, so it is not a [`FromWire`] implementation; [`ToWire`] is.
//! Writing and debug output follow the variant, so they cannot disagree with the reading.

use std::fmt::Write as _;
use std::net::Ipv6Addr;

use crate::cursor::{Reader, Writer};
use crate::error::{Error, Result, Status};
use crate::name::NameRef;
use crate::params::{Class, Type};
use crate::wire::{FromWire, ToWire};

/// Most domain names in one RDATA (SOA, MINFO).
pub const RDATA_NAMES_MAX: usize = 2;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Rdata<'a> {
    /// A (class IN)
    A([u8; 4]),
    /// AAAA (class IN, RFC 3596)
    Aaaa([u8; 16]),
    Ns(NameRef<'a>),
    Cname(NameRef<'a>),
    Ptr(NameRef<'a>),
    /// RFC 6672
    Dname(NameRef<'a>),
    Mx {
        preference: u16,
        exchange: NameRef<'a>,
    },
    /// class IN (RFC 2782)
    Srv {
        priority: u16,
        weight: u16,
        port: u16,
        target: NameRef<'a>,
    },
    Soa {
        mname: NameRef<'a>,
        rname: NameRef<'a>,
        serial: u32,
        refresh: u32,
        retry: u32,
        expire: u32,
        minimum: u32,
    },
    /// mail destination (obsolete: use MX)
    Md(NameRef<'a>),
    /// mail forwarder (obsolete: use MX)
    Mf(NameRef<'a>),
    /// mailbox domain name (experimental)
    Mb(NameRef<'a>),
    /// mail group member (experimental)
    Mg(NameRef<'a>),
    /// mail rename domain name (experimental)
    Mr(NameRef<'a>),
    /// mailbox or mail list information
    Minfo {
        rmailbx: NameRef<'a>,
        emailbx: NameRef<'a>,
    },
    /// one or more <character-string>s (length octet + octets)
    Txt(&'a [u8]),
    /// any other TYPE / CLASS (RFC 3597)
    Unknown(&'a [u8]),
}

/// TXT data is one or more complete <character-string>s.
fn check_strings(data: &[u8]) -> Result<()> {
    if data.is_empty() {
        return Err(Error::BadRdata);
    }
    let mut pos = 0;
    while pos < data.len() {
        pos += 1 + usize::from(data[pos]);
    }
    if data.len() < pos {
        Err(Error::BadRdata)
    } else {
        Ok(())
    }
}

impl<'a> Rdata<'a> {
    /// Read RDATA of `rtype` / `class`, up to `r.end()`.
    ///
    /// A, AAAA and SRV are defined for class IN only; in other classes they are read as
    /// [`Rdata::Unknown`].
    pub fn from_wire(r: &mut Reader<'a>, rtype: Type, class: Class) -> Result<(Self, Status)> {
        r.attempt(|r| {
            let mut status = Status::Ok;
            let mut name = |r: &mut Reader<'a>| -> Result<NameRef<'a>> {
                let (n, s) = NameRef::from_wire(r)?;
                status = status.merge(s);
                Ok(n)
            };
            let rd = match (rtype, class) {
                (Type::A, Class::IN) => Rdata::A(r.array()?),
                (Type::AAAA, Class::IN) => Rdata::Aaaa(r.array()?),
                (Type::SRV, Class::IN) => Rdata::Srv {
                    priority: r.u16()?,
                    weight: r.u16()?,
                    port: r.u16()?,
                    target: name(r)?,
                },
                (Type::NS, _) => Rdata::Ns(name(r)?),
                (Type::CNAME, _) => Rdata::Cname(name(r)?),
                (Type::PTR, _) => Rdata::Ptr(name(r)?),
                (Type::DNAME, _) => Rdata::Dname(name(r)?),
                (Type::MD, _) => Rdata::Md(name(r)?),
                (Type::MF, _) => Rdata::Mf(name(r)?),
                (Type::MB, _) => Rdata::Mb(name(r)?),
                (Type::MG, _) => Rdata::Mg(name(r)?),
                (Type::MR, _) => Rdata::Mr(name(r)?),
                (Type::MX, _) => Rdata::Mx {
                    preference: r.u16()?,
                    exchange: name(r)?,
                },
                (Type::SOA, _) => Rdata::Soa {
                    mname: name(r)?,
                    rname: name(r)?,
                    serial: r.u32()?,
                    refresh: r.u32()?,
                    retry: r.u32()?,
                    expire: r.u32()?,
                    minimum: r.u32()?,
                },
                (Type::MINFO, _) => Rdata::Minfo {
                    rmailbx: name(r)?,
                    emailbx: name(r)?,
                },
                (Type::TXT, _) => {
                    let data = r.bytes(r.remaining())?;
                    check_strings(data)?;
                    Rdata::Txt(data)
                }
                _ => Rdata::Unknown(r.bytes(r.remaining())?),
            };
            Ok((rd, status))
        })
    }

    /// The domain names in the RDATA, in order.
    pub fn names(&self) -> Vec<NameRef<'a>> {
        match *self {
            Rdata::Ns(n)
            | Rdata::Cname(n)
            | Rdata::Ptr(n)
            | Rdata::Dname(n)
            | Rdata::Md(n)
            | Rdata::Mf(n)
            | Rdata::Mb(n)
            | Rdata::Mg(n)
            | Rdata::Mr(n) => vec![n],
            Rdata::Mx { exchange, .. } => vec![exchange],
            Rdata::Srv { target, .. } => vec![target],
            Rdata::Soa { mname, rname, .. } => vec![mname, rname],
            Rdata::Minfo { rmailbx, emailbx } => vec![rmailbx, emailbx],
            Rdata::A(_) | Rdata::Aaaa(_) | Rdata::Txt(_) | Rdata::Unknown(_) => vec![],
        }
    }

    /// The same RDATA with its names replaced by `names` (as many as [`Rdata::names`] gives).
    pub fn with_names<'b>(&self, names: &[NameRef<'b>]) -> Rdata<'b>
    where
        'a: 'b,
    {
        assert_eq!(self.names().len(), names.len());
        match *self {
            Rdata::A(a) => Rdata::A(a),
            Rdata::Aaaa(a) => Rdata::Aaaa(a),
            Rdata::Ns(_) => Rdata::Ns(names[0]),
            Rdata::Cname(_) => Rdata::Cname(names[0]),
            Rdata::Ptr(_) => Rdata::Ptr(names[0]),
            Rdata::Dname(_) => Rdata::Dname(names[0]),
            Rdata::Md(_) => Rdata::Md(names[0]),
            Rdata::Mf(_) => Rdata::Mf(names[0]),
            Rdata::Mb(_) => Rdata::Mb(names[0]),
            Rdata::Mg(_) => Rdata::Mg(names[0]),
            Rdata::Mr(_) => Rdata::Mr(names[0]),
            Rdata::Mx { preference, .. } => Rdata::Mx {
                preference,
                exchange: names[0],
            },
            Rdata::Srv {
                priority,
                weight,
                port,
                ..
            } => Rdata::Srv {
                priority,
                weight,
                port,
                target: names[0],
            },
            Rdata::Soa {
                serial,
                refresh,
                retry,
                expire,
                minimum,
                ..
            } => Rdata::Soa {
                mname: names[0],
                rname: names[1],
                serial,
                refresh,
                retry,
                expire,
                minimum,
            },
            Rdata::Minfo { .. } => Rdata::Minfo {
                rmailbx: names[0],
                emailbx: names[1],
            },
            Rdata::Txt(d) => Rdata::Txt(d),
            Rdata::Unknown(d) => Rdata::Unknown(d),
        }
    }

    pub fn debug<'s>(&self, out: &'s mut String) -> &'s mut String {
        match *self {
            Rdata::A(a) => {
                let _ = write!(out, "{}.{}.{}.{}", a[0], a[1], a[2], a[3]);
            }
            Rdata::Aaaa(a) => {
                let _ = write!(out, "{}", Ipv6Addr::from(a));
            }
            Rdata::Ns(n)
            | Rdata::Cname(n)
            | Rdata::Ptr(n)
            | Rdata::Dname(n)
            | Rdata::Md(n)
            | Rdata::Mf(n)
            | Rdata::Mb(n)
            | Rdata::Mg(n)
            | Rdata::Mr(n) => {
                n.debug(out);
            }
            Rdata::Mx {
                preference,
                exchange,
            } => {
                let _ = write!(out, "{preference} ");
                exchange.debug(out);
            }
            Rdata::Srv {
                priority,
                weight,
                port,
                target,
            } => {
                let _ = write!(out, "{priority} {weight} {port} ");
                target.debug(out);
            }
            Rdata::Soa {
                mname,
                rname,
                serial,
                refresh,
                retry,
                expire,
                minimum,
            } => {
                mname.debug(out);
                out.push(' ');
                rname.debug(out);
                let _ = write!(out, " {serial} {refresh} {retry} {expire} {minimum}");
            }
            Rdata::Minfo { rmailbx, emailbx } => {
                rmailbx.debug(out);
                out.push(' ');
                emailbx.debug(out);
            }
            Rdata::Txt(data) => txt_debug(data, out),
            Rdata::Unknown(data) => {
                let _ = write!(out, "\\# {}", data.len());
                if !data.is_empty() {
                    out.push(' ');
                }
                for b in data {
                    let _ = write!(out, "{b:02x}");
                }
            }
        }
        out
    }
}

impl ToWire for Rdata<'_> {
    /// Write the RDATA. The SRV target is never compressed (RFC 2782).
    fn to_wire(&self, w: &mut Writer, compress: bool) -> Result<Status> {
        w.attempt(|w| match *self {
            Rdata::A(addr) => w.bytes(&addr).map(|()| Status::Ok),
            Rdata::Aaaa(addr) => w.bytes(&addr).map(|()| Status::Ok),
            Rdata::Ns(n)
            | Rdata::Cname(n)
            | Rdata::Ptr(n)
            | Rdata::Dname(n)
            | Rdata::Md(n)
            | Rdata::Mf(n)
            | Rdata::Mb(n)
            | Rdata::Mg(n)
            | Rdata::Mr(n) => n.to_wire(w, compress),
            Rdata::Mx {
                preference,
                exchange,
            } => {
                w.u16(preference)?;
                exchange.to_wire(w, compress)
            }
            Rdata::Srv {
                priority,
                weight,
                port,
                target,
            } => {
                w.u16(priority)?;
                w.u16(weight)?;
                w.u16(port)?;
                target.to_wire(w, false)
            }
            Rdata::Soa {
                mname,
                rname,
                serial,
                refresh,
                retry,
                expire,
                minimum,
            } => {
                let status = mname
                    .to_wire(w, compress)?
                    .merge(rname.to_wire(w, compress)?);
                for v in [serial, refresh, retry, expire, minimum] {
                    w.u32(v)?;
                }
                Ok(status)
            }
            Rdata::Minfo { rmailbx, emailbx } => Ok(rmailbx
                .to_wire(w, compress)?
                .merge(emailbx.to_wire(w, compress)?)),
            Rdata::Txt(data) => {
                check_strings(data)?;
                w.bytes(data).map(|()| Status::Ok)
            }
            Rdata::Unknown(data) => w.bytes(data).map(|()| Status::Ok),
        })
    }
}

/// Quoted strings; a string cut short by the end of the data is marked `[truncated]`.
fn txt_debug(d: &[u8], out: &mut String) {
    let mut pos = 0;
    while pos < d.len() {
        if 0 != pos {
            out.push(' ');
        }
        let end = pos + 1 + usize::from(d[pos]);
        out.push('"');
        for &c in &d[pos + 1..end.min(d.len())] {
            if b'"' == c || b'\\' == c {
                out.push('\\');
                out.push(char::from(c));
            } else if !(0x20..=0x7e).contains(&c) {
                let _ = write!(out, "\\{c:03}");
            } else {
                out.push(char::from(c));
            }
        }
        out.push('"');
        if d.len() < end {
            out.push_str(" [truncated]");
        }
        pos = end;
    }
}
