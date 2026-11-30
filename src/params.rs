//! TYPE, CLASS, OPCODE and RCODE.
//!
//! Each is a newtype over its wire value, so values without a mnemonic are kept. The text form is
//! the mnemonic (upper case only) or the generic form (`TYPE65280`, RFC 3597).

use std::fmt::Write as _;

use crate::error::{Error, Result};

macro_rules! param {
    (
        $(#[$meta:meta])*
        $name:ident($int:ty), prefix $prefix:literal, max $max:expr,
        { $($(#[$cmeta:meta])* $c:ident = $v:literal, $s:literal;)* }
    ) => {
        $(#[$meta])*
        #[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
        pub struct $name(pub $int);

        impl $name {
            $($(#[$cmeta])* pub const $c: $name = $name($v);)*

            const NAMES: &'static [($int, &'static str)] = &[$(($v, $s)),*];

            /// Parse the mnemonic or the generic form.
            pub fn from_string(s: &str) -> Result<$name> {
                if let Some(&(v, _)) = Self::NAMES.iter().find(|(_, n)| *n == s) {
                    return Ok($name(v));
                }
                let digits = s.strip_prefix($prefix).ok_or(Error::BadText)?;
                if digits.is_empty() || !digits.bytes().all(|d| d.is_ascii_digit()) {
                    return Err(Error::BadText);
                }
                match digits.parse::<u64>() {
                    Ok(v) if v <= $max => Ok($name(v as $int)),
                    _ => Err(Error::BadText),
                }
            }

            /// Append the mnemonic, or the generic form if there is none.
            pub fn to_string(self, out: &mut String) {
                match Self::NAMES.iter().find(|(v, _)| *v == self.0) {
                    Some((_, n)) => out.push_str(n),
                    None => {
                        let _ = write!(out, "{}{}", $prefix, self.0);
                    }
                }
            }
        }
    };
}

param! {
    /// RR TYPE
    Type(u16), prefix "TYPE", max 0xFFFF, {
        A = 1, "A";
        NS = 2, "NS";
        MD = 3, "MD";
        MF = 4, "MF";
        CNAME = 5, "CNAME";
        SOA = 6, "SOA";
        MB = 7, "MB";
        MG = 8, "MG";
        MR = 9, "MR";
        PTR = 12, "PTR";
        HINFO = 13, "HINFO";
        MINFO = 14, "MINFO";
        MX = 15, "MX";
        TXT = 16, "TXT";
        AAAA = 28, "AAAA";
        SRV = 33, "SRV";
        NAPTR = 35, "NAPTR";
        DNAME = 39, "DNAME";
        OPT = 41, "OPT";
        DS = 43, "DS";
        SSHFP = 44, "SSHFP";
        RRSIG = 46, "RRSIG";
        NSEC = 47, "NSEC";
        DNSKEY = 48, "DNSKEY";
        NSEC3 = 50, "NSEC3";
        NSEC3PARAM = 51, "NSEC3PARAM";
        TLSA = 52, "TLSA";
        SVCB = 64, "SVCB";
        HTTPS = 65, "HTTPS";
        IXFR = 251, "IXFR";
        AXFR = 252, "AXFR";
        ANY = 255, "ANY";
        CAA = 257, "CAA";
    }
}

param! {
    /// RR CLASS
    Class(u16), prefix "CLASS", max 0xFFFF, {
        IN = 1, "IN";
        CH = 3, "CH";
        HS = 4, "HS";
        NONE = 254, "NONE";
        ANY = 255, "ANY";
    }
}

param! {
    /// OPCODE (a 4-bit header field)
    Opcode(u8), prefix "OPCODE", max 15, {
        QUERY = 0, "QUERY";
        IQUERY = 1, "IQUERY";
        STATUS = 2, "STATUS";
        NOTIFY = 4, "NOTIFY";
        UPDATE = 5, "UPDATE";
        DSO = 6, "DSO";
    }
}

param! {
    /// RCODE (a 4-bit header field; the EDNS extended RCODE is not handled)
    Rcode(u8), prefix "RCODE", max 15, {
        NOERROR = 0, "NOERROR";
        FORMERR = 1, "FORMERR";
        SERVFAIL = 2, "SERVFAIL";
        NXDOMAIN = 3, "NXDOMAIN";
        NOTIMP = 4, "NOTIMP";
        REFUSED = 5, "REFUSED";
        YXDOMAIN = 6, "YXDOMAIN";
        YXRRSET = 7, "YXRRSET";
        NXRRSET = 8, "NXRRSET";
        NOTAUTH = 9, "NOTAUTH";
        NOTZONE = 10, "NOTZONE";
        DSOTYPENI = 11, "DSOTYPENI";
    }
}

pub const OPCODE_MAX: u8 = 15;
pub const RCODE_MAX: u8 = 15;

// categories (RFC 6895 3.1 / 3.2)

impl Type {
    pub fn is_reserved(self) -> bool {
        matches!(self.0, 0x0000 | 0xF000..=0xFEFF | 0xFFFF)
    }

    pub fn is_qonly_or_meta(self) -> bool {
        matches!(self.0, 0x0080..=0x00FF) || Type::OPT == self
    }

    pub fn is_data(self) -> bool {
        (matches!(self.0, 0x0001..=0x007F) && Type::OPT != self)
            || matches!(self.0, 0x0100..=0xEFFF | 0xFF00..=0xFFFE)
    }
}

impl Class {
    pub fn is_reserved(self) -> bool {
        matches!(self.0, 0x0000 | 0xFFFF)
    }

    pub fn is_qonly_or_meta(self) -> bool {
        matches!(self.0, 0x0080..=0x00FF | 0xE000..=0xFEFF)
    }

    pub fn is_data(self) -> bool {
        matches!(self.0, 0x0001..=0x007F | 0x0100..=0xDFFF | 0xFF00..=0xFFFE)
    }
}
