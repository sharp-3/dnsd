use std::fmt;

use crate::name::NAME_MAX;

/// The result of a conversion that succeeded, possibly with a warning.
///
/// Warnings are ordered by severity; [`Status::merge`] keeps the more severe one.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub enum Status {
    /// success
    #[default]
    Ok,
    /// success, but a name is longer than 255 octets
    NameTooLong,
}

impl Status {
    /// The status of a name of `len` octets.
    pub fn of_name_len(len: usize) -> Status {
        if NAME_MAX < len {
            Status::NameTooLong
        } else {
            Status::Ok
        }
    }

    /// Combine two results: the warning, if either has one.
    pub fn merge(self, other: Status) -> Status {
        self.max(other)
    }
}

impl fmt::Display for Status {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Status::Ok => "success",
            Status::NameTooLong => "warning: name longer than 255 octets",
        })
    }
}

/// Why a conversion failed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Error {
    /// the data ends before the item does
    Truncated,
    /// pointer not to an earlier label start
    NameBadPointer,
    /// label type 0b01 / 0b10
    NameReservedLabel,
    /// RDATA does not fit its TYPE / CLASS
    BadRdata,
    /// label longer than 63 octets
    NameLabelTooLong,
    /// malformed text form
    BadText,
    /// name contains a compression pointer
    NameCompressed,
    /// output buffer too small
    NoSpace,
    /// name data ends within a label
    NameTruncated,
    /// octets follow the root label of a name
    NameTrailingData,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Error::Truncated => "message truncated",
            Error::NameBadPointer => "bad compression pointer",
            Error::NameReservedLabel => "reserved label type",
            Error::BadRdata => "malformed RDATA for TYPE/CLASS",
            Error::NameLabelTooLong => "label too long",
            Error::BadText => "malformed text",
            Error::NameCompressed => "name contains a compression pointer",
            Error::NoSpace => "buffer too small",
            Error::NameTruncated => "name truncated",
            Error::NameTrailingData => "trailing data after name",
        })
    }
}

impl std::error::Error for Error {}

pub type Result<T> = std::result::Result<T, Error>;
