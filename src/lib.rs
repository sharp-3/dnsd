//! DNS message handling: wire format, text format and debug output.
//!
//! Conversion functions follow the same rules as the C version:
//! - [`FromWire::from_wire`] / [`ToWire::to_wire`] read from a [`Reader`] / write to a [`Writer`].
//!   On error the cursor goes back to where it was (labels recorded after that position are forgotten) and
//!   nothing is returned or written.
//! - `X::to_string` and `X::debug` append to a `String`. `to_string` leaves the string as it was
//!   on error; `debug` never fails.
//! - A name longer than 255 octets is a warning ([`Status::NameTooLong`]), not an error.

pub mod cursor;
pub mod error;
pub mod header;
pub mod label;
pub mod message;
pub mod name;
pub mod params;
pub mod question;
pub mod rdata;
pub mod record;
pub mod wire;

pub use cursor::{Reader, Writer};
pub use error::{Error, Result, Status};
pub use header::Header;
pub use message::Message;
pub use name::{Name, NameRef};
pub use params::{Class, Opcode, Rcode, Type};
pub use question::Question;
pub use rdata::Rdata;
pub use record::Record;
pub use wire::{FromWire, ToWire};
