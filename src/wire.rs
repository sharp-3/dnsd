//! Conversion between items and the wire format.

use crate::cursor::{Reader, Writer};
use crate::error::{Result, Status};

/// Read an item from a message.
///
/// On error the reader is back where it was, and the label starts recorded after that position
/// are forgotten. What is read may borrow the message (`'a`).
pub trait FromWire<'a>: Sized {
    fn from_wire(r: &mut Reader<'a>) -> Result<(Self, Status)>;
}

/// Write an item into a message.
///
/// With `compress`, names are compressed against the names already written where the item allows
/// it (every item takes the argument, even one that has no names). On error the writer is back
/// where it was.
pub trait ToWire {
    fn to_wire(&self, w: &mut Writer, compress: bool) -> Result<Status>;
}
