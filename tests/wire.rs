//! The traits used generically.

use std::fmt::Debug;

use dnsd::{FromWire, Header, Message, Name, Question, Reader, Record, Status, ToWire, Writer};

/// Read a `T` from `wire`, write it back without compression: the same octets.
fn roundtrip<'a, T>(wire: &'a [u8]) -> T
where
    T: FromWire<'a> + ToWire + Debug,
{
    let mut r = Reader::new(wire);
    let (item, status) = T::from_wire(&mut r).unwrap();
    assert_eq!((Status::Ok, wire.len()), (status, r.position()));

    let mut buf = vec![0u8; wire.len()];
    let mut w = Writer::new(&mut buf);
    assert_eq!(Ok(Status::Ok), item.to_wire(&mut w, false));
    assert_eq!(wire, w.written(), "{item:?}");
    item
}

#[test]
fn generic_roundtrip() {
    let h: Header = roundtrip(b"\x12\x34\x81\x80\x00\x01\x00\x02\x00\x03\x00\x04");
    assert_eq!(0x1234, h.id);

    let q: Question = roundtrip(b"\x07example\x03com\x00\x00\x0f\x00\x01");
    assert_eq!(13, q.qname.len());

    let rr: Record =
        roundtrip(b"\x01a\x00\x00\x0f\x00\x01\x00\x00\x0e\x10\x00\x05\x00\x0a\x01m\x00");
    assert_eq!(3600, rr.ttl);

    let msg: Message = roundtrip(
        b"\x00\x07\x84\x00\x00\x01\x00\x01\x00\x00\x00\x00\
          \x01a\x00\x00\x01\x00\x01\
          \x01a\x00\x00\x01\x00\x01\x00\x00\x00\x3c\x00\x04\xc0\x00\x02\x01",
    );
    assert_eq!(1, msg.answer.len());
}

#[test]
fn name_to_wire() {
    // an owned name writes as its ref would
    let (n, _) = Name::from_string("www.example").unwrap();
    let mut a = [0u8; 32];
    let mut b = [0u8; 32];
    let mut wa = Writer::new(&mut a);
    let mut wb = Writer::new(&mut b);
    n.to_wire(&mut wa, true).unwrap();
    n.to_ref().to_wire(&mut wb, true).unwrap();
    assert_eq!(wa.written(), wb.written());
}
