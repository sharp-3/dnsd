mod common;

use common::{name, packet, reader_at};
use dnsd::header::HEADER_SIZE;
use dnsd::{Class, Error, NameRef, Question, Status, Type, Writer};
use dnsd::{FromWire, ToWire};

#[test]
fn from_wire() {
    let buf = packet(b"\x07example\x03com\x00\x00\x01\x00\x01");
    let mut r = reader_at(&buf, HEADER_SIZE);
    let (q, status) = Question::from_wire(&mut r).unwrap();
    assert_eq!(Status::Ok, status);
    assert_eq!(buf.len(), r.position());
    assert_eq!(13, q.qname.len());
    assert_eq!((Type::A, Class::IN), (q.qtype, q.qclass));
    assert_eq!("x:example.com.\tIN\tA", *q.debug(&mut String::from("x:")));
}

#[test]
fn from_wire_error() {
    for (data, exp) in [
        (&b"\x01a\x00\x00\x01"[..], Error::Truncated), // no QCLASS
        (b"\x01a\x00\x00\x01\x00", Error::Truncated),  // half a QCLASS
        (b"\x01a\x00", Error::Truncated),              // no QTYPE
        (b"\xc0\x00\x00\x01\x00\x01", Error::NameBadPointer),
        (b"\x01a", Error::NameTruncated),
    ] {
        let buf = packet(data);
        let mut r = reader_at(&buf, HEADER_SIZE);
        assert_eq!(Err(exp), Question::from_wire(&mut r), "{data:?}");
        assert_eq!(HEADER_SIZE, r.position());
        // the labels recorded while reading the name are gone
        assert!(!r.is_label(HEADER_SIZE));
    }
}

#[test]
fn to_wire() {
    let n = name("example.com");
    let q = Question {
        qname: n.to_ref(),
        qtype: Type::AAAA,
        qclass: Class::CH,
    };

    let mut buf = [0u8; 64];
    let mut w = Writer::new(&mut buf);
    w.skip(HEADER_SIZE).unwrap();
    q.to_wire(&mut w, true).unwrap();
    q.to_wire(&mut w, true).unwrap();
    assert_eq!(
        b"\x07example\x03com\x00\x00\x1c\x00\x03\xc0\x0c\x00\x1c\x00\x03",
        &w.written()[HEADER_SIZE..]
    );

    // read back
    let len = w.position();
    let mut r = reader_at(&buf[..len], HEADER_SIZE);
    Question::from_wire(&mut r).unwrap();
    let (q2, _) = Question::from_wire(&mut r).unwrap();
    assert_eq!((Type::AAAA, Class::CH), (q2.qtype, q2.qclass));
}

#[test]
fn to_wire_error() {
    let n = name("example.com");
    let mut q = Question {
        qname: n.to_ref(),
        qtype: Type::A,
        qclass: Class::IN,
    };

    // the name fits, QTYPE and QCLASS do not
    let mut buf = [0u8; HEADER_SIZE + 13 + 3];
    let mut w = Writer::new(&mut buf);
    w.skip(HEADER_SIZE).unwrap();
    assert_eq!(Err(Error::NoSpace), q.to_wire(&mut w, false));
    assert_eq!(HEADER_SIZE, w.position());
    assert!(!w.is_label(HEADER_SIZE));

    // a compressed name is refused
    q.qname = NameRef::new(b"\xc0\x0c");
    assert_eq!(Err(Error::NameCompressed), q.to_wire(&mut w, false));
    assert_eq!(HEADER_SIZE, w.position());
}
