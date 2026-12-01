mod common;

use common::{labels, name, packet, reader_at};
use dnsd::header::HEADER_SIZE;
use dnsd::{Class, Error, Name, NameRef, Question, Rdata, Record, Status, Type, Writer};
use dnsd::{FromWire, ToWire};

// owner "a.example." at 12, then TYPE CLASS TTL RDLENGTH RDATA
const OWNER: &[u8] = b"\x01a\x07example\x00";

fn rr(rest: &[u8]) -> Vec<u8> {
    packet(&[OWNER, rest].concat())
}

fn debug(rr: &Record) -> String {
    rr.debug(&mut String::new()).clone()
}

#[test]
fn from_wire() {
    let buf = rr(b"\x00\x01\x00\x01\x00\x00\x0e\x10\x00\x04\xc0\x00\x02\x01");
    let mut r = reader_at(&buf, HEADER_SIZE);
    let (rec, status) = Record::from_wire(&mut r).unwrap();
    assert_eq!(Status::Ok, status);
    assert_eq!(buf.len(), r.position());
    assert_eq!(buf.len(), r.end());
    assert_eq!((Type::A, Class::IN, 3600), (rec.rtype, rec.class, rec.ttl));
    assert_eq!(Rdata::A([192, 0, 2, 1]), rec.rdata);
    assert_eq!("a.example.\t3600\tIN\tA\t192.0.2.1", debug(&rec));
}

#[test]
fn from_wire_rdata_pointer() {
    // NS RDATA points to the owner name
    let buf = rr(b"\x00\x02\x00\x01\xff\xff\xff\xff\x00\x05\x02ns\xc0\x0c");
    let mut r = reader_at(&buf, HEADER_SIZE);
    let (rec, _) = Record::from_wire(&mut r).unwrap();
    assert_eq!(
        "a.example.\t4294967295\tIN\tNS\tns.[pointer 0x000C]",
        debug(&rec)
    );
    let Rdata::Ns(ns) = rec.rdata else { panic!() };
    assert_eq!(
        b"\x02ns\x01a\x07example\x00",
        ns.to_uncompressed(&r).unwrap().0.wire()
    );
}

#[test]
fn from_wire_srv_not_in() {
    // SRV outside class IN is unknown RDATA: 4 octets are fine
    let buf = rr(b"\x00\x21\x00\x03\x00\x00\x0e\x10\x00\x04\x00\x01\x00\x02");
    let mut r = reader_at(&buf, HEADER_SIZE);
    let (rec, _) = Record::from_wire(&mut r).unwrap();
    assert_eq!(Rdata::Unknown(b"\x00\x01\x00\x02"), rec.rdata);
    assert_eq!("a.example.\t3600\tCH\tSRV\t\\# 4 00010002", debug(&rec));
}

#[test]
fn from_wire_error() {
    for (rest, exp) in [
        // fixed fields cut short
        (&b"\x00\x01\x00\x01\x00\x00\x0e"[..], Error::Truncated),
        (b"\x00\x01\x00\x01\x00\x00\x0e\x10\x00", Error::Truncated),
        // RDLENGTH past the end of the message
        (
            b"\x00\x01\x00\x01\x00\x00\x0e\x10\x00\x04\xc0\x00\x02",
            Error::Truncated,
        ),
        // A with RDLENGTH 3 / 5
        (
            b"\x00\x01\x00\x01\x00\x00\x0e\x10\x00\x03\xc0\x00\x02",
            Error::BadRdata,
        ),
        (
            b"\x00\x01\x00\x01\x00\x00\x0e\x10\x00\x05\xc0\x00\x02\x01\x00",
            Error::BadRdata,
        ),
        // NS name cut short by RDLENGTH, though the message goes on
        (
            b"\x00\x02\x00\x01\x00\x00\x0e\x10\x00\x02\x01a\x00",
            Error::BadRdata,
        ),
        // NS with octets after the name
        (
            b"\x00\x02\x00\x01\x00\x00\x0e\x10\x00\x04\x01a\x00\x00",
            Error::BadRdata,
        ),
        // NS name with a bad pointer
        (
            b"\x00\x02\x00\x01\x00\x00\x0e\x10\x00\x02\xc0\x00",
            Error::NameBadPointer,
        ),
        // TXT with a string past RDLENGTH
        (
            b"\x00\x10\x00\x01\x00\x00\x0e\x10\x00\x02\x02a\x00",
            Error::BadRdata,
        ),
        // SRV in class IN needs more than 4 octets
        (
            b"\x00\x21\x00\x01\x00\x00\x0e\x10\x00\x04\x00\x01\x00\x02",
            Error::BadRdata,
        ),
    ] {
        let buf = rr(rest);
        let mut r = reader_at(&buf, HEADER_SIZE);
        assert_eq!(Err(exp), Record::from_wire(&mut r), "{rest:?}");
        assert_eq!(HEADER_SIZE, r.position());
        assert_eq!(buf.len(), r.end());
        assert!(!r.is_label(HEADER_SIZE));
    }

    // bad owner
    let buf = packet(b"\xc0\x00\x00\x01\x00\x01\x00\x00\x0e\x10\x00\x00");
    assert_eq!(
        Err(Error::NameBadPointer),
        Record::from_wire(&mut reader_at(&buf, HEADER_SIZE))
    );
}

#[test]
fn from_wire_too_long() {
    let (owner, _) = Name::from_string(&labels(4, 63)).unwrap();
    let buf = packet(
        &[
            owner.wire(),
            b"\x00\x01\x00\x01\x00\x00\x00\x01\x00\x04\x01\x02\x03\x04",
        ]
        .concat(),
    );
    let mut r = reader_at(&buf, HEADER_SIZE);
    let (_, status) = Record::from_wire(&mut r).unwrap();
    assert_eq!(Status::NameTooLong, status);
    assert_eq!(buf.len(), r.position());
}

#[test]
fn to_wire() {
    let (owner, mail) = (name("example.com"), name("mail.example.com"));
    let q = Question {
        qname: owner.to_ref(),
        qtype: Type::MX,
        qclass: Class::IN,
    };
    let rec = Record {
        name: owner.to_ref(),
        rtype: Type::MX,
        class: Class::IN,
        ttl: 300,
        rdata: Rdata::Mx {
            preference: 10,
            exchange: mail.to_ref(),
        },
    };

    let mut buf = [0u8; 128];
    let mut w = Writer::new(&mut buf);
    w.skip(HEADER_SIZE).unwrap();
    q.to_wire(&mut w, true).unwrap();
    rec.to_wire(&mut w, true).unwrap();
    let n = w.position();
    assert_eq!(
        b"\x07example\x03com\x00\x00\x0f\x00\x01\
          \xc0\x0c\x00\x0f\x00\x01\x00\x00\x01\x2c\x00\x09\
          \x00\x0a\x04mail\xc0\x0c",
        &w.written()[HEADER_SIZE..]
    );

    // read back
    let mut r = reader_at(&buf[..n], HEADER_SIZE);
    Question::from_wire(&mut r).unwrap();
    let (rec2, _) = Record::from_wire(&mut r).unwrap();
    assert_eq!(n, r.position());
    assert_eq!(
        "[pointer 0x000C]\t300\tIN\tMX\t10 mail.[pointer 0x000C]",
        debug(&rec2)
    );
}

#[test]
fn to_wire_unknown() {
    let root = name(".");
    let rec = Record {
        name: root.to_ref(),
        rtype: Type(65280),
        class: Class::IN,
        ttl: 1,
        rdata: Rdata::Unknown(b"\x01\x02\x03"),
    };
    let mut buf = [0u8; 64];
    let mut w = Writer::new(&mut buf);
    rec.to_wire(&mut w, false).unwrap();
    assert_eq!(
        b"\x00\xff\x00\x00\x01\x00\x00\x00\x01\x00\x03\x01\x02\x03",
        w.written()
    );
}

#[test]
fn to_wire_error() {
    let owner = name("a");
    let mut rec = Record {
        name: owner.to_ref(),
        rtype: Type::A,
        class: Class::IN,
        ttl: 0,
        rdata: Rdata::A([1, 2, 3, 4]),
    };
    let check = |rec: &Record, cap: usize, exp: Error| {
        let mut buf = vec![0u8; HEADER_SIZE + cap];
        let mut w = Writer::new(&mut buf);
        w.skip(HEADER_SIZE).unwrap();
        assert_eq!(Err(exp), rec.to_wire(&mut w, true));
        assert_eq!(HEADER_SIZE, w.position());
        assert!(!w.is_label(HEADER_SIZE));
    };

    // owner 3 + fixed 10 + RDATA 4 = 17
    check(&rec, 2, Error::NoSpace);
    check(&rec, 3 + 9, Error::NoSpace);
    check(&rec, 3 + 10 + 3, Error::NoSpace);

    rec.rtype = Type::TXT;
    rec.rdata = Rdata::Txt(b"\x05ab");
    check(&rec, 64, Error::BadRdata);

    rec.name = NameRef::new(b"\xc0\x0c");
    check(&rec, 64, Error::NameCompressed);
}
