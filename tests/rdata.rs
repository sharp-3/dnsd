mod common;

use common::{name, packet, reader_at};
use dnsd::ToWire;
use dnsd::header::HEADER_SIZE;
use dnsd::{Class, Error, NameRef, Rdata, Status, Type, Writer};

/// Read `data` (after a zero header) as the whole RDATA, check its debug form and that it was
/// all read.
fn check_read(data: &[u8], rtype: Type, class: Class, exp: &str) {
    let buf = packet(data);
    let mut r = reader_at(&buf, HEADER_SIZE);
    let (rd, status) = Rdata::from_wire(&mut r, rtype, class).unwrap();
    assert_eq!(Status::Ok, status);
    assert_eq!(buf.len(), r.position(), "{data:?}");
    assert_eq!(format!("x:{exp}"), *rd.debug(&mut String::from("x:")));
}

/// Reading fails without moving the reader.
fn check_read_error(data: &[u8], rtype: Type, class: Class) {
    let buf = packet(data);
    let mut r = reader_at(&buf, HEADER_SIZE);
    assert!(Rdata::from_wire(&mut r, rtype, class).is_err(), "{data:?}");
    assert_eq!(HEADER_SIZE, r.position());
    assert!(!r.is_label(HEADER_SIZE));
}

#[test]
fn a() {
    check_read(b"\xc0\x00\x02\x01", Type::A, Class::IN, "192.0.2.1");
    check_read_error(b"\xc0\x00\x02", Type::A, Class::IN);
}

#[test]
fn aaaa() {
    let addr = [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
    check_read(&addr, Type::AAAA, Class::IN, "2001:db8::1");
    check_read_error(&addr[..15], Type::AAAA, Class::IN);
}

#[test]
fn single_name() {
    for t in [
        Type::NS,
        Type::CNAME,
        Type::PTR,
        Type::DNAME,
        Type::MD,
        Type::MF,
        Type::MB,
        Type::MG,
        Type::MR,
    ] {
        check_read(b"\x02ns\x07example\x00", t, Class::IN, "ns.example.");
        check_read(b"\x02ns\x07example\x00", t, Class::CH, "ns.example.");
        check_read_error(b"\x02ns\x07exam", t, Class::IN);
        check_read_error(b"\xc0\x00", t, Class::IN);
    }
}

#[test]
fn mx() {
    check_read(
        b"\x00\x0a\x04mail\x07example\x00",
        Type::MX,
        Class::IN,
        "10 mail.example.",
    );
    check_read_error(b"\x00", Type::MX, Class::IN);
    check_read_error(b"\x00\x0a", Type::MX, Class::IN);
}

#[test]
fn srv() {
    check_read(
        b"\x00\x01\x00\x02\x13\xc4\x03sip\x07example\x00",
        Type::SRV,
        Class::IN,
        "1 2 5060 sip.example.",
    );
    check_read_error(b"\x00\x01\x00\x02", Type::SRV, Class::IN);
}

#[test]
fn soa() {
    // rname points to "example" of mname (offset 15)
    check_read(
        b"\x02ns\x07example\x00\x04host\xc0\x0f\
          \x00\x00\x00\x01\x00\x00\x00\x02\x00\x00\x00\x03\x00\x00\x00\x04\xff\xff\xff\xff",
        Type::SOA,
        Class::IN,
        "ns.example. host.[pointer 0x000F] 1 2 3 4 4294967295",
    );
    check_read_error(
        b"\x02ns\x00\x04host\x00\x00\x00\x00\x01",
        Type::SOA,
        Class::IN,
    );
    check_read_error(b"\x02ns\x00", Type::SOA, Class::IN);
}

#[test]
fn minfo() {
    check_read(b"\x01a\x00\x01b\x00", Type::MINFO, Class::IN, "a. b.");
    check_read_error(b"\x01a\x00", Type::MINFO, Class::IN);
}

#[test]
fn txt() {
    check_read(b"\x02hi", Type::TXT, Class::IN, "\"hi\"");
    check_read(b"\x02hi\x00", Type::TXT, Class::IN, "\"hi\" \"\"");
    check_read(
        b"\x05a\"\\\x01\xff",
        Type::TXT,
        Class::IN,
        "\"a\\\"\\\\\\001\\255\"",
    );

    check_read_error(b"", Type::TXT, Class::IN);
    check_read_error(b"\x05ab", Type::TXT, Class::IN);
    check_read_error(b"\x01a\x01", Type::TXT, Class::IN);

    // debug shows a broken string as it is
    assert_eq!(
        "\"ab\" [truncated]",
        *Rdata::Txt(b"\x05ab").debug(&mut String::new())
    );
}

#[test]
fn unknown() {
    check_read(b"\x01\x02\xff", Type(65280), Class::IN, "\\# 3 0102ff");
    check_read(b"", Type(65280), Class::IN, "\\# 0");
    check_read(b"\x01", Type::HINFO, Class::IN, "\\# 1 01");
}

#[test]
fn class() {
    // A, AAAA and SRV are defined for class IN only: in other classes they are unknown RDATA
    for c in [Class::CH, Class::HS, Class(2), Class::ANY] {
        check_read(b"\xc0\x00\x02\x01", Type::A, c, "\\# 4 c0000201");
        check_read(b"\x01\x02", Type::AAAA, c, "\\# 2 0102");
        check_read(b"\x00\x01\x00\x02", Type::SRV, c, "\\# 4 00010002");
    }
    // the others are read the same way in every class
    check_read(b"\x00\x0a\x01m\x00", Type::MX, Class::CH, "10 m.");
    check_read(b"\x02hi", Type::TXT, Class::HS, "\"hi\"");
    check_read(b"\x01a\x00\x01b\x00", Type::MINFO, Class::CH, "a. b.");
}

// ---- to_wire ----

fn written(rd: &Rdata, compress: bool) -> Vec<u8> {
    let mut buf = [0u8; 128];
    let mut w = Writer::new(&mut buf);
    w.skip(HEADER_SIZE).unwrap();
    rd.to_wire(&mut w, compress).unwrap();
    w.written()[HEADER_SIZE..].to_vec()
}

#[test]
fn to_wire() {
    assert_eq!(
        b"\xc0\x00\x02\x01".to_vec(),
        written(&Rdata::A([192, 0, 2, 1]), true)
    );
    assert_eq!(
        b"\x02hi\x00".to_vec(),
        written(&Rdata::Txt(b"\x02hi\x00"), true)
    );
    assert_eq!(
        b"\x01\x02".to_vec(),
        written(&Rdata::Unknown(b"\x01\x02"), true)
    );

    // the second name is compressed against the first
    let (a, b) = (name("a.example"), name("b.example"));
    let rd = Rdata::Minfo {
        rmailbx: a.to_ref(),
        emailbx: b.to_ref(),
    };
    assert_eq!(
        b"\x01a\x07example\x00\x01b\xc0\x0e".to_vec(),
        written(&rd, true)
    );

    let (m, r) = (name("ns.example"), name("host.example"));
    let rd = Rdata::Soa {
        mname: m.to_ref(),
        rname: r.to_ref(),
        serial: 1,
        refresh: 2,
        retry: 3,
        expire: 4,
        minimum: 5,
    };
    assert_eq!(
        b"\x02ns\x07example\x00\x04host\xc0\x0f\
          \x00\x00\x00\x01\x00\x00\x00\x02\x00\x00\x00\x03\x00\x00\x00\x04\x00\x00\x00\x05"
            .to_vec(),
        written(&rd, true)
    );
}

#[test]
fn to_wire_compress() {
    let mut buf = [0u8; 128];
    let mut w = Writer::new(&mut buf);
    w.skip(HEADER_SIZE).unwrap();
    let example = name("example");
    example.to_ref().to_wire(&mut w, true).unwrap(); // at 12

    let mail = name("mail.example");
    Rdata::Mx {
        preference: 10,
        exchange: mail.to_ref(),
    }
    .to_wire(&mut w, true)
    .unwrap();
    assert_eq!(b"\x00\x0a\x04mail\xc0\x0c", &w.written()[21..]);

    // the SRV target is never compressed (RFC 2782)
    let rd = Rdata::Srv {
        priority: 1,
        weight: 2,
        port: 3,
        target: example.to_ref(),
    };
    rd.to_wire(&mut w, true).unwrap();
    assert_eq!(
        b"\x00\x01\x00\x02\x00\x03\x07example\x00",
        &w.written()[30..]
    );

    // without compress, names are written in full
    Rdata::Ns(example.to_ref()).to_wire(&mut w, false).unwrap();
    assert_eq!(b"\x07example\x00", &w.written()[45..]);
    Rdata::Ns(example.to_ref()).to_wire(&mut w, true).unwrap();
    assert_eq!(b"\xc0\x0c", &w.written()[54..]);
}

fn check_write_error(rd: &Rdata, cap: usize, exp: Error) {
    let mut buf = vec![0xAAu8; HEADER_SIZE + cap];
    let mut w = Writer::new(&mut buf);
    w.skip(HEADER_SIZE).unwrap();
    assert_eq!(Err(exp), rd.to_wire(&mut w, false), "{rd:?}");
    assert_eq!(HEADER_SIZE, w.position());
    assert!(!w.is_label(HEADER_SIZE));
}

#[test]
fn to_wire_error() {
    check_write_error(&Rdata::A([192, 0, 2, 1]), 3, Error::NoSpace);
    check_write_error(&Rdata::Txt(b""), 64, Error::BadRdata);
    check_write_error(&Rdata::Txt(b"\x03ab"), 64, Error::BadRdata);
    check_write_error(&Rdata::Txt(b"\x02ab"), 2, Error::NoSpace);
    check_write_error(&Rdata::Unknown(b"\x01\x02\x03"), 2, Error::NoSpace);
    check_write_error(
        &Rdata::Ns(NameRef::new(b"\x01a\xc0\x0c")),
        64,
        Error::NameCompressed,
    );

    let (a, b) = (name("a"), name("b"));
    // the names fit, the numbers after them do not
    let soa = Rdata::Soa {
        mname: a.to_ref(),
        rname: b.to_ref(),
        serial: 0,
        refresh: 0,
        retry: 0,
        expire: 0,
        minimum: 0,
    };
    check_write_error(&soa, 6 + 19, Error::NoSpace);
    // the first name fits, the second does not
    check_write_error(
        &Rdata::Minfo {
            rmailbx: a.to_ref(),
            emailbx: b.to_ref(),
        },
        4,
        Error::NoSpace,
    );
    // the MX preference fits, the name does not
    let mail = name("mail");
    check_write_error(
        &Rdata::Mx {
            preference: 0,
            exchange: mail.to_ref(),
        },
        3,
        Error::NoSpace,
    );
}

#[test]
fn roundtrip() {
    // from_wire --> to_wire gives the same octets
    for (t, c, data) in [
        (Type::A, Class::IN, &b"\xc0\x00\x02\x01"[..]),
        (Type::NS, Class::IN, b"\x02ns\x07example\x00"),
        (Type::MX, Class::IN, b"\x00\x0a\x04mail\x00"),
        (Type::SRV, Class::IN, b"\x00\x01\x00\x02\x00\x03\x01t\x00"),
        (Type::MINFO, Class::IN, b"\x01a\x00\x01b\x00"),
        (
            Type::SOA,
            Class::IN,
            b"\x01a\x00\x01b\x00\x00\x00\x00\x01\x00\x00\x00\x02\x00\x00\x00\x03\x00\x00\x00\x04\x00\x00\x00\x05",
        ),
        (Type::TXT, Class::IN, b"\x02hi\x00\x01x"),
        (Type::SRV, Class::CH, b"\x01\x02\x03"),
        (Type(65280), Class::IN, b"\x01\x02\x03"),
    ] {
        let buf = packet(data);
        let mut r = reader_at(&buf, HEADER_SIZE);
        let (rd, _) = Rdata::from_wire(&mut r, t, c).unwrap();
        assert_eq!(data.to_vec(), written(&rd, true), "{t:?}");
    }
}

#[test]
fn names() {
    let (a, b) = (name("a"), name("b"));
    let rd = Rdata::Minfo {
        rmailbx: a.to_ref(),
        emailbx: b.to_ref(),
    };
    assert_eq!(vec![a.to_ref(), b.to_ref()], rd.names());
    assert!(Rdata::A([0; 4]).names().is_empty());

    let c = name("c");
    let swapped = rd.with_names(&[c.to_ref(), a.to_ref()]);
    assert_eq!("c. a.", *swapped.debug(&mut String::new()));
}
