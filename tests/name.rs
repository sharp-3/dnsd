mod common;

use common::{labels, name, packet, reader_at};
use dnsd::header::HEADER_SIZE;
use dnsd::{Error, Name, NameRef, Reader, Status, Writer};
use dnsd::{FromWire, ToWire};

// ---- Name::from_string ----

#[test]
fn from_string() {
    for (s, wire) in [
        ("example.com", &b"\x07example\x03com\x00"[..]),
        ("example.com.", b"\x07example\x03com\x00"),
        (".", b"\x00"),
        ("a\\.b.c", b"\x03a.b\x01c\x00"),
        ("\\065\\032.", b"\x02A \x00"),
    ] {
        assert_eq!(wire, name(s).wire(), "{s}");
    }
}

#[test]
fn from_string_error() {
    for s in ["", "a..b", ".a", "a.b..", "a\\", "a\\999"] {
        assert_eq!(Err(Error::BadText), Name::from_string(s), "{s:?}");
    }
    assert_eq!(
        Err(Error::NameLabelTooLong),
        Name::from_string(&labels(1, 64))
    );
}

#[test]
fn from_string_length() {
    // 3 * 64 + 62 + 1 = 255 octets
    let (n, status) = Name::from_string(&format!("{}.{}", labels(3, 63), labels(1, 61))).unwrap();
    assert_eq!((255, Status::Ok), (n.len(), status));

    // 4 * 64 + 1 = 257 octets: a warning, and the name is made
    let (n, status) = Name::from_string(&labels(4, 63)).unwrap();
    assert_eq!((257, Status::NameTooLong), (n.len(), status));
}

// ---- NameRef::to_string ----

#[test]
fn to_string_roundtrip() {
    for (s, exp) in [
        ("example.com", "example.com."),
        (".", "."),
        ("a\\.b.c", "a\\.b.c."),
        ("\\032\\255\\\\", "\\032\\255\\\\."),
    ] {
        let n = name(s);
        let mut out = String::from("x:");
        assert_eq!(Ok(Status::Ok), n.to_ref().to_string(&mut out));
        assert_eq!(format!("x:{exp}"), out);
        assert_eq!(n, name(&out[2..]));
    }
}

#[test]
fn to_string_error() {
    for (wire, exp) in [
        (&b"\x03www\xc0\x0c"[..], Error::NameCompressed),
        (b"\x01a\x00\x01", Error::NameTrailingData),
        (b"\x01a", Error::NameTruncated),
        (b"\x40\x00", Error::NameReservedLabel),
    ] {
        let mut out = String::from("x:");
        assert_eq!(Err(exp), NameRef::new(wire).to_string(&mut out));
        assert_eq!("x:", out);
    }
}

// ---- Name::to_ref / Name::from_ref ----

#[test]
fn refs() {
    let n = name("a.b");
    let r = n.to_ref();
    assert_eq!(n.wire().as_ptr(), r.wire().as_ptr());
    assert_eq!(5, r.len());

    let (copy, status) = Name::from_ref(&r);
    assert_eq!((&b"\x01a\x01b\x00"[..], Status::Ok), (copy.wire(), status));
}

// ---- NameRef::from_wire ----

#[test]
fn from_wire() {
    let buf = packet(b"\x07example\x03com\x00");
    let mut r = reader_at(&buf, HEADER_SIZE);
    let (n, status) = NameRef::from_wire(&mut r).unwrap();
    assert_eq!(Status::Ok, status);
    assert_eq!(buf[12..].as_ptr(), n.wire().as_ptr());
    assert_eq!(13, n.len());
    assert_eq!(25, r.position());
    assert!(r.is_label(12));
    assert!(r.is_label(20));
    assert!(!r.is_label(13));
}

#[test]
fn from_wire_pointer() {
    let buf = packet(b"\x03com\x00\x07example\xc0\x0c");
    let mut r = reader_at(&buf, HEADER_SIZE);
    NameRef::from_wire(&mut r).unwrap();
    let (example, _) = NameRef::from_wire(&mut r).unwrap();
    assert_eq!(b"\x07example\xc0\x0c", example.wire());
    assert_eq!(buf.len(), r.position());
    assert_eq!(
        "example.[pointer 0x000C]",
        example.debug(&mut String::new())
    );
}

/// Read `skip` octets of `data` as names, then fail on the rest without moving.
fn check_from_wire_error(data: &[u8], skip: usize, exp: Error) {
    let buf = packet(data);
    let mut r = reader_at(&buf, HEADER_SIZE);
    while r.position() < HEADER_SIZE + skip {
        NameRef::from_wire(&mut r).unwrap();
    }
    assert_eq!(HEADER_SIZE + skip, r.position());
    assert_eq!(Err(exp), NameRef::from_wire(&mut r), "{data:?}");
    assert_eq!(HEADER_SIZE + skip, r.position());
    assert!(!r.is_label(HEADER_SIZE + skip));
}

#[test]
fn from_wire_bad_pointer() {
    // forward
    check_from_wire_error(b"\xc0\x0e\x00", 0, Error::NameBadPointer);
    // to itself
    check_from_wire_error(b"\xc0\x0c", 0, Error::NameBadPointer);
    // to a label of the same name
    check_from_wire_error(b"\x01a\xc0\x0c", 0, Error::NameBadPointer);
    // into the middle of a label
    check_from_wire_error(b"\x03com\x00\xc0\x0d", 5, Error::NameBadPointer);
    // into the header
    check_from_wire_error(b"\xc0\x00", 0, Error::NameBadPointer);
    check_from_wire_error(b"\xc0\x04", 0, Error::NameBadPointer);
    // into the name being read, after a pointer to an earlier name
    check_from_wire_error(b"\x01a\x00\x01b\xc0\x0f", 3, Error::NameBadPointer);
}

#[test]
fn from_wire_pointer_targets() {
    // a pointer may point to the root label or to a pointer of an earlier name
    let buf = packet(b"\x01a\x00\xc0\x0e\xc0\x0f");
    let mut r = reader_at(&buf, HEADER_SIZE);
    NameRef::from_wire(&mut r).unwrap();
    let (root, _) = NameRef::from_wire(&mut r).unwrap();
    let (ptr, _) = NameRef::from_wire(&mut r).unwrap();
    assert_eq!(b"\x00", root.to_uncompressed(&r).unwrap().0.wire());
    assert_eq!(b"\x00", ptr.to_uncompressed(&r).unwrap().0.wire());
}

#[test]
fn from_wire_bad_label() {
    check_from_wire_error(b"\x40\x00", 0, Error::NameReservedLabel);
    check_from_wire_error(b"\x80\x00", 0, Error::NameReservedLabel);
    check_from_wire_error(b"\x01a\x40\x00", 0, Error::NameReservedLabel);
    check_from_wire_error(b"", 0, Error::NameTruncated);
    check_from_wire_error(b"\x01a", 0, Error::NameTruncated);
    check_from_wire_error(b"\x03co", 0, Error::NameTruncated);
    check_from_wire_error(b"\x01a\xc0", 0, Error::NameTruncated);
}

#[test]
fn from_wire_too_long() {
    let (n, _) = Name::from_string(&labels(4, 63)).unwrap();
    let buf = packet(n.wire());
    let mut r = reader_at(&buf, HEADER_SIZE);
    let (nr, status) = NameRef::from_wire(&mut r).unwrap();
    assert_eq!((257, Status::NameTooLong), (nr.len(), status));
    assert_eq!(buf.len(), r.position());
}

// ---- NameRef::to_uncompressed ----

#[test]
fn to_uncompressed() {
    // com at 12, example at 17 (-> 12), www at 27 (-> 17)
    let buf = packet(b"\x03com\x00\x07example\xc0\x0c\x03www\xc0\x11");
    let mut r = reader_at(&buf, HEADER_SIZE);
    let (com, _) = NameRef::from_wire(&mut r).unwrap();
    NameRef::from_wire(&mut r).unwrap();
    let (www, _) = NameRef::from_wire(&mut r).unwrap();

    assert_eq!(Ok((17, Status::Ok)), www.to_uncompressed_length(&r));
    let (n, status) = www.to_uncompressed(&r).unwrap();
    assert_eq!(
        (&b"\x03www\x07example\x03com\x00"[..], Status::Ok),
        (n.wire(), status)
    );

    // an uncompressed name is copied as it is
    assert_eq!(b"\x03com\x00", com.to_uncompressed(&r).unwrap().0.wire());
}

#[test]
fn to_uncompressed_loop() {
    // a ref that NameRef::from_wire would not make: "a", then a pointer back to itself
    let buf = packet(b"\x01a\xc0\x0c");
    let mut r = Reader::new(&buf);
    r.mark_label(12);
    let looping = NameRef::new(&buf[12..]);
    assert_eq!(
        Err(Error::NameBadPointer),
        looping.to_uncompressed_length(&r)
    );

    // a pointer to an offset that is not a label start
    let r = Reader::new(&buf);
    assert_eq!(
        Err(Error::NameBadPointer),
        NameRef::new(&buf[14..]).to_uncompressed(&r)
    );
}

#[test]
fn to_uncompressed_too_long() {
    // 3 * 64 + 1 = 193 octets at 12, then a 63-octet label and a pointer to 12
    let (first, _) = Name::from_string(&labels(3, 63)).unwrap();
    let mut data = first.wire().to_vec();
    data.push(63);
    data.extend_from_slice(&[b'b'; 63]);
    data.extend_from_slice(b"\xc0\x0c");
    let buf = packet(&data);

    let mut r = reader_at(&buf, HEADER_SIZE);
    NameRef::from_wire(&mut r).unwrap();
    let (second, status) = NameRef::from_wire(&mut r).unwrap();
    assert_eq!((66, Status::Ok), (second.len(), status));
    let (n, status) = second.to_uncompressed(&r).unwrap();
    assert_eq!((257, Status::NameTooLong), (n.len(), status));
}

// ---- NameRef::check_uncompressed ----

#[test]
fn check_uncompressed() {
    for (wire, exp) in [
        (&b"\x01a\x00"[..], Ok(Status::Ok)),
        (b"\x00", Ok(Status::Ok)),
        (b"\x01a\xc0\x0c", Err(Error::NameCompressed)),
        (b"\x00\x00", Err(Error::NameTrailingData)),
        (b"\x02a", Err(Error::NameTruncated)),
        (b"\x80\x00", Err(Error::NameReservedLabel)),
    ] {
        assert_eq!(exp, NameRef::new(wire).check_uncompressed(), "{wire:?}");
    }
}

// ---- NameRef::to_wire ----

fn write(w: &mut Writer, s: &str, compress: bool) -> dnsd::Result<Status> {
    name(s).to_ref().to_wire(w, compress)
}

#[test]
fn to_wire() {
    let mut buf = [0u8; 64];
    let mut w = Writer::new(&mut buf);
    w.skip(HEADER_SIZE).unwrap();

    assert_eq!(Ok(Status::Ok), write(&mut w, "example.com", false));
    assert_eq!(25, w.position());
    assert!(w.is_label(12));
    assert!(w.is_label(20));

    // without compress, the same name is written in full
    write(&mut w, "example.com", false).unwrap();
    assert_eq!(
        b"\x07example\x03com\x00\x07example\x03com\x00",
        &w.written()[12..]
    );
}

#[test]
fn to_wire_compress() {
    let mut buf = [0u8; 128];
    let mut w = Writer::new(&mut buf);
    w.skip(HEADER_SIZE).unwrap();

    write(&mut w, "example.com", true).unwrap(); // 12..24, com at 20
    write(&mut w, "www.example.com", true).unwrap();
    assert_eq!(b"\x03www\xc0\x0c", &w.written()[25..]);
    write(&mut w, "mail.COM", true).unwrap();
    assert_eq!(b"\x04mail\xc0\x14", &w.written()[31..]);
    write(&mut w, "Example.Com", true).unwrap();
    assert_eq!(b"\xc0\x0c", &w.written()[38..]);
    // the root is never replaced by a pointer
    write(&mut w, ".", true).unwrap();
    assert_eq!(b"\x00", &w.written()[40..]);
    // a pointer to a name that itself ends with a pointer
    write(&mut w, "a.www.example.com", true).unwrap();
    assert_eq!(b"\x01a\xc0\x19", &w.written()[41..]);
}

#[test]
fn to_wire_error() {
    let mut buf = [0xAAu8; HEADER_SIZE + 12];
    let mut w = Writer::new(&mut buf);
    w.skip(HEADER_SIZE).unwrap();

    // 13 octets do not fit into 12
    assert_eq!(Err(Error::NoSpace), write(&mut w, "example.com", false));
    assert_eq!(12, w.position());
    assert!(!w.is_label(12));
    assert!(w.buf().iter().all(|&b| 0xAA == b));

    let compressed = NameRef::new(b"\x01a\xc0\x0c");
    assert_eq!(
        Err(Error::NameCompressed),
        compressed.to_wire(&mut w, false)
    );
    assert_eq!(12, w.position());
}

#[test]
fn to_wire_too_long() {
    let mut buf = [0u8; 300];
    let mut w = Writer::new(&mut buf);
    let (n, _) = Name::from_string(&labels(4, 63)).unwrap();
    assert_eq!(Ok(Status::NameTooLong), n.to_ref().to_wire(&mut w, false));
    assert_eq!(257, w.position());
}

// ---- NameRef::debug ----

#[test]
fn debug() {
    for (wire, exp) in [
        (&b"\x07example\x03com\x00"[..], "example.com."),
        (b"\x00", "."),
        (b"\x03www\xc0\x0c", "www.[pointer 0x000C]"),
        (b"\xc0\x0c", "[pointer 0x000C]"),
        (b"\x01.\x01\xff\xc0\x0c", "\\..\\255.[pointer 0x000C]"),
    ] {
        let mut out = String::from("x:");
        assert_eq!(format!("x:{exp}"), *NameRef::new(wire).debug(&mut out));
    }
}
