use dnsd::Error;
use dnsd::label::{self, LABEL_MAX, LabelIter, LabelType, POINTER_MAX, POINTER_SIZE};

#[test]
fn type_and_size() {
    assert_eq!(LabelType::Normal, label::label_type(b"\x03"));
    assert_eq!(LabelType::Normal, label::label_type(b"\x3f"));
    assert_eq!(LabelType::Extended, label::label_type(b"\x40"));
    assert_eq!(LabelType::Unused, label::label_type(b"\x80"));
    assert_eq!(LabelType::Pointer, label::label_type(b"\xc0\x0c"));

    assert_eq!(1, label::size(b"\x00"));
    assert_eq!(4, label::size(b"\x03abc"));
    assert_eq!(POINTER_SIZE, label::size(b"\xc0\x0c"));
    assert_eq!(0, label::size(b"\x40"));
    assert_eq!(0, label::size(b"\x80"));
}

#[test]
fn pointer() {
    let mut buf = [0u8; 2];
    label::write_pointer(&mut buf, 12);
    assert_eq!(b"\xc0\x0c", &buf);
    assert_eq!(12, label::pointer_target(&buf));

    label::write_pointer(&mut buf, POINTER_MAX);
    assert_eq!(b"\xff\xff", &buf);
    assert_eq!(POINTER_MAX, label::pointer_target(&buf));
}

#[test]
fn equal() {
    assert!(label::equal(b"\x03abc", b"\x03abc"));
    assert!(label::equal(b"\x03ABC", b"\x03abc"));
    assert!(label::equal(b"\x00", b"\x00"));
    assert!(!label::equal(b"\x03abd", b"\x03abc"));
    assert!(!label::equal(b"\x02ab", b"\x03abc"));
}

fn text(l: &[u8]) -> String {
    let mut s = String::from("x:");
    label::to_string(l, &mut s);
    s
}

#[test]
fn to_string() {
    assert_eq!("x:abc", text(b"\x03abc"));
    assert_eq!("x:\\.\\\\\\\"\\(\\)\\;\\@\\$", text(b"\x08.\\\"();@$"));
    assert_eq!("x:\\032\\000\\127\\255", text(b"\x04 \x00\x7f\xff"));
    assert_eq!("x:", text(b"\x00"));
}

#[test]
fn from_string() {
    assert_eq!(b"\x03abc".to_vec(), label::from_string("abc").unwrap());
    assert_eq!(b"\x00".to_vec(), label::from_string("").unwrap());
    assert_eq!(b"\x03a.b".to_vec(), label::from_string("a\\.b").unwrap());
    assert_eq!(b"\x01\\".to_vec(), label::from_string("\\\\").unwrap());
    assert_eq!(
        b"\x03A\x00\xff".to_vec(),
        label::from_string("\\065\\000\\255").unwrap()
    );
    assert_eq!(
        LABEL_MAX + 1,
        label::from_string(&"a".repeat(LABEL_MAX)).unwrap().len()
    );

    assert_eq!(
        Err(Error::NameLabelTooLong),
        label::from_string(&"a".repeat(LABEL_MAX + 1))
    );
    assert_eq!(Err(Error::BadText), label::from_string("a.b"));
    assert_eq!(Err(Error::BadText), label::from_string("a\\"));
    assert_eq!(Err(Error::BadText), label::from_string("\\256"));
    assert_eq!(Err(Error::BadText), label::from_string("\\12"));
}

#[test]
fn roundtrip_every_octet() {
    for c in 0..=255u8 {
        let l = [2, b'a', c];
        let mut s = String::new();
        label::to_string(&l, &mut s);
        assert_eq!(l.to_vec(), label::from_string(&s).unwrap(), "octet {c}");
    }
}

#[test]
fn debug() {
    let d = |l: &[u8]| label::debug(l, &mut String::new()).clone();
    assert_eq!("abc", d(b"\x03abc"));
    assert_eq!("a\\.\\255", d(b"\x03a.\xff"));
    assert_eq!("", d(b"\x00"));
    assert_eq!("[pointer 0x000C]", d(b"\xc0\x0c"));
    assert_eq!("[pointer 0x3FFF]", d(b"\xff\xff"));
    assert_eq!("[reserved 0x41]", d(b"\x41"));
    assert_eq!("[reserved 0x80]", d(b"\x80"));
}

#[test]
fn iter() {
    let mut it = LabelIter::new(b"\x01a\x02bc\x00", 0);
    assert_eq!(Some((0, &b"\x01a"[..])), it.next());
    assert!(!it.ended());
    assert_eq!(Some((2, &b"\x02bc"[..])), it.next());
    assert_eq!(Some((5, &b"\x00"[..])), it.next());
    assert!(it.ended());
    assert_eq!(None, it.next());
    assert_eq!(None, it.error());
    assert_eq!(6, it.pos());

    // a pointer ends the name
    let mut it = LabelIter::new(b"\x01a\xc0\x0c\x00", 0);
    assert_eq!(2, it.by_ref().count());
    assert!(it.ended());
    assert_eq!(None, it.error());
    assert_eq!(4, it.pos());

    // start at an offset
    let mut it = LabelIter::new(b"xx\x00", 2);
    assert_eq!(Some((2, &b"\x00"[..])), it.next());
}

#[test]
fn iter_error() {
    for (buf, exp) in [
        (&b""[..], Error::NameTruncated),
        (b"\x01a", Error::NameTruncated),
        (b"\x03ab", Error::NameTruncated),
        (b"\x01a\xc0", Error::NameTruncated),
        (b"\x40\x00", Error::NameReservedLabel),
        (b"\x01a\x80\x00", Error::NameReservedLabel),
    ] {
        let mut it = LabelIter::new(buf, 0);
        it.by_ref().for_each(drop);
        assert_eq!(Some(exp), it.error(), "{buf:?}");
        assert!(!it.ended());
    }
}
