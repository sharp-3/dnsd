use dnsd::label::POINTER_MAX;
use dnsd::{Error, Reader, Writer};

#[test]
fn mark_label() {
    let buf = [0u8; 64];
    let mut r = Reader::new(&buf);
    assert!(!r.is_label(0));
    for off in [0, 7, 8, 63, 64, POINTER_MAX] {
        r.mark_label(off);
    }
    for off in [0, 7, 8, 63, 64, POINTER_MAX] {
        assert!(r.is_label(off));
    }
    assert!(!r.is_label(1));
    assert!(!r.is_label(9));

    // beyond what a pointer can reach: not recorded
    r.mark_label(POINTER_MAX + 1);
    assert!(!r.is_label(POINTER_MAX + 1));
}

#[test]
fn rewind_forgets_later_labels() {
    let buf = [0u8; 200];
    let mut r = Reader::new(&buf);
    for off in [3, 11, 12, 63, 64, 130] {
        r.mark_label(off);
    }
    r.skip(150).unwrap();
    r.rewind(12);
    assert_eq!(12, r.position());
    assert!(r.is_label(3));
    assert!(r.is_label(11));
    for off in [12, 63, 64, 130] {
        assert!(!r.is_label(off));
    }

    // the same for a writer
    let mut buf = [0u8; 200];
    let mut w = Writer::new(&mut buf);
    w.mark_label(5);
    w.mark_label(64);
    w.skip(100).unwrap();
    w.rewind(64);
    assert!(w.is_label(5));
    assert!(!w.is_label(64));
}

#[test]
fn read_numbers() {
    let buf = [1, 2, 3, 4, 5, 6, 7];
    let mut r = Reader::new(&buf);
    assert_eq!(1, r.u8().unwrap());
    assert_eq!(0x0203, r.u16().unwrap());
    assert_eq!(0x04050607, r.u32().unwrap());
    assert_eq!(0, r.remaining());
    assert_eq!(Err(Error::Truncated), r.u8());
    assert_eq!(7, r.position());
}

#[test]
fn write_numbers() {
    let mut buf = [0u8; 6];
    let mut w = Writer::new(&mut buf);
    w.u16(0x0102).unwrap();
    w.u32(0x03040506).unwrap();
    assert_eq!(Err(Error::NoSpace), w.u8(7));
    assert_eq!(&[1, 2, 3, 4, 5, 6], w.written());
}
