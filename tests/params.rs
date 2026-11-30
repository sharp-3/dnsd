use dnsd::{Class, Error, Opcode, Rcode, Type};

macro_rules! check {
    ($t:ident, $value:expr, $text:literal) => {{
        let mut s = String::from("x:");
        $t($value).to_string(&mut s);
        assert_eq!(concat!("x:", $text), s);
        assert_eq!(Ok($t($value)), $t::from_string($text));
    }};
}

macro_rules! roundtrip {
    ($t:ident, $max:expr) => {
        for v in 0..=$max {
            let mut s = String::new();
            $t(v).to_string(&mut s);
            assert_eq!(Ok($t(v)), $t::from_string(&s), "{s}");
        }
    };
}

#[test]
fn types() {
    check!(Type, 1, "A");
    check!(Type, 28, "AAAA");
    check!(Type, 33, "SRV");
    check!(Type, 255, "ANY");
    check!(Type, 257, "CAA");
    check!(Type, 0, "TYPE0");
    check!(Type, 65280, "TYPE65280");
    check!(Type, 65535, "TYPE65535");
    assert_eq!(Ok(Type::A), Type::from_string("TYPE1"));

    for s in [
        "",
        "a",
        "Aaaa",
        "TYPE",
        "TYPE65536",
        "TYPE-1",
        "TYPEx",
        "TYPE1x",
        "type1",
        "A ",
    ] {
        assert_eq!(Err(Error::BadText), Type::from_string(s), "{s:?}");
    }
    roundtrip!(Type, u16::MAX);
}

#[test]
fn type_category() {
    for v in [0, 0xF000, 0xFEFF, 0xFFFF] {
        assert!(Type(v).is_reserved());
    }
    for v in [1, 0x7F, 257, 0xEFFF, 0xFF00, 0xFFFE] {
        assert!(Type(v).is_data());
    }
    assert!(!Type::OPT.is_data());
    assert!(Type::OPT.is_qonly_or_meta());
    assert!(Type::ANY.is_qonly_or_meta());
    assert!(Type(0x80).is_qonly_or_meta());
    assert!(!Type(0x100).is_qonly_or_meta());

    // every value is in exactly one category
    for v in 0..=u16::MAX {
        let t = Type(v);
        let n = [t.is_reserved(), t.is_data(), t.is_qonly_or_meta()]
            .iter()
            .filter(|&&b| b)
            .count();
        assert_eq!(1, n, "{v}");
    }
}

#[test]
fn classes() {
    check!(Class, 1, "IN");
    check!(Class, 3, "CH");
    check!(Class, 4, "HS");
    check!(Class, 254, "NONE");
    check!(Class, 255, "ANY");
    check!(Class, 2, "CLASS2");
    for s in ["in", "CLASS", "CLASS65536", "TYPE1"] {
        assert_eq!(Err(Error::BadText), Class::from_string(s), "{s:?}");
    }
    roundtrip!(Class, u16::MAX);
}

#[test]
fn class_category() {
    assert!(Class(0).is_reserved());
    assert!(Class(0xFFFF).is_reserved());
    for v in [1, 3, 0x7F, 0x100, 0xDFFF, 0xFF00, 0xFFFE] {
        assert!(Class(v).is_data());
    }
    for v in [254, 255, 0x80, 0xE000, 0xFEFF] {
        assert!(Class(v).is_qonly_or_meta());
    }
    for v in 0..=u16::MAX {
        let c = Class(v);
        let n = [c.is_reserved(), c.is_data(), c.is_qonly_or_meta()]
            .iter()
            .filter(|&&b| b)
            .count();
        assert_eq!(1, n, "{v}");
    }
}

#[test]
fn opcodes() {
    check!(Opcode, 0, "QUERY");
    check!(Opcode, 2, "STATUS");
    check!(Opcode, 6, "DSO");
    check!(Opcode, 3, "OPCODE3");
    check!(Opcode, 15, "OPCODE15");
    for s in ["query", "OPCODE16", "OPCODE"] {
        assert_eq!(Err(Error::BadText), Opcode::from_string(s), "{s:?}");
    }
    roundtrip!(Opcode, 15);
}

#[test]
fn rcodes() {
    check!(Rcode, 0, "NOERROR");
    check!(Rcode, 3, "NXDOMAIN");
    check!(Rcode, 11, "DSOTYPENI");
    check!(Rcode, 12, "RCODE12");
    check!(Rcode, 15, "RCODE15");
    for s in ["noerror", "RCODE16", "RCODE"] {
        assert_eq!(Err(Error::BadText), Rcode::from_string(s), "{s:?}");
    }
    roundtrip!(Rcode, 15);
}
