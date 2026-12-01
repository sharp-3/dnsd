use dnsd::header::HEADER_SIZE;
use dnsd::{Error, Header, Opcode, Rcode, Reader, Writer};
use dnsd::{FromWire, ToWire};

#[test]
fn from_wire() {
    let buf = [0x12, 0x34, 0x81, 0x80, 0, 1, 0, 2, 0, 3, 0, 4];
    let mut r = Reader::new(&buf);
    let h = Header::from_wire(&mut r).unwrap().0;
    assert_eq!(HEADER_SIZE, r.position());
    assert_eq!(
        Header {
            id: 0x1234,
            qr: true,
            rd: true,
            ra: true,
            qdcount: 1,
            ancount: 2,
            nscount: 3,
            arcount: 4,
            ..Header::default()
        },
        h
    );
}

#[test]
fn from_wire_bits() {
    // qr=0 opcode=STATUS aa=1 tc=0 rd=0 / ra=0 z=1 ad=0 cd=1 rcode=REFUSED
    let buf = [0, 0, 0x14, 0x55, 0, 0, 0, 0, 0, 0, 0, 0];
    let h = Header::from_wire(&mut Reader::new(&buf)).unwrap().0;
    assert_eq!(
        Header {
            opcode: Opcode::STATUS,
            aa: true,
            z: true,
            cd: true,
            rcode: Rcode::REFUSED,
            ..Header::default()
        },
        h
    );

    let h = Header::from_wire(&mut Reader::new(&[0xFF; HEADER_SIZE]))
        .unwrap()
        .0;
    assert!(h.qr && h.aa && h.tc && h.rd && h.ra && h.z && h.ad && h.cd);
    assert_eq!(
        (Opcode(15), Rcode(15), u16::MAX),
        (h.opcode, h.rcode, h.arcount)
    );
}

#[test]
fn from_wire_short() {
    let buf = [0x12u8; HEADER_SIZE - 1];
    let mut r = Reader::new(&buf);
    assert_eq!(Err(Error::Truncated), Header::from_wire(&mut r));
    assert_eq!(0, r.position());
}

#[test]
fn to_wire() {
    let input = [
        0xAB, 0xCD, 0x97, 0x2B, 0x12, 0x34, 0x56, 0x78, 0x9A, 0xBC, 0xDE, 0xF0,
    ];
    let h = Header::from_wire(&mut Reader::new(&input)).unwrap().0;

    let mut out = [0u8; HEADER_SIZE + 4];
    let mut w = Writer::new(&mut out);
    h.to_wire(&mut w, false).unwrap();
    assert_eq!(&input, w.written());

    let mut small = [0u8; HEADER_SIZE - 1];
    let mut w = Writer::new(&mut small);
    assert_eq!(Err(Error::NoSpace), h.to_wire(&mut w, true));
    assert_eq!(0, w.position());
}

#[test]
fn debug() {
    let h = Header {
        id: 0x1234,
        qr: true,
        rd: true,
        ra: true,
        rcode: Rcode::NXDOMAIN,
        qdcount: 1,
        ..Header::default()
    };
    assert_eq!(
        "x:id=0x1234 qr rd ra opcode=QUERY rcode=NXDOMAIN qdcount=1 ancount=0 nscount=0 arcount=0",
        *h.debug(&mut String::from("x:"))
    );

    let h = Header {
        opcode: Opcode(3),
        rcode: Rcode(15),
        aa: true,
        tc: true,
        z: true,
        ..Header::default()
    };
    assert_eq!(
        "id=0x0000 aa tc z opcode=OPCODE3 rcode=RCODE15 qdcount=0 ancount=0 nscount=0 arcount=0",
        *h.debug(&mut String::new())
    );
}
