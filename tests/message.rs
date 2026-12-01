mod common;

use common::{labels, name, reader_at};
use dnsd::header::HEADER_SIZE;
use dnsd::{
    Class, Error, Header, Message, Name, NameRef, Question, Rdata, Reader, Record, Status, Type,
    Writer,
};
use dnsd::{FromWire, ToWire};

fn read(buf: &[u8]) -> (dnsd::Result<Status>, Message<'_>, usize) {
    let mut r = Reader::new(buf);
    let mut msg = Message::header_from_wire(&mut r).unwrap();
    let result = msg.body_from_wire(&mut r);
    (result, msg, r.position())
}

#[test]
fn query() {
    let buf =
        b"\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x07example\x03com\x00\x00\x01\x00\x01";
    let (result, msg, pos) = read(buf);
    assert_eq!(Ok(Status::Ok), result);
    assert_eq!(buf.len(), pos);
    assert_eq!((0x1234, true), (msg.header.id, msg.header.rd));
    assert_eq!(1, msg.question.len());
    assert!(msg.answer.is_empty() && msg.authority.is_empty() && msg.additional.is_empty());
    assert_eq!(
        "example.com.\tIN\tA",
        *msg.question[0].debug(&mut String::new())
    );
}

#[test]
fn response() {
    // question example. A; answer example. A; authority example. NS ns.example.;
    // additional ns.example. A
    let buf = b"\x00\x01\x85\x00\x00\x01\x00\x01\x00\x01\x00\x01\
                \x07example\x00\x00\x01\x00\x01\
                \xc0\x0c\x00\x01\x00\x01\x00\x00\x00\x3c\x00\x04\xc0\x00\x02\x01\
                \xc0\x0c\x00\x02\x00\x01\x00\x00\x00\x3c\x00\x05\x02ns\xc0\x0c\
                \xc0\x35\x00\x01\x00\x01\x00\x00\x00\x3c\x00\x04\xc0\x00\x02\x02";
    let mut r = Reader::new(buf);
    let mut msg = Message::header_from_wire(&mut r).unwrap();
    assert_eq!(Ok(Status::Ok), msg.body_from_wire(&mut r));
    assert_eq!(buf.len(), r.position());

    assert_eq!(
        "id=0x0001 qr aa rd opcode=QUERY rcode=NOERROR qdcount=1 ancount=1 nscount=1 arcount=1\n\
         ;; QUESTION SECTION:\n\
         example.\tIN\tA\n\
         ;; ANSWER SECTION:\n\
         [pointer 0x000C]\t60\tIN\tA\t192.0.2.1\n\
         ;; AUTHORITY SECTION:\n\
         [pointer 0x000C]\t60\tIN\tNS\tns.[pointer 0x000C]\n\
         ;; ADDITIONAL SECTION:\n\
         [pointer 0x0035]\t60\tIN\tA\t192.0.2.2",
        *msg.debug(&mut String::new())
    );
    let (ns, _) = msg.additional[0].name.to_uncompressed(&r).unwrap();
    assert_eq!(b"\x02ns\x07example\x00", ns.wire());
}

#[test]
fn debug_header_only() {
    // the body has not been read: only the header is shown
    let buf = b"\x00\x01\x01\x00\x00\x01\x00\x01\x00\x00\x00\x00";
    let msg = Message::header_from_wire(&mut Reader::new(buf)).unwrap();
    assert_eq!(
        "id=0x0001 rd opcode=QUERY rcode=NOERROR qdcount=1 ancount=1 nscount=0 arcount=0",
        *msg.debug(&mut String::new())
    );
}

#[test]
fn body_error() {
    for (buf, exp) in [
        // QDCOUNT 2, one question
        (
            &b"\x00\x01\x00\x00\x00\x02\x00\x00\x00\x00\x00\x00\x01a\x00\x00\x01\x00\x01"[..],
            Error::NameTruncated,
        ),
        // ANCOUNT 1, no record
        (
            b"\x00\x01\x00\x00\x00\x01\x00\x01\x00\x00\x00\x00\x01a\x00\x00\x01\x00\x01",
            Error::NameTruncated,
        ),
        // ARCOUNT 1, a record with bad RDATA
        (
            b"\x00\x01\x00\x00\x00\x01\x00\x00\x00\x00\x00\x01\x01a\x00\x00\x01\x00\x01\
              \xc0\x0c\x00\x01\x00\x01\x00\x00\x00\x00\x00\x03\x01\x02\x03",
            Error::BadRdata,
        ),
    ] {
        let mut r = Reader::new(buf);
        let mut msg = Message::header_from_wire(&mut r).unwrap();
        assert_eq!(Err(exp), msg.body_from_wire(&mut r));
        assert_eq!(HEADER_SIZE, r.position());
        assert!(!r.is_label(HEADER_SIZE));
        assert!(msg.question.is_empty() && msg.answer.is_empty() && msg.additional.is_empty());
    }
}

#[test]
fn header_error() {
    let buf = [0u8; HEADER_SIZE - 1];
    let mut r = Reader::new(&buf);
    assert_eq!(Err(Error::Truncated), Message::header_from_wire(&mut r));
    assert_eq!(0, r.position());
}

#[test]
fn trailing() {
    // the body stops after the counted sections; what follows is left to the caller
    let buf = b"\x00\x01\x00\x00\x00\x01\x00\x00\x00\x00\x00\x00\x01a\x00\x00\x01\x00\x01\xff";
    let (result, _, pos) = read(buf);
    assert_eq!(Ok(Status::Ok), result);
    assert_eq!(buf.len() - 1, pos);
}

#[test]
fn warning() {
    let (n, _) = Name::from_string(&labels(4, 63)).unwrap();
    let mut buf = vec![0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0];
    buf.extend_from_slice(n.wire());
    buf.extend_from_slice(b"\x00\x01\x00\x01");
    let (result, msg, pos) = read(&buf);
    assert_eq!(Ok(Status::NameTooLong), result);
    assert_eq!(buf.len(), pos);
    assert_eq!(257, msg.question[0].qname.len());
}

// ---- to_wire ----

/// Owned names for the response to example.com. MX.
struct Names {
    example: Name,
    mail: Name,
    ns: Name,
}

fn names() -> Names {
    Names {
        example: name("example.com"),
        mail: name("mail.example.com"),
        ns: name("ns.example.com"),
    }
}

fn rec<'a>(owner: &'a Name, rtype: Type, rdata: Rdata<'a>) -> Record<'a> {
    Record {
        name: owner.to_ref(),
        rtype,
        class: Class::IN,
        ttl: 3600,
        rdata,
    }
}

fn build_response(n: &Names) -> Message<'_> {
    Message {
        header: Header {
            id: 0x1234,
            qr: true,
            aa: true,
            qdcount: 1,
            ancount: 1,
            nscount: 1,
            arcount: 1,
            ..Header::default()
        },
        question: vec![Question {
            qname: n.example.to_ref(),
            qtype: Type::MX,
            qclass: Class::IN,
        }],
        answer: vec![rec(
            &n.example,
            Type::MX,
            Rdata::Mx {
                preference: 10,
                exchange: n.mail.to_ref(),
            },
        )],
        authority: vec![rec(&n.example, Type::NS, Rdata::Ns(n.ns.to_ref()))],
        additional: vec![rec(&n.ns, Type::A, Rdata::A([192, 0, 2, 1]))],
    }
}

const RESPONSE_WIRE: &[u8] = b"\x12\x34\x84\x00\x00\x01\x00\x01\x00\x01\x00\x01\
    \x07example\x03com\x00\x00\x0f\x00\x01\
    \xc0\x0c\x00\x0f\x00\x01\x00\x00\x0e\x10\x00\x09\x00\x0a\x04mail\xc0\x0c\
    \xc0\x0c\x00\x02\x00\x01\x00\x00\x0e\x10\x00\x05\x02ns\xc0\x0c\
    \xc0\x3e\x00\x01\x00\x01\x00\x00\x0e\x10\x00\x04\xc0\x00\x02\x01";

#[test]
fn to_wire() {
    let n = names();
    let msg = build_response(&n);
    let mut buf = [0u8; 128];
    let mut w = Writer::new(&mut buf);
    msg.header_to_wire(&mut w, true).unwrap();
    assert_eq!(Ok(Status::Ok), msg.body_to_wire(&mut w, true));
    assert_eq!(RESPONSE_WIRE, w.written());

    // read back
    let (result, back, pos) = read(RESPONSE_WIRE);
    assert_eq!((Ok(Status::Ok), RESPONSE_WIRE.len()), (result, pos));
    assert_eq!(
        "id=0x1234 qr aa opcode=QUERY rcode=NOERROR qdcount=1 ancount=1 nscount=1 arcount=1\n\
         ;; QUESTION SECTION:\n\
         example.com.\tIN\tMX\n\
         ;; ANSWER SECTION:\n\
         [pointer 0x000C]\t3600\tIN\tMX\t10 mail.[pointer 0x000C]\n\
         ;; AUTHORITY SECTION:\n\
         [pointer 0x000C]\t3600\tIN\tNS\tns.[pointer 0x000C]\n\
         ;; ADDITIONAL SECTION:\n\
         [pointer 0x003E]\t3600\tIN\tA\t192.0.2.1",
        *back.debug(&mut String::new())
    );
}

#[test]
fn to_wire_uncompressed() {
    let n = names();
    let msg = build_response(&n);
    let mut buf = [0u8; 256];
    let mut w = Writer::new(&mut buf);
    msg.header_to_wire(&mut w, false).unwrap();
    msg.body_to_wire(&mut w, false).unwrap();
    // 12 + (13 + 4) + (13 + 10 + 2 + 18) + (13 + 10 + 16) + (16 + 10 + 4)
    assert_eq!(141, w.position());
}

#[test]
fn to_wire_empty() {
    let msg = Message {
        header: Header {
            id: 7,
            ..Header::default()
        },
        ..Message::default()
    };
    let mut buf = [0u8; HEADER_SIZE];
    let mut w = Writer::new(&mut buf);
    msg.header_to_wire(&mut w, true).unwrap();
    assert_eq!(Ok(Status::Ok), msg.body_to_wire(&mut w, true));
    assert_eq!(
        b"\x00\x07\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00",
        w.written()
    );

    let mut small = [0u8; HEADER_SIZE - 1];
    let mut w = Writer::new(&mut small);
    assert_eq!(Err(Error::NoSpace), msg.header_to_wire(&mut w, true));
    assert_eq!(0, w.position());
}

#[test]
fn to_wire_error() {
    let n = names();
    let mut msg = build_response(&n);
    let check = |msg: &Message, cap: usize, exp: Error| {
        let mut buf = vec![0u8; cap];
        let mut w = Writer::new(&mut buf);
        w.skip(HEADER_SIZE).unwrap();
        assert_eq!(Err(exp), msg.body_to_wire(&mut w, true), "cap {cap}");
        assert_eq!(HEADER_SIZE, w.position());
        // the labels recorded by the sections written before the error are gone
        assert!(!w.is_label(HEADER_SIZE));
    };

    // fails in the question, answer, authority and additional sections
    check(&msg, 12 + 16, Error::NoSpace);
    check(&msg, 29 + 20, Error::NoSpace);
    check(&msg, 50 + 16, Error::NoSpace);
    check(&msg, 67 + 15, Error::NoSpace);

    // a name read from a message must be uncompressed first
    msg.additional[0].name = NameRef::new(b"\x02ns\xc0\x0c");
    check(&msg, 128, Error::NameCompressed);
}

#[test]
fn to_wire_warning() {
    let (long, _) = Name::from_string(&labels(4, 63)).unwrap();
    let msg = Message {
        header: Header {
            qdcount: 1,
            ..Header::default()
        },
        question: vec![Question {
            qname: long.to_ref(),
            qtype: Type::A,
            qclass: Class::IN,
        }],
        ..Message::default()
    };
    let mut buf = [0u8; 300];
    let mut w = Writer::new(&mut buf);
    w.skip(HEADER_SIZE).unwrap();
    assert_eq!(Ok(Status::NameTooLong), msg.body_to_wire(&mut w, true));
    assert_eq!(HEADER_SIZE + 257 + 4, w.position());
}

#[test]
fn reader_at_helper() {
    // the helper the other tests use starts reading after the header
    let buf = [0u8; HEADER_SIZE + 1];
    assert_eq!(HEADER_SIZE, reader_at(&buf, HEADER_SIZE).position());
}

#[test]
fn trait_impls() {
    // FromWire reads the header and the body together
    let (msg, status) = Message::from_wire(&mut Reader::new(RESPONSE_WIRE)).unwrap();
    assert_eq!(Status::Ok, status);
    assert_eq!(
        (1, 1, 1, 1),
        (
            msg.question.len(),
            msg.answer.len(),
            msg.authority.len(),
            msg.additional.len()
        )
    );

    // and fails as a whole: the reader is back before the header
    let mut r = Reader::new(&RESPONSE_WIRE[..RESPONSE_WIRE.len() - 1]);
    assert_eq!(Err(Error::Truncated), Message::from_wire(&mut r));
    assert_eq!(0, r.position());

    // ToWire writes the header and the body together
    let n = names();
    let msg = build_response(&n);
    let mut buf = [0u8; 128];
    let mut w = Writer::new(&mut buf);
    assert_eq!(Ok(Status::Ok), msg.to_wire(&mut w, true));
    assert_eq!(RESPONSE_WIRE, w.written());

    // and fails as a whole: the writer is back before the header
    let mut small = [0u8; 50];
    let mut w = Writer::new(&mut small);
    assert_eq!(Err(Error::NoSpace), msg.to_wire(&mut w, true));
    assert_eq!(0, w.position());
}
