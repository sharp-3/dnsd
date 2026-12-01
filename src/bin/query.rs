//! A small DNS query tool for testing (the Rust version of src/bin/query.c).

use std::fs;
use std::io::{ErrorKind, Read, Write as _};
use std::net::{SocketAddr, TcpStream, ToSocketAddrs, UdpSocket};
use std::process::exit;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use dnsd::header::HEADER_SIZE;
use dnsd::{
    Class, Error, FromWire, Header, Name, NameRef, Opcode, Question, Reader, Record, Status,
    ToWire, Type, Writer,
};

const TIMEOUT: Duration = Duration::from_millis(3000);
const TRIES: usize = 3;
const UDP_MAX: usize = 512;
const MSG_MAX: usize = 65535;

fn usage() -> ! {
    eprintln!(
        "usage: query [@server] [-p port] [+tcp] [+uncompressed] [+[no]FLAG ...] name [type] \
         [class]\n       FLAG: qr aa tc rd ra z ad cd (default: rd on, others off)"
    );
    exit(1);
}

fn parse_flag(a: &str, hdr: &mut Header) -> bool {
    let Some(f) = a.strip_prefix('+') else {
        return false;
    };
    let (on, f) = match f.strip_prefix("no") {
        Some(rest) => (false, rest),
        None => (true, f),
    };
    let bit = match f {
        "qr" => &mut hdr.qr,
        "aa" => &mut hdr.aa,
        "tc" => &mut hdr.tc,
        "rd" => &mut hdr.rd,
        "ra" => &mut hdr.ra,
        "z" => &mut hdr.z,
        "ad" => &mut hdr.ad,
        "cd" => &mut hdr.cd,
        _ => return false,
    };
    *bit = on;
    true
}

fn default_server() -> String {
    if let Ok(conf) = fs::read_to_string("/etc/resolv.conf") {
        for line in conf.lines() {
            let mut words = line.split_whitespace();
            if let (Some("nameserver"), Some(addr)) = (words.next(), words.next()) {
                return addr.to_string();
            }
        }
    }
    "127.0.0.1".to_string()
}

fn random_id() -> u16 {
    let mut id = [0u8; 2];
    if fs::File::open("/dev/urandom")
        .and_then(|mut f| f.read_exact(&mut id))
        .is_ok()
    {
        return u16::from_ne_bytes(id);
    }
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.subsec_nanos());
    (nanos ^ std::process::id()) as u16
}

fn exchange_udp(addr: SocketAddr, q: &[u8], r: &mut [u8]) -> Option<usize> {
    let local: SocketAddr = if addr.is_ipv4() {
        "0.0.0.0:0"
    } else {
        "[::]:0"
    }
    .parse()
    .ok()?;
    let sock = UdpSocket::bind(local).ok()?;
    sock.connect(addr).ok()?;
    sock.set_read_timeout(Some(TIMEOUT)).ok()?;

    for _ in 0..TRIES {
        if sock.send(q).ok()? != q.len() {
            return None;
        }
        loop {
            match sock.recv(r) {
                Ok(n) if 2 <= n && r[..2] == q[..2] => return Some(n),
                Ok(_) => continue, // not our reply: keep waiting
                Err(e) if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) => break,
                Err(_) => return None,
            }
        }
    }
    None
}

fn exchange_tcp(addr: SocketAddr, q: &[u8], r: &mut [u8]) -> Option<usize> {
    let mut s = TcpStream::connect_timeout(&addr, TIMEOUT).ok()?;
    s.set_read_timeout(Some(TIMEOUT)).ok()?;
    let qlen = u16::try_from(q.len()).ok()?;
    s.write_all(&qlen.to_be_bytes()).ok()?;
    s.write_all(q).ok()?;

    let mut prefix = [0u8; 2];
    s.read_exact(&mut prefix).ok()?;
    let len = usize::from(u16::from_be_bytes(prefix));
    let buf = r.get_mut(..len)?;
    s.read_exact(buf).ok()?;
    Some(len)
}

fn report_status(status: Status, place: &str) {
    if Status::Ok != status {
        println!(";; {place}: {status}");
    }
}

fn report_error(err: Error, place: &str) {
    println!(";; error in {place}: {err}");
}

/// The record with all its names expanded, or the error that prevented it.
fn print_uncompressed(r: &Reader, rr: &Record, status: Status, place: &str) -> bool {
    let mut names = vec![rr.name];
    names.extend(rr.rdata.names());

    let mut owned = Vec::new();
    let mut xstatus = Status::Ok;
    for n in &names {
        match n.to_uncompressed(r) {
            Ok((name, s)) => {
                owned.push(name);
                xstatus = xstatus.merge(s);
            }
            Err(e) => {
                report_error(e, place);
                return false;
            }
        }
    }
    if xstatus != status {
        report_status(xstatus, place);
    }

    let refs: Vec<NameRef> = owned.iter().map(Name::to_ref).collect();
    let out = Record {
        name: refs[0],
        rdata: rr.rdata.with_names(&refs[1..]),
        ..*rr
    };
    println!("{}", out.debug(&mut String::new()));
    true
}

fn print_records(title: &str, count: u16, r: &mut Reader, uncompressed: bool) -> bool {
    if 0 == count {
        return true;
    }
    println!("\n;; {title} SECTION:");
    for i in 0..count {
        let place = format!("{title} section, record {}", i + 1);
        let (rr, status) = match Record::from_wire(r) {
            Ok(v) => v,
            Err(e) => {
                report_error(e, &place);
                return false;
            }
        };
        report_status(status, &place);
        if !(uncompressed && print_uncompressed(r, &rr, status, &place)) {
            println!("{}", rr.debug(&mut String::new()));
        }
    }
    true
}

fn print_reply(msg: &[u8], uncompressed: bool) -> bool {
    let mut r = Reader::new(msg);
    let hdr = match Header::from_wire(&mut r) {
        Ok((h, _)) => h,
        Err(e) => {
            report_error(e, "header");
            return false;
        }
    };
    println!(";; ->>HEADER<<- {}", hdr.debug(&mut String::new()));

    if 0 < hdr.qdcount {
        println!("\n;; QUESTION SECTION:");
    }
    for _ in 0..hdr.qdcount {
        let (mut q, status) = match Question::from_wire(&mut r) {
            Ok(v) => v,
            Err(e) => {
                report_error(e, "QUESTION section");
                return false;
            }
        };
        report_status(status, "QUESTION section");
        let owned;
        if uncompressed {
            match q.qname.to_uncompressed(&r) {
                Ok((name, s)) => {
                    if s != status {
                        report_status(s, "QUESTION section");
                    }
                    owned = name;
                    q.qname = owned.to_ref();
                }
                Err(e) => report_error(e, "QUESTION section"),
            }
        }
        println!(";{}", q.debug(&mut String::new()));
    }

    let ok = print_records("ANSWER", hdr.ancount, &mut r, uncompressed)
        && print_records("AUTHORITY", hdr.nscount, &mut r, uncompressed)
        && print_records("ADDITIONAL", hdr.arcount, &mut r, uncompressed);
    if ok && r.position() != msg.len() {
        println!(";; warning: {} trailing octets", msg.len() - r.position());
    }
    ok
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let mut server = None;
    let mut port = "53".to_string();
    let mut qname = None;
    let mut tcp = false;
    let mut uncompressed = false;
    let mut qtype = None;
    let mut qclass = None;
    let mut hdr = Header {
        id: random_id(),
        opcode: Opcode::QUERY,
        rd: true,
        qdcount: 1,
        ..Header::default()
    };

    let mut i = 0;
    while i < args.len() {
        let a = args[i].as_str();
        if let Some(s) = a.strip_prefix('@').filter(|s| !s.is_empty()) {
            server = Some(s.to_string());
        } else if "-p" == a && i + 1 < args.len() {
            i += 1;
            port = args[i].clone();
        } else if "+tcp" == a {
            tcp = true;
        } else if "+uncompressed" == a {
            uncompressed = true;
        } else if parse_flag(a, &mut hdr) {
        } else if a.starts_with('+') {
            usage();
        } else if qname.is_none() {
            qname = Some(a.to_string());
        } else if let (None, Ok(t)) = (qtype, Type::from_string(a)) {
            qtype = Some(t);
        } else if let (None, Ok(c)) = (qclass, Class::from_string(a)) {
            qclass = Some(c);
        } else {
            usage();
        }
        i += 1;
    }
    let Some(qname) = qname else { usage() };
    let server = server.unwrap_or_else(default_server);
    let qtype = qtype.unwrap_or(Type::A);
    let qclass = qclass.unwrap_or(Class::IN);

    let name = match Name::from_string(&qname) {
        Ok((name, status)) => {
            if Status::Ok != status {
                eprintln!("query: name '{qname}': {status}");
            }
            name
        }
        Err(e) => {
            eprintln!("query: bad name '{qname}': {e}");
            exit(1);
        }
    };

    let q = Question {
        qname: name.to_ref(),
        qtype,
        qclass,
    };
    let mut query = [0u8; UDP_MAX];
    let mut w = Writer::new(&mut query);
    if let Err(e) = hdr
        .to_wire(&mut w, false)
        .and_then(|_| q.to_wire(&mut w, true))
    {
        eprintln!("query: cannot build query: {e}");
        exit(1);
    }
    let qlen = w.position();
    let query = &query[..qlen];

    let Ok(port_num) = port.parse::<u16>() else {
        eprintln!("query: bad port '{port}'");
        exit(1);
    };
    let addr = match (server.as_str(), port_num)
        .to_socket_addrs()
        .map(|mut a| a.next())
    {
        Ok(Some(addr)) => addr,
        Ok(None) => {
            eprintln!("query: {server}: no address");
            exit(1);
        }
        Err(e) => {
            eprintln!("query: {server}: {e}");
            exit(1);
        }
    };
    let host = addr.ip().to_string();

    let mut line = String::new();
    qtype.to_string(&mut line);
    line.push(' ');
    qclass.to_string(&mut line);
    println!("; <<>> query <<>> {qname} {line}");

    let mut reply = vec![0u8; MSG_MAX];
    let start = Instant::now();
    let rlen = if tcp {
        exchange_tcp(addr, query, &mut reply)
    } else {
        let n = exchange_udp(addr, query, &mut reply);
        match n {
            Some(n) if HEADER_SIZE <= n && 0 != reply[2] & 0x02 => {
                println!(";; Truncated, retrying in TCP mode.");
                tcp = true;
                exchange_tcp(addr, query, &mut reply)
            }
            n => n,
        }
    };
    let ms = start.elapsed().as_millis();

    let Some(rlen) = rlen else {
        println!(";; connection timed out; no servers could be reached");
        exit(9);
    };

    let ok = print_reply(&reply[..rlen], uncompressed);

    println!("\n;; Query time: {ms} msec");
    println!(
        ";; SERVER: {host}#{port}({})",
        if tcp { "TCP" } else { "UDP" }
    );
    println!(";; MSG SIZE  rcvd: {rlen}");

    exit(if ok { 0 } else { 10 });
}
