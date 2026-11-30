#![allow(dead_code)]

use dnsd::header::HEADER_SIZE;
use dnsd::{Name, Reader, Status};

/// A zero header, then `data`.
pub fn packet(data: &[u8]) -> Vec<u8> {
    let mut v = vec![0; HEADER_SIZE];
    v.extend_from_slice(data);
    v
}

/// A reader at `pos`.
pub fn reader_at(buf: &[u8], pos: usize) -> Reader<'_> {
    let mut r = Reader::new(buf);
    r.skip(pos).unwrap();
    r
}

/// A name from its text form; the test fails unless that gives `Status::Ok`.
pub fn name(s: &str) -> Name {
    let (n, status) = Name::from_string(s).unwrap();
    assert_eq!(Status::Ok, status);
    n
}

/// `count` labels of `len` octets each, separated by dots.
pub fn labels(count: usize, len: usize) -> String {
    vec!["a".repeat(len); count].join(".")
}
