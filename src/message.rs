use crate::cursor::{Reader, Writer};
use crate::error::{Result, Status};
use crate::header::Header;
use crate::question::Question;
use crate::record::Record;
use crate::wire::{FromWire, ToWire};

/// A message: the header, and the sections once the body has been read.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Message<'a> {
    pub header: Header,
    /// header.qdcount entries
    pub question: Vec<Question<'a>>,
    /// header.ancount entries
    pub answer: Vec<Record<'a>>,
    /// header.nscount entries
    pub authority: Vec<Record<'a>>,
    /// header.arcount entries
    pub additional: Vec<Record<'a>>,
}

impl<'a> Message<'a> {
    /// Read the header only, so it can be checked before the body is read.
    pub fn header_from_wire(r: &mut Reader<'a>) -> Result<Self> {
        let (header, _) = Header::from_wire(r)?;
        Ok(Message {
            header,
            ..Message::default()
        })
    }

    /// Read as many entries as the header counts. On error the sections stay empty.
    pub fn body_from_wire(&mut self, r: &mut Reader<'a>) -> Result<Status> {
        let h = self.header;
        let (question, answer, authority, additional, status) = r.attempt(|r| {
            let mut status = Status::Ok;
            let mut question = Vec::new();
            for _ in 0..h.qdcount {
                let (q, s) = Question::from_wire(r)?;
                question.push(q);
                status = status.merge(s);
            }
            let mut sections: [Vec<Record<'a>>; 3] = Default::default();
            for (section, count) in sections.iter_mut().zip([h.ancount, h.nscount, h.arcount]) {
                for _ in 0..count {
                    let (rr, s) = Record::from_wire(r)?;
                    section.push(rr);
                    status = status.merge(s);
                }
            }
            let [answer, authority, additional] = sections;
            Ok((question, answer, authority, additional, status))
        })?;
        self.question = question;
        self.answer = answer;
        self.authority = authority;
        self.additional = additional;
        Ok(status)
    }

    /// `compress` is unused: the header has no names.
    pub fn header_to_wire(&self, w: &mut Writer, compress: bool) -> Result<Status> {
        self.header.to_wire(w, compress)
    }

    /// Write the sections. Their lengths must match the header counts.
    pub fn body_to_wire(&self, w: &mut Writer, compress: bool) -> Result<Status> {
        let h = &self.header;
        assert_eq!(usize::from(h.qdcount), self.question.len());
        assert_eq!(usize::from(h.ancount), self.answer.len());
        assert_eq!(usize::from(h.nscount), self.authority.len());
        assert_eq!(usize::from(h.arcount), self.additional.len());

        w.attempt(|w| {
            let mut status = Status::Ok;
            for q in &self.question {
                status = status.merge(q.to_wire(w, compress)?);
            }
            for rr in self
                .answer
                .iter()
                .chain(&self.authority)
                .chain(&self.additional)
            {
                status = status.merge(rr.to_wire(w, compress)?);
            }
            Ok(status)
        })
    }

    /// The header, then one line per entry. Empty sections (or a body not read yet) are not
    /// shown.
    pub fn debug<'s>(&self, out: &'s mut String) -> &'s mut String {
        self.header.debug(out);
        if !self.question.is_empty() {
            out.push_str("\n;; QUESTION SECTION:");
            for q in &self.question {
                out.push('\n');
                q.debug(out);
            }
        }
        for (title, records) in [
            ("ANSWER", &self.answer),
            ("AUTHORITY", &self.authority),
            ("ADDITIONAL", &self.additional),
        ] {
            if records.is_empty() {
                continue;
            }
            out.push_str("\n;; ");
            out.push_str(title);
            out.push_str(" SECTION:");
            for rr in records {
                out.push('\n');
                rr.debug(out);
            }
        }
        out
    }
}

/// The header, then the body.
impl<'a> FromWire<'a> for Message<'a> {
    fn from_wire(r: &mut Reader<'a>) -> Result<(Self, Status)> {
        r.attempt(|r| {
            let mut msg = Message::header_from_wire(r)?;
            let status = msg.body_from_wire(r)?;
            Ok((msg, status))
        })
    }
}

/// The header, then the body.
impl ToWire for Message<'_> {
    fn to_wire(&self, w: &mut Writer, compress: bool) -> Result<Status> {
        w.attempt(|w| {
            let status = self.header_to_wire(w, compress)?;
            Ok(status.merge(self.body_to_wire(w, compress)?))
        })
    }
}
