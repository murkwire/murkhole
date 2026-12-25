//! Simple DNS handling
// TODO: elaborate on the above

const HEADER: usize = 12;
pub const A: u16 = 1;
pub const AAAA: u16 = 28;

#[derive(Clone, Copy)]
pub enum Failure {
    Malformed = 1,
    Server = 2,
}

#[derive(Debug, PartialEq)]
pub struct Question {
    pub name: String,
    pub kind: u16,
    end: usize,
}

impl Question {
    /// Reads the question from a query, None if it isn't one plain question
    pub fn parse(msg: &[u8]) -> Option<Self> {
        let is_plain_query = msg.get(2)? & 0b1111_1000 == 0;
        if !is_plain_query || msg.get(4..6)? != [0, 1] {
            return None;
        }

        let mut name = String::new();
        let mut at = HEADER;
        loop {
            let len = *msg.get(at)? as usize;
            at += 1;
            if len == 0 {
                break;
            }
            // Longer than 63 means a compression pointer
            if len > 63 || at + len - HEADER > 254 {
                return None;
            }
            if !name.is_empty() {
                name.push('.');
            }
            for &byte in msg.get(at..at + len)? {
                let printable = byte.is_ascii_graphic() && byte != b'.';
                name.push(if printable { byte.to_ascii_lowercase() as char } else { '?' });
            }
            at += len;
        }

        let kind = u16::from_be_bytes([*msg.get(at)?, *msg.get(at + 1)?]);
        msg.get(at + 2..at + 4)?;
        Some(Self { name, kind, end: at + 4 })
    }

    pub fn kind_name(&self) -> String {
        match self.kind {
            A => "A".into(),
            AAAA => "AAAA".into(),
            5 => "CNAME".into(),
            12 => "PTR".into(),
            15 => "MX".into(),
            16 => "TXT".into(),
            33 => "SRV".into(),
            65 => "HTTPS".into(),
            other => format!("TYPE{other}"),
        }
    }

    pub fn block(&self, query: &[u8]) -> Vec<u8> {
        let address: &[u8] = match self.kind {
            A => &[0; 4],
            AAAA => &[0; 16],
            _ => &[],
        };
        let mut reply = self.reply(query, 0);
        if !address.is_empty() {
            reply[7] = 1; // one answer
            reply.extend([0xC0, HEADER as u8]); // same name as the question
            reply.extend(&query[self.end - 4..self.end]); // same type and class
            reply.extend(60u32.to_be_bytes()); // seconds to remember it for
            reply.extend((address.len() as u16).to_be_bytes());
            reply.extend(address);
        }
        reply
    }

    pub fn fail(&self, query: &[u8]) -> Vec<u8> {
        self.reply(query, Failure::Server as u8)
    }

    fn reply(&self, query: &[u8], code: u8) -> Vec<u8> {
        let mut reply = header(query, code);
        reply[5] = 1; // one question
        reply.extend(&query[HEADER..self.end]);
        reply
    }

    pub fn is_answered_by(&self, query: &[u8], reply: &[u8]) -> bool {
        reply.len() >= self.end
            && reply[..2] == query[..2]
            && is_reply(reply)
            && reply[HEADER..self.end].eq_ignore_ascii_case(&query[HEADER..self.end])
    }
}

pub fn is_reply(msg: &[u8]) -> bool {
    msg.get(2).is_some_and(|flags| flags & 0x80 != 0)
}

/// Rejects a query we couldn't read
pub fn reject(query: &[u8]) -> Option<Vec<u8>> {
    (query.len() >= HEADER && !is_reply(query)).then(|| header(query, Failure::Malformed as u8))
}

fn header(query: &[u8], code: u8) -> Vec<u8> {
    let recursion_desired = query[2] & 1;
    let mut header = vec![0; HEADER];
    header[..2].copy_from_slice(&query[..2]);
    header[2] = 0x80 | recursion_desired;
    header[3] = 0x80 | code;
    header
}

#[cfg(test)]
pub fn query(name: &str, kind: u16) -> Vec<u8> {
    let mut msg = vec![0xAB, 0xCD, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0];
    for label in name.split('.') {
        msg.push(label.len() as u8);
        msg.extend(label.as_bytes());
    }
    msg.push(0);
    msg.extend(kind.to_be_bytes());
    msg.extend([0, 1]);
    msg
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_a_question() {
        let question = Question::parse(&query("Ads.Example.COM", AAAA)).unwrap();
        assert_eq!((question.name.as_str(), question.kind), ("ads.example.com", AAAA));
    }

    #[test]
    fn survives_broken_messages() {
        let good = query("ads.example.com", A);
        for len in 0..good.len() {
            assert_eq!(Question::parse(&good[..len]), None, "cut to {len} bytes");
        }
        for at in 0..good.len() {
            for value in 0..=255 {
                let mut bad = good.clone();
                bad[at] = value;
                if let Some(question) = Question::parse(&bad) {
                    question.block(&bad);
                    question.fail(&bad);
                }
                reject(&bad);
            }
        }
    }

    #[test]
    fn hides_control_characters() {
        let question = Question::parse(&query("a\x1b[31m.com", A)).unwrap();
        assert_eq!(question.name, "a?[31m.com");
    }

    #[test]
    fn blocks_with_an_empty_address() {
        for (kind, address) in [(A, 4), (AAAA, 16)] {
            let query = query("ads.example.com", kind);
            let reply = Question::parse(&query).unwrap().block(&query);
            assert_eq!(reply[..12], [0xAB, 0xCD, 0x81, 0x80, 0, 1, 0, 1, 0, 0, 0, 0]);
            assert_eq!(reply[12..query.len()], query[12..]);
            assert_eq!(reply.len(), query.len() + 12 + address);
            assert!(reply[reply.len() - address..].iter().all(|&byte| byte == 0));
        }
    }

    #[test]
    fn blocks_other_types_with_no_records() {
        let query = query("ads.example.com", 65);
        let reply = Question::parse(&query).unwrap().block(&query);
        assert_eq!((reply[3], reply[7], reply.len()), (0x80, 0, query.len()));
    }

    #[test]
    fn ignores_replies_to_something_else() {
        let ours = query("example.com", A);
        let question = Question::parse(&ours).unwrap();
        let good = question.block(&ours);
        assert!(question.is_answered_by(&ours, &good));

        let mut wrong_id = good.clone();
        wrong_id[0] ^= 1;
        assert!(!question.is_answered_by(&ours, &wrong_id));

        let other = query("example.org", A);
        let wrong_name = Question::parse(&other).unwrap().block(&other);
        assert!(!question.is_answered_by(&ours, &wrong_name));
    }
}
