//! Correlation, causation, and depth (#381; tenants.md, "Correlation,
//! causation, and depth"; D-042 (j)). The agent runtime sets them, never
//! an agent: a root task's correlation is its own ID and a subtask
//! inherits its supervisor's; causation is the task, or the audit sequence
//! of the `message` intent the sender last received; depth is 0 for a root
//! task, one more than its supervisor's current depth for a subtask, and
//! one more than the deepest message or task the sending attempt has
//! received for a message.
//!
//! They are recorded compactly at the end of a `message` or `submit`
//! record's detail: ` c<corr> s<cause> d<depth>` (` s` left out where no
//! causation is recorded, a subtask's), `<cause>` being `#<task>` for a
//! task and the bare sequence number for a message, so the two cannot be
//! taken for each other. [`Trace::split`] reads it back for the trail's
//! readers.

use crate::manifest::MAX_DEPTH;

/// What caused a message.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Cause {
    /// The sender's task: it had received no message this attempt.
    Task(u32),
    /// The audit sequence of the `message` intent of the last message the
    /// sender received.
    Message(u64),
}

/// A message's or subtask's place in its chain.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Trace {
    /// The root task's ID.
    pub correlation: u32,
    /// What caused it; `None` where not recorded (a subtask: the record's
    /// task is its supervisor).
    pub cause: Option<Cause>,
    /// At most [`MAX_DEPTH`]; one more in a refusal's record, which names
    /// the depth refused.
    pub depth: u32,
}

/// The longest suffix: ` c<u32> s<u64> d<33>`.
pub const MAX_SUFFIX: usize = 2 + 10 + 2 + 20 + 2 + 2;

fn put(out: &mut [u8; MAX_SUFFIX], at: &mut usize, b: &[u8]) {
    out[*at..*at + b.len()].copy_from_slice(b);
    *at += b.len();
}

fn decimal(mut v: u64, out: &mut [u8; 20]) -> &[u8] {
    let mut i = out.len();
    loop {
        i -= 1;
        out[i] = b'0' + (v % 10) as u8;
        v /= 10;
        if v == 0 {
            break;
        }
    }
    &out[i..]
}

/// Decimal digits, no leading zero but `0` itself.
fn number(v: &[u8]) -> Option<u64> {
    if v.is_empty() || v.len() > 20 || (v.len() > 1 && v[0] == b'0') {
        return None;
    }
    v.iter().try_fold(0u64, |n, &b| {
        b.is_ascii_digit()
            .then_some(())
            .and_then(|()| n.checked_mul(10)?.checked_add(u64::from(b - b'0')))
    })
}

/// The detail's last word and what is before its space (nothing if it is
/// the only word).
fn last_word(b: &[u8]) -> (&[u8], &[u8]) {
    match b.iter().rposition(|&x| x == b' ') {
        Some(i) => (&b[..i], &b[i + 1..]),
        None => (&[], b),
    }
}

impl Trace {
    /// ` c<corr> s<cause> d<depth>` into `out`: its length.
    pub fn write(&self, out: &mut [u8; MAX_SUFFIX]) -> usize {
        let mut d = [0u8; 20];
        let mut at = 0;
        put(out, &mut at, b" c");
        put(out, &mut at, decimal(u64::from(self.correlation), &mut d));
        match self.cause {
            Some(Cause::Task(t)) => {
                put(out, &mut at, b" s#");
                put(out, &mut at, decimal(u64::from(t), &mut d));
            }
            Some(Cause::Message(seq)) => {
                put(out, &mut at, b" s");
                put(out, &mut at, decimal(seq, &mut d));
            }
            None => {}
        }
        put(out, &mut at, b" d");
        put(out, &mut at, decimal(u64::from(self.depth), &mut d));
        at
    }

    /// The trace at the end of a record's detail, and the detail before
    /// it; `None` if it ends in none (a record from before #381).
    pub fn split(detail: &[u8]) -> Option<(&[u8], Self)> {
        let (rest, d) = last_word(detail);
        let depth = number(d.strip_prefix(b"d")?)?;
        if depth > u64::from(MAX_DEPTH) + 1 {
            return None;
        }
        let (rest, word) = last_word(rest);
        let (rest, cause, c) = match word.strip_prefix(b"s") {
            Some(s) => {
                let cause = match s.strip_prefix(b"#") {
                    Some(t) => Cause::Task(u32::try_from(number(t)?).ok()?),
                    None => Cause::Message(number(s)?),
                };
                let (rest, c) = last_word(rest);
                (rest, Some(cause), c)
            }
            None => (rest, None, word),
        };
        let correlation = u32::try_from(number(c.strip_prefix(b"c")?)?).ok()?;
        Some((
            rest,
            Self {
                correlation,
                cause,
                depth: depth as u32,
            },
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::audit::MAX_DETAIL;
    use std::vec::Vec;

    fn text(t: &Trace) -> Vec<u8> {
        let mut out = [0u8; MAX_SUFFIX];
        let n = t.write(&mut out);
        out[..n].to_vec()
    }

    #[test]
    fn written_compactly_and_read_back() {
        let t = Trace {
            correlation: 7,
            cause: Some(Cause::Task(9)),
            depth: 1,
        };
        assert_eq!(text(&t), b" c7 s#9 d1");
        let m = Trace {
            cause: Some(Cause::Message(1234)),
            ..t
        };
        assert_eq!(text(&m), b" c7 s1234 d1");
        let sub = Trace { cause: None, ..t };
        assert_eq!(text(&sub), b" c7 d1");
        for (head, t) in [
            (&b"kind 1 len 3"[..], t),
            (b"kind 2 len 0", m),
            (b"worker 8", sub),
        ] {
            let detail = [head, &text(&t)].concat();
            assert_eq!(Trace::split(&detail), Some((head, t)));
        }
        // A task's cause and a message's are never taken for each other.
        assert_ne!(Trace::split(b"x c1 s#5 d1"), Trace::split(b"x c1 s5 d1"));
        // Records from before #381, and other details, carry none.
        for old in [
            &b"kind 1 len 3"[..],
            b"worker",
            b"worker 7",
            b"over depth",
            b"d3",
            b"c1 d",
            b"x c1 s d2",
            b"x c01 d2",
            b"x c1 d34",
            b"x c4294967296 d1",
            b"x c1 s#4294967296 d1",
            b"",
        ] {
            assert_eq!(Trace::split(old), None, "{:?}", core::str::from_utf8(old));
        }
    }

    #[test]
    fn the_longest_fits_every_record_it_is_added_to() {
        let longest = Trace {
            correlation: u32::MAX,
            cause: Some(Cause::Message(u64::MAX)),
            depth: MAX_DEPTH + 1,
        };
        assert_eq!(text(&longest).len(), MAX_SUFFIX);
        // A message: `kind <u8> len <1024>` and the suffix; a refusal:
        // `over depth` and the suffix of the depth refused.
        let message = [&b"kind 255 len 1024"[..], &text(&longest)].concat();
        assert!(message.len() <= MAX_DETAIL, "{}", message.len());
        let refused = [&b"over depth"[..], &text(&longest)].concat();
        assert!(refused.len() <= MAX_DETAIL, "{}", refused.len());
        // A subtask: a 32-byte worker name, its task, no cause: 59 bytes.
        let sub = Trace {
            cause: None,
            ..longest
        };
        let name = [b'w'; 32];
        let submit = [&name[..], b" 4294967295", &text(&sub)].concat();
        assert_eq!(submit.len(), 59);
        assert!(submit.len() <= MAX_DETAIL);
        assert_eq!(Trace::split(&submit).map(|(h, _)| h.len()), Some(43));
    }

    #[test]
    fn fuzzed_details_never_panic() {
        let base = b"kind 1 len 3 c7 s1234 d1";
        let mut x = 0x9e37_79b9_7f4a_7c15u64;
        for _ in 0..50_000 {
            let mut b = base.to_vec();
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            let i = (x as usize >> 8) % b.len();
            b[i] = [b' ', b'c', b's', b'd', b'#', b'0', b'9', x as u8][(x >> 40) as usize % 8];
            let cut = (x as usize >> 20) % (b.len() + 1);
            if let Some((head, t)) = Trace::split(&b[..cut]) {
                assert!(t.depth <= MAX_DEPTH + 1 && head.len() < cut);
            }
        }
    }
}
