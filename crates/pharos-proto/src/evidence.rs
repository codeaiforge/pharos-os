//! The evidence batch (evidence.md, D-040, #349): what the `evidence`
//! service sends the collector in `POST /v1/batch`, and the collector's
//! answer.
//!
//! | Bytes | Field |
//! | --- | --- |
//! | 0..160 | the signed head for boot `b` (`pharos_image::head`) |
//! | 160..168 | `from`: the number of the first record that follows |
//! | 168.. | each record as its length (u32) and its payload |
//!
//! The collector recomputes each record's chain value, `SHA-256(prev ‖
//! payload)` as the store does, so the batch carries payloads only. The
//! answer is `<boot> <count>` in ASCII: what the collector holds for the
//! head's boot.

use crate::audit::MAX_RECORD;

/// A signed head's length (`pharos_image::head::LEN`).
pub const HEAD: usize = 160;
/// Where the records start.
pub const RECORDS: usize = HEAD + 8;
/// Longest batch: the route's `max_body`.
pub const MAX_BODY: usize = 60 * 1024;
/// Longest answer: two numbers and a space.
pub const MAX_ANSWER: usize = 32;

/// A parsed batch. Its records are well framed; nothing else is checked.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Batch<'a> {
    pub head: &'a [u8; HEAD],
    pub from: u64,
    records: &'a [u8],
}

impl<'a> Batch<'a> {
    /// `None` for a body over [`MAX_BODY`], shorter than [`RECORDS`], or
    /// with a record that is empty, over [`MAX_RECORD`], or cut short.
    /// Never panics.
    pub fn parse(body: &'a [u8]) -> Option<Self> {
        if body.len() > MAX_BODY || body.len() < RECORDS {
            return None;
        }
        let head: &[u8; HEAD] = body[..HEAD].try_into().ok()?;
        let from = u64::from_le_bytes(body[HEAD..RECORDS].try_into().ok()?);
        let batch = Self {
            head,
            from,
            records: &body[RECORDS..],
        };
        let mut rest = batch.records;
        while !rest.is_empty() {
            rest = next(rest)?.1;
        }
        Some(batch)
    }

    /// The records' payloads, in order.
    pub fn records(&self) -> impl Iterator<Item = &'a [u8]> + 'a {
        let mut rest = self.records;
        core::iter::from_fn(move || {
            let (payload, after) = next(rest)?;
            rest = after;
            Some(payload)
        })
    }
}

fn next(bytes: &[u8]) -> Option<(&[u8], &[u8])> {
    let len = u32::from_le_bytes(bytes.get(..4)?.try_into().ok()?) as usize;
    if len == 0 || len > MAX_RECORD {
        return None;
    }
    let payload = bytes.get(4..4 + len)?;
    Some((payload, &bytes[4 + len..]))
}

/// Writes a batch's start, `head` and `from`, into `out`; returns where
/// the records go. `None` if `out` is shorter than [`RECORDS`].
pub fn start(out: &mut [u8], head: &[u8; HEAD], from: u64) -> Option<usize> {
    out.get_mut(..HEAD)?.copy_from_slice(head);
    out.get_mut(HEAD..RECORDS)?
        .copy_from_slice(&from.to_le_bytes());
    Some(RECORDS)
}

/// Appends `payload` at `at`, within [`MAX_BODY`]; returns the new end, or
/// `None` if it does not fit or is not a record's length.
pub fn push(out: &mut [u8], at: usize, payload: &[u8]) -> Option<usize> {
    if payload.is_empty() || payload.len() > MAX_RECORD {
        return None;
    }
    let end = at.checked_add(4 + payload.len())?;
    if end > MAX_BODY {
        return None;
    }
    out.get_mut(at..at + 4)?
        .copy_from_slice(&(payload.len() as u32).to_le_bytes());
    out.get_mut(at + 4..end)?.copy_from_slice(payload);
    Some(end)
}

/// The report the `evidence` service sends `init` while the collector
/// takes no batch: `silent` and the seconds since it last took one. `init`
/// turns it into a `SERVICE` event for `trust`.
pub fn silent_report(seconds: u32) -> [u8; 10] {
    let mut out = [0u8; 10];
    out[..6].copy_from_slice(b"silent");
    out[6..].copy_from_slice(&seconds.to_le_bytes());
    out
}

/// The seconds in a [`silent_report`]; `None` for anything else.
pub fn parse_silent(msg: &[u8]) -> Option<u32> {
    match msg {
        [b's', b'i', b'l', b'e', b'n', b't', s @ ..] => {
            Some(u32::from_le_bytes((*s).try_into().ok()?))
        }
        _ => None,
    }
}

/// The collector's answer, `<boot> <count>`; `None` for anything else.
pub fn parse_answer(answer: &[u8]) -> Option<(u32, u64)> {
    let text = core::str::from_utf8(answer).ok()?;
    let (boot, count) = text.split_once(' ')?;
    let digits = |s: &str| !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit());
    if !digits(boot) || !digits(count) {
        return None;
    }
    Some((boot.parse().ok()?, count.parse().ok()?))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn batch(records: &[&[u8]]) -> ([u8; MAX_BODY], usize) {
        let mut out = [0u8; MAX_BODY];
        let mut at = start(&mut out, &[7; HEAD], 3).unwrap();
        for r in records {
            at = push(&mut out, at, r).unwrap();
        }
        (out, at)
    }

    #[test]
    fn a_batch_round_trips() {
        let (out, n) = batch(&[b"one", b"two two"]);
        let b = Batch::parse(&out[..n]).unwrap();
        assert_eq!((b.head, b.from), (&[7; HEAD], 3));
        assert!(b.records().eq([&b"one"[..], b"two two"]));
        let empty = Batch::parse(&out[..RECORDS]).unwrap();
        assert_eq!(empty.records().count(), 0);
    }

    #[test]
    fn a_malformed_batch_is_refused() {
        let (mut out, n) = batch(&[b"one"]);
        assert_eq!(Batch::parse(&out[..RECORDS - 1]), None);
        assert_eq!(Batch::parse(&out[..n - 1]), None, "cut short");
        out[RECORDS..RECORDS + 4].copy_from_slice(&0u32.to_le_bytes());
        assert_eq!(Batch::parse(&out[..n]), None, "empty record");
        out[RECORDS..RECORDS + 4].copy_from_slice(&(MAX_RECORD as u32 + 1).to_le_bytes());
        assert_eq!(Batch::parse(&out[..n]), None, "too long");
        assert_eq!(Batch::parse(&[0; MAX_BODY + 1]), None);
    }

    #[test]
    fn push_keeps_within_the_body() {
        let mut out = [0u8; MAX_BODY];
        assert_eq!(push(&mut out, 0, b""), None);
        assert_eq!(push(&mut out, 0, &[1; MAX_RECORD + 1]), None);
        assert_eq!(push(&mut out, MAX_BODY - 4, b"x"), None);
        assert_eq!(push(&mut out, MAX_BODY - 5, b"x"), Some(MAX_BODY));
    }

    #[test]
    fn silent_reports() {
        assert_eq!(parse_silent(&silent_report(125)), Some(125));
        assert_eq!(parse_silent(b"silent"), None);
        assert_eq!(parse_silent(b"full\x50"), None);
    }

    #[test]
    fn answers() {
        assert_eq!(parse_answer(b"3 1200"), Some((3, 1200)));
        for bad in [
            &b""[..],
            b"3",
            b"3 ",
            b" 3",
            b"3 -1",
            b"3 1 2",
            b"99999999999 1",
        ] {
            assert_eq!(parse_answer(bad), None, "{bad:?}");
        }
    }
}
