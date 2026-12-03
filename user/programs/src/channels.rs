//! Durable channels between agents (#380; tenants.md, "Durable channels";
//! D-042). One stream per channel (sender, receiver) in the runtime's own
//! namespace, so in its tenant's: segments `ch/<from>/<to>/<n>` of at most
//! [`SEGMENT`] `PMSG` records, and `ch/<from>/<to>/ack`, how many of the
//! channel's messages are acknowledged. Only the runtime writes them.
//!
//! A message's number is its place in its channel: segment `n` holds
//! numbers `64 n` to `64 n + 63`, so the number names the segment and the
//! record in it. `send` appends the record (one store commit); at most
//! [`MAX_UNACKED`] a channel are not yet acknowledged, and a full channel
//! refuses. `receive` gives the oldest message not yet delivered after the
//! acknowledged ones, taking the receiver's channels in turn, without
//! removing it; how far each channel is delivered is kept in memory only.
//! `ack` acknowledges every message of a channel up to a number (never past
//! the last delivered), rewrites `ack`, and deletes every segment now wholly
//! acknowledged. `load` finds the channels by listing `ch/`: what was not
//! acknowledged comes again, with the same number (at least once, never
//! exactly once), and the receiver discards a repeat by its number. A
//! record that does not decode can never be delivered: it is taken as
//! acknowledged, at load and by the `ack` of the message before it, so
//! such records never fill a channel (M6.10 review R14).
//!
//! A record of format 2 (#381) also carries the message's [`Link`]: its
//! correlation, causation, and depth, and the audit sequence of its
//! `message` intent, all set by the runtime. Format 1 records (#380) are
//! still read, with none.

use alloc::collections::VecDeque;
use alloc::vec::Vec;

use pharos_proto::agents::MAX_MESSAGE;
use pharos_proto::manifest::MAX_DEPTH;
use pharos_proto::trace::{Cause, Trace};
use pharos_proto::trust::valid_name;

use crate::tasks::{Files, StoreFailed};

/// Most messages of one channel not yet acknowledged (the M3.7 bound).
pub const MAX_UNACKED: u64 = 8;
/// Records a segment holds.
pub const SEGMENT: u64 = 64;
/// Where the channels are, in the runtime's namespace.
pub const DIR: &[u8] = b"ch/";
const MAGIC: &[u8; 4] = b"PMSG";
const FORMAT: u8 = 2;
/// #380's records, without a [`Link`].
const FORMAT_1: u8 = 1;
const ACK_MAGIC: &[u8; 4] = b"PACK";
const ACK_FORMAT: u8 = 1;
/// A [`Link`] in a record: correlation, the cause's kind and value,
/// depth, and the intent's sequence.
const LINK: usize = 4 + 1 + 8 + 1 + 8;
/// The largest message record: magic, format, a 32-byte name with its
/// length, kind, its [`Link`], length, and 1 KiB.
pub const MAX_RECORD: usize = 4 + 1 + 1 + 32 + 1 + LINK + 4 + MAX_MESSAGE as usize;

/// Streams of records, beside whole files.
pub trait Streams: Files {
    /// Appends `record` (1 to `pharos_proto::store::MAX_RECORD` bytes) to
    /// the stream at `path`, making it if there is none: its number in the
    /// stream, from 0.
    fn append(&mut self, path: &[u8], record: &[u8]) -> Result<u64, StoreFailed>;
    /// The stream's records from number `from` on; none if there is no
    /// such stream.
    fn records(&mut self, path: &[u8], from: u64) -> Result<Vec<Vec<u8>>, StoreFailed>;
}

/// Where a message is in its chain (#381), as the runtime set it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Link {
    pub trace: Trace,
    /// The audit sequence of its `message` intent: the cause of what its
    /// receiver sends next.
    pub sequence: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Message {
    /// Its number in its channel.
    pub number: u64,
    pub from: Vec<u8>,
    pub kind: u8,
    pub bytes: Vec<u8>,
    /// `None` for a format 1 record (#380).
    pub link: Option<Link>,
}

/// Why a request was refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    /// The channel holds [`MAX_UNACKED`] unacknowledged messages.
    Full,
    /// An acknowledgement past the last message delivered.
    Past,
    /// The store did not do what was asked.
    Store,
}

/// A message record: `PMSG`, format 2, the sender's name (length
/// first), kind, the [`Link`] (correlation u32, the cause's kind (0 none,
/// 1 a task, 2 a message) and value u64, depth u8, the intent's sequence
/// u64), length (u32), and the bytes.
pub fn encode(from: &[u8], kind: u8, link: &Link, bytes: &[u8]) -> Vec<u8> {
    let mut r = Vec::with_capacity(11 + LINK + from.len() + bytes.len());
    r.extend_from_slice(MAGIC);
    r.push(FORMAT);
    r.push(from.len() as u8);
    r.extend_from_slice(from);
    r.push(kind);
    let t = &link.trace;
    r.extend_from_slice(&t.correlation.to_le_bytes());
    let (tag, cause) = match t.cause {
        None => (0, 0),
        Some(Cause::Task(id)) => (1, u64::from(id)),
        Some(Cause::Message(seq)) => (2, seq),
    };
    r.push(tag);
    r.extend_from_slice(&cause.to_le_bytes());
    r.push(t.depth.min(MAX_DEPTH) as u8);
    r.extend_from_slice(&link.sequence.to_le_bytes());
    r.extend_from_slice(&(bytes.len() as u32).to_le_bytes());
    r.extend_from_slice(bytes);
    r
}

fn u64_of(b: &[u8]) -> Option<u64> {
    Some(u64::from_le_bytes(b.try_into().ok()?))
}

/// A record's [`Link`] and what follows it.
fn link(rest: &[u8]) -> Option<(Link, &[u8])> {
    let b = rest.get(..LINK)?;
    let correlation = u32::from_le_bytes(b[..4].try_into().ok()?);
    let value = u64_of(&b[5..13])?;
    let cause = match b[4] {
        0 => None,
        1 => Some(Cause::Task(u32::try_from(value).ok()?)),
        2 => Some(Cause::Message(value)),
        _ => return None,
    };
    let depth = u32::from(b[13]);
    let sequence = u64_of(&b[14..22])?;
    (depth <= MAX_DEPTH).then_some(())?;
    let trace = Trace {
        correlation,
        cause,
        depth,
    };
    Some((Link { trace, sequence }, &rest[LINK..]))
}

/// A decoded record: the sender, kind, link (none in format 1), and
/// bytes.
pub type Decoded = (Vec<u8>, u8, Option<Link>, Vec<u8>);

/// What a record holds, if it is exactly one, of format 2 or 1.
pub fn decode(record: &[u8]) -> Option<Decoded> {
    let rest = record.strip_prefix(MAGIC)?;
    let (&format, rest) = rest.split_first()?;
    let (&n, rest) = rest.split_first()?;
    let from = rest.get(..usize::from(n)).filter(|f| valid_name(f))?;
    let rest = &rest[usize::from(n)..];
    let (&kind, rest) = rest.split_first()?;
    let (link, rest) = match format {
        FORMAT => link(rest).map(|(l, rest)| (Some(l), rest))?,
        FORMAT_1 => (None, rest),
        _ => return None,
    };
    let len = u32::from_le_bytes(rest.get(..4)?.try_into().ok()?);
    let bytes = &rest[4..];
    (len <= MAX_MESSAGE && bytes.len() == len as usize)
        .then(|| (from.to_vec(), kind, link, bytes.to_vec()))
}

fn base(from: &[u8], to: &[u8]) -> Vec<u8> {
    [DIR, from, b"/", to, b"/"].concat()
}

/// `ch/<from>/<to>/<segment>`.
pub fn segment_path(from: &[u8], to: &[u8], segment: u64) -> Vec<u8> {
    let mut p = base(from, to);
    let mut digits = [0u8; 20];
    let mut i = digits.len();
    let mut v = segment;
    loop {
        i -= 1;
        digits[i] = b'0' + (v % 10) as u8;
        v /= 10;
        if v == 0 {
            break;
        }
    }
    p.extend_from_slice(&digits[i..]);
    p
}

/// `ch/<from>/<to>/ack`.
pub fn ack_path(from: &[u8], to: &[u8]) -> Vec<u8> {
    [&base(from, to)[..], b"ack"].concat()
}

fn encode_ack(acked: u64) -> Vec<u8> {
    [&ACK_MAGIC[..], &[ACK_FORMAT], &acked.to_le_bytes()].concat()
}

fn decode_ack(b: &[u8]) -> Option<u64> {
    let rest = b.strip_prefix(ACK_MAGIC)?.strip_prefix(&[ACK_FORMAT])?;
    Some(u64::from_le_bytes(rest.try_into().ok()?))
}

/// A segment's number from its last path part: decimal digits only.
fn segment_number(s: &[u8]) -> Option<u64> {
    if s.is_empty() || s.len() > 19 || !s.iter().all(u8::is_ascii_digit) {
        return None;
    }
    Some(s.iter().fold(0, |v, d| v * 10 + u64::from(d - b'0')))
}

/// `ch/<from>/<to>/<last>` split, if both names are agent names.
fn split(name: &[u8]) -> Option<(&[u8], &[u8], &[u8])> {
    let rest = name.strip_prefix(DIR)?;
    let mut parts = rest.splitn(3, |&b| b == b'/');
    let (from, to, last) = (parts.next()?, parts.next()?, parts.next()?);
    (valid_name(from) && valid_name(to)).then_some((from, to, last))
}

struct Channel {
    from: Vec<u8>,
    to: Vec<u8>,
    /// Every number below it is acknowledged.
    acked: u64,
    /// The next number sent.
    next: u64,
    /// Every number below it was delivered since the receiver last
    /// started over: in memory only.
    delivered: u64,
    /// The lowest segment that may still be on the store.
    low: u64,
    /// The unacknowledged messages, in order.
    waiting: VecDeque<Message>,
    /// A send's answer was lost: read again before the next send.
    stale: bool,
}

impl Channel {
    fn new(from: &[u8], to: &[u8]) -> Self {
        Self {
            from: from.to_vec(),
            to: to.to_vec(),
            acked: 0,
            next: 0,
            delivered: 0,
            low: 0,
            waiting: VecDeque::new(),
            stale: false,
        }
    }

    /// Numbers from `acked` on with no message waiting, below the next a
    /// message waits at (or [`Self::next`]): records that did not decode,
    /// which can never be delivered, so they are taken as acknowledged
    /// rather than counted against [`MAX_UNACKED`] for ever (M6.10 review
    /// R14). Never on a stale channel, whose gaps may be messages not yet
    /// read again.
    fn skip_undecoded(&self, mut acked: u64) -> u64 {
        if self.stale {
            return acked;
        }
        while acked < self.next && !self.waiting.iter().any(|m| m.number == acked) {
            acked += 1;
        }
        acked
    }

    /// The channel as the store holds it, given its names there. Wholly
    /// acknowledged segments a crash left are deleted (a failure leaves
    /// them for later). A record that does not decode is skipped, though
    /// it keeps its number; those at the front are taken as acknowledged
    /// ([`Self::skip_undecoded`]), so the next `ack` stores them so.
    fn load(
        f: &mut impl Streams,
        from: &[u8],
        to: &[u8],
        names: &[Vec<u8>],
    ) -> Result<Self, StoreFailed> {
        let mut c = Self::new(from, to);
        // An unreadable `ack` acknowledges nothing: messages come again,
        // never lost.
        c.acked = f
            .read(&ack_path(from, to))?
            .as_deref()
            .and_then(decode_ack)
            .unwrap_or(0);
        c.next = c.acked;
        c.delivered = c.acked;
        c.low = c.acked / SEGMENT;
        let mut segments: Vec<u64> = names
            .iter()
            .filter_map(|n| split(n).and_then(|(_, _, last)| segment_number(last)))
            .collect();
        segments.sort_unstable();
        let mut lowest = None;
        for s in segments {
            let path = segment_path(from, to, s);
            let first = s.saturating_mul(SEGMENT);
            if first.saturating_add(SEGMENT) <= c.acked {
                if f.delete(&path).is_err() {
                    lowest.get_or_insert(s);
                }
                continue;
            }
            lowest.get_or_insert(s);
            let start = c.acked.saturating_sub(first);
            for (k, r) in f.records(&path, start)?.into_iter().enumerate() {
                let number = first + start + k as u64;
                c.next = c.next.max(number + 1);
                if let Some((from, kind, link, bytes)) = decode(&r) {
                    c.waiting.push_back(Message {
                        number,
                        from,
                        kind,
                        bytes,
                        link,
                    });
                }
            }
        }
        c.low = lowest.map_or(c.low, |l: u64| l.min(c.low));
        c.acked = c.skip_undecoded(c.acked);
        c.delivered = c.acked;
        Ok(c)
    }
}

/// Every channel of one runtime.
#[derive(Default)]
pub struct Channels {
    list: Vec<Channel>,
    /// Where the next `receive` starts looking, so channels take turns.
    turn: usize,
}

impl Channels {
    /// Every channel on the store, under [`DIR`].
    pub fn load(f: &mut impl Streams) -> Result<Self, StoreFailed> {
        let names = f.list(DIR)?;
        let mut pairs: Vec<(Vec<u8>, Vec<u8>)> = Vec::new();
        for n in &names {
            if let Some((from, to, _)) = split(n)
                && !pairs.iter().any(|(a, b)| a == from && b == to)
            {
                pairs.push((from.to_vec(), to.to_vec()));
            }
        }
        let mut list = Vec::new();
        for (from, to) in pairs {
            let prefix = base(&from, &to);
            let mine: Vec<Vec<u8>> = names
                .iter()
                .filter(|n| n.starts_with(&prefix))
                .cloned()
                .collect();
            list.push(Channel::load(f, &from, &to, &mine)?);
        }
        Ok(Self { list, turn: 0 })
    }

    fn find(&self, from: &[u8], to: &[u8]) -> Option<usize> {
        self.list.iter().position(|c| c.from == from && c.to == to)
    }

    /// The channel's index, read again from the store if a send's answer
    /// was lost, made if there is none.
    fn fresh(&mut self, f: &mut impl Streams, from: &[u8], to: &[u8]) -> Result<usize, Error> {
        let Some(i) = self.find(from, to) else {
            self.list.push(Channel::new(from, to));
            return Ok(self.list.len() - 1);
        };
        if self.list[i].stale {
            let names = f.list(&base(from, to)).map_err(|_| Error::Store)?;
            let mut c = Channel::load(f, from, to, &names).map_err(|_| Error::Store)?;
            c.delivered = self.list[i].delivered.clamp(c.acked, c.next);
            self.list[i] = c;
        }
        Ok(i)
    }

    /// Whether `from` may send one more to `to` now.
    pub fn has_room(
        &mut self,
        f: &mut impl Streams,
        from: &[u8],
        to: &[u8],
    ) -> Result<bool, Error> {
        let i = self.fresh(f, from, to)?;
        let c = &self.list[i];
        Ok(c.next - c.acked < MAX_UNACKED)
    }

    /// Appends a message to the channel, with its `link` (#381): its
    /// number. Nothing is kept if the store refused; if its answer was
    /// lost the message may be there, and is then delivered (at least
    /// once).
    pub fn send(
        &mut self,
        f: &mut impl Streams,
        from: &[u8],
        to: &[u8],
        kind: u8,
        link: Link,
        bytes: &[u8],
    ) -> Result<u64, Error> {
        let i = self.fresh(f, from, to)?;
        let c = &mut self.list[i];
        if c.next - c.acked >= MAX_UNACKED {
            return Err(Error::Full);
        }
        let segment = c.next / SEGMENT;
        let record = encode(from, kind, &link, bytes);
        match f.append(&segment_path(from, to, segment), &record) {
            Ok(k) => {
                let number = segment * SEGMENT + k;
                // Not where it was expected: read the channel again first.
                c.stale = number != c.next;
                c.next = number + 1;
                c.waiting.push_back(Message {
                    number,
                    from: from.to_vec(),
                    kind,
                    bytes: bytes.to_vec(),
                    link: Some(link),
                });
                Ok(number)
            }
            Err(StoreFailed) => {
                c.stale = true;
                Err(Error::Store)
            }
        }
    }

    /// The oldest message not yet delivered to `to`, its channels taken in
    /// turn; kept until acknowledged.
    pub fn receive(&mut self, to: &[u8]) -> Option<Message> {
        let n = self.list.len();
        for k in 0..n {
            let i = (self.turn + k) % n;
            let c = &mut self.list[i];
            if c.to != to {
                continue;
            }
            if let Some(m) = c.waiting.iter().find(|m| m.number >= c.delivered) {
                c.delivered = m.number + 1;
                self.turn = i + 1;
                return Some(m.clone());
            }
        }
        None
    }

    /// Acknowledges every message from `from` to `to` up to `number`: the
    /// count is stored first, then every segment now wholly acknowledged
    /// is deleted (one the store keeps is deleted by a later `ack` or the
    /// next `load`). One already acknowledged is no change.
    pub fn ack(
        &mut self,
        f: &mut impl Streams,
        from: &[u8],
        to: &[u8],
        number: u64,
    ) -> Result<(), Error> {
        let i = self.find(from, to).ok_or(Error::Past)?;
        let c = &mut self.list[i];
        if number < c.acked {
            return Ok(());
        }
        if number >= c.delivered {
            return Err(Error::Past);
        }
        // With the records after it that did not decode (R14).
        let acked = c.skip_undecoded(number + 1);
        f.write(&ack_path(from, to), &encode_ack(acked))
            .map_err(|_| Error::Store)?;
        c.acked = acked;
        c.delivered = c.delivered.max(acked);
        c.waiting.retain(|m| m.number >= acked);
        while (c.low + 1) * SEGMENT <= acked {
            if f.delete(&segment_path(from, to, c.low)).is_err() {
                break;
            }
            c.low += 1;
        }
        Ok(())
    }

    /// `to` starts over (an attempt of it ended): what it was given and did
    /// not acknowledge comes again.
    pub fn rewind(&mut self, to: &[u8]) {
        for c in self.list.iter_mut().filter(|c| c.to == to) {
            c.delivered = c.acked;
        }
    }

    /// Unacknowledged messages of a channel.
    pub fn unacked(&self, from: &[u8], to: &[u8]) -> u64 {
        self.find(from, to)
            .map_or(0, |i| self.list[i].next - self.list[i].acked)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::collections::BTreeMap;

    /// A link the tests send with.
    const L: Link = Link {
        trace: Trace {
            correlation: 3,
            cause: Some(Cause::Task(3)),
            depth: 1,
        },
        sequence: 40,
    };

    /// Files and streams in memory. After `left` more writes, appends, or
    /// deletes, every one fails: the store "crashed" there.
    #[derive(Default, Clone)]
    struct Mem {
        files: BTreeMap<Vec<u8>, Vec<u8>>,
        streams: BTreeMap<Vec<u8>, Vec<Vec<u8>>>,
        left: Option<usize>,
        /// The next append is kept, but its answer is lost.
        lose: bool,
    }

    impl Mem {
        fn spend(&mut self) -> Result<(), StoreFailed> {
            match &mut self.left {
                Some(0) => Err(StoreFailed),
                Some(n) => {
                    *n -= 1;
                    Ok(())
                }
                None => Ok(()),
            }
        }
        fn names(&self) -> Vec<Vec<u8>> {
            self.files
                .keys()
                .chain(self.streams.keys())
                .cloned()
                .collect()
        }
    }

    impl Files for Mem {
        fn write(&mut self, path: &[u8], bytes: &[u8]) -> Result<(), StoreFailed> {
            self.spend()?;
            self.files.insert(path.to_vec(), bytes.to_vec());
            Ok(())
        }
        fn read(&mut self, path: &[u8]) -> Result<Option<Vec<u8>>, StoreFailed> {
            Ok(self.files.get(path).cloned())
        }
        fn delete(&mut self, path: &[u8]) -> Result<(), StoreFailed> {
            self.spend()?;
            self.files.remove(path);
            self.streams.remove(path);
            Ok(())
        }
        fn list(&mut self, prefix: &[u8]) -> Result<Vec<Vec<u8>>, StoreFailed> {
            let mut all = self.names();
            all.retain(|k| k.starts_with(prefix));
            all.sort();
            Ok(all)
        }
    }

    impl Streams for Mem {
        fn append(&mut self, path: &[u8], record: &[u8]) -> Result<u64, StoreFailed> {
            assert!((1..=pharos_proto::store::MAX_RECORD as usize).contains(&record.len()));
            self.spend()?;
            let s = self.streams.entry(path.to_vec()).or_default();
            s.push(record.to_vec());
            if core::mem::take(&mut self.lose) {
                return Err(StoreFailed);
            }
            Ok(s.len() as u64 - 1)
        }
        fn records(&mut self, path: &[u8], from: u64) -> Result<Vec<Vec<u8>>, StoreFailed> {
            Ok(self
                .streams
                .get(path)
                .map(|s| s.iter().skip(from as usize).cloned().collect())
                .unwrap_or_default())
        }
    }

    fn got(c: &mut Channels, to: &[u8]) -> Option<(u64, Vec<u8>, u8, Vec<u8>)> {
        c.receive(to).map(|m| (m.number, m.from, m.kind, m.bytes))
    }

    fn m(n: u64, from: &str, kind: u8, text: &str) -> Option<(u64, Vec<u8>, u8, Vec<u8>)> {
        Some((n, from.into(), kind, text.into()))
    }

    #[test]
    fn records_round_trip_and_fit_the_store() {
        let big = [7u8; MAX_MESSAGE as usize];
        let name = [b'a'; 32];
        let r = encode(&name, 9, &L, &big);
        assert_eq!(r.len(), MAX_RECORD);
        assert_eq!(decode(&r), Some((name.to_vec(), 9, Some(L), big.to_vec())));
        // `APPEND_BUFFER` takes the largest message record (#380).
        assert!(MAX_RECORD as u64 <= pharos_proto::store::MAX_RECORD);
        assert_eq!(
            pharos_proto::store::MAX_RECORD as usize,
            pharos_store::MAX_RECORD
        );
        let r = encode(b"talker", 1, &L, b"");
        assert_eq!(
            decode(&r),
            Some((b"talker".to_vec(), 1, Some(L), Vec::new()))
        );
        // Every cause and depth round trips.
        for (cause, depth) in [
            (None, 0),
            (Some(Cause::Task(u32::MAX)), MAX_DEPTH),
            (Some(Cause::Message(u64::MAX)), 5),
        ] {
            let l = Link {
                trace: Trace {
                    correlation: u32::MAX,
                    cause,
                    depth,
                },
                sequence: u64::MAX,
            };
            let r = encode(b"talker", 1, &l, b"x");
            assert_eq!(decode(&r).and_then(|d| d.2), Some(l));
        }
        // Cut at every byte, a byte more, another magic or format, a bad
        // name, cause kind, depth, or task, or over 1 KiB: refused.
        let r = encode(b"talker", 1, &L, b"hello");
        for n in 0..r.len() {
            assert_eq!(decode(&r[..n]), None, "cut at {n}");
        }
        assert_eq!(decode(&[&r[..], b"x"].concat()), None);
        let task_cause = |b: &mut Vec<u8>| {
            b[17] = 1;
            b[22] = 1;
        };
        for (at, v) in [(0, b'X'), (4, 3), (4, 0), (6, b'.'), (17, 3), (26, 33)] {
            let mut bad = r.clone();
            bad[at] = v;
            assert_eq!(decode(&bad), None, "byte {at}");
        }
        let mut bad = r.clone();
        task_cause(&mut bad);
        assert_eq!(decode(&bad), None, "a task past u32");
        let over = encode(b"a", 1, &L, &[0; MAX_MESSAGE as usize + 1]);
        assert_eq!(decode(&over), None);
        // Fuzzed: changed and cut records never panic, and what decodes
        // holds its bounds.
        let mut x = 0x2545_f491_4f6c_dd1du64;
        for _ in 0..50_000 {
            let mut b = r.clone();
            for _ in 0..1 + x % 3 {
                x ^= x << 13;
                x ^= x >> 7;
                x ^= x << 17;
                let i = (x as usize >> 8) % b.len();
                b[i] = x as u8;
            }
            let cut = (x as usize >> 20) % (b.len() + 1);
            if let Some((from, _, link, bytes)) = decode(&b[..cut]) {
                assert!(valid_name(&from) && bytes.len() <= MAX_MESSAGE as usize);
                assert!(link.is_none_or(|l| l.trace.depth <= MAX_DEPTH));
            }
        }
        assert_eq!(segment_path(b"a", b"b", 0), b"ch/a/b/0");
        assert_eq!(segment_path(b"a", b"b", 1234), b"ch/a/b/1234");
        assert_eq!(ack_path(b"a", b"b"), b"ch/a/b/ack");
        // The longest path fits the store's 80 bytes for a client: an
        // 11-digit segment, past 6 * 10^12 messages on one channel.
        let longest = segment_path(&name, &name, 99_999_999_999);
        assert!(
            longest.len() <= pharos_proto::store::MAX_CLIENT_PATH,
            "{}",
            longest.len()
        );
    }

    /// A format 1 record (#380): magic, format, sender, kind, length, and
    /// the bytes.
    fn format_1(from: &[u8], kind: u8, bytes: &[u8]) -> Vec<u8> {
        [
            &MAGIC[..],
            &[FORMAT_1, from.len() as u8],
            from,
            &[kind],
            &(bytes.len() as u32).to_le_bytes(),
            bytes,
        ]
        .concat()
    }

    #[test]
    fn format_1_records_are_still_read() {
        let r = format_1(b"talker", 4, b"old");
        assert_eq!(
            decode(&r),
            Some((b"talker".to_vec(), 4, None, b"old".to_vec()))
        );
        for n in 0..r.len() {
            assert_eq!(decode(&r[..n]), None, "cut at {n}");
        }
        // A channel #380 left on the store: its messages come, without a
        // link, beside new ones, which carry theirs.
        let mut f = Mem::default();
        f.streams.insert(
            segment_path(b"talker", b"hearer", 0),
            alloc::vec![
                format_1(b"talker", 1, b"one"),
                format_1(b"talker", 2, b"two")
            ],
        );
        let mut c = Channels::load(&mut f).unwrap();
        assert_eq!(c.send(&mut f, b"talker", b"hearer", 3, L, b"new"), Ok(2));
        let got: Vec<(u64, Option<Link>)> = core::iter::from_fn(|| c.receive(b"hearer"))
            .map(|m| (m.number, m.link))
            .collect();
        assert_eq!(got, [(0, None), (1, None), (2, Some(L))]);
        // And read again from the store after a restart.
        let mut c = Channels::load(&mut f).unwrap();
        let links: Vec<Option<Link>> = core::iter::from_fn(|| c.receive(b"hearer"))
            .map(|m| m.link)
            .collect();
        assert_eq!(links, [None, None, Some(L)]);
    }

    #[test]
    fn delivered_in_order_kept_until_acknowledged() {
        let (mut f, mut c) = (Mem::default(), Channels::default());
        for (k, t) in [(1, "one"), (2, "two"), (3, "three")] {
            assert!(
                c.send(&mut f, b"talker", b"hearer", k, L, t.as_bytes())
                    .is_ok()
            );
        }
        assert_eq!(got(&mut c, b"hearer"), m(0, "talker", 1, "one"));
        assert_eq!(got(&mut c, b"hearer"), m(1, "talker", 2, "two"));
        assert_eq!(got(&mut c, b"talker"), None, "nothing for the sender");
        // Past the last delivered is refused, and changes nothing.
        assert_eq!(c.ack(&mut f, b"talker", b"hearer", 2), Err(Error::Past));
        assert_eq!(c.ack(&mut f, b"nobody", b"hearer", 0), Err(Error::Past));
        assert_eq!(c.unacked(b"talker", b"hearer"), 3);
        assert_eq!(c.ack(&mut f, b"talker", b"hearer", 0), Ok(()));
        assert_eq!(c.unacked(b"talker", b"hearer"), 2);
        assert_eq!(
            c.ack(&mut f, b"talker", b"hearer", 0),
            Ok(()),
            "again: no change"
        );
        // The receiver starts over: two comes again, with its number.
        c.rewind(b"hearer");
        assert_eq!(got(&mut c, b"hearer"), m(1, "talker", 2, "two"));
        assert_eq!(got(&mut c, b"hearer"), m(2, "talker", 3, "three"));
        assert_eq!(got(&mut c, b"hearer"), None);
        assert_eq!(c.ack(&mut f, b"talker", b"hearer", 2), Ok(()));
        c.rewind(b"hearer");
        assert_eq!(got(&mut c, b"hearer"), None, "all acknowledged");
        assert_eq!(f.files[&ack_path(b"talker", b"hearer")], encode_ack(3));
    }

    #[test]
    fn a_full_channel_refuses_until_acknowledged() {
        let (mut f, mut c) = (Mem::default(), Channels::default());
        for k in 0..MAX_UNACKED as u8 {
            assert_eq!(
                c.send(&mut f, b"talker", b"hearer", k, L, b"x"),
                Ok(u64::from(k))
            );
        }
        assert_eq!(c.has_room(&mut f, b"talker", b"hearer"), Ok(false));
        assert_eq!(
            c.send(&mut f, b"talker", b"hearer", 99, L, b"x"),
            Err(Error::Full)
        );
        assert_eq!(
            c.has_room(&mut f, b"spammer", b"hearer"),
            Ok(true),
            "another channel"
        );
        assert_eq!(c.has_room(&mut f, b"talker", b"other"), Ok(true));
        // Receiving makes no room; acknowledging does.
        assert_eq!(got(&mut c, b"hearer"), m(0, "talker", 0, "x"));
        assert_eq!(
            c.send(&mut f, b"talker", b"hearer", 99, L, b"x"),
            Err(Error::Full)
        );
        assert_eq!(c.ack(&mut f, b"talker", b"hearer", 0), Ok(()));
        assert_eq!(c.send(&mut f, b"talker", b"hearer", 50, L, b"x"), Ok(8));
        let kinds: Vec<u8> = core::iter::from_fn(|| c.receive(b"hearer"))
            .map(|m| m.kind)
            .collect();
        assert_eq!(kinds, [1, 2, 3, 4, 5, 6, 7, 50], "nothing refused was kept");
    }

    #[test]
    fn a_receivers_channels_take_turns() {
        let (mut f, mut c) = (Mem::default(), Channels::default());
        for _ in 0..3 {
            c.send(&mut f, b"a", b"r", 1, L, b"a").unwrap();
            c.send(&mut f, b"b", b"r", 2, L, b"b").unwrap();
        }
        let from: Vec<Vec<u8>> = core::iter::from_fn(|| c.receive(b"r"))
            .map(|m| m.from)
            .collect();
        assert_eq!(
            from,
            [b"a", b"b", b"a", b"b", b"a", b"b"].map(|n| n.to_vec())
        );
    }

    #[test]
    fn wholly_acknowledged_segments_are_deleted() {
        let (mut f, mut c) = (Mem::default(), Channels::default());
        let seg = |n| segment_path(b"a", b"b", n);
        let mut sent = 0u64;
        // Two and a half segments, never more than 8 waiting.
        while sent < 2 * SEGMENT + 32 {
            for _ in 0..MAX_UNACKED {
                assert_eq!(c.send(&mut f, b"a", b"b", 0, L, b"m"), Ok(sent));
                sent += 1;
            }
            let mut last = 0;
            while let Some(m) = c.receive(b"b") {
                last = m.number;
            }
            assert_eq!(c.ack(&mut f, b"a", b"b", last), Ok(()));
            // Only the segment still being written is kept.
            let segments: Vec<&Vec<u8>> = f.streams.keys().collect();
            let want = if sent % SEGMENT == 0 {
                Vec::new()
            } else {
                alloc::vec![seg(sent / SEGMENT)]
            };
            assert_eq!(segments, want.iter().collect::<Vec<_>>(), "after {sent}");
        }
        assert!(!f.streams.contains_key(&seg(0)) && !f.streams.contains_key(&seg(1)));
        assert_eq!(f.streams[&seg(2)].len(), 32);
        // A segment is kept while one of its messages is not acknowledged.
        c.send(&mut f, b"a", b"b", 0, L, b"m").unwrap();
        assert_eq!(f.streams[&seg(2)].len(), 33);
        let n = c.receive(b"b").unwrap().number;
        assert_eq!(n, 2 * SEGMENT + 32);
        assert_eq!(c.ack(&mut f, b"a", b"b", n), Ok(()));
        assert!(f.streams.contains_key(&seg(2)));
        assert_eq!(f.files[&ack_path(b"a", b"b")], encode_ack(n + 1));
    }

    #[test]
    fn a_restart_keeps_what_was_not_acknowledged() {
        let (mut f, mut c) = (Mem::default(), Channels::default());
        for k in 0..5 {
            c.send(&mut f, b"talker", b"hearer", k, L, b"m").unwrap();
        }
        c.send(&mut f, b"spammer", b"other", 9, L, b"s").unwrap();
        for _ in 0..3 {
            c.receive(b"hearer").unwrap();
        }
        c.ack(&mut f, b"talker", b"hearer", 0).unwrap();
        // The runtime restarts: delivered but not acknowledged comes again,
        // with the same numbers, and sending goes on after them.
        let mut c = Channels::load(&mut f).unwrap();
        assert_eq!(c.unacked(b"talker", b"hearer"), 4);
        for n in 1..5 {
            assert_eq!(got(&mut c, b"hearer"), m(n, "talker", n as u8, "m"));
        }
        assert_eq!(got(&mut c, b"hearer"), None);
        assert_eq!(got(&mut c, b"other"), m(0, "spammer", 9, "s"));
        assert_eq!(c.send(&mut f, b"talker", b"hearer", 5, L, b"m"), Ok(5));
        // Everything acknowledged and a segment gone: numbers go on.
        let mut f2 = Mem::default();
        let mut c = Channels::default();
        for _ in 0..SEGMENT / MAX_UNACKED {
            for _ in 0..MAX_UNACKED {
                c.send(&mut f2, b"a", b"b", 0, L, b"m").unwrap();
            }
            while c.receive(b"b").is_some() {}
            let last = c.list[0].delivered - 1;
            c.ack(&mut f2, b"a", b"b", last).unwrap();
        }
        assert!(f2.streams.is_empty(), "the whole segment acknowledged");
        let mut c = Channels::load(&mut f2).unwrap();
        assert_eq!(c.send(&mut f2, b"a", b"b", 0, L, b"m"), Ok(SEGMENT));
        assert_eq!(f2.streams[&segment_path(b"a", b"b", 1)].len(), 1);
    }

    #[test]
    fn a_failed_store_loses_nothing_confirmed() {
        // Each write, append, and delete of a fixed run cut in turn: what a
        // send confirmed and no acknowledgement covered comes after a
        // restart, every acknowledged message never does, numbers never
        // repeat, and the store keeps no wholly acknowledged segment once
        // loaded.
        for cut in 0..60 {
            let mut f = Mem {
                left: Some(cut),
                ..Mem::default()
            };
            let mut c = Channels::default();
            let mut confirmed = Vec::new();
            let mut acked = 0;
            for round in 0..12u8 {
                for _ in 0..3 {
                    if let Ok(n) = c.send(&mut f, b"a", b"b", round, L, b"m") {
                        confirmed.push(n);
                    }
                }
                let mut last = None;
                while let Some(m) = c.receive(b"b") {
                    last = Some(m.number);
                }
                if let Some(n) = last.filter(|_| round % 2 == 0)
                    && c.ack(&mut f, b"a", b"b", n).is_ok()
                {
                    acked = n + 1;
                }
                c.rewind(b"b");
            }
            f.left = None;
            let mut c = Channels::load(&mut f).unwrap();
            let after: Vec<u64> = core::iter::from_fn(|| c.receive(b"b"))
                .map(|m| m.number)
                .collect();
            let want: Vec<u64> = confirmed.iter().copied().filter(|&n| n >= acked).collect();
            assert!(
                want.iter().all(|n| after.contains(n)),
                "cut {cut}: {want:?} {after:?}"
            );
            assert!(after.iter().all(|&n| n >= acked), "cut {cut}");
            assert!(
                after.windows(2).all(|w| w[0] < w[1]),
                "cut {cut}: in order, once"
            );
            let kept = f
                .streams
                .keys()
                .filter_map(|k| split(k).and_then(|s| segment_number(s.2)));
            for s in kept {
                assert!((s + 1) * SEGMENT > acked, "cut {cut}: segment {s} kept");
            }
            let next = c.send(&mut f, b"a", b"b", 0, L, b"m").unwrap();
            assert!(
                confirmed.iter().all(|&n| n < next),
                "cut {cut}: a number reused"
            );
        }
    }

    #[test]
    fn a_send_whose_answer_was_lost_is_read_again() {
        let (mut f, mut c) = (Mem::default(), Channels::default());
        c.send(&mut f, b"a", b"b", 1, L, b"one").unwrap();
        f.lose = true;
        assert_eq!(c.send(&mut f, b"a", b"b", 2, L, b"two"), Err(Error::Store));
        // The store kept it: read again before the next send, it comes
        // (at least once), and the next number is past it.
        assert_eq!(c.send(&mut f, b"a", b"b", 3, L, b"three"), Ok(2));
        assert_eq!(got(&mut c, b"b"), m(0, "a", 1, "one"));
        assert_eq!(got(&mut c, b"b"), m(1, "a", 2, "two"));
        assert_eq!(got(&mut c, b"b"), m(2, "a", 3, "three"));
        assert_eq!(c.unacked(b"a", b"b"), 3);
    }

    #[test]
    fn a_crash_between_ack_and_delete_is_cleaned_up_at_load() {
        let (mut f, mut c) = (Mem::default(), Channels::default());
        for _ in 0..SEGMENT / MAX_UNACKED {
            for _ in 0..MAX_UNACKED {
                c.send(&mut f, b"a", b"b", 0, L, b"m").unwrap();
            }
            while c.receive(b"b").is_some() {}
            let last = c.list[0].delivered - 1;
            if last + 1 == SEGMENT {
                // The `ack` write goes through; the delete does not.
                f.left = Some(1);
            }
            c.ack(&mut f, b"a", b"b", last).unwrap();
        }
        assert!(f.streams.contains_key(&segment_path(b"a", b"b", 0)));
        f.left = None;
        let mut c = Channels::load(&mut f).unwrap();
        assert!(f.streams.is_empty(), "deleted at load");
        assert_eq!(c.receive(b"b"), None);
        assert_eq!(c.send(&mut f, b"a", b"b", 0, L, b"m"), Ok(SEGMENT));
    }

    #[test]
    fn stray_names_are_left_alone() {
        let mut f = Mem::default();
        for n in [
            &b"ch/a/b/x"[..],
            b"ch/a/.b/0",
            b"ch/a",
            b"chx/a/b/0",
            b"ch/a/b/01x",
        ] {
            f.files.insert(n.to_vec(), b"junk".to_vec());
        }
        f.files.insert(ack_path(b"a", b"b"), b"junk".to_vec());
        f.streams.insert(
            segment_path(b"a", b"b", 0),
            alloc::vec![b"junk".to_vec(), encode(b"a", 1, &L, b"ok")],
        );
        let mut c = Channels::load(&mut f).unwrap();
        // A bad `ack` acknowledges nothing; a record that does not decode
        // is skipped and keeps its number, and is taken as acknowledged
        // (M6.10 review R14).
        assert_eq!(got(&mut c, b"b"), m(1, "a", 1, "ok"));
        assert_eq!(c.unacked(b"a", b"b"), 1);
        assert_eq!(got(&mut c, b"b"), None);
    }

    #[test]
    fn records_that_do_not_decode_never_wedge_a_channel() {
        // M6.10 review R14: 8 that do not decode filled the channel for
        // ever; none could be delivered, so none acknowledged.
        let mut f = Mem::default();
        let mut records = alloc::vec![b"junk".to_vec(); MAX_UNACKED as usize];
        f.streams
            .insert(segment_path(b"a", b"b", 0), records.clone());
        let mut c = Channels::load(&mut f).unwrap();
        assert_eq!(c.unacked(b"a", b"b"), 0);
        assert_eq!(c.has_room(&mut f, b"a", b"b"), Ok(true));
        assert_eq!(c.send(&mut f, b"a", b"b", 1, L, b"m"), Ok(MAX_UNACKED));
        assert_eq!(got(&mut c, b"b"), m(MAX_UNACKED, "a", 1, "m"));
        // Between and after messages: the ack of the one before covers
        // them.
        let mut f = Mem::default();
        records[0] = encode(b"a", 1, &L, b"first");
        records[4] = encode(b"a", 1, &L, b"fifth");
        f.streams.insert(segment_path(b"a", b"b", 0), records);
        let mut c = Channels::load(&mut f).unwrap();
        assert_eq!(c.unacked(b"a", b"b"), MAX_UNACKED);
        assert_eq!(got(&mut c, b"b"), m(0, "a", 1, "first"));
        assert_eq!(c.ack(&mut f, b"a", b"b", 0), Ok(()));
        assert_eq!(c.unacked(b"a", b"b"), MAX_UNACKED - 4);
        assert_eq!(got(&mut c, b"b"), m(4, "a", 1, "fifth"));
        assert_eq!(c.ack(&mut f, b"a", b"b", 4), Ok(()));
        assert_eq!(c.unacked(b"a", b"b"), 0);
        assert_eq!(got(&mut c, b"b"), None);
        // Stored so: a restart has nothing waiting.
        let mut c = Channels::load(&mut f).unwrap();
        assert_eq!(c.unacked(b"a", b"b"), 0);
        assert_eq!(got(&mut c, b"b"), None);
    }
}
