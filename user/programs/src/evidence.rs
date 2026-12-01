//! What the `evidence` service sends next (evidence.md, D-040, #348): the
//! pure part, host-tested; the program is `bin/evidence.rs`.
//!
//! The store's `records` operation gives records, and heads, each as its
//! length (u32) and payload: the batch's own framing. A batch must end
//! exactly at its head's count, so [`plan`] picks the last head that
//! falls within the records read, and the records up to it.

use alloc::vec::Vec;
use pharos_proto::evidence::HEAD;

/// The HMAC bytes an `infer` record carries (evidence.md, #350).
pub const HASHED: usize = 16;

/// `<tag><32 hex>`: the first [`HASHED`] bytes of HMAC-SHA256 of `bytes`
/// under the `EvidenceHash` key, for an `infer` record's detail. Someone
/// with the content and the key checks it (`cargo xtask evidence hash`);
/// someone with only the trail cannot confirm a guess.
pub fn hashed(tag: u8, key: &[u8; 32], bytes: &[u8]) -> Vec<u8> {
    let mac = pharos_crypto::hmac(key, &[bytes]);
    let mut out = Vec::with_capacity(1 + 2 * HASHED);
    out.push(tag);
    for b in &mac[..HASHED] {
        out.push(b"0123456789abcdef"[usize::from(b >> 4)]);
        out.push(b"0123456789abcdef"[usize::from(b & 15)]);
    }
    out
}

/// The agent runtime's `infer` event for a remote model's ended session
/// (#369, broker.md, "The records"): `remote <route> <model> r<count>[
/// f<n>] s<hex>` from the broker's `ORIGIN` reply and `sent`, the
/// redacted prompt's [`hashed`] with tag `s` (none without the key). The
/// model is `-` on a fallback. At most [`MAX_DETAIL`] bytes: the model
/// name is cut first, to `~` at least (`policy::fit`), then the end, so
/// the route, the count, and the fallback are always whole
/// ([`pharos_proto::infer::RemoteEvent`] reads it).
///
/// [`MAX_DETAIL`]: pharos_proto::audit::MAX_DETAIL
pub fn remote_detail(origin: &pharos_proto::infer::Origin<'_>, sent: Option<&[u8]>) -> Vec<u8> {
    use pharos_proto::audit::MAX_DETAIL;
    let head = [b"remote ", origin.route, b" "].concat();
    let model = if origin.model.is_empty() {
        &b"-"[..]
    } else {
        origin.model
    };
    let mut tail = alloc::format!(" r{}", origin.redactions.total()).into_bytes();
    if let Some(f) = origin.fallback {
        tail.extend_from_slice(alloc::format!(" f{}", f.model).as_bytes());
    }
    if let Some(s) = sent {
        tail.push(b' ');
        tail.extend_from_slice(s);
    }
    if head.len() + 1 + tail.len() <= MAX_DETAIL {
        crate::policy::fit(&head, model, &tail, MAX_DETAIL)
    } else {
        crate::policy::fit(&[&head[..], b"~"].concat(), b"", &tail, MAX_DETAIL)
    }
}

/// Each framed item in `bytes`: its offset after the length, and its
/// payload. Stops at the first malformed one.
pub fn framed(bytes: &[u8]) -> impl Iterator<Item = (usize, &[u8])> {
    let mut at = 0;
    core::iter::from_fn(move || {
        let len = u32::from_le_bytes(bytes.get(at..at + 4)?.try_into().ok()?) as usize;
        let payload = bytes.get(at + 4..at + 4 + len)?;
        let start = at + 4;
        at = start + len;
        Some((start, payload))
    })
}

/// The record count a head names (bytes 16..24); `None` if it is not a
/// head's length. Not verified: the collector does that.
pub fn head_count(head: &[u8]) -> Option<u64> {
    (head.len() == HEAD).then(|| u64::from_le_bytes(head[16..24].try_into().unwrap_or_default()))
}

/// What to send after the collector's `held` records: the head, the
/// bytes of `records` (framed, starting at record `held`) that go with it,
/// and the count it names. `heads` are framed heads, in order. `None` if
/// no head falls after `held` and within the records read.
pub fn plan<'a>(held: u64, records: &[u8], heads: &'a [u8]) -> Option<(&'a [u8], usize, u64)> {
    let ends: alloc::vec::Vec<usize> = framed(records).map(|(at, r)| at + r.len()).collect();
    let read = ends.len() as u64;
    let (_, head) = framed(heads)
        .filter(|(_, h)| head_count(h).is_some_and(|n| n > held && n - held <= read))
        .last()?;
    let count = head_count(head)?;
    let bytes = ends[(count - held - 1) as usize];
    Some((head, bytes, count))
}

/// Where a window of heads lies against the counts `(lo, hi]` wanted.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Window {
    /// It holds a head in range.
    Found,
    /// Its heads are all past `hi`, or it is empty (past the stream's
    /// end): look at earlier heads.
    Earlier,
    /// Its heads are all at or before `lo`: look at later heads.
    Later,
    /// It has heads on both sides of the range and none in it: no head
    /// names a count in range.
    Gap,
}

/// Heads' counts only grow, but a head is missing for a record the store
/// had no room to sign, so a head's index can be below its count less one
/// (M6.7 review G1, G2): the window is searched, not computed.
pub fn window(heads: &[u8], lo: u64, hi: u64) -> Window {
    let counts: Vec<u64> = framed(heads).filter_map(|(_, h)| head_count(h)).collect();
    match (counts.first(), counts.last()) {
        _ if counts.iter().any(|&c| c > lo && c <= hi) => Window::Found,
        (Some(&first), _) if first > hi => Window::Earlier,
        (_, Some(&last)) if last <= lo => Window::Later,
        (Some(_), _) => Window::Gap,
        _ => Window::Earlier,
    }
}

/// The head among `heads` that names exactly `count` records: what to send
/// alone, to ask the collector what it holds or to say Pharos is alive.
pub fn head_at(heads: &[u8], count: u64) -> Option<&[u8]> {
    framed(heads)
        .map(|(_, h)| h)
        .filter(|h| head_count(h) == Some(count))
        .last()
}

/// What `evidence` keeps of a boot between ticks (#355), in memory only:
/// a restart starts with none and asks the collector again.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Boot {
    /// What the collector holds of it, as it last said; `None`: ask.
    pub held: Option<u64>,
    /// The head stream's record count when `latest` was read.
    pub heads: u64,
    /// Its latest signed head; empty until read.
    pub latest: Vec<u8>,
}

impl Boot {
    /// The count the latest head names.
    pub fn newest(&self) -> Option<u64> {
        head_count(&self.latest)
    }

    /// True if the latest head must be read again: the head stream now
    /// holds `heads` records, and `latest` was read at another count.
    pub fn stale(&self, heads: u64) -> bool {
        self.latest.is_empty() || heads != self.heads
    }

    /// Keeps `head`, read as the last of `heads`; its count, or `None`
    /// (and nothing kept) if it is not a head.
    pub fn set_latest(&mut self, heads: u64, head: &[u8]) -> Option<u64> {
        let count = head_count(head)?;
        self.heads = heads;
        self.latest = head.to_vec();
        Some(count)
    }

    /// True if nothing of the boot is left to read or send: it `ended`
    /// (a later boot exists, and `audit` writes only to the latest) and
    /// the collector holds its latest head. Until a failure makes
    /// `evidence` ask again ([`ask_again`]).
    pub fn done(&self, ended: bool) -> bool {
        ended && matches!((self.held, self.newest()), (Some(h), Some(n)) if h >= n)
    }
}

/// Keeps the state of the `boots` in the store, dropping those rotated
/// away.
pub fn keep(state: &mut alloc::collections::BTreeMap<u32, Boot>, boots: &[u32]) {
    state.retain(|b, _| boots.binary_search(b).is_ok());
}

/// After a failure: what the collector holds is asked again for every
/// boot, done ones included; the heads read stay.
pub fn ask_again(state: &mut alloc::collections::BTreeMap<u32, Boot>) {
    for boot in state.values_mut() {
        boot.held = None;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec::Vec;
    use pharos_proto::infer::{Fallback, Origin, Redactions, RemoteEvent};

    #[test]
    fn a_remote_event_fits_with_the_model_cut_first() {
        let key = [7u8; 32];
        let sent = hashed(b's', &key, b"redacted [redacted email]");
        let origin = Origin {
            route: b"claude",
            model: b"claude-sonnet-4-5-20250929",
            input_tokens: 10,
            output_tokens: 5,
            redactions: Redactions {
                key: 0,
                token: 1,
                card: 0,
                email: 2,
            },
            sent: 25,
            fallback: None,
        };
        // "remote claude " 14 + " r3 " 4 + 33: 13 left of the model's 26.
        let d = remote_detail(&origin, Some(&sent));
        assert_eq!(d.len(), pharos_proto::audit::MAX_DETAIL);
        assert!(d.starts_with(b"remote claude claude-sonne~ r3 s"), "{d:?}");
        assert!(d.ends_with(&sent));
        let e = RemoteEvent::parse(&d).unwrap();
        assert_eq!(
            (e.route, e.model, e.redactions, e.fallback, e.sent),
            (
                &b"claude"[..],
                &b"claude-sonne~"[..],
                Some(3),
                None,
                Some(&sent[1..])
            )
        );
        // A short name is whole; no key, no hash.
        let short = Origin {
            model: b"m",
            ..origin
        };
        assert_eq!(remote_detail(&short, None), b"remote claude m r3");
        // A fallback: no model reported.
        let fallen = Origin {
            model: b"",
            fallback: Some(Fallback {
                model: 2,
                status: 0,
                http: 503,
            }),
            ..origin
        };
        let d = remote_detail(&fallen, Some(&sent));
        assert_eq!(d, [&b"remote claude - r3 f2 "[..], &sent].concat());
        assert_eq!(RemoteEvent::parse(&d).unwrap().fallback, Some(2));
        // The longest route: the model is `~`, the end of the hash is cut,
        // and the count and the fallback stay whole.
        let long = Origin {
            route: &[b'r'; 32],
            redactions: Redactions {
                key: u32::MAX,
                token: 0,
                card: 0,
                email: 0,
            },
            fallback: Some(Fallback {
                model: 31,
                status: 41,
                http: 0,
            }),
            ..origin
        };
        let d = remote_detail(&long, Some(&sent));
        assert_eq!(d.len(), pharos_proto::audit::MAX_DETAIL);
        let e = RemoteEvent::parse(&d).unwrap();
        assert_eq!(
            (e.route.len(), e.model, e.redactions, e.fallback),
            (32, &b"~"[..], Some(u32::MAX), Some(31))
        );
        assert!(
            e.sent
                .is_some_and(|s| s.len() < 32 && sent[1..].starts_with(s))
        );
        // Whatever the names, at most 64 bytes, and it reads back.
        for route in 1..=32 {
            for model in [0, 1, 20, 64] {
                let o = Origin {
                    route: &[b'a'; 32][..route],
                    model: &[b'b'; 64][..model],
                    fallback: (model == 0).then_some(Fallback {
                        model: 2,
                        status: 44,
                        http: 0,
                    }),
                    ..origin
                };
                let d = remote_detail(&o, Some(&sent));
                assert!(d.len() <= pharos_proto::audit::MAX_DETAIL);
                let e = RemoteEvent::parse(&d).unwrap();
                assert_eq!((e.route.len(), e.redactions), (route, Some(3)));
            }
        }
    }

    fn frame(items: &[Vec<u8>]) -> Vec<u8> {
        let mut out = Vec::new();
        for i in items {
            out.extend_from_slice(&(i.len() as u32).to_le_bytes());
            out.extend_from_slice(i);
        }
        out
    }

    fn head(count: u64) -> Vec<u8> {
        let mut h = alloc::vec![0u8; HEAD];
        h[16..24].copy_from_slice(&count.to_le_bytes());
        h[0] = count as u8;
        h
    }

    fn records(n: usize) -> Vec<Vec<u8>> {
        (0..n).map(|i| alloc::vec![b'r'; i + 1]).collect()
    }

    #[test]
    fn the_last_head_within_the_records_read() {
        // The collector holds 3; records 3, 4, 5 were read; heads for 4 to 7.
        let recs = frame(&records(3));
        let heads = frame(&[head(4), head(5), head(6), head(7)]);
        let (h, bytes, count) = plan(3, &recs, &heads).unwrap();
        assert_eq!((head_count(h), count), (Some(6), 6));
        assert_eq!(bytes, recs.len(), "all three records");
        // A missing head (the store was full): the one before it.
        let gap = frame(&[head(4), head(5), head(7)]);
        let (_, bytes, count) = plan(3, &recs, &gap).unwrap();
        assert_eq!((bytes, count), (4 + 1 + 4 + 2, 5));
    }

    #[test]
    fn nothing_to_send() {
        let recs = frame(&records(2));
        assert_eq!(
            plan(3, &recs, &frame(&[head(3)])),
            None,
            "only the head held"
        );
        assert_eq!(
            plan(3, &recs, &frame(&[head(9)])),
            None,
            "past the records read"
        );
        assert_eq!(plan(3, &[], &frame(&[head(4)])), None, "no records");
        assert_eq!(plan(3, &recs, &[1, 2]), None, "malformed heads");
        assert_eq!(
            plan(3, &recs, &frame(&[alloc::vec![0; 10]])),
            None,
            "not a head"
        );
    }

    #[test]
    fn a_window_is_searched_past_missing_heads() {
        // Heads for 2, 3, then none for 4 to 6 (a full store), then 7, 8.
        let all = [head(2), head(3), head(7), head(8)];
        assert_eq!(window(&frame(&all[..2]), 6, 8), Window::Later);
        assert_eq!(window(&frame(&all[2..]), 2, 3), Window::Earlier);
        assert_eq!(window(&frame(&all[1..3]), 3, 7), Window::Found);
        assert_eq!(window(&[], 3, 7), Window::Earlier, "past the end");
        assert_eq!(window(&frame(&all), 4, 6), Window::Gap, "none in range");
    }

    #[test]
    fn a_head_for_a_count() {
        let heads = frame(&[head(4), head(5)]);
        assert_eq!(head_at(&heads, 5).and_then(head_count), Some(5));
        assert_eq!(head_at(&heads, 6), None);
    }

    #[test]
    fn a_hash_is_the_hmacs_first_16_bytes() {
        // RFC 4231 test case 2: key "Jefe", "what do ya want for nothing?".
        let mut key = [0u8; 32];
        key[..4].copy_from_slice(b"Jefe");
        let d = hashed(b'p', &key, b"what do ya want for nothing?");
        assert_eq!(&d[..], b"p5bdcc146bf60754e6a042426089575c7");
        assert_eq!(d.len(), 1 + 2 * HASHED);
        assert_ne!(hashed(b'p', &key, b"what do ya want for nothing!"), d);
    }

    #[test]
    fn framing_stops_at_a_cut() {
        let mut f = frame(&records(2));
        f.pop();
        assert_eq!(framed(&f).count(), 1);
    }

    #[test]
    fn a_boot_is_read_again_only_when_its_heads_grow() {
        // #355: the latest head is kept between ticks.
        let mut b = Boot::default();
        assert!(b.stale(0), "nothing read yet");
        assert_eq!(b.newest(), None);
        assert!(!b.done(true), "nothing known");
        assert_eq!(b.set_latest(3, &[0u8; 10]), None, "not a head");
        assert!(b.stale(3));
        assert_eq!(b.set_latest(3, &head(5)), Some(5));
        assert!(!b.stale(3), "the same heads: kept");
        assert!(b.stale(4), "a head more: read again");
        // Done once ended and the collector holds its latest head.
        b.held = Some(4);
        assert!(!b.done(true), "one record still to send");
        b.held = Some(5);
        assert!(!b.done(false), "the latest boot still grows");
        assert!(b.done(true));
        // A failure asks again, done boots included; rotated boots go.
        let mut state = alloc::collections::BTreeMap::new();
        state.insert(1, b.clone());
        state.insert(2, b);
        ask_again(&mut state);
        assert!(state.values().all(|b| b.held.is_none() && !b.done(true)));
        assert!(state.values().all(|b| !b.stale(3)), "heads read stay");
        keep(&mut state, &[2, 3]);
        assert_eq!(state.keys().copied().collect::<Vec<_>>(), [2]);
    }
}
