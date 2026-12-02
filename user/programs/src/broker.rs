//! The model broker's pure part (broker.md, D-041, #366, #369),
//! host-tested; the program is `bin/broker.rs`.
//!
//! The broker speaks `inference` v1 to its clients (the agent runtime) in
//! place of the inference service. Local models (below
//! [`FIRST_REMOTE`]) go to the inference service unchanged, under the
//! broker's own session numbers ([`Sessions`]); remote models, from the
//! table's [`pharos_services::remote_models`], go through the gateway as
//! its client 3, and their text is held here and returned by `NEXT`.

use alloc::vec::Vec;

use pharos_proto::gateway::{self, Answered};
use pharos_proto::infer::{
    GENERATE_US, IDLE_US, MAX_NEW, MAX_PROMPT, MAX_TEXT, Record, Status, Stop, Tokens,
};
use pharos_services::{RemoteModel, Route};

use crate::budgets::{REMOTE_FRAMING, Window};
use crate::provider::Format;

pub use pharos_services::FIRST_REMOTE;

/// How long the broker waits for the inference service: a second less
/// than its client, so the client hears the broker's answer (`BUSY`)
/// rather than its own timeout. `GENERATE` as [`GENERATE_US`]; the rest as
/// the runtime's other calls (10 s). `INFO` briefly: it must not hold the
/// broker while `init` checks its health.
pub const GENERATE_FORWARD_US: u64 = GENERATE_US - 1_000_000;
pub const FORWARD_US: u64 = 9_000_000;
pub const INFO_FORWARD_US: u64 = 1_000_000;

/// Most clients with an attached buffer: each tenant's runtime (4, #378,
/// tenants.md), a test client, and one spare.
pub const MAX_CLIENTS: usize = 6;
/// Most clients with a `LIMIT` for remote models, as at the inference
/// service (#118).
pub const MAX_LIMITS: usize = 8;

/// Where a `GENERATE` goes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Target<'a> {
    /// The inference service, unchanged.
    Local,
    /// A remote model, on its route.
    Remote(&'a RemoteModel, &'a Route),
}

/// Whether a `GENERATE` goes on, and where, in the order the service
/// checks: the model, then sizes, then the client's buffer (`buffer`: its
/// length, if attached), then the context. `remote` and `routes` are the
/// broker's table's. A local model is the service's to check again.
pub fn admit<'a>(
    model: u8,
    max_new: u16,
    prompt_len: u32,
    buffer: Option<usize>,
    remote: &'a [RemoteModel],
    routes: &'a [Route],
) -> Result<Target<'a>, Status> {
    let target = if model >= FIRST_REMOTE {
        let entry = remote.iter().find(|m| m.number == model);
        let route = entry.and_then(|m| routes.iter().find(|r| r.name == m.route));
        match (entry, route) {
            (Some(m), Some(r)) => Target::Remote(m, r),
            _ => return Err(Status::NoModel),
        }
    } else {
        Target::Local
    };
    if max_new == 0 || prompt_len == 0 {
        return Err(Status::BadRequest);
    }
    if max_new > MAX_NEW || prompt_len > MAX_PROMPT {
        return Err(Status::TooLarge);
    }
    if !buffer.is_some_and(|len| prompt_len as usize <= len) {
        return Err(Status::NoBuffer);
    }
    // A remote model's context counts bytes, which bound tokens.
    if let Target::Remote(m, _) = target
        && (max_new > m.max_new
            || u64::from(prompt_len) + u64::from(max_new) > u64::from(m.context))
    {
        return Err(Status::Context);
    }
    Ok(target)
}

/// The most bytes a redacted prompt for `m` may take with `max_new`
/// (broker.md, "Redaction"): what its context leaves, at most a prompt.
pub fn redacted_room(m: &RemoteModel, max_new: u16) -> usize {
    (m.context.saturating_sub(u32::from(max_new))).min(MAX_PROMPT) as usize
}

/// The adapter's format for a table's.
pub fn format(f: pharos_services::Format) -> Format {
    match f {
        pharos_services::Format::Messages => Format::Messages,
        pharos_services::Format::Chat => Format::Chat,
    }
}

/// Whether the gateway's reply is the provider failing in a way a local
/// fallback stands in for (broker.md, "Origin, tokens, and fallback"): a
/// TLS failure, a timeout, or HTTP 429 or 5xx.
pub fn provider_failed(a: &Answered) -> bool {
    match a.status {
        gateway::TLS | gateway::TIMEOUT => true,
        gateway::OK => a.http == 429 || (500..=599).contains(&a.http),
        _ => false,
    }
}

/// Whether the gateway's reply is an answer the broker reads: HTTP 200,
/// and nothing stripped from it. An answer that held the provider's key
/// (the gateway counts what it stripped) is `ANSWER`, its charge kept: a
/// provider echoing its key may echo it in a form the gateway's literal
/// strip misses, so none of it is read (M6.9 review F3).
pub fn answered(a: &Answered) -> bool {
    a.status == gateway::OK && a.http == 200 && a.stripped == 0
}

/// The most input tokens a provider may report for a request whose
/// redacted prompt was `sent` bytes: those bytes, which bound its tokens,
/// and [`REMOTE_FRAMING`] (broker.md, "Bounds", M6.9 review G2).
pub fn max_input(sent: usize) -> u32 {
    u32::try_from((sent as u64).saturating_add(REMOTE_FRAMING)).unwrap_or(u32::MAX)
}

/// What the broker writes back at the start of the client's buffer, which
/// held the `prompt_len` bytes of the original prompt: the redacted prompt,
/// then zeros over what is left of the original, so no tail of it stays
/// behind a shorter redacted copy (M6.9 review G1).
pub fn write_back(redacted: &[u8], prompt_len: usize) -> Vec<u8> {
    let mut b = redacted.to_vec();
    if b.len() < prompt_len {
        b.resize(prompt_len, 0);
    }
    b
}

/// The status a client gets for a failed remote request with no fallback:
/// the gateway's own, or `ANSWER` for an HTTP status other than 200.
pub fn failure(a: &Answered) -> u8 {
    if a.status == gateway::OK {
        Status::Answer as u8
    } else {
        a.status
    }
}

/// The end of `NEXT`'s next piece of `text` from `at`: at most
/// [`MAX_TEXT`] bytes, ending on a UTF-8 character's boundary when the
/// text goes on (a provider's text is UTF-8).
pub fn piece_end(text: &[u8], at: usize) -> usize {
    let end = (at + MAX_TEXT).min(text.len());
    if end == text.len() {
        return end;
    }
    let mut cut = end;
    while cut > at && text[cut] & 0xc0 == 0x80 {
        cut -= 1;
    }
    if cut == at { end } else { cut }
}

/// Which way a running session's text comes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Run {
    /// The inference service's session.
    Local(u32),
    /// A remote model's text, held by the broker.
    Remote,
}

/// A remote model's answer, held for `NEXT`.
#[derive(Debug)]
struct Held {
    text: Vec<u8>,
    at: usize,
    /// `RESULT`'s record: its stop is the provider's.
    record: Record,
}

/// One of the broker's running sessions: its number, the client's badge,
/// the service's session or the held text, when it last answered, and
/// its `ORIGIN` reply (a remote model's, or a fallback's).
#[derive(Debug)]
struct Session {
    number: u32,
    badge: u32,
    service: Option<u32>,
    held: Option<Held>,
    seen: u64,
    origin: Option<Vec<u8>>,
}

impl Session {
    fn is(&self, badge: u32, number: u32) -> bool {
        self.badge == badge && self.number == number
    }
    fn run(&self) -> Run {
        self.service.map_or(Run::Remote, Run::Local)
    }
}

/// An ended session: its `RESULT` and `ORIGIN` replies, if any.
#[derive(Debug)]
struct Ended {
    number: u32,
    badge: u32,
    record: Option<Vec<u8>>,
    origin: Option<Vec<u8>>,
}

/// The broker's sessions: at most one running (the service runs one at a
/// time, and so does the broker), and each client's last ended one with
/// its record (`RESULT`'s reply) and origin, kept per client as the
/// service keeps them (M3.2 review F1): at the service every session is
/// the broker's, so its record would be replaced by the next client's.
#[derive(Default)]
pub struct Sessions {
    running: Option<Session>,
    ended: Vec<Ended>,
    next: u32,
}

impl Sessions {
    fn number(&mut self) -> u32 {
        self.next = self.next.wrapping_add(1).max(1);
        self.next
    }

    /// A new session of `badge`'s, the service's `service`, at `now`; a
    /// fallback's `origin`. The broker's number for it. Any session
    /// running before is forgotten: the service answered `GENERATE`, so
    /// it had ended there.
    pub fn start(&mut self, badge: u32, service: u32, now: u64, origin: Option<Vec<u8>>) -> u32 {
        let number = self.number();
        self.running = Some(Session {
            number,
            badge,
            service: Some(service),
            held: None,
            seen: now,
            origin,
        });
        number
    }

    /// A new remote session of `badge`'s, its answer's `text` and
    /// `record` held for `NEXT`, and its `origin`.
    pub fn start_remote(
        &mut self,
        badge: u32,
        now: u64,
        text: Vec<u8>,
        record: Record,
        origin: Vec<u8>,
    ) -> u32 {
        let number = self.number();
        self.running = Some(Session {
            number,
            badge,
            service: None,
            held: Some(Held {
                text,
                at: 0,
                record,
            }),
            seen: now,
            origin: Some(origin),
        });
        number
    }

    /// The running session `badge`'s `number`, if it is.
    pub fn running(&self, badge: u32, number: u32) -> Option<Run> {
        (self.running.as_ref())
            .filter(|s| s.is(badge, number))
            .map(Session::run)
    }

    /// The running session, any client's: its badge, number, and run,
    /// and whether it has seen no `NEXT` for [`IDLE_US`] at `now` (the
    /// service drops such a session; the broker ends it too).
    pub fn current(&self, now: u64) -> Option<(u32, u32, Run, bool)> {
        (self.running.as_ref()).map(|s| {
            let idle = now.saturating_sub(s.seen) >= IDLE_US;
            (s.badge, s.number, s.run(), idle)
        })
    }

    /// `badge`'s session `number` answered a `NEXT` at `now`.
    pub fn touch(&mut self, badge: u32, number: u32, now: u64) {
        if let Some(s) = self.running.as_mut().filter(|s| s.is(badge, number)) {
            s.seen = now;
        }
    }

    /// `NEXT` on `badge`'s remote session `number`: the next piece of its
    /// text, encoded into `out`; the stop with the last piece, which
    /// ends the session. `None` if it is no running remote session.
    pub fn next_held(
        &mut self,
        badge: u32,
        number: u32,
        now: u64,
        out: &mut [u8],
    ) -> Option<usize> {
        let s = self.running.as_mut().filter(|s| s.is(badge, number))?;
        let held = s.held.as_mut()?;
        let end = piece_end(&held.text, held.at);
        let last = end == held.text.len();
        let n = Tokens {
            stop: last.then_some(held.record.stop),
            text: &held.text[held.at..end],
        }
        .encode(out)?;
        held.at = end;
        s.seen = now;
        if last {
            self.end(badge, number, None);
        }
        Some(n)
    }

    /// `badge`'s running session `number` ended; `record` is the service's
    /// `RESULT` reply for a local one, if it gave one. A remote session
    /// keeps its own record, stopped `Cancelled` if its text was not all
    /// taken. Returns how it ran.
    pub fn end(&mut self, badge: u32, number: u32, record: Option<Vec<u8>>) -> Option<Run> {
        if !self.running.as_ref().is_some_and(|s| s.is(badge, number)) {
            return None;
        }
        let s = self.running.take()?;
        let run = s.run();
        let record = match s.held {
            Some(h) => {
                let mut r = h.record;
                if h.at < h.text.len() {
                    r.stop = Stop::Cancelled;
                }
                let mut out = [0u8; 128];
                r.encode(&mut out).map(|n| out[..n].to_vec())
            }
            None => record,
        };
        self.ended.retain(|e| e.badge != badge);
        self.ended.push(Ended {
            number,
            badge,
            record,
            origin: s.origin,
        });
        Some(run)
    }

    /// `badge`'s kept record of ended session `number`.
    pub fn record(&self, badge: u32, number: u32) -> Option<&[u8]> {
        (self.ended.iter())
            .find(|e| e.badge == badge && e.number == number)
            .and_then(|e| e.record.as_deref())
    }

    /// `ORIGIN` of `badge`'s session `number` (#369): its reply once
    /// ended; `BUSY` while it runs, `NOT_FOUND` for a local model's,
    /// `NO_SESSION` for any other.
    pub fn origin(&self, badge: u32, number: u32) -> Result<&[u8], Status> {
        if self.running(badge, number).is_some() {
            return Err(Status::Busy);
        }
        let e = (self.ended.iter())
            .find(|e| e.badge == badge && e.number == number)
            .ok_or(Status::NoSession)?;
        e.origin.as_deref().ok_or(Status::NotFound)
    }

    /// Forgets client `badge` (`RELEASE` from `init`): how its running
    /// session ran, if it had one (a local one to cancel at the service).
    pub fn release(&mut self, badge: u32) -> Option<Run> {
        self.ended.retain(|e| e.badge != badge);
        if !self.running.as_ref().is_some_and(|s| s.badge == badge) {
            return None;
        }
        self.running.take().map(|s| s.run())
    }
}

/// One client's admission for remote models (`LIMIT` from `init`, #118,
/// #369): prompt and new tokens a minute, and the longest prompt.
#[derive(Clone, Copy, Debug)]
struct Limit {
    badge: u32,
    tokens_per_min: u32,
    prompt_tokens: u32,
    used: Window,
}

/// The remote models' limits, by client badge (broker.md, "Origin,
/// tokens, and fallback"): a client with none has no limit. A local
/// model's are the inference service's, on the broker's badge.
#[derive(Default)]
pub struct Limits {
    list: [Option<Limit>; MAX_LIMITS],
}

impl Limits {
    /// `LIMIT` from `init` (no badge) for `client`: kept, replacing its
    /// last, at most [`MAX_LIMITS`] clients (`TOO_LARGE` beyond). From
    /// anyone else, or for client 0, `NO_ACCESS`.
    pub fn set(
        &mut self,
        from: u32,
        client: u32,
        tokens_per_min: u32,
        prompt_tokens: u32,
    ) -> Status {
        if from != 0 || client == 0 {
            return Status::NoAccess;
        }
        let slot = (self.list.iter())
            .position(|l| l.is_some_and(|l| l.badge == client))
            .or_else(|| self.list.iter().position(Option::is_none));
        let Some(i) = slot else {
            return Status::TooLarge;
        };
        self.list[i] = Some(Limit {
            badge: client,
            tokens_per_min,
            prompt_tokens,
            used: Window::default(),
        });
        Status::Ok
    }

    /// Admits a remote request of `badge`'s at `now`: its prompt's
    /// `prompt_len` bytes plus [`REMOTE_FRAMING`] within the longest
    /// prompt, and those and `max_new` within this minute's tokens, which
    /// are charged. Returns what was charged.
    pub fn admit(
        &mut self,
        badge: u32,
        now: u64,
        prompt_len: u32,
        max_new: u16,
    ) -> Result<u64, Status> {
        let prompt = u64::from(prompt_len) + REMOTE_FRAMING;
        let asked = prompt + u64::from(max_new);
        let Some(l) = self.list.iter_mut().flatten().find(|l| l.badge == badge) else {
            return Ok(asked);
        };
        if prompt > u64::from(l.prompt_tokens) || !l.used.fits(now, l.tokens_per_min, asked) {
            return Err(Status::OverLimit);
        }
        l.used.charge(now, asked);
        Ok(asked)
    }

    /// Corrects `badge`'s `charged` tokens, charged at `charged_at`, by
    /// what the request `used` (the provider's input and output counts; 0
    /// for a fallback, whose tokens are the service's): the rest back
    /// within the minute they were charged in, or more charged at `now`.
    pub fn settle(&mut self, badge: u32, charged_at: u64, now: u64, charged: u64, used: u64) {
        if let Some(l) = self.list.iter_mut().flatten().find(|l| l.badge == badge) {
            if used > charged {
                l.used.charge(now, used - charged);
            } else {
                l.used.refund(charged_at, charged - used);
            }
        }
    }
}

/// `RESULT`'s record for a remote model's session: no file, so no SHA-256
/// and no engine; the provider's counts and stop, and the request's time
/// as the generation's.
pub fn remote_record(
    model: u8,
    max_new: u16,
    input: u32,
    output: u32,
    stop: Stop,
    us: u64,
) -> Record {
    Record {
        model,
        sha256: [0; 32],
        engine: [0; 3],
        max_new,
        prompt_tokens: input,
        generated: output,
        stop,
        prompt_us: 0,
        generate_us: us,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use pharos_proto::infer::{Fallback, Origin, Redactions};
    use pharos_services::{Approve, GATEWAY_BROKER};

    const ROUTE: Route = Route {
        name: "claude",
        dest: 0,
        method: "POST",
        path: "/v1/messages",
        query: false,
        secret: Some("anthropic"),
        header: ("x-api-key", ""),
        headers: &[],
        max_body: 60 * 1024,
        max_answer: 60 * 1024,
        clients: &[GATEWAY_BROKER],
        approve: Approve::None,
        quiet: false,
        keyed: false,
        key_header: None,
    };
    const MODEL: RemoteModel = RemoteModel {
        number: 32,
        route: "claude",
        model: "claude-sonnet-4-5",
        format: pharos_services::Format::Messages,
        context: 4096,
        max_new: 1024,
        fallback: Some(2),
    };

    #[test]
    fn generate_is_admitted_in_the_services_order() {
        let (r, m) = (&[ROUTE][..], &[MODEL][..]);
        let a =
            |model, max_new, prompt_len, buffer| admit(model, max_new, prompt_len, buffer, m, r);
        assert_eq!(a(2, 20, 11, Some(4096)), Ok(Target::Local));
        // A remote model in neither table, before anything else.
        for model in [33, 63, 64, 255] {
            assert_eq!(a(model, 0, 0, None), Err(Status::NoModel), "{model}");
        }
        // With no table, every remote number.
        assert_eq!(admit(32, 1, 1, Some(1), &[], &[]), Err(Status::NoModel));
        assert_eq!(
            admit(32, 1, 1, Some(1), m, &[]),
            Err(Status::NoModel),
            "no route"
        );
        // A local model the service does not have is the service's to refuse.
        assert_eq!(a(9, 20, 11, Some(4096)), Ok(Target::Local));
        assert_eq!(a(31, 20, 11, Some(4096)), Ok(Target::Local));
        assert_eq!(a(2, 0, 11, Some(4096)), Err(Status::BadRequest));
        assert_eq!(a(2, 20, 0, Some(4096)), Err(Status::BadRequest));
        assert_eq!(a(2, MAX_NEW + 1, 11, None), Err(Status::TooLarge));
        assert_eq!(a(2, 1, MAX_PROMPT + 1, None), Err(Status::TooLarge));
        assert_eq!(a(2, MAX_NEW, MAX_PROMPT, Some(64 << 10)), Ok(Target::Local));
        assert_eq!(a(2, 20, 11, None), Err(Status::NoBuffer));
        assert_eq!(a(2, 20, 4097, Some(4096)), Err(Status::NoBuffer));
        // A remote model: its context and its max_new, after the buffer.
        assert_eq!(
            a(32, 20, 11, Some(4096)),
            Ok(Target::Remote(&MODEL, &ROUTE))
        );
        assert_eq!(
            a(32, 1024, 3072, Some(4096)),
            Ok(Target::Remote(&MODEL, &ROUTE))
        );
        assert_eq!(a(32, 1024, 3073, Some(4096)), Err(Status::Context));
        assert_eq!(a(32, 1025, 11, Some(4096)), Err(Status::Context));
        assert_eq!(a(32, 1024, 3073, None), Err(Status::NoBuffer));
        assert_eq!(a(32, 0, 11, Some(4096)), Err(Status::BadRequest));
        assert_eq!(redacted_room(&MODEL, 1024), 3072);
        assert_eq!(redacted_room(&MODEL, 1), 4095);
        let wide = RemoteModel {
            context: u32::MAX,
            ..MODEL
        };
        assert_eq!(redacted_room(&wide, 1), MAX_PROMPT as usize);
        assert_eq!(format(pharos_services::Format::Chat), Format::Chat);
        assert_eq!(format(pharos_services::Format::Messages), Format::Messages);
        // The table's bounds are the interface's and the adapters'.
        assert_eq!(pharos_services::MAX_REMOTE_NEW, MAX_NEW);
        assert_eq!(
            pharos_services::MAX_REMOTE_MODEL,
            crate::provider::MAX_MODEL
        );
        assert_eq!(
            pharos_services::MAX_REMOTE_MODEL,
            pharos_proto::infer::MAX_ORIGIN_MODEL
        );
    }

    #[test]
    fn forwarded_calls_end_before_the_clients() {
        // The runtime waits 10 s for NEXT, CANCEL, and RESULT; `init` 100 ms
        // for INFO, but a broker silent for 30 s is only then unresponsive.
        // A remote request waits for the gateway, which answers within its
        // own bound, before the runtime's GENERATE wait ends.
        const {
            assert!(GENERATE_FORWARD_US < GENERATE_US);
            assert!(FORWARD_US < 10_000_000);
            assert!(INFO_FORWARD_US <= 1_000_000);
            assert!(gateway::WAIT_US < GENERATE_FORWARD_US);
        }
    }

    #[test]
    fn a_provider_failure_falls_back_and_others_fail_with_the_gateways_status() {
        let a = |status, http| Answered {
            status,
            http,
            ..Answered::default()
        };
        for (status, http) in [
            (gateway::TLS, 0),
            (gateway::TIMEOUT, 0),
            (gateway::OK, 429),
            (gateway::OK, 500),
            (gateway::OK, 503),
            (gateway::OK, 599),
        ] {
            assert!(provider_failed(&a(status, http)), "{status} {http}");
        }
        for (status, http) in [
            (gateway::OK, 200),
            (gateway::OK, 400),
            (gateway::OK, 401),
            (gateway::OK, 428),
            (gateway::OK, 600),
            (gateway::ANSWER, 0),
            (gateway::NO_SECRET, 0),
            (gateway::NO_AUDIT, 0),
            (gateway::NO_ACCESS, 0),
            (gateway::TOO_LARGE, 0),
            // The TLS service's reason is in `http` on TLS; not an HTTP 503.
            (gateway::ANSWER, 503),
        ] {
            assert!(!provider_failed(&a(status, http)), "{status} {http}");
        }
        assert_eq!(failure(&a(gateway::OK, 503)), Status::Answer as u8);
        assert_eq!(failure(&a(gateway::OK, 401)), Status::Answer as u8);
        assert_eq!(failure(&a(gateway::TLS, 3)), Status::Tls as u8);
        assert_eq!(failure(&a(gateway::TIMEOUT, 0)), Status::Timeout as u8);
        assert_eq!(failure(&a(gateway::NO_SECRET, 0)), Status::NoSecret as u8);
        // Only an HTTP 200 with nothing stripped is read; an answer that
        // held the key is ANSWER, its charge kept (M6.9 review F3).
        assert!(answered(&a(gateway::OK, 200)));
        let stripped = Answered {
            stripped: 1,
            sent: true,
            ..a(gateway::OK, 200)
        };
        assert!(!answered(&stripped));
        assert!(!provider_failed(&stripped), "no fallback");
        assert_eq!(failure(&stripped), Status::Answer as u8);
        assert!(!answered(&a(gateway::OK, 201)));
        assert!(!answered(&a(gateway::ANSWER, 200)));
    }

    #[test]
    fn an_answer_is_bounded_by_its_request_and_no_prompt_is_left_behind() {
        // M6.9 review G2: the redacted prompt's bytes and the framing.
        assert_eq!(max_input(100), 164);
        assert_eq!(max_input(0), 64);
        assert_eq!(max_input(usize::MAX), u32::MAX);
        // M6.9 review G1: a redacted prompt shorter than the original
        // leaves none of the original's tail in the client's buffer.
        let original = b"key sk-AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA end";
        let mut red = [0u8; 64];
        let r = crate::redact::redact(original, &mut red);
        let back = write_back(&red[..r.len], original.len());
        assert_eq!(back.len(), original.len());
        assert_eq!(&back[..r.len], b"key [redacted token] end");
        assert!(back[r.len..].iter().all(|&b| b == 0));
        // A longer one is written whole.
        assert_eq!(write_back(b"[redacted email]", 5), b"[redacted email]");
    }

    #[test]
    fn next_pieces_end_on_character_boundaries() {
        let text = [b'a'; 600];
        assert_eq!(piece_end(&text, 0), 240);
        assert_eq!(piece_end(&text, 480), 600);
        assert_eq!(piece_end(&[], 0), 0);
        // "é" is two bytes: one starting at 239 moves the cut back.
        let mut t = [b'a'; 300].to_vec();
        t[239..241].copy_from_slice("é".as_bytes());
        assert_eq!(piece_end(&t, 0), 239);
        assert_eq!(piece_end(&t, 239), 300);
        // A four-byte character across the cut.
        let mut t = [b'a'; 300].to_vec();
        t[238..242].copy_from_slice("😀".as_bytes());
        assert_eq!(piece_end(&t, 0), 238);
        // Bytes that are not UTF-8 are cut at 240 still.
        assert_eq!(piece_end(&[0x80; 300], 0), 240);
        // Every piece is whole UTF-8.
        let s = "añ😀b".repeat(100);
        let mut at = 0;
        while at < s.len() {
            let end = piece_end(s.as_bytes(), at);
            assert!(end > at && end - at <= MAX_TEXT);
            assert!(core::str::from_utf8(&s.as_bytes()[at..end]).is_ok());
            at = end;
        }
    }

    #[test]
    fn sessions_map_to_the_services_and_stay_with_their_client() {
        let mut s = Sessions::default();
        let a = s.start(1, 70, 0, None);
        assert_eq!(s.running(1, a), Some(Run::Local(70)));
        assert_eq!(s.running(2, a), None, "another client's");
        assert_eq!(s.running(1, a + 1), None);
        assert_eq!(s.record(1, a), None, "running: no record yet");
        assert_eq!(s.origin(1, a), Err(Status::Busy));
        assert_eq!(s.end(1, a, Some(alloc::vec![0, 2])), Some(Run::Local(70)));
        assert_eq!(s.running(1, a), None);
        assert_eq!(s.end(1, a, None), None, "ended once");
        assert_eq!(s.record(1, a), Some(&[0, 2][..]));
        assert_eq!(s.origin(1, a), Err(Status::NotFound), "a local model's");
        assert_eq!(s.origin(1, a + 1), Err(Status::NoSession));
        assert_eq!(s.origin(2, a), Err(Status::NoSession));
        // Another client's session: client 1's record stays (M3.2 F1).
        let b = s.start(2, 71, 0, None);
        assert_ne!(a, b);
        assert_eq!(s.end(2, b, Some(alloc::vec![0, 9])), Some(Run::Local(71)));
        assert_eq!(s.record(1, a), Some(&[0, 2][..]));
        assert_eq!(s.record(2, b), Some(&[0, 9][..]));
        assert_eq!(s.record(2, a), None);
        // Client 1's next session replaces its record when it ends.
        let c = s.start(1, 72, 0, None);
        assert_eq!(s.record(1, a), Some(&[0, 2][..]));
        assert_eq!(s.end(1, c, None), Some(Run::Local(72)));
        assert_eq!(s.record(1, a), None);
        assert_eq!(s.record(1, c), None, "the service gave none");
        // A release cancels the running session and drops the records.
        let d = s.start(2, 73, 0, None);
        assert_eq!(s.release(1), None);
        assert_eq!(s.release(2), Some(Run::Local(73)));
        assert_eq!(s.running(2, d), None);
        assert_eq!(s.record(2, b), None);
        // Numbers never 0, even past u32::MAX.
        s.next = u32::MAX;
        assert_eq!(s.start(1, 1, 0, None), 1);
    }

    #[test]
    fn a_remote_answer_is_held_and_given_in_pieces_then_its_origin() {
        let mut s = Sessions::default();
        let record = remote_record(32, 100, 40, 90, Stop::TokenLimit, 1_500_000);
        let text = "x".repeat(500).into_bytes();
        let a = s.start_remote(1, 0, text.clone(), record, alloc::vec![0, 7]);
        assert_eq!(s.running(1, a), Some(Run::Remote));
        assert_eq!(s.current(0), Some((1, a, Run::Remote, false)));
        assert_eq!(s.origin(1, a), Err(Status::Busy));
        let mut out = [0u8; 256];
        let mut got = Vec::new();
        let mut stops = Vec::new();
        while let Some(n) = s.next_held(1, a, 5, &mut out) {
            let t = Tokens::parse(&out[..n]).unwrap();
            got.extend_from_slice(t.text);
            stops.push(t.stop);
        }
        assert_eq!(got, text);
        assert_eq!(stops, [None, None, Some(Stop::TokenLimit)]);
        assert_eq!(s.running(1, a), None, "ended with the stop");
        let r = Record::parse(s.record(1, a).unwrap()).unwrap();
        assert_eq!(r, record);
        assert_eq!(s.origin(1, a), Ok(&[0, 7][..]));
        assert_eq!(s.next_held(1, a, 6, &mut out), None);

        // Empty text: one NEXT with the stop.
        let b = s.start_remote(1, 0, Vec::new(), record, alloc::vec![0]);
        let n = s.next_held(1, b, 1, &mut out).unwrap();
        assert_eq!(
            Tokens::parse(&out[..n]),
            Some(Tokens {
                stop: Some(Stop::TokenLimit),
                text: b""
            })
        );
        assert_eq!(s.origin(1, a), Err(Status::NoSession), "replaced");

        // Cancelled part way: the record says so, the counts stay.
        let c = s.start_remote(2, 0, text.clone(), record, alloc::vec![0, 1]);
        assert!(s.next_held(1, c, 1, &mut out).is_none(), "another client's");
        s.next_held(2, c, 1, &mut out).unwrap();
        assert_eq!(s.end(2, c, Some(alloc::vec![9])), Some(Run::Remote));
        let r = Record::parse(s.record(2, c).unwrap()).unwrap();
        assert_eq!((r.stop, r.generated), (Stop::Cancelled, 90));
        assert_eq!(s.origin(2, c), Ok(&[0, 1][..]));

        // Idle past IDLE_US, from the last NEXT.
        let d = s.start_remote(1, 100, text, record, alloc::vec![0]);
        assert_eq!(
            s.current(100 + IDLE_US - 1),
            Some((1, d, Run::Remote, false))
        );
        s.touch(1, d, 200);
        assert_eq!(s.current(100 + IDLE_US), Some((1, d, Run::Remote, false)));
        assert_eq!(s.current(200 + IDLE_US), Some((1, d, Run::Remote, true)));
        assert_eq!(s.release(1), Some(Run::Remote));
        assert_eq!(s.current(0), None);

        // A fallback: a local session with an origin.
        let e = s.start(1, 80, 0, Some(alloc::vec![0, 3]));
        assert_eq!(s.running(1, e), Some(Run::Local(80)));
        s.end(1, e, None);
        assert_eq!(s.origin(1, e), Ok(&[0, 3][..]));
    }

    #[test]
    fn remote_limits_are_charged_and_corrected() {
        let mut l = Limits::default();
        // No limit: admitted, the charge still counted for settling.
        assert_eq!(l.admit(1, 0, 100, 50), Ok(214));
        assert_eq!(l.set(1, 1, 1000, 200), Status::NoAccess, "a client's");
        assert_eq!(l.set(0, 0, 1000, 200), Status::NoAccess, "no badge");
        assert_eq!(l.set(0, 1, 1000, 200), Status::Ok);
        // The longest prompt counts its framing.
        assert_eq!(l.admit(1, 0, 137, 1), Err(Status::OverLimit));
        assert_eq!(l.admit(1, 0, 136, 1), Ok(201));
        // 201 of 1000 used; 800 more do not fit, 799 do.
        assert_eq!(l.admit(1, 0, 136, 600), Err(Status::OverLimit));
        // The provider used 50: 151 back.
        l.settle(1, 0, 0, 201, 50);
        assert_eq!(l.admit(1, 0, 136, 750), Ok(950));
        assert_eq!(l.admit(1, 0, 1, 1), Err(Status::OverLimit));
        // A count over the charge is charged on top.
        l.settle(1, 0, 0, 950, 1000);
        l.settle(1, 0, 0, 0, 0);
        assert_eq!(l.admit(1, 59_999_999, 1, 1), Err(Status::OverLimit));
        // The next minute.
        assert_eq!(l.admit(1, 60_000_000, 1, 1), Ok(66));
        // A refund of a charge from the last minute leaves this one alone
        // (M6.9 review F6).
        assert_eq!(l.admit(1, 60_000_001, 1, 600), Ok(665));
        l.settle(1, 59_999_999, 60_000_002, 900, 0);
        assert_eq!(l.admit(1, 60_000_003, 1, 300), Err(Status::OverLimit));
        // Another client is not limited; a new LIMIT replaces the old.
        assert_eq!(l.admit(2, 0, 1000, 1000), Ok(2064));
        assert_eq!(l.set(0, 1, 10, 10), Status::Ok);
        assert_eq!(l.admit(1, 60_000_000, 1, 1), Err(Status::OverLimit));
        for c in 2..=8 {
            assert_eq!(l.set(0, c, 1, 1), Status::Ok);
        }
        assert_eq!(l.set(0, 9, 1, 1), Status::TooLarge);
        assert_eq!(l.set(0, 8, 2, 2), Status::Ok, "replaced");
    }

    #[test]
    fn an_origin_fits_one_message() {
        let o = Origin {
            route: &[b'r'; 32],
            model: &[b'm'; 64],
            input_tokens: u32::MAX,
            output_tokens: u32::MAX,
            redactions: Redactions::default(),
            sent: MAX_PROMPT,
            fallback: None,
        };
        let mut out = [0u8; 256];
        assert!(o.encode(&mut out).is_some());
        let f = Origin {
            model: b"",
            fallback: Some(Fallback {
                model: 2,
                status: gateway::TLS,
                http: 3,
            }),
            ..o
        };
        assert!(f.encode(&mut out).is_some());
    }
}
