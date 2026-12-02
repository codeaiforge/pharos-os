//! The `evidence` service (evidence.md, D-040, #348): sends the audit
//! trail, record by record, with its signed heads, to the collector the
//! operator runs off the host, while Pharos runs. The trail is the record
//! and the collector a copy: nothing here ever holds up an append.
//!
//! Handles: 1 the console, 2 `init`'s report endpoint, 3 the store badged
//! for namespace `audit`, read-only, 4 the gateway as client 2, 5 `SEND` on
//! the audit service as client 7. Nothing else: it cannot write the trail
//! or reach a destination but the collector's route, `evidence`, which is
//! quiet (gateway.md): a batch that succeeds is not recorded, or each
//! would be a record to send.
//!
//! Each second, for each boot in the store (`log/<b>`, oldest first), it
//! asks the collector what it holds (a head alone), then sends the
//! records it lacks up to a head ([`pharos_programs::evidence::plan`]),
//! one batch a second at most. With nothing new, the latest head alone at
//! least every 60 s. Between ticks it keeps, per boot, what the collector
//! holds and the latest head ([`pharos_programs::evidence::Boot`], #355):
//! a boot's head is read again only when its head stream grows, and a
//! boot that ended and is fully held is not read at all. Nothing is kept
//! on disk: a restart asks again. It records
//! `started`, `failing <what>` at the first failure, and `ok <boot>
//! <count>` at the first batch taken after; while the collector takes
//! none it reports the seconds to `init` once a minute, for `trust`, and
//! tries again after a wait that doubles from a second to 10 minutes: each
//! failed try writes two records, the TLS service's and the gateway's.

#![no_std]
#![no_main]

extern crate alloc;

use alloc::collections::BTreeMap;
use alloc::vec::Vec;

use pharos_programs::evidence::{Boot, Window, ask_again, head_at, keep, plan, window};
use pharos_proto::audit::{self, Entry, Kind, action, outcome};
use pharos_proto::evidence::{self as batch, HEAD, MAX_BODY, RECORDS, parse_answer, silent_report};
use pharos_proto::gateway::{self, Answered, Request as GatewayRequest};
use pharos_proto::status;
use pharos_proto::store::{self, Request as StoreRequest, Status as StoreStatus};
use pharos_user::rights::{READ, WRITE};
use pharos_user::{
    Handle, Mapped, Received, call_timeout, debug_write, delete, endpoint_create, mem_map,
    mem_share, send, sleep, try_send, uptime,
};

pharos_user::entry!(main);

const CONSOLE: Handle = 1;
const REPORT: Handle = 2;
const STORE: Handle = 3;
const GATEWAY: Handle = 4;
const AUDIT: Handle = 5;

const ROUTE: &[u8] = b"evidence";
const PATH: &[u8] = b"/v1/batch";
const STORE_US: u64 = 10_000_000;
const AUDIT_US: u64 = 2_000_000;
const TICK_US: u64 = 1_000_000;
/// The latest head alone at least this often, so the collector can tell
/// a silent Pharos from an idle one; how often `trust` hears that the
/// collector takes nothing; and the longest wait between tries while it
/// fails. Argument 1 (the `evidence` kernel, #352): 3 s, 2 s, and 3 s.
const INTERVALS: [(u64, u64, u64); 2] = [
    (60_000_000, 60_000_000, 600_000_000),
    (3_000_000, 2_000_000, 3_000_000),
];
/// The store buffer: records first, then heads.
const BUFFER: usize = 64 * 1024;
const RECORD_ROOM: usize = MAX_BODY - RECORDS;
const HEAD_ROOM: usize = BUFFER - RECORD_ROOM;
/// Heads that fit in [`HEAD_ROOM`], each framed.
const HEADS: u64 = (HEAD_ROOM / (4 + HEAD)) as u64;

fn say(msg: &[u8]) {
    let _ = debug_write(CONSOLE, msg);
}

fn u64_at(b: &[u8], at: usize) -> u64 {
    u64::from_le_bytes(b[at..at + 8].try_into().unwrap_or_default())
}

fn number(out: &mut Vec<u8>, n: u64) {
    let mut d = [0u8; 20];
    let mut i = d.len();
    let mut n = n;
    loop {
        i -= 1;
        d[i] = b'0' + (n % 10) as u8;
        n /= 10;
        if n == 0 {
            break;
        }
    }
    out.extend_from_slice(&d[i..]);
}

/// Why a batch was not taken.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Failure {
    /// The gateway's status (and detail).
    Gateway(u8, u8),
    /// The collector's HTTP status.
    Http(u16),
    /// An answer that is not `<boot> <count>` for this boot.
    Answer,
    /// The collector holds more of a boot than this device has.
    Ahead,
}

/// What a try sent.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Sent {
    Nothing,
    /// A head alone: what the collector holds, or that Pharos is alive.
    Asked,
    /// Records the collector took.
    Anchored,
}

struct Evidence {
    reply: Handle,
    store: Mapped,
    gateway: Mapped,
    /// What it keeps of each boot between ticks (#355).
    boots: BTreeMap<u32, Boot>,
    /// The last batch taken; 0 until one is.
    last_ok: u64,
    /// When the last batch went, taken or not.
    last_sent: u64,
    failing: Option<Failure>,
    /// When `failing` or `ok` was last recorded.
    last_state: u64,
    /// A recovery not yet recorded as `ok`.
    unrecorded_ok: bool,
    last_silent: u64,
    alive_us: u64,
    silent_us: u64,
    /// The wait before the next try while failing: it doubles from a tick
    /// to `retry_max_us`, as each failed try writes records (the TLS
    /// service's and the gateway's) that would make the next (#352).
    retry_us: u64,
    retry_max_us: u64,
}

impl Evidence {
    fn store_call(&self, req: &StoreRequest<'_>, out: &mut [u8; 256]) -> Option<StoreStatus> {
        let mut msg = [0u8; 128];
        let n = store::encode(req, &mut msg)?;
        match call_timeout(STORE, &msg[..n], self.reply, out, STORE_US) {
            Ok(Received::Message { len, cap, .. }) if len >= 1 => {
                if cap != 0 {
                    let _ = delete(cap);
                }
                Some(StoreStatus::from_code(out[0]))
            }
            _ => None,
        }
    }

    /// Records `from` on of `path` into the store buffer at `at`, within
    /// `len` bytes: the bytes, framed.
    fn records(&self, path: &[u8], from: u64, at: usize, len: usize) -> Option<Vec<u8>> {
        let mut out = [0u8; 256];
        let req = StoreRequest::Records {
            path,
            from,
            len: len as u64,
            at: at as u64,
        };
        if self.store_call(&req, &mut out)? != StoreStatus::Ok {
            return None;
        }
        let mut bytes = alloc::vec![0u8; u64_at(&out, 9) as usize];
        self.store.read_bytes(at, &mut bytes);
        Some(bytes)
    }

    /// The boots with a stream, oldest first.
    fn stored_boots(&self) -> Vec<u32> {
        let mut boots = Vec::new();
        let mut start = 0u32;
        loop {
            let mut out = [0u8; 256];
            let req = StoreRequest::List {
                prefix: b"log/",
                start,
            };
            if self.store_call(&req, &mut out) != Some(StoreStatus::Ok) {
                break;
            }
            let (count, more) = (out[1], out[2]);
            let mut at = 3;
            for _ in 0..count {
                let n = usize::from(out[at]);
                let name = &out[at + 1..at + 1 + n];
                at += 1 + n;
                let boot = name
                    .strip_prefix(b"log/")
                    .and_then(|b| core::str::from_utf8(b).ok())
                    // As `audit` names them: digits, no leading zero (M6.7
                    // review I1).
                    .filter(|b| b.bytes().all(|c| c.is_ascii_digit()))
                    .filter(|b| *b == "0" || !b.starts_with('0'))
                    .and_then(|b| b.parse::<u32>().ok());
                boots.extend(boot);
            }
            start += u32::from(count);
            if more == 0 || count == 0 {
                break;
            }
        }
        boots.sort_unstable();
        boots
    }

    /// Posts a batch: `head`, `from`, and framed `records`. What the
    /// collector holds for the head's boot, or why not.
    fn post(&self, head: &[u8], from: u64, records: &[u8]) -> Result<(u16, u64), Failure> {
        let mut body = alloc::vec![0u8; RECORDS + records.len()];
        let Some(head) = <&[u8; HEAD]>::try_from(head).ok() else {
            return Err(Failure::Answer);
        };
        batch::start(&mut body, head, from).ok_or(Failure::Answer)?;
        body[RECORDS..].copy_from_slice(records);
        self.gateway.write_bytes(0, PATH);
        self.gateway.write_bytes(PATH.len(), &body);
        let req = GatewayRequest::Request {
            route: ROUTE,
            path_len: PATH.len() as u16,
            body_len: body.len() as u32,
            key: None,
        };
        let mut msg = [0u8; 64];
        let n = gateway::encode(&req, &mut msg).ok_or(Failure::Answer)?;
        let mut out = [0u8; 64];
        let a = match call_timeout(GATEWAY, &msg[..n], self.reply, &mut out, gateway::WAIT_US) {
            Ok(Received::Message { len, cap, .. }) => {
                if cap != 0 {
                    let _ = delete(cap);
                }
                Answered::parse(&out[..len.min(out.len())])
            }
            _ => None,
        };
        let a = a.ok_or(Failure::Gateway(status::INTERNAL, 0))?;
        if a.status != gateway::OK {
            return Err(Failure::Gateway(a.status, a.detail));
        }
        if a.http != 200 && a.http != 409 {
            return Err(Failure::Http(a.http));
        }
        let len = (a.answer_len as usize).min(batch::MAX_ANSWER);
        let mut answer = alloc::vec![0u8; len];
        self.gateway
            .read_bytes(usize::from(a.type_len), &mut answer);
        let boot = u32::from_le_bytes(head[12..16].try_into().unwrap_or_default());
        match parse_answer(&answer) {
            Some((b, count)) if b == boot => Ok((a.http, count)),
            _ => Err(Failure::Answer),
        }
    }

    /// Sends what the collector lacks of `boot`, one batch at most;
    /// `ended` if a later boot exists.
    fn sync(&mut self, boot: u32, ended: bool) -> Result<Sent, Failure> {
        let mut state = self.boots.remove(&boot).unwrap_or_default();
        let result = self.sync_boot(boot, ended, &mut state);
        self.boots.insert(boot, state);
        result
    }

    fn sync_boot(&mut self, boot: u32, ended: bool, state: &mut Boot) -> Result<Sent, Failure> {
        // Fully held and never to grow: nothing to read (#355).
        if state.done(ended) {
            return Ok(Sent::Nothing);
        }
        let mut log = Vec::from(&b"log/"[..]);
        number(&mut log, boot.into());
        let mut heads = Vec::from(&b"head/"[..]);
        number(&mut heads, boot.into());
        let mut out = [0u8; 256];
        if self.store_call(&StoreRequest::Stat { path: &heads }, &mut out) != Some(StoreStatus::Ok)
        {
            return Ok(Sent::Nothing);
        }
        let n_heads = u64_at(&out, 10);
        // The latest head is read only when the head stream grew.
        if state.stale(n_heads) {
            let Some(latest) = n_heads
                .checked_sub(1)
                .and_then(|last| self.records(&heads, last, RECORD_ROOM, HEAD_ROOM))
            else {
                return Ok(Sent::Nothing);
            };
            let Some((_, latest)) = pharos_programs::evidence::framed(&latest).last() else {
                return Ok(Sent::Nothing);
            };
            if state.set_latest(n_heads, latest).is_none() {
                return Ok(Sent::Nothing);
            }
        }
        let Some(newest) = state.newest() else {
            return Ok(Sent::Nothing);
        };
        let held = match state.held {
            Some(h) => h,
            None => {
                // Asked with a head alone: 200 or 409 both say what it
                // holds. More than this device has is a rolled-back trail
                // or another device's boot (M6.7 review F3).
                let (_, h) = self.post(&state.latest, newest, &[])?;
                if h > newest {
                    return Err(Failure::Ahead);
                }
                state.held = Some(h);
                return Ok(Sent::Asked);
            }
        };
        if held >= newest {
            return Ok(Sent::Nothing);
        }
        let records = self
            .records(&log, held, 0, RECORD_ROOM)
            .ok_or(Failure::Answer)?;
        let read = pharos_programs::evidence::framed(&records).count() as u64;
        let Some(heads) = self.heads_in(&heads, n_heads, held, held + read)? else {
            return Ok(Sent::Nothing);
        };
        let Some((head, bytes, count)) = plan(held, &records, &heads) else {
            return Ok(Sent::Nothing);
        };
        // Only a 200 for exactly these records anchors them; a 409 for a
        // batch is a refusal (M6.7 review F3).
        let (http, h) = self.post(head, held, &records[..bytes])?;
        if http != 200 || h != count {
            state.held = None;
            return Err(Failure::Http(http));
        }
        state.held = Some(h);
        Ok(Sent::Anchored)
    }

    /// A window of `path`'s `n` heads holding one that names a count in
    /// `(lo, hi]`, or `None` if there is none. A head's index is at most
    /// its count less one, and below that by each head the store had no
    /// room for, so it starts there and steps a window at a time, at most
    /// 8 (M6.7 review G1, G2).
    fn heads_in(&self, path: &[u8], n: u64, lo: u64, hi: u64) -> Result<Option<Vec<u8>>, Failure> {
        let mut first = hi.min(n).saturating_sub(HEADS);
        for _ in 0..8 {
            let bytes = self
                .records(path, first, RECORD_ROOM, HEAD_ROOM)
                .ok_or(Failure::Answer)?;
            match window(&bytes, lo, hi) {
                Window::Found => return Ok(Some(bytes)),
                Window::Gap => return Ok(None),
                Window::Earlier if first > 0 => first = first.saturating_sub(HEADS),
                Window::Later if first + HEADS < n => first += HEADS,
                _ => return Ok(None),
            }
        }
        Ok(None)
    }

    /// The latest boot's head for what the collector holds, alone: says
    /// Pharos is alive.
    fn alive(&mut self, boot: u32) -> Result<Sent, Failure> {
        let state = self.boots.get(&boot).cloned().unwrap_or_default();
        let held = state.held.unwrap_or(0);
        let Some(below) = held.checked_sub(1) else {
            return Ok(Sent::Nothing);
        };
        // Usually the latest head, kept; else read (#355).
        let head = if state.newest() == Some(held) {
            state.latest
        } else {
            let mut heads = Vec::from(&b"head/"[..]);
            number(&mut heads, boot.into());
            let mut out = [0u8; 256];
            if self.store_call(&StoreRequest::Stat { path: &heads }, &mut out)
                != Some(StoreStatus::Ok)
            {
                return Ok(Sent::Nothing);
            }
            let Some(bytes) = self.heads_in(&heads, u64_at(&out, 10), below, held)? else {
                return Ok(Sent::Nothing);
            };
            let Some(head) = head_at(&bytes, held) else {
                return Ok(Sent::Nothing);
            };
            head.to_vec()
        };
        let (http, h) = self.post(&head, held, &[])?;
        if http != 200 || h != held {
            if let Some(state) = self.boots.get_mut(&boot) {
                state.held = None;
            }
            return Err(Failure::Http(http));
        }
        Ok(Sent::Asked)
    }

    fn tick(&mut self) {
        let now = uptime();
        if self.failing.is_some() && now.saturating_sub(self.last_silent) >= self.silent_us {
            self.last_silent = now;
            let secs = now.saturating_sub(self.last_ok) / 1_000_000;
            let _ = try_send(REPORT, &silent_report(secs.min(u32::MAX.into()) as u32));
        }
        // Every try waits out the backoff, failing or not: a collector
        // failing every other try still grows it (M6.7 review F1).
        if now.saturating_sub(self.last_sent) < self.retry_us {
            return;
        }
        let boots = self.stored_boots();
        keep(&mut self.boots, &boots);
        let mut result = Ok(Sent::Nothing);
        for &b in &boots {
            result = self.sync(b, Some(&b) != boots.last());
            if result != Ok(Sent::Nothing) {
                break;
            }
        }
        if result == Ok(Sent::Nothing)
            && now.saturating_sub(self.last_sent) >= self.alive_us
            && let Some(&latest) = boots.last()
        {
            result = self.alive(latest);
        }
        // `failing` and `ok` records at most once per longest wait, as
        // each failure writes records too (M6.7 review F1).
        let may_record = now.saturating_sub(self.last_state) >= self.retry_max_us;
        if self.unrecorded_ok && self.failing.is_none() && may_record {
            self.unrecorded_ok = false;
            self.last_state = now;
            let mut d = Vec::from(&b"ok "[..]);
            if let Some((b, n)) = self
                .boots
                .iter()
                .rev()
                .find_map(|(b, s)| Some((*b, s.held?)))
            {
                number(&mut d, b.into());
                d.push(b' ');
                number(&mut d, n);
            }
            self.record(outcome::OK, &d);
        }
        let may_record = now.saturating_sub(self.last_state) >= self.retry_max_us;
        match result {
            Ok(Sent::Nothing) => {}
            Ok(sent) => {
                self.last_sent = now;
                self.last_ok = now;
                // Shrinks by a quarter, grows by double: alternating
                // failures and successes still grow it.
                self.retry_us = (self.retry_us - self.retry_us / 4).max(TICK_US);
                // Only records anchored end a failure, not an ask.
                // A recovery before `ok` may be recorded is recorded once
                // it may (M6.7 review G3).
                if sent == Sent::Anchored && self.failing.take().is_some() {
                    self.unrecorded_ok = true;
                }
            }
            Err(f) => {
                self.last_sent = now;
                self.retry_us = (self.retry_us * 2).min(self.retry_max_us);
                // What the collector holds is asked again after a failure,
                // for every boot.
                ask_again(&mut self.boots);
                if self.failing.replace(f).is_none() && may_record {
                    self.last_state = now;
                    let mut d = Vec::from(&b"failing "[..]);
                    match f {
                        Failure::Gateway(s, detail) => {
                            d.extend_from_slice(b"gateway ");
                            number(&mut d, s.into());
                            d.push(b' ');
                            number(&mut d, detail.into());
                        }
                        Failure::Http(code) => {
                            d.extend_from_slice(b"http ");
                            number(&mut d, code.into());
                        }
                        Failure::Answer => d.extend_from_slice(b"answer"),
                        Failure::Ahead => d.extend_from_slice(b"collector ahead"),
                    }
                    self.record(outcome::FAILED, &d);
                }
            }
        }
    }

    fn record(&self, ok: u8, detail: &[u8]) {
        let e = Entry {
            kind: Kind::Event,
            refers: 0,
            actor: b"",
            task: 0,
            attempt: 0,
            action: action::EVIDENCE,
            permission: None,
            service: b"evidence",
            outcome: ok,
            detail: &detail[..detail.len().min(audit::MAX_DETAIL)],
        };
        let mut msg = [0u8; 256];
        if let Some(n) = audit::encode(&audit::Request::Append(e), &mut msg) {
            let mut out = [0u8; 256];
            if let Ok(Received::Message { cap, .. }) =
                call_timeout(AUDIT, &msg[..n], self.reply, &mut out, AUDIT_US)
                && cap != 0
            {
                let _ = delete(cap);
            }
        }
    }
}

/// Maps a buffer and attaches it to `service` with `attach`'s message.
fn attach(service: Handle, msg: &[u8]) -> Option<Mapped> {
    let buf = mem_map(BUFFER as u64).ok()?;
    let memory = mem_share(&buf).ok()?;
    let sent = send(service, msg, memory, READ | WRITE, 0).is_ok();
    let _ = delete(memory);
    sent.then_some(buf)
}

fn main(arg: u64) -> u64 {
    let (alive_us, silent_us, retry_max_us) = INTERVALS[usize::from(arg == 1)];
    let Ok(reply) = endpoint_create() else {
        say(b"evidence: cannot create an endpoint");
        return 1;
    };
    let mut msg = [0u8; 16];
    let store_attach = store::encode(&StoreRequest::Attach { len: BUFFER as u64 }, &mut msg)
        .and_then(|n| attach(STORE, &msg[..n]));
    let mut msg = [0u8; 16];
    let gateway_attach = gateway::encode(&GatewayRequest::Attach { len: BUFFER as u64 }, &mut msg)
        .and_then(|n| attach(GATEWAY, &msg[..n]));
    let (Some(store), Some(gateway)) = (store_attach, gateway_attach) else {
        say(b"evidence: cannot attach its buffers");
        return 1;
    };
    let mut e = Evidence {
        reply,
        store,
        gateway,
        boots: BTreeMap::new(),
        last_ok: uptime(),
        last_sent: 0,
        failing: None,
        last_state: 0,
        unrecorded_ok: false,
        last_silent: uptime(),
        alive_us,
        silent_us,
        retry_us: TICK_US,
        retry_max_us,
    };
    if send(REPORT, b"ready", 0, 0, 0).is_err() {
        return 1;
    }
    e.record(outcome::OK, b"started");
    loop {
        let start = uptime();
        e.tick();
        sleep(TICK_US.saturating_sub(uptime() - start).max(1));
    }
}
