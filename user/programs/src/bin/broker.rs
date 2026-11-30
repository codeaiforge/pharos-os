//! The model broker (broker.md, D-041, #366): speaks `inference` v1 to its
//! clients, the agent runtime in place of the inference service, and
//! passes local models on to the inference service unchanged, under its
//! own session numbers ([`pharos_programs::broker::Sessions`]). Remote
//! models (from 32) are refused `NO_MODEL` until #369.
//!
//! Handles: 1 the console, 2 its endpoint (`RECEIVE`), 3 `init`'s report
//! endpoint, 4 the inference service (`SEND`, its one client there), 5 the
//! gateway as client 3 (unused until #369). Nothing else: no store, no
//! key, no audit client, no agent's capability.
//!
//! Clients are told apart by their badge (0 is `init`'s). Each attaches
//! its prompt buffer (`ATTACH`, read-only, at most 64 KiB); a `GENERATE`
//! copies the prompt into the broker's own buffer, attached to the
//! inference service, and forwards. Every call to the service has a
//! timeout a second under the client's ([`pharos_programs::broker`]); one
//! it does not answer is `BUSY` to the client. A restarted service answers
//! `NO_BUFFER`: the broker attaches its buffer again and asks once more,
//! as the runtime did. Replies use non-blocking sends. `RELEASE` from
//! `init` forgets a client and cancels its session. `LIMIT` is refused
//! `BAD_REQUEST` until #369 keeps remote models' limits here; a local
//! model's limit is the inference service's, on the broker's badge.

#![no_std]
#![no_main]

extern crate alloc;

use pharos_programs::broker::{
    FORWARD_US, GENERATE_FORWARD_US, INFO_FORWARD_US, MAX_CLIENTS, Sessions, admit,
};
use pharos_proto::infer::{
    MAX_BUFFER, NAME, Request, Started, Status, Tokens, VERSION, encode, parse,
};
use pharos_proto::{Info, refusal};
use pharos_user::rights::READ;
use pharos_user::{
    Error, Handle, Mapped, Received, call_timeout, debug_write, delete, endpoint_create, mem_map,
    mem_map_cap, mem_share, mem_unmap, receive, send, sleep, try_send, try_send_cap,
};

pharos_user::entry!(main);

const CONSOLE: Handle = 1;
const SERVICE: Handle = 2;
const REPORT: Handle = 3;
const INFER: Handle = 4;
/// How long attaching the buffer may wait for the service to take it
/// (the runtime's `ATTACH_US`): a hung service must not hold the broker.
const ATTACH_US: u64 = 100_000;

fn say(msg: &[u8]) {
    let _ = debug_write(CONSOLE, msg);
}

/// One client's attached prompt buffer.
struct Client {
    badge: u32,
    buffer: Mapped,
}

struct Broker {
    reply: Handle,
    /// The broker's prompt buffer at the inference service.
    buffer: Mapped,
    clients: [Option<Client>; MAX_CLIENTS],
    sessions: Sessions,
}

/// A forwarded call's reply: its bytes in `out` and length, or the status
/// the client gets instead.
type Forwarded = Result<usize, Status>;

impl Broker {
    /// A call to the inference service; a silent one is `BUSY`.
    fn forward(&self, req: &Request, timeout: u64, out: &mut [u8; 256]) -> Forwarded {
        let mut msg = [0u8; 32];
        let n = encode(req, &mut msg).ok_or(Status::Internal)?;
        match call_timeout(INFER, &msg[..n], self.reply, out, timeout) {
            Ok(Received::Message { len, .. }) if len >= 1 => Ok(len.min(256)),
            Err(Error::TimedOut | Error::WouldBlock) => Err(Status::Busy),
            _ => Err(Status::Internal),
        }
    }

    /// Attaches the prompt buffer at the inference service: at start, and
    /// again after the service restarted and lost it. Never waits longer
    /// than [`ATTACH_US`].
    fn attach_own(&self) -> bool {
        let Ok(memory) = mem_share(&self.buffer) else {
            return false;
        };
        let mut msg = [0u8; 16];
        let sent = encode(&Request::Attach { len: MAX_BUFFER }, &mut msg).is_some_and(|n| {
            let mut waited = 0;
            loop {
                if try_send_cap(INFER, &msg[..n], memory, READ, 0).is_ok() {
                    break true;
                }
                if waited >= ATTACH_US {
                    break false;
                }
                sleep(10_000);
                waited += 10_000;
            }
        });
        let _ = delete(memory);
        sent
    }

    /// `ATTACH`: maps a client's prompt buffer read-only, as the service.
    fn attach(&mut self, badge: u32, memory: Handle, len: u64) {
        let mapped = (badge != 0 && len <= MAX_BUFFER)
            .then(|| mem_map_cap(memory, false, len).ok())
            .flatten();
        let _ = delete(memory);
        let Some(buffer) = mapped else {
            return;
        };
        let slot = (self.clients.iter())
            .position(|c| c.as_ref().is_some_and(|c| c.badge == badge))
            .or_else(|| self.clients.iter().position(Option::is_none));
        let Some(slot) = slot else {
            let _ = mem_unmap(buffer);
            return;
        };
        if let Some(old) = self.clients[slot].replace(Client { badge, buffer }) {
            let _ = mem_unmap(old.buffer);
        }
    }

    fn generate(
        &mut self,
        badge: u32,
        model: u8,
        max_new: u16,
        prompt_len: u32,
        out: &mut [u8; 256],
    ) -> Forwarded {
        let client = (self.clients.iter().flatten()).find(|c| c.badge == badge);
        admit(model, max_new, prompt_len, client.map(|c| c.buffer.len()))?;
        let client = client.ok_or(Status::NoBuffer)?;
        // Copied out first, so the client cannot change it while the
        // service reads it.
        let mut prompt = alloc::vec![0u8; prompt_len as usize];
        client.buffer.read_bytes(0, &mut prompt);
        self.buffer.write_bytes(0, &prompt);
        let req = Request::Generate {
            model,
            max_new,
            prompt_len,
        };
        let mut n = self.forward(&req, GENERATE_FORWARD_US, out)?;
        if out[0] == Status::NoBuffer as u8 && self.attach_own() {
            n = self.forward(&req, GENERATE_FORWARD_US, out)?;
        }
        if let Some(started) = Started::parse(&out[..n]) {
            let number = self.sessions.start(badge, started.session);
            return Started {
                session: number,
                prompt_tokens: started.prompt_tokens,
            }
            .encode(out)
            .ok_or(Status::Internal);
        }
        Ok(n)
    }

    /// Ends `badge`'s session `number`, keeping the service's record.
    fn ended(&mut self, badge: u32, number: u32) {
        let Some(service) = self.sessions.running(badge, number) else {
            return;
        };
        let mut out = [0u8; 256];
        let record = self
            .forward(&Request::Result { session: service }, FORWARD_US, &mut out)
            .ok()
            .filter(|_| out[0] == Status::Ok as u8)
            .map(|n| out[..n].to_vec());
        self.sessions.end(badge, number, record);
    }

    fn next(&mut self, badge: u32, number: u32, out: &mut [u8; 256]) -> Forwarded {
        let service = self
            .sessions
            .running(badge, number)
            .ok_or(Status::NoSession)?;
        let n = self.forward(&Request::Next { session: service }, FORWARD_US, out)?;
        // Ended, or refused: the session is over at the service either way.
        if !Tokens::parse(&out[..n]).is_some_and(|t| t.stop.is_none()) {
            let reply = *out;
            self.ended(badge, number);
            *out = reply;
        }
        Ok(n)
    }

    fn cancel(&mut self, badge: u32, number: u32, out: &mut [u8; 256]) -> Forwarded {
        let service = self
            .sessions
            .running(badge, number)
            .ok_or(Status::NoSession)?;
        let n = self.forward(&Request::Cancel { session: service }, FORWARD_US, out)?;
        let reply = *out;
        self.ended(badge, number);
        *out = reply;
        Ok(n)
    }

    fn result(&self, badge: u32, number: u32, out: &mut [u8; 256]) -> Forwarded {
        if let Some(r) = self.sessions.record(badge, number) {
            out[..r.len()].copy_from_slice(r);
            return Ok(r.len());
        }
        // Running, or ended at the service without the broker seeing it
        // (idle): the service's answer.
        let service = self
            .sessions
            .running(badge, number)
            .ok_or(Status::NoSession)?;
        self.forward(&Request::Result { session: service }, FORWARD_US, out)
    }

    /// The service's `INFO`, its local models; the broker's own with none
    /// if the service does not answer at once.
    fn info(&self, out: &mut [u8; 256]) -> Forwarded {
        self.forward(&Request::Info, INFO_FORWARD_US, out)
            .or_else(|_| {
                Info {
                    name: NAME,
                    low: VERSION,
                    high: VERSION,
                    details: &[0],
                }
                .encode(out)
                .ok_or(Status::Internal)
            })
    }

    /// `RELEASE` from `init`: client `badge` ended; its buffer and
    /// sessions go, and a running one is cancelled at the service.
    fn release(&mut self, badge: u32) {
        let mut digits = [0u8; 10];
        let mut i = digits.len();
        let mut n = badge;
        loop {
            i -= 1;
            digits[i] = b'0' + (n % 10) as u8;
            n /= 10;
            if n == 0 {
                break;
            }
        }
        say(&[&b"broker: client "[..], &digits[i..], b" released"].concat());
        if let Some(service) = self.sessions.release(badge) {
            let _ = self.forward(
                &Request::Cancel { session: service },
                FORWARD_US,
                &mut [0; 256],
            );
        }
        for slot in self.clients.iter_mut() {
            if slot.as_ref().is_some_and(|c| c.badge == badge)
                && let Some(c) = slot.take()
            {
                let _ = mem_unmap(c.buffer);
            }
        }
    }

    /// Handles one `call`; writes the reply (status first) into `out`.
    fn handle(&mut self, msg: &[u8], badge: u32, out: &mut [u8; 256]) -> usize {
        let req = match parse(msg) {
            Ok(req) => req,
            Err(refused) => return refusal(refused, VERSION, out),
        };
        let result = match req {
            // `init`'s, with no badge (#100), as at the service.
            Request::Release { client } if badge == 0 => {
                self.release(client);
                out[0] = Status::Ok as u8;
                Ok(1)
            }
            // Remote models' limits are #369's; a local model's is set at
            // the inference service, on the broker's badge.
            Request::Limit { .. } if badge == 0 => Err(Status::BadRequest),
            Request::Release { .. } | Request::Limit { .. } => Err(Status::NoAccess),
            Request::Info => self.info(out),
            _ if badge == 0 => Err(Status::NoAccess),
            Request::Generate {
                model,
                max_new,
                prompt_len,
            } => self.generate(badge, model, max_new, prompt_len, out),
            Request::Next { session } => self.next(badge, session, out),
            Request::Cancel { session } => self.cancel(badge, session, out),
            Request::Result { session } => self.result(badge, session, out),
            // A `call` with ATTACH carries no buffer.
            Request::Attach { .. } => Err(Status::BadRequest),
        };
        match result {
            Ok(n) => n,
            Err(s) => {
                out[0] = s as u8;
                1
            }
        }
    }
}

fn main(_: u64) -> u64 {
    let Ok(reply) = endpoint_create() else {
        return 1;
    };
    let Ok(buffer) = mem_map(MAX_BUFFER) else {
        return 2;
    };
    let mut b = Broker {
        reply,
        buffer,
        clients: Default::default(),
        sessions: Sessions::default(),
    };
    // A hung inference service must not stop the broker: the first
    // `GENERATE` attaches the buffer if this does not.
    if !b.attach_own() {
        say(b"broker: inference service not taking requests; starting without it");
    }
    if send(REPORT, b"ready", 0, 0, 0).is_err() {
        return 3;
    }
    let mut msg = [0u8; 256];
    loop {
        let Ok(Received::Message { len, cap, badge }) = receive(SERVICE, &mut msg) else {
            continue;
        };
        let msg = &msg[..len.min(256)];
        if let Ok(Request::Attach { len }) = parse(msg) {
            if cap != 0 {
                b.attach(badge, cap, len);
            }
            continue;
        }
        // A call: the capability is the one-shot reply capability.
        let mut out = [0u8; 256];
        let n = b.handle(msg, badge, &mut out);
        if cap != 0 {
            let _ = try_send(cap, &out[..n]);
            let _ = delete(cap);
        }
    }
}
