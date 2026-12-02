//! The model broker (broker.md, D-041, #366, #369): speaks `inference` v1
//! to its clients, the agent runtime in place of the inference service.
//! Local models go on to the inference service unchanged, under the
//! broker's own session numbers ([`pharos_programs::broker::Sessions`]).
//! Remote models, its table's ([`pharos_services::remote_models`] by its
//! argument), go through the gateway as client 3: the prompt redacted in
//! the broker's private copy, sent as the entry's format on its route,
//! the answer parsed, and its text held and returned by `NEXT`; a
//! provider failure falls back to the entry's local model, if it names
//! one. `ORIGIN` answers where an ended session's text came from.
//!
//! Handles: 1 the console, 2 its endpoint (`RECEIVE`), 3 `init`'s report
//! endpoint, 4 the inference service (`SEND`, its one client there), 5 the
//! gateway as client 3. Nothing else: no store, no key, no audit client,
//! no agent's capability.
//!
//! Clients are told apart by their badge (0 is `init`'s). Each attaches
//! its prompt buffer (`ATTACH`, at most 64 KiB), mapped writable when it
//! may be, so a remote model's redacted prompt is written back for the
//! runtime's record. A local `GENERATE` copies the prompt into the
//! broker's own buffer, attached to the inference service, and forwards.
//! Every call to the service has a timeout a second under the client's
//! ([`pharos_programs::broker`]); one it does not answer is `BUSY` to the
//! client. A restarted service or gateway answers `NO_BUFFER`: the broker
//! attaches its buffer again and asks once more, as the runtime did.
//! Replies use non-blocking sends. `RELEASE` from `init` forgets a client
//! and cancels its session. `LIMIT` from `init` keeps a client's remote
//! models' limits here; a local model's limit is the inference service's,
//! on the broker's badge.

#![no_std]
#![no_main]

extern crate alloc;

use alloc::vec::Vec;
use pharos_programs::broker::{
    FORWARD_US, GENERATE_FORWARD_US, INFO_FORWARD_US, Limits, MAX_CLIENTS, Run, Sessions, Target,
    admit, answered, failure, format, max_input, provider_failed, redacted_room, remote_record,
    write_back,
};
use pharos_programs::{provider, redact};
use pharos_proto::gateway::{self, Answered, Request as GatewayRequest};
use pharos_proto::infer::{
    Fallback, MAX_BUFFER, NAME, Origin, Redactions, Request, Started, Status, Tokens, VERSION,
    encode, parse,
};
use pharos_proto::{Info, refusal};
use pharos_services::{RemoteModel, Route};
use pharos_user::rights::{READ, WRITE};
use pharos_user::{
    Error, Handle, Mapped, Received, call_timeout, debug_write, delete, endpoint_create, mem_map,
    mem_map_cap, mem_share, mem_unmap, receive, send, sleep, try_send, try_send_cap, uptime,
};

pharos_user::entry!(main);

const CONSOLE: Handle = 1;
const SERVICE: Handle = 2;
const REPORT: Handle = 3;
const INFER: Handle = 4;
const GATEWAY: Handle = 5;
/// How long attaching the buffer may wait for the service to take it
/// (the runtime's `ATTACH_US`): a hung service must not hold the broker.
const ATTACH_US: u64 = 100_000;

fn say(msg: &[u8]) {
    let _ = debug_write(CONSOLE, msg);
}

/// One client's attached prompt buffer, and whether the broker may write
/// it (the redacted prompt, #369).
struct Client {
    badge: u32,
    buffer: Mapped,
    writable: bool,
}

struct Broker {
    reply: Handle,
    /// The broker's prompt buffer at the inference service.
    buffer: Mapped,
    /// Its buffer at the gateway: a request's path and body, then the
    /// answer.
    gateway: Mapped,
    clients: [Option<Client>; MAX_CLIENTS],
    sessions: Sessions,
    /// Its table's remote models and routes (#369).
    remote: &'static [RemoteModel],
    routes: &'static [Route],
    limits: Limits,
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

    /// Attaches the broker's buffer at the gateway (#369): at start if it
    /// has remote models, and again after the gateway restarted. Never
    /// waits longer than [`ATTACH_US`].
    fn attach_gateway(&self) -> bool {
        let Ok(memory) = mem_share(&self.gateway) else {
            return false;
        };
        let mut msg = [0u8; 16];
        let len = gateway::MAX_BUFFER;
        let sent = gateway::encode(&GatewayRequest::Attach { len }, &mut msg).is_some_and(|n| {
            let mut waited = 0;
            loop {
                if try_send_cap(GATEWAY, &msg[..n], memory, READ | WRITE, 0).is_ok() {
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

    /// `ATTACH`: maps a client's prompt buffer, writable if the client
    /// gave `WRITE` (the runtime does, #369), else read-only, as the
    /// service.
    fn attach(&mut self, badge: u32, memory: Handle, len: u64) {
        let mapped = (badge != 0 && len <= MAX_BUFFER)
            .then(|| {
                (mem_map_cap(memory, true, len).map(|m| (m, true)))
                    .or_else(|_| mem_map_cap(memory, false, len).map(|m| (m, false)))
                    .ok()
            })
            .flatten();
        let _ = delete(memory);
        let Some((buffer, writable)) = mapped else {
            return;
        };
        let slot = (self.clients.iter())
            .position(|c| c.as_ref().is_some_and(|c| c.badge == badge))
            .or_else(|| self.clients.iter().position(Option::is_none));
        let Some(slot) = slot else {
            let _ = mem_unmap(buffer);
            return;
        };
        if let Some(old) = self.clients[slot].replace(Client {
            badge,
            buffer,
            writable,
        }) {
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
        let now = uptime();
        let client = (self.clients.iter().flatten()).find(|c| c.badge == badge);
        let target = admit(
            model,
            max_new,
            prompt_len,
            client.map(|c| c.buffer.len()),
            self.remote,
            self.routes,
        )?;
        let client = client.ok_or(Status::NoBuffer)?;
        // Copied out first, so the client cannot change it while the
        // service reads it or the broker redacts it.
        let mut prompt = alloc::vec![0u8; prompt_len as usize];
        client.buffer.read_bytes(0, &mut prompt);
        // One session at a time: an idle one is ended, as the service
        // drops it; a remote one, or any for a remote model, is `BUSY`
        // (a local one's `BUSY` is the service's).
        if let Some((b, n, run, idle)) = self.sessions.current(now) {
            if idle {
                if let Run::Local(service) = run {
                    let _ = self.forward(
                        &Request::Cancel { session: service },
                        FORWARD_US,
                        &mut [0; 256],
                    );
                }
                self.ended(b, n);
            } else if run == Run::Remote || target != Target::Local {
                return Err(Status::Busy);
            }
        }
        match target {
            Target::Local => self.local(
                badge,
                model,
                max_new,
                &prompt,
                None,
                GENERATE_FORWARD_US,
                out,
            ),
            Target::Remote(m, r) => self.remote(badge, max_new, &prompt, m, r, out),
        }
    }

    /// A local `GENERATE` of `prompt` on `model`, waiting at most `timeout`
    /// for the service; a fallback's `origin` kept with the session.
    #[allow(clippy::too_many_arguments)]
    fn local(
        &mut self,
        badge: u32,
        model: u8,
        max_new: u16,
        prompt: &[u8],
        origin: Option<Vec<u8>>,
        timeout: u64,
        out: &mut [u8; 256],
    ) -> Forwarded {
        self.buffer.write_bytes(0, prompt);
        let req = Request::Generate {
            model,
            max_new,
            prompt_len: prompt.len() as u32,
        };
        let mut n = self.forward(&req, timeout, out)?;
        if out[0] == Status::NoBuffer as u8 && self.attach_own() {
            n = self.forward(&req, timeout, out)?;
        }
        if let Some(started) = Started::parse(&out[..n]) {
            let number = self
                .sessions
                .start(badge, started.session, uptime(), origin);
            return Started {
                session: number,
                prompt_tokens: started.prompt_tokens,
            }
            .encode(out)
            .ok_or(Status::Internal);
        }
        Ok(n)
    }

    /// Sends a request on `route`, its path and body already in the
    /// gateway buffer; a gateway that restarted gets the buffer again and
    /// the request once more. A call that times out is the gateway's
    /// `TIMEOUT`; any other failure `INTERNAL`.
    fn send(&self, route: &str, path_len: usize, body_len: usize) -> Result<Answered, Status> {
        let req = GatewayRequest::Request {
            route: route.as_bytes(),
            path_len: path_len as u16,
            body_len: body_len as u32,
            key: None,
        };
        let mut msg = [0u8; 64];
        let n = gateway::encode(&req, &mut msg).ok_or(Status::Internal)?;
        let call = || {
            let mut out = [0u8; 64];
            match call_timeout(GATEWAY, &msg[..n], self.reply, &mut out, gateway::WAIT_US) {
                Ok(Received::Message { len, cap, .. }) => {
                    if cap != 0 {
                        let _ = delete(cap);
                    }
                    Answered::parse(&out[..len.min(out.len())]).ok_or(Status::Internal)
                }
                Err(Error::TimedOut) => Ok(Answered {
                    status: gateway::TIMEOUT,
                    ..Answered::default()
                }),
                _ => Err(Status::Internal),
            }
        };
        let a = call()?;
        if a.status == gateway::NO_BUFFER && self.attach_gateway() {
            return call();
        }
        Ok(a)
    }

    /// A remote `GENERATE` (broker.md, "A remote GENERATE", #369).
    fn remote(
        &mut self,
        badge: u32,
        max_new: u16,
        prompt: &[u8],
        m: &'static RemoteModel,
        r: &'static Route,
        out: &mut [u8; 256],
    ) -> Forwarded {
        let start = uptime();
        let charged = self
            .limits
            .admit(badge, start, prompt.len() as u32, max_new)?;
        // Redacted into the broker's private copy, cut at the context.
        let mut redacted = alloc::vec![0u8; redacted_room(m, max_new)];
        let red = redact::redact(prompt, &mut redacted);
        redacted.truncate(red.len);
        let mut body = alloc::vec![0u8; r.max_body as usize];
        let len = match provider::request(m.model.as_bytes(), &redacted, max_new, &mut body) {
            Ok(n) => n,
            Err(e) => {
                self.limits.settle(badge, start, uptime(), charged, 0);
                return Err(match e {
                    provider::Refused::TooLarge => Status::TooLarge,
                    // Not UTF-8: no JSON string holds it.
                    provider::Refused::Prompt => Status::BadRequest,
                    _ => Status::Internal,
                });
            }
        };
        // What leaves, written back for the runtime's record of it, with
        // the rest of the original prompt cleared (M6.9 review G1).
        let back = write_back(&redacted, prompt.len());
        let sent = match (self.clients.iter().flatten()).find(|c| c.badge == badge) {
            Some(c) if c.writable && back.len() <= c.buffer.len() => {
                c.buffer.write_bytes(0, &back);
                redacted.len() as u32
            }
            _ => 0,
        };
        drop(back);
        let path = r.path.as_bytes();
        self.gateway.write_bytes(0, path);
        self.gateway.write_bytes(path.len(), &body[..len]);
        drop(body);
        let a = match self.send(r.name, path.len(), len) {
            Ok(a) => a,
            Err(s) => {
                self.limits.settle(badge, start, uptime(), charged, 0);
                return Err(s);
            }
        };
        let c = red.counts;
        let mut origin = Origin {
            route: r.name.as_bytes(),
            model: b"",
            input_tokens: 0,
            output_tokens: 0,
            redactions: Redactions {
                key: c.key,
                token: c.token,
                card: c.card,
                email: c.email,
            },
            sent,
            fallback: None,
        };
        let mut origin_bytes = [0u8; 256];
        if !answered(&a) {
            // A provider that may have acted keeps its charge.
            let used = if a.sent && !provider_failed(&a) {
                charged
            } else {
                0
            };
            self.limits.settle(badge, start, uptime(), charged, used);
            let Some(n) = m.fallback.filter(|_| provider_failed(&a)) else {
                return Err(Status::from_code(failure(&a)));
            };
            // The original prompt, which does not leave, on the local
            // model, within what is left of the client's wait.
            origin.fallback = Some(Fallback {
                model: n,
                status: a.status,
                http: a.http,
            });
            let k = origin.encode(&mut origin_bytes).ok_or(Status::Internal)?;
            let left = GENERATE_FORWARD_US.saturating_sub(uptime().saturating_sub(start));
            if left < FORWARD_US / 9 {
                return Err(Status::Busy);
            }
            let origin = Some(origin_bytes[..k].to_vec());
            return self.local(badge, n, max_new, prompt, origin, left, out);
        }
        let len = (a.answer_len as usize)
            .min(r.max_answer as usize)
            .min(self.gateway.len().saturating_sub(usize::from(a.type_len)));
        let mut answer = alloc::vec![0u8; len];
        self.gateway
            .read_bytes(usize::from(a.type_len), &mut answer);
        let bound = max_input(redacted.len());
        let Ok(answer) = provider::parse(format(m.format), &answer, max_new, bound) else {
            // The provider answered; what it used is unknown, so the charge
            // stays.
            return Err(Status::Answer);
        };
        let used = u64::from(answer.input_tokens) + u64::from(answer.output_tokens);
        self.limits.settle(badge, start, uptime(), charged, used);
        origin.model = answer.model();
        origin.input_tokens = answer.input_tokens;
        origin.output_tokens = answer.output_tokens;
        let k = origin.encode(&mut origin_bytes).ok_or(Status::Internal)?;
        let record = remote_record(
            m.number,
            max_new,
            answer.input_tokens,
            answer.output_tokens,
            answer.stop,
            uptime().saturating_sub(start),
        );
        let prompt_tokens = answer.input_tokens;
        let number = self.sessions.start_remote(
            badge,
            uptime(),
            answer.text,
            record,
            origin_bytes[..k].to_vec(),
        );
        Started {
            session: number,
            prompt_tokens,
        }
        .encode(out)
        .ok_or(Status::Internal)
    }

    /// Ends `badge`'s session `number`, keeping the service's record (a
    /// remote one keeps its own).
    fn ended(&mut self, badge: u32, number: u32) {
        let record = match self.sessions.running(badge, number) {
            Some(Run::Local(service)) => {
                let mut out = [0u8; 256];
                self.forward(&Request::Result { session: service }, FORWARD_US, &mut out)
                    .ok()
                    .filter(|_| out[0] == Status::Ok as u8)
                    .map(|n| out[..n].to_vec())
            }
            Some(Run::Remote) => None,
            None => return,
        };
        self.sessions.end(badge, number, record);
    }

    fn next(&mut self, badge: u32, number: u32, out: &mut [u8; 256]) -> Forwarded {
        let service = match self.sessions.running(badge, number) {
            Some(Run::Local(service)) => service,
            Some(Run::Remote) => {
                return (self.sessions)
                    .next_held(badge, number, uptime(), out)
                    .ok_or(Status::Internal);
            }
            None => return Err(Status::NoSession),
        };
        let n = self.forward(&Request::Next { session: service }, FORWARD_US, out)?;
        // Ended, or refused: the session is over at the service either way.
        if !Tokens::parse(&out[..n]).is_some_and(|t| t.stop.is_none()) {
            let reply = *out;
            self.ended(badge, number);
            *out = reply;
        } else {
            self.sessions.touch(badge, number, uptime());
        }
        Ok(n)
    }

    fn cancel(&mut self, badge: u32, number: u32, out: &mut [u8; 256]) -> Forwarded {
        let n = match self.sessions.running(badge, number) {
            Some(Run::Local(service)) => {
                self.forward(&Request::Cancel { session: service }, FORWARD_US, out)?
            }
            Some(Run::Remote) => {
                out[0] = Status::Ok as u8;
                1
            }
            None => return Err(Status::NoSession),
        };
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
        // (idle): the service's answer. A remote session's record comes
        // when it ends.
        match self.sessions.running(badge, number) {
            Some(Run::Local(service)) => {
                self.forward(&Request::Result { session: service }, FORWARD_US, out)
            }
            Some(Run::Remote) => Err(Status::Busy),
            None => Err(Status::NoSession),
        }
    }

    /// `ORIGIN` (#369): a remote model's session's, once ended.
    fn origin(&self, badge: u32, number: u32, out: &mut [u8; 256]) -> Forwarded {
        let o = self.sessions.origin(badge, number)?;
        out[..o.len()].copy_from_slice(o);
        Ok(o.len())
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
        if let Some(Run::Local(service)) = self.sessions.release(badge) {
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
            // Remote models' limits (#369); a local model's is set at the
            // inference service, on the broker's badge.
            Request::Limit {
                client,
                tokens_per_min,
                prompt_tokens,
            } => match self
                .limits
                .set(badge, client, tokens_per_min, prompt_tokens)
            {
                Status::Ok => {
                    out[0] = Status::Ok as u8;
                    Ok(1)
                }
                s => Err(s),
            },
            Request::Release { .. } => Err(Status::NoAccess),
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
            Request::Origin { session } => self.origin(badge, session, out),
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

fn main(arg: u64) -> u64 {
    let Ok(reply) = endpoint_create() else {
        return 1;
    };
    let Ok(buffer) = mem_map(MAX_BUFFER) else {
        return 2;
    };
    let Ok(gateway_buffer) = mem_map(gateway::MAX_BUFFER) else {
        return 2;
    };
    let mut b = Broker {
        reply,
        buffer,
        gateway: gateway_buffer,
        clients: Default::default(),
        sessions: Sessions::default(),
        remote: pharos_services::remote_models(arg),
        routes: pharos_services::routes(arg),
        limits: Limits::default(),
    };
    // A hung inference service must not stop the broker: the first
    // `GENERATE` attaches the buffer if this does not.
    if !b.attach_own() {
        say(b"broker: inference service not taking requests; starting without it");
    }
    // Nor a hung gateway: the first remote request attaches it then.
    if !b.remote.is_empty() && !b.attach_gateway() {
        say(b"broker: gateway not taking requests; starting without it");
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
