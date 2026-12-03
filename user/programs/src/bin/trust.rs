//! The trusted service (D-018, agents.md): the user's controls on the
//! trusted path, which work without any agent, the agent runtime, or a
//! model. It owns the virtio-console device; no other process can read
//! what the user types or write what looks like its answers.
//!
//! Handles: 1 the virtio-console device, 2 its endpoint (`RECEIVE`), 3
//! `init`'s report endpoint (`SEND`), 4 the audit service (`SEND`,
//! badged as `trust`; #107), and 5 the knowledge service (`SEND`, client
//! 2; #144), when given; 6 the store's `identity` namespace (#310); and 7
//! the gateway (`SEND`, badge 7, `GATEWAY_TRUST`; #325, #378), only in a table that runs one.
//! Nothing else: it holds no serial console, network, or inference
//! capability.
//!
//! The audit trail's anchor (#107): at start and on `audit`, `trust` shows
//! the audit service's boot, record count, and chain head, so the user can
//! compare them with what was shown before.
//!
//! The user's commands are recorded there too (#108), as actor `user`:
//! stops (after stopping: an emergency stop never waits for the trail),
//! revocations, and answers. A record that fails is skipped. It receives
//! process capabilities over [`pharos_proto::trust`]: each tenant's agent
//! runtime's from `init`, each agent's from its runtime.
//!
//! Tenants (#379, tenants.md): `trust` keeps each tenant's runtime, channel,
//! open requests, asks, ask buffer, and agents apart
//! ([`pharos_programs::tenancy`]), and acts on a runtime's request only on
//! the state of the tenant its badge names. A person belongs to one tenant
//! (`tenant` in their record, 0 without it): an agent's owner must be of
//! its tenant (`OWNER` answers `NO_ACCESS` otherwise), and only people of
//! an agent's tenant answer its requests, revoke from it, or load its
//! runtime's policy; a refusal is said and recorded. Tenant 0's agents,
//! groups, and request numbers are written as before; tenant 1 to 3's as
//! `<t>/<name>` and `<t>/<n>`, which is also how they are typed (a bare
//! name stops that name in every tenant). `stop tenant <t>` stops one
//! tenant's runtime and agents; `stop all` stops every runtime first.
//! Only tenant 0's people start or restart services, choose the next boot,
//! update, roll back, rotate the trail, verify knowledge, or set a
//! person's tenant (`person tenant <name> <t>`).
//!
//! People (#310, identity.md): handle 6 is the store's `identity`
//! namespace (`SEND`, read-write), which only `trust` holds. The console
//! answers only `login <name>`, the stops, and `help` until someone logs
//! in with their passphrase; the following records name that person
//! (`console` with no one logged in). A refused login is recorded and the
//! next waits 1 s, doubling to 60 s; 15 minutes without a typed line end
//! the session. A passphrase is a console line of its own, hashed and
//! then wiped from every buffer it passed through; it is never shown or
//! recorded.
//!
//! A Tier 3 guest agent (#298, bridge.md) is registered with no process:
//! its `stop` is sent to the runtime as `STOP_GUEST` (non-blocking, at most
//! 2 s), which revokes the bridge's capability for it. If the runtime does
//! not take it, `trust` stops the runtime, which ends every agent.
//! `STOP_GUEST` names the attempt registered (#304), and the runtime's
//! `ENDED` for that attempt drops the registration, as `stop all` drops
//! every guest's once the runtime is stopped: an ended attempt is not
//! listed or stopped.
//!
//! Commands, one per line: `list`, `stop <agent>`, `stop group <group>` (#136),
//! `stop tenant <t>` (#379), `stop all`, and
//! `revoke <agent> <permission>` (#105), which `trust` passes to the
//! runtime with a non-blocking send on the capability the runtime gave it
//! (`CHANNEL`), so a hung runtime never holds `trust`; the runtime's
//! `REVOKED` answer is shown when it comes.
//!
//! Approvals (#106): the runtime's `APPROVE` becomes a prompt that `trust`
//! writes from its fields alone, `approve #<n>: <agent> task <id> wants
//! <permission> for this task? (yes <n> / no <n>)`; the user answers
//! `yes <n>` or `no <n>`. The runtime decides the outcome (including the
//! timeout) and says so with `RESOLVED`, which `trust` shows.
//!
//! Asks (#324, approval.md): the runtime's `ASK` names bytes it wrote in
//! the buffer `trust` gave it (`BUFFER`, answered to the runtime's `call`
//! before each ask, #326). `trust` copies them at
//! once, then shows every byte itself, escaped, 32 a line behind `| `, 16
//! lines a page (`more <n>`, `show <n>`), and after the last page their
//! SHA-256's first 8 hex digits. `yes <n> <digits>` approves, typed by a
//! person shown that line since their login; the `ANSWER` carries the
//! digest. For an HTTPS request the gateway keeps the approval first
//! (`APPROVED`, handle 7, #325), or nothing is approved.
//!
//! Services (#152): `init` sends each service event as `SERVICE`, which
//! `trust` writes from its fields; `services` asks `init` for each
//! service's state (`pharos_proto::service`, on the report capability),
//! waiting at most 1 s. `trust` keeps no state of its own about services.
//!
//! Recovery (#164, boot.md section 8): `system` asks `init` for the mode,
//! the image running, and each slot (`SYSTEM`); `safe` and `recovery` ask
//! it to write that mode for the next boot into the slot record (`NEXT`),
//! recorded as the user's. Answers are written from `init`'s fields.
//!
//! Updates (#165): `update` asks `init` to check the incoming images
//! (`UPDATE`); `init` answers at once and sends an `OFFER` for each, which
//! `trust` shows as `update #<n>: <file> version <v> (sha256 <16 hex>),
//! now <image> version <v'>; apply? (apply <n> / discard <n>)` or as
//! refused with the reason. `apply <n>` and `discard <n>` (`ANSWER`) and
//! `rollback` (`ROLLBACK`) are recorded as the user's; `init` reports the
//! outcome as image events. `trust` never waits on the checks.
//!
//! Verification (#144, knowledge.md): `verify <scope> <key> <version>
//! <hash>` asks the knowledge service, with a bounded wait, to mark the
//! version verified if its content's SHA-256 starts with the 8 typed
//! hexadecimal digits, read where the user read the content. The console
//! shows the version's author or why not, never its content.

#![no_std]
#![no_main]

extern crate alloc;

use pharos_programs::approval;
use pharos_programs::identity::{self as people, Added, Removed, Session};
use pharos_programs::output;
use pharos_programs::tasks::{Files, StoreFailed};
use pharos_programs::tenancy::{
    self, Agent, By, Name, POLICY_SLOT, Runtimes, TENANTS, shown, shown_number,
};
use pharos_programs::virtio_console::{Console, RX_BUFFER, Sizes, TX_BUFFER};
use pharos_proto::identity::{self as identity, ITERATIONS, MAX_PASSPHRASE, Person};
use pharos_proto::knowledge::{self, Author};
use pharos_proto::permission::Permission;
use pharos_proto::service::{self as listing, Action, Managed, Reply, Settings, System};
use pharos_proto::store::{self, Request as StoreRequest, Status as StoreStatus};
use pharos_proto::trust::{
    self, Command, Event, INIT, Line, Lines, MAX_NAMES, Names, Num, Outcome, Request, parse,
    runtime_tenant,
};
use pharos_proto::{agents, audit, status};
use pharos_user::rights::{READ, WRITE};
use pharos_user::{
    Handle, Mapped, Received, Status, Usage as Use, call_timeout, clock_real, delete,
    endpoint_create, irq_create, irq_notify, mem_map, mem_share, process_status, process_stop,
    process_usage, receive_timeout, send, sleep, try_send, try_send_cap, uptime,
};

pharos_user::entry!(main);

const DEVICE: Handle = 1;
const SERVICE: Handle = 2;
const REPORT: Handle = 3;
const AUDIT: Handle = 4;
const KNOWLEDGE: Handle = 5;
/// The store's `identity` namespace (#310).
const IDENTITY: Handle = 6;
/// `SEND` on the gateway, badge 7 (`GATEWAY_TRUST`), where its table runs one (#325): the
/// approvals of HTTPS requests go there.
const GATEWAY: Handle = 7;
/// How long the gateway may take to keep an approval.
const GATEWAY_US: u64 = 1_000_000;
/// Its buffer: one person file.
const ID_BUFFER: u64 = 4096;
const STORE_US: u64 = 2_000_000;
// Its waits, shared with `init`, which outlasts each (M4.6 review F1).
use pharos_proto::trust::{AUDIT_US, INIT_US, KNOWLEDGE_US, RUNTIME_SEND_US, STOP_WAIT_US};
const BASE: u64 = 0x1000_0000;
/// Transmit buffers the runtime's lines never take (#228).
const RESERVED: usize = 4;
/// Logged out, only these answer (#310).
const HELP_LOGIN: &[u8] = b"commands: login <name>, stop all, stop <agent>, stop group <group>, \
stop tenant <t>, stop service <service>, help";
const HELP_PEOPLE: &[u8] = b"commands: logout, whoami, people, person add <name> [<roles>], \
person roles <name> <roles>, person passphrase <name>, person remove <name>, person tenant <name> <t>";
/// Two lines: one console line holds at most 256 bytes.
const HELP: &[u8] = b"commands: list, stop <agent>, stop group <group>, stop tenant <t>, stop all, \
revoke <agent> <permission>, yes <n>, no <n>, yes <n> <hash>, more <n>, show <n>, audit, audit rotate <code>, usage, \
verify <scope> <key> <version> <hash>";
const HELP_SYSTEM: &[u8] = b"commands: services, health, config, start <service>, \
restart <service>, stop service <service>, system, safe, recovery, update, apply <n>, discard <n>, rollback, policy";

struct Trust {
    console: Console,
    /// Each tenant's runtime, channel, open requests, and agents (#379).
    rt: Runtimes,
    /// Which open requests are asks (#324), of every tenant: their bytes,
    /// copied, and where their display is.
    asks: alloc::vec::Vec<Asked>,
    /// People whose passphrase someone else set since `trust` started
    /// (`person add`, or `person passphrase` of another): they approve no
    /// two-approver ask until they set their own (M6.4 review F1).
    not_theirs: alloc::vec::Vec<Name>,
    /// The buffer each tenant's runtime writes an ask's bytes in
    /// (`BUFFER`), of [`trust::MAX_PAYLOAD`] bytes: tenant 0's mapped at
    /// start, another's when its runtime first asks (#379).
    ask_buffers: [Option<Mapped>; TENANTS],
    /// For `call`s to the audit service.
    reply: Option<Handle>,
    /// Each owner the runtime asked about (`OWNER`, #311): `person
    /// remove` refuses them. At most [`identity::MAX_PEOPLE`].
    owners: alloc::vec::Vec<Name>,
    /// The rate of lines the runtimes' messages make (#228), one per
    /// tenant (M6.10 review R6).
    lines: tenancy::Lines,
    /// The tenant whose runtime's message the line being said is from, if
    /// it is from one.
    limited: Option<u8>,
    /// The `identity` namespace, if the store answered (#310).
    people: Option<IdStore>,
    session: Session,
    /// The tenant of the person logged in (#379).
    tenant: u8,
    /// What the next line is, if it is a passphrase.
    prompt: Prompt,
    /// Received while waiting to send to the runtime (#345).
    deferred: core::cell::RefCell<Deferred>,
}

/// What `trust` received while it waited to send to the runtime (#345),
/// handled by the main loop before it receives again.
#[derive(Default)]
struct Deferred {
    messages: alloc::collections::VecDeque<(alloc::vec::Vec<u8>, Handle, u32)>,
    /// A console notification came.
    console: bool,
}

/// Most messages kept while waiting to send; past it `trust` only waits,
/// as before #345.
const MAX_DEFERRED: usize = 16;

/// PBKDF2 iterations between receives while hashing (#315): about 35 ms
/// under TCG, well under a millisecond on hardware.
const HASH_SLICE: u32 = 4096;

/// An ask shown on the console (#324, approval.md): its bytes, copied
/// from the buffer once, and their digest.
struct Asked {
    /// The tenant whose runtime asked (#379), and its number there.
    tenant: u8,
    number: u16,
    kind: trust::Kind,
    bytes: alloc::vec::Vec<u8>,
    digest: [u8; 32],
    /// The next page `more` shows.
    next: usize,
    /// Whether the person logged in was shown its hash line since their
    /// login: only then may they approve it.
    seen: bool,
    /// How many people must approve it (#326), and who has.
    needed: u8,
    by: alloc::vec::Vec<Name>,
    /// Its requester: the agent's owner, from `REGISTER`.
    owner: Option<Name>,
    /// Its first line, shown again with every first page, never dropped
    /// (M6.4 review F5).
    header: alloc::vec::Vec<u8>,
    /// When the runtime stops waiting for it: `trust` ends it then too
    /// (M6.4 review F3).
    until: u64,
    /// Approved and told to the runtime: no further yes (review F2).
    answered: bool,
    /// Its task and agent, from `ASK`: in each answer's record (#330).
    task: u32,
    agent: Name,
}

/// A line that is a passphrase, not a command (#310).
enum Prompt {
    None,
    Login(Name),
    /// A `login` that asks for no passphrase (its wait still running, or a
    /// name that does not parse): the next line may be one anyway, so it is
    /// wiped and not read as a command (M6.5 review F6, #316).
    Discard,
    /// A new passphrase for `name` (with `roles` for `person add`, whose
    /// person is of `tenant`, #379), once, then again.
    New {
        name: Name,
        roles: Option<Name64>,
        first: Option<Name64>,
        tenant: u8,
    },
}

/// A console line's bytes (roles, or a passphrase), wiped when dropped,
/// and not `Copy`, so no implicit copy of a passphrase is left behind
/// (M6.5 review F9, #319).
struct Name64 {
    b: [u8; MAX_PASSPHRASE],
    len: usize,
}

impl Name64 {
    fn new(s: &[u8]) -> Self {
        let mut b = [0u8; MAX_PASSPHRASE];
        let len = s.len().min(MAX_PASSPHRASE);
        b[..len].copy_from_slice(&s[..len]);
        Self { b, len }
    }
    fn get(&self) -> &[u8] {
        &self.b[..self.len]
    }
    fn wipe(&mut self) {
        self.b.fill(0);
        core::hint::black_box(&self.b);
    }
}

impl Drop for Name64 {
    fn drop(&mut self) {
        self.wipe();
    }
}

/// `trust`'s store client for the `identity` namespace (#310).
struct IdStore {
    buffer: Mapped,
    reply: Handle,
}

impl IdStore {
    /// The client, or the step that failed.
    fn open() -> Result<Self, &'static [u8]> {
        let s = Self {
            buffer: mem_map(ID_BUFFER).map_err(|_| &b"no buffer"[..])?,
            reply: endpoint_create().map_err(|_| &b"no endpoint"[..])?,
        };
        if !s.attach() {
            return Err(b"its buffer was not taken");
        }
        // The store answers only a capability it was given.
        let mut out = [0u8; 256];
        match s.call(&StoreRequest::Buffer, &mut out) {
            Ok(StoreStatus::Ok) => Ok(s),
            Ok(_) => Err(b"it refused the buffer"),
            Err(_) => Err(b"no answer"),
        }
    }

    fn attach(&self) -> bool {
        mem_share(&self.buffer).is_ok_and(|memory| {
            let mut msg = [0u8; 16];
            let sent = store::encode(&StoreRequest::Attach { len: ID_BUFFER }, &mut msg)
                .is_some_and(|n| send(IDENTITY, &msg[..n], memory, READ | WRITE, 0).is_ok());
            let _ = delete(memory);
            sent
        })
    }

    fn call(
        &self,
        req: &StoreRequest<'_>,
        out: &mut [u8; 256],
    ) -> Result<StoreStatus, StoreFailed> {
        let mut msg = [0u8; 256];
        let n = store::encode(req, &mut msg).ok_or(StoreFailed)?;
        match call_timeout(IDENTITY, &msg[..n], self.reply, out, STORE_US) {
            Ok(Received::Message { len, cap, .. }) if len >= 1 => {
                if cap != 0 {
                    let _ = delete(cap);
                }
                Ok(StoreStatus::from_code(out[0]))
            }
            _ => Err(StoreFailed),
        }
    }

    /// A request that uses the buffer, attaching it again once if a
    /// restarted store has none of ours.
    fn buffered(
        &self,
        req: &StoreRequest<'_>,
        out: &mut [u8; 256],
    ) -> Result<StoreStatus, StoreFailed> {
        match self.call(req, out)? {
            StoreStatus::NoBuffer if self.attach() => self.call(req, out),
            s => Ok(s),
        }
    }
}

fn u64_at(b: &[u8], at: usize) -> u64 {
    let mut v = [0u8; 8];
    v.copy_from_slice(&b[at..at + 8]);
    u64::from_le_bytes(v)
}

impl Files for IdStore {
    fn write(&mut self, path: &[u8], bytes: &[u8]) -> Result<(), StoreFailed> {
        if bytes.len() > self.buffer.len() {
            return Err(StoreFailed);
        }
        self.buffer.write_bytes(0, bytes);
        let req = StoreRequest::Write {
            path,
            len: bytes.len() as u64,
            at: 0,
        };
        match self.buffered(&req, &mut [0; 256])? {
            StoreStatus::Ok => Ok(()),
            _ => Err(StoreFailed),
        }
    }

    fn read(&mut self, path: &[u8]) -> Result<Option<alloc::vec::Vec<u8>>, StoreFailed> {
        let mut out = [0u8; 256];
        match self.call(&StoreRequest::Stat { path }, &mut out)? {
            StoreStatus::NotFound => return Ok(None),
            StoreStatus::Ok => {}
            _ => return Err(StoreFailed),
        }
        let len = u64_at(&out, 2);
        if len > self.buffer.len() as u64 {
            return Err(StoreFailed);
        }
        let req = StoreRequest::Read {
            path,
            offset: 0,
            len,
            at: 0,
        };
        if self.buffered(&req, &mut out)? != StoreStatus::Ok || u64_at(&out, 1) != len {
            return Err(StoreFailed);
        }
        let mut bytes = alloc::vec![0u8; len as usize];
        self.buffer.take_bytes(0, &mut bytes);
        Ok(Some(bytes))
    }

    fn delete(&mut self, path: &[u8]) -> Result<(), StoreFailed> {
        match self.call(&StoreRequest::Delete { path }, &mut [0; 256])? {
            StoreStatus::Ok | StoreStatus::NotFound => Ok(()),
            _ => Err(StoreFailed),
        }
    }

    fn list(&mut self, prefix: &[u8]) -> Result<alloc::vec::Vec<alloc::vec::Vec<u8>>, StoreFailed> {
        let mut names = alloc::vec::Vec::new();
        loop {
            let mut out = [0u8; 256];
            let start = names.len() as u32;
            if self.call(&StoreRequest::List { prefix, start }, &mut out)? != StoreStatus::Ok {
                return Err(StoreFailed);
            }
            let (count, more) = (out[1], out[2]);
            let mut at = 3;
            for _ in 0..count {
                let n = usize::from(*out.get(at).ok_or(StoreFailed)?);
                names.push(out.get(at + 1..at + 1 + n).ok_or(StoreFailed)?.to_vec());
                at += 1 + n;
            }
            if more == 0 || count == 0 {
                return Ok(names);
            }
        }
    }
}

impl Trust {
    /// One line on the trusted console, `\r\n` added (cut to fit, #226).
    /// Dropped if the console is full: output never makes the service wait.
    ///
    /// A line a runtime's message makes (#228) is shown only within its
    /// tenant's rate (`Limit`, one per tenant since the M6.10 review's R6)
    /// and while more than [`RESERVED`] transmit buffers are free, which
    /// are kept for `trust`'s own and `init`'s lines. The next one shown is
    /// preceded by how many were not.
    fn say(&mut self, parts: &[&[u8]]) {
        let mut line = [0u8; TX_BUFFER];
        let n = output::line(parts, &mut line);
        if let Some(t) = self.limited {
            let free = self.console.free();
            let Some(limit) = self.lines.get(t) else {
                return;
            };
            if !limit.admit(uptime()) {
                return;
            }
            if free <= RESERVED {
                limit.skip();
                return;
            }
            let dropped = limit.take_dropped();
            if dropped > 0 {
                let mut d = [0u8; 20];
                let mut note = [0u8; TX_BUFFER];
                let k = output::line(
                    &[
                        b"trust: ",
                        decimal(dropped, &mut d),
                        b" lines from the runtime not shown (too many)",
                    ],
                    &mut note,
                );
                let _ = self.console.send(&note[..k]);
            }
        }
        let _ = self.console.send(&line[..n]);
    }

    /// Writes one line of an ask's display (#324), never rate-limited and
    /// never dropped silently: it waits up to 100 ms for a transmit buffer
    /// and says whether the line was written.
    fn say_all(&mut self, parts: &[&[u8]]) -> bool {
        let mut line = [0u8; TX_BUFFER];
        let n = output::line(parts, &mut line);
        for _ in 0..100 {
            if self.console.send(&line[..n]).is_ok() {
                return true;
            }
            sleep(1_000);
        }
        false
    }

    fn status(&mut self, label: &[u8], process: Handle, tail: &[u8]) {
        let mut digits = [0u8; 20];
        let (word, number): (&[u8], Option<u64>) = match process_status(process) {
            Ok(Status::Running) => (b"running", None),
            Ok(Status::Exited(code)) => (b"exited", Some(code)),
            Ok(Status::Killed(vector)) => (b"killed", Some(vector)),
            Ok(Status::Stopped) => (b"stopped", None),
            Err(_) => (b"unknown", None),
        };
        let number = number.map_or(&b""[..], |v| decimal(v, &mut digits));
        let space: &[u8] = if number.is_empty() { b"" } else { b" " };
        self.say(&[label, b" ", word, space, number, tail]);
    }

    /// Stops `process` and waits up to [`STOP_WAIT_US`] for it to end.
    /// Returns whether it ended.
    fn stop(&mut self, label: &[u8], process: Handle) -> bool {
        let _ = process_stop(process);
        let mut waited = 0;
        while waited < STOP_WAIT_US && process_status(process) == Ok(Status::Running) {
            sleep(10_000);
            waited += 10_000;
        }
        match process_status(process) {
            Ok(Status::Running) => {
                self.say(&[b"stopping ", label, b": still running"]);
                false
            }
            _ => {
                self.say(&[b"stopped ", label]);
                true
            }
        }
    }

    /// Stops tenant `t`'s agent `a` in `slot`: its process, or a guest's
    /// attempt through its runtime, the runtime itself if that does not
    /// answer.
    fn stop_agent(&mut self, t: u8, slot: usize, a: &Agent) -> bool {
        let label = shown(t, a.name.get());
        if a.process != 0 {
            return self.stop(&label, a.process);
        }
        let slot = slot as u8;
        let stop = agents::Request::StopGuest {
            slot,
            task: a.task,
            attempt: a.attempt,
        };
        if self.tell_runtime(t, &stop) {
            self.rt.get_mut(t).agents[usize::from(slot)] = None;
            self.say(&[b"stopped ", &label]);
            return true;
        }
        self.say(&[
            b"stopping ",
            &label,
            b": the runtime is not answering; stopping it",
        ]);
        match self.rt.get(t).process {
            Some(runtime) => self.stop(&runtime_label(t), runtime),
            None => false,
        }
    }

    /// Stops tenant `t`'s runtime, if `trust` holds it, then each of its
    /// agents with a process (#379); how many are still running, and
    /// whether the runtime was held. Its guests' registrations are
    /// forgotten once it is stopped: their attempts ended with it (#304).
    /// (Not when `init` registers a new runtime, whose own guest may
    /// already be registered.)
    fn stop_tenant(&mut self, t: u8) -> (bool, usize) {
        let mut running = 0;
        let held = self.rt.get(t).process;
        if let Some(runtime) = held {
            let stopped = self.stop(&runtime_label(t), runtime);
            running += usize::from(!stopped);
            if stopped {
                self.rt.drop_guests(t);
            }
        }
        // A guest's attempt ends with the runtime (#298).
        let agents = self.rt.get(t).agents;
        for a in agents.iter().flatten().filter(|a| a.process != 0) {
            running += usize::from(!self.stop(&shown(t, a.name.get()), a.process));
        }
        (held.is_some(), running)
    }

    /// Sends `req` on tenant `t`'s channel without blocking, for at most
    /// 2 s: the runtime may be busy or hung, and `stop` must keep working.
    fn tell_runtime(&mut self, t: u8, req: &agents::Request<'_>) -> bool {
        let mut msg = [0u8; 64];
        let channel = self.rt.get(t).channel;
        let (Some(c), Some(n)) = (channel, agents::encode(req, &mut msg)) else {
            return false;
        };
        // The runtime takes it only while it waits to receive, and it may
        // be sending to `trust` at the same time: between tries `trust`
        // receives, keeping what comes for the main loop, so crossing
        // sends cannot both fail (#345), and answering the runtime's calls,
        // so it is not left waiting in `OWNER` or `BUFFER` (#315).
        for _ in 0..RUNTIME_SEND_US / 10_000 {
            if try_send(c, &msg[..n]).is_ok() {
                return true;
            }
            self.receive_busy(10_000);
        }
        false
    }

    /// Receives for up to `wait` while `trust` is busy with its own work
    /// (sending to the runtime, hashing a passphrase; #315): a call its
    /// sender waits on is answered now (`trust::while_busy`), anything
    /// else is kept for the main loop, in order.
    fn receive_busy(&mut self, wait: u64) {
        if self.deferred.get_mut().messages.len() >= MAX_DEFERRED {
            sleep(wait);
            return;
        }
        let mut buf = [0u8; 256];
        match receive_timeout(SERVICE, &mut buf, wait) {
            Ok(Received::Notification(_)) => self.deferred.get_mut().console = true,
            Ok(Received::Message { len, cap, badge }) => {
                let msg = &buf[..len.min(buf.len())];
                // An ask kept from the same runtime: its buffer is its own
                // (#379).
                let ask_kept = self.deferred.get_mut().messages.iter().any(|(m, _, b)| {
                    *b == badge
                        && runtime_tenant(badge).is_some()
                        && matches!(parse(m), Ok(Request::Ask { .. }))
                });
                match trust::while_busy(msg, badge, cap != 0, ask_kept) {
                    trust::WhileBusy::Answer => {
                        let limited = self.limited;
                        self.message(msg, cap, badge);
                        self.limited = limited;
                    }
                    trust::WhileBusy::Refuse => {
                        let _ = try_send(cap, &[status::NOT_FOUND]);
                        let _ = delete(cap);
                    }
                    trust::WhileBusy::Keep => {
                        let kept = (msg.to_vec(), cap, badge);
                        self.deferred.get_mut().messages.push_back(kept);
                    }
                }
            }
            Err(_) => {}
        }
    }

    /// A passphrase's hash, a slice at a time (#315): under TCG 600,000
    /// iterations take about 5 s, and between slices `trust` answers the
    /// runtime's `OWNER` (an attempt's start waits on it) and keeps the
    /// rest, console input included, for after.
    fn hash(&mut self, passphrase: &[u8], salt: &[u8; 32], iterations: u32) -> [u8; 32] {
        let mut h = pharos_crypto::Pbkdf2::new(passphrase, salt, iterations);
        loop {
            if let Some(t) = h.run(HASH_SLICE) {
                return t;
            }
            self.receive_busy(0);
        }
    }

    /// The next thing the main loop handles: one kept while sending to
    /// the runtime first (#345), else one received within `wait`. A
    /// message's bytes go into `msg`.
    fn next_event(&self, msg: &mut [u8; 256], wait: u64) -> Result<Received, pharos_user::Error> {
        let mut d = self.deferred.borrow_mut();
        if core::mem::take(&mut d.console) {
            return Ok(Received::Notification(0));
        }
        if let Some((bytes, cap, badge)) = d.messages.pop_front() {
            msg[..bytes.len()].copy_from_slice(&bytes);
            let len = bytes.len();
            return Ok(Received::Message { len, cap, badge });
        }
        drop(d);
        receive_timeout(SERVICE, msg, wait)
    }

    /// Sends the gateway `APPROVED` (#325) for tenant `t`'s runtime and
    /// waits up to [`GATEWAY_US`] for its `OK`.
    fn tell_gateway(&self, t: u8, route: &[u8], approvers: u8, digest: [u8; 32]) -> Result<(), u8> {
        let mut msg = [0u8; 80];
        // Every HTTPS ask is a runtime's, for a request it sends as its
        // own gateway client: only it may use the approval (#331), so
        // another tenant's runtime cannot (#379).
        let client = pharos_services::TENANT_BADGES[usize::from(t)].gateway as u8;
        let req = pharos_proto::gateway::Request::Approved {
            route,
            client,
            approvers,
            digest,
        };
        let encoded = pharos_proto::gateway::encode(&req, &mut msg);
        let (Some(reply), Some(n)) = (self.reply, encoded) else {
            return Err(status::INTERNAL);
        };
        // `call_timeout` copies the request into it first.
        let mut out = [0u8; 256];
        match call_timeout(GATEWAY, &msg[..n], reply, &mut out, GATEWAY_US) {
            Ok(Received::Message { len, cap, .. }) => {
                if cap != 0 {
                    let _ = delete(cap);
                }
                match (len, out[0]) {
                    (1, status::OK) => Ok(()),
                    (1, s) => Err(s),
                    _ => Err(status::INTERNAL),
                }
            }
            // No answer in time, or no gateway in this table.
            _ => Err(pharos_proto::gateway::TIMEOUT),
        }
    }

    /// Records a user command (best effort, at most 1 s), as the person
    /// logged in (`console` with no one, #310).
    fn record(&self, act: u8, permission: Option<Permission>, detail: &[u8]) {
        self.record_as(act, permission, audit::outcome::OK, detail);
    }

    fn record_as(&self, act: u8, permission: Option<Permission>, outcome: u8, detail: &[u8]) {
        self.record_task(act, permission, outcome, 0, detail);
    }

    /// [`Self::record_as`] for an answer to an ask, with the ask's task
    /// (M6.4 review F8, #330).
    fn record_task(
        &self,
        act: u8,
        permission: Option<Permission>,
        outcome: u8,
        task: u32,
        detail: &[u8],
    ) {
        let entry = audit::Entry {
            kind: audit::Kind::Event,
            refers: 0,
            actor: self.session.person().unwrap_or(b"console"),
            task,
            attempt: 0,
            action: act,
            permission,
            service: b"trust",
            outcome,
            detail,
        };
        let mut msg = [0u8; 256];
        let (Some(reply), Some(n)) = (
            self.reply,
            audit::encode(&audit::Request::Append(entry), &mut msg),
        ) else {
            return;
        };
        // The request is sent from this buffer too, so it must hold it.
        let mut out = [0u8; 256];
        let _ = call_timeout(AUDIT, &msg[..n], reply, &mut out, AUDIT_US);
    }

    /// The audit trail's anchor: boot, record count, chain head.
    fn audit(&mut self) {
        let mut out = [0u8; 256];
        let msg = [audit::VERSION, audit::op::HEAD];
        let head = self.reply.and_then(|reply| {
            match call_timeout(AUDIT, &msg, reply, &mut out, AUDIT_US) {
                Ok(Received::Message { len, .. }) => audit::Head::parse(&out[..len.min(256)]),
                _ => None,
            }
        });
        let Some(h) = head else {
            self.say(&[b"audit: not answering"]);
            return;
        };
        let (mut a, mut b) = ([0u8; 20], [0u8; 20]);
        self.say(&[
            b"audit: boot ",
            decimal(u64::from(h.boot), &mut a),
            b", ",
            decimal(h.records, &mut b),
            b" records, head ",
            &hex(&h.head),
        ]);
        // D-047 (#262): to compare with `cargo xtask store audit --key`.
        if h.key == [0; 32] {
            self.say(&[b"audit: heads not signed (no key)"]);
            return;
        }
        self.say(&[
            b"audit: ",
            decimal(h.signed, &mut a),
            b" of ",
            decimal(h.records, &mut b),
            b" records signed, key ",
            &hex(&h.key),
            b", measured ",
            &hex(&h.measurement),
        ]);
    }

    /// `audit rotate <code>` (D-048, #217): the audit service frees the
    /// earlier streams only if the code is the one `cargo xtask store
    /// export` printed for them. Deleting many streams can take a while.
    fn rotate(&mut self, code: [u8; 8]) {
        let mut msg = [audit::VERSION, audit::op::ROTATE, 0, 0, 0, 0, 0, 0, 0, 0];
        msg[2..].copy_from_slice(&code);
        let mut out = [0u8; 256];
        let answer = self.reply.and_then(|reply| {
            match call_timeout(AUDIT, &msg, reply, &mut out, 30_000_000) {
                Ok(Received::Message { len, .. }) if len >= 1 => Some(len),
                _ => None,
            }
        });
        let mut d = [0u8; 20];
        match (answer, out[0]) {
            (Some(5), status::OK) => {
                let freed = u32::from_le_bytes([out[1], out[2], out[3], out[4]]);
                self.say(&[
                    b"audit: rotated; ",
                    decimal(freed.into(), &mut d),
                    b" earlier streams freed, and the new stream names the export",
                ]);
            }
            (Some(_), audit::NO_EXPORT) => self.say(&[
                b"audit rotate: the code matches no export of the earlier streams; \
export them first (cargo xtask store export)",
            ]),
            (Some(_), status::NOT_FOUND) => {
                self.say(&[b"audit rotate: no earlier streams to free"])
            }
            (Some(_), audit::UNWRITABLE) => {
                self.say(&[b"audit rotate: the store failed; export the trail again"])
            }
            _ => self.say(&[b"audit: not answering"]),
        }
    }

    /// Whether the person logged in is of tenant `t` (#379), which an
    /// answer, a revocation, or a policy load for its runtime needs; if
    /// not, says so and records the refusal (`act` on `what`).
    fn of_tenant(&mut self, t: u8, act: u8, what: &[u8]) -> bool {
        if tenancy::may_answer(self.tenant, t) {
            return true;
        }
        let person = Name::new(self.session.person().unwrap_or_default());
        let mut d = [0u8; 20];
        let tn = decimal(u64::from(t), &mut d);
        self.say(&[
            what,
            b": ",
            person.get(),
            b" is not of tenant ",
            tn,
            b"; refused",
        ]);
        let detail = [what, b" other tenant ", tn].concat();
        let detail = &detail[..detail.len().min(audit::MAX_DETAIL)];
        self.record_as(act, None, audit::outcome::REFUSED, detail);
        false
    }

    /// A console line that is not a passphrase. A `login` that asks for
    /// none (its wait still running, or a name that does not parse) still
    /// takes the next line, which may be one (M6.5 review F6, #316).
    fn command(&mut self, line: &[u8]) {
        self.run(line);
        let login = line
            .split(|b| *b == b' ' || *b == b'\t')
            .find(|w| !w.is_empty())
            == Some(&b"login"[..]);
        if login && matches!(self.prompt, Prompt::None) {
            self.prompt = Prompt::Discard;
        }
    }

    fn run(&mut self, line: &[u8]) {
        let c = trust::command(line);
        // Logged out, only `login`, `stop all`, and `help` (#310).
        if self.session.person().is_none() && !people::allowed_logged_out(&c) {
            return self.say(&[b"log in first: login <name>"]);
        }
        // What acts on the whole system is tenant 0's people's (#379).
        if self.session.person().is_some() && !tenancy::may_type(self.tenant, &c) {
            return self.say(&[b"only a person of tenant 0 may do that"]);
        }
        // An ask's pages are its tenant's people's (M6.10 review R9).
        if !tenancy::may_see(self.tenant, &c) {
            return self.say(&[b"only a person of the ask's tenant may see it"]);
        }
        match c {
            Command::Login(name) => self.login(name),
            Command::Logout => self.logout(false),
            Command::Whoami => self.whoami(),
            Command::People => self.list_people(),
            Command::PersonAdd(name, roles) => self.person_add(name, roles),
            Command::PersonRoles(name, roles) => self.person_roles(name, roles),
            Command::PersonPassphrase(name) => self.person_passphrase(name),
            Command::PersonRemove(name) => self.person_remove(name),
            Command::PersonTenant(name, t) => self.person_tenant(name, t),
            Command::List => {
                let rt: alloc::vec::Vec<(u8, Option<Handle>)> =
                    self.rt.iter().map(|(t, r)| (t, r.process)).collect();
                for (t, runtime) in rt {
                    if let Some(runtime) = runtime {
                        self.status(&runtime_label(t), runtime, b"");
                    }
                }
                let agents: alloc::vec::Vec<(u8, Agent)> = (self.rt.iter())
                    .flat_map(|(t, r)| r.agents.into_iter().flatten().map(move |a| (t, a)))
                    .collect();
                if agents.is_empty() {
                    self.say(&[b"no agents"]);
                }
                for (t, a) in agents {
                    let owner = [&b"; owner "[..], a.owner.get()].concat();
                    let name = shown(t, a.name.get());
                    if a.process == 0 {
                        self.say(&[&name, b" guest", &owner]);
                    } else {
                        self.status(&name, a.process, &owner);
                    }
                }
            }
            // Every process registered under the name: one agent may run
            // several tasks at once, one process each; a bare name in
            // every tenant, `<t>/<name>` in tenant `t` only (#379).
            Command::Stop(name) => {
                let found = self.rt.matching(name, By::Name);
                for (t, slot, a) in &found {
                    self.stop_agent(*t, *slot, a);
                }
                if found.is_empty() {
                    self.say(&[b"no agent ", name]);
                } else {
                    self.record(audit::action::STOP, None, name);
                }
            }
            // Without the runtime (#136): `trust` holds every agent's STOP.
            // The runtime cancels each stopped task, and a goal's end
            // cancels its subtasks not yet started.
            Command::StopGroup(group) => {
                let found = self.rt.matching(group, By::Group);
                for (t, slot, a) in &found {
                    self.stop_agent(*t, *slot, a);
                }
                if found.is_empty() {
                    self.say(&[b"no group ", group]);
                } else {
                    self.record(audit::action::STOP, None, &[&b"group "[..], group].concat());
                    self.say(&[b"stopped group ", group]);
                }
            }
            // Every runtime first: its agents end with it (children stop
            // with their parent), and each is stopped before any is waited
            // for, so several stop within the one bound (#379). Then each
            // agent, in case one is not its. Without tenant 0's runtime
            // capability (`init` did not answer a restarted `trust` in
            // time), each is asked for once more, and the last line says
            // what was not stopped (#227).
            Command::StopAll => {
                if self.rt.get(0).process.is_none() {
                    self.ask_runtime();
                }
                for (_, r) in self.rt.iter() {
                    if let Some(p) = r.process {
                        let _ = process_stop(p);
                    }
                }
                let mut running = 0;
                for t in 0..TENANTS as u8 {
                    running += self.stop_tenant(t).1;
                }
                let held = self.rt.get(0).process.is_some();
                let (start, n, end) = output::stop_all(held, running);
                let mut d = [0u8; 20];
                let n = n.map_or(&b""[..], |n| decimal(n as u64, &mut d));
                self.say(&[start, n, end]);
                self.record(audit::action::STOP, None, b"all");
            }
            // One tenant's runtime and its agents (#379), open to anyone
            // as the other stops are.
            Command::StopTenant(t) => {
                if self.rt.get(t).process.is_none() {
                    self.ask_runtime();
                }
                let (held, running) = self.stop_tenant(t);
                let (mut a, mut b) = ([0u8; 20], [0u8; 20]);
                let tn = decimal(u64::from(t), &mut a);
                let n = decimal(running as u64, &mut b);
                match (held, running) {
                    (true, 0) => self.say(&[b"stopped tenant ", tn]),
                    (true, _) => self.say(&[b"stop tenant ", tn, b": ", n, b" still running"]),
                    (false, _) => self.say(&[
                        b"stop tenant ",
                        tn,
                        b": no runtime capability held; ",
                        n,
                        b" still running",
                    ]),
                }
                self.record(audit::action::STOP, None, &[&b"tenant "[..], tn].concat());
            }
            Command::Revoke(name, permission) => {
                let Ok(t) = self.rt.tenant_of(name) else {
                    return self.say(&[
                        b"revoke: ",
                        name,
                        b" is in more than one tenant; name it <t>/<agent>",
                    ]);
                };
                if !self.of_tenant(t, audit::action::REVOKE, name) {
                    return;
                }
                let bare = trust::agent_ref(name).map_or(name, |(_, n)| n);
                let req = agents::Request::Revoke {
                    name: bare,
                    permission,
                };
                if self.tell_runtime(t, &req) {
                    self.record(audit::action::REVOKE, Some(permission), &shown(t, bare));
                } else {
                    self.say(&[b"revoke: the runtime is not answering; stop works"]);
                }
            }
            Command::Answer(Num { tenant, number }, true)
                if self
                    .asks
                    .iter()
                    .any(|a| a.tenant == tenant && a.number == number) =>
            {
                let n = shown_number(tenant, number);
                self.say(&[
                    b"ask #",
                    &n,
                    b": type yes ",
                    &n,
                    b" and the 8 hex digits after its last page",
                ]);
            }
            Command::Approve(Num { tenant, number }, hash) => self.approve(tenant, number, hash),
            Command::More(Num { tenant, number }) => self.page(tenant, number, false),
            Command::Show(Num { tenant, number }) => self.page(tenant, number, true),
            Command::Answer(Num { tenant: t, number }, yes) => {
                let n = shown_number(t, number);
                let act = if yes {
                    audit::action::APPROVE
                } else {
                    audit::action::REFUSE
                };
                if !self.rt.is_open(t, number) {
                    self.say(&[b"no request #", &n]);
                } else if !self.of_tenant(t, act, &[&b"#"[..], &n].concat()) {
                    // Said and recorded.
                } else if self.tell_runtime(
                    t,
                    &agents::Request::Answer {
                        number,
                        yes,
                        digest: None,
                    },
                ) {
                    // An ask's answer names its task and agent (#330).
                    let ask = self
                        .asks
                        .iter()
                        .find(|a| a.tenant == t && a.number == number);
                    if let Some(a) = ask {
                        let agent = shown(t, a.agent.get());
                        let d = approval::answer_detail(number, None, &agent, b"");
                        self.record_task(act, None, audit::outcome::OK, a.task, &d);
                    } else {
                        let mut detail = [0u8; 32];
                        let k = join(&[b"#", &n], &mut detail);
                        self.record(act, None, &detail[..k]);
                    }
                    self.close_policy(t, number);
                } else {
                    self.say(&[b"answer: the runtime is not answering; stop works"]);
                }
            }
            Command::Audit => self.audit(),
            Command::AuditRotate(code) => self.rotate(code),
            Command::Services => self.services(false),
            Command::Health => self.services(true),
            Command::Config => self.config(),
            Command::System => self.system(),
            Command::NextBoot(mode) => self.next_boot(mode),
            Command::Update => self.update(),
            Command::UpdateAnswer(number, apply) => self.update_answer(number, apply),
            Command::Rollback => self.rollback(),
            // The runtime of the person's tenant checks the staged bundle
            // and answers with an ask or a `POLICY` line (#337, policy.md,
            // #379).
            Command::Policy => {
                if self.tell_runtime(self.tenant, &agents::Request::Policy) {
                    self.say(&[b"policy: asked the runtime to check system/incoming/policy"]);
                } else {
                    self.say(&[b"policy: the runtime is not answering; stop works"]);
                }
            }
            // Each runtime's own from the kernel; each attempt's and group's
            // from its runtime, which answers with numbers only (#119).
            Command::Usage => {
                let mut asked = false;
                for t in 0..TENANTS as u8 {
                    let r = *self.rt.get(t);
                    if let Some(runtime) = r.process {
                        let cpu = process_usage(runtime, Use::CpuMicros).unwrap_or(0) / 1000;
                        let pages = process_usage(runtime, Use::Pages).unwrap_or(0);
                        let (mut a, mut b) = ([0u8; 20], [0u8; 20]);
                        let (cpu, pages) = (decimal(cpu, &mut a), decimal(pages, &mut b));
                        let label = runtime_label(t);
                        self.say(&[
                            b"usage: ", &label, b" cpu ", cpu, b" ms, ", pages, b" pages",
                        ]);
                    }
                    if r.channel.is_some() || t == 0 {
                        asked |= self.tell_runtime(t, &agents::Request::Usage);
                    }
                }
                if !asked {
                    self.say(&[b"usage: the runtime is not answering; stop works"]);
                }
            }
            Command::Verify {
                scope,
                key,
                version,
                prefix,
            } => self.verify(scope, key, version, prefix),
            Command::Help if self.session.person().is_none() => self.say(&[HELP_LOGIN]),
            Command::Help => {
                self.say(&[HELP]);
                self.say(&[HELP_SYSTEM]);
                self.say(&[HELP_PEOPLE]);
            }
            Command::Manage(action, name) => self.manage(action, name),
        }
    }

    /// `login <name>`: the next line is the passphrase, unless a refusal's
    /// wait is still running (#310). A login ends any session first.
    fn login(&mut self, name: &[u8]) {
        let wait = self.session.wait(uptime());
        if wait > 0 {
            let mut d = [0u8; 20];
            return self.say(&[
                b"login: wait ",
                decimal(wait.div_ceil(1_000_000), &mut d),
                b" s",
            ]);
        }
        if self.session.person().is_some() {
            self.logout(false);
        }
        self.prompt = Prompt::Login(Name::new(name));
        self.say(&[b"passphrase:"]);
    }

    /// Ends the session, `idle` if it ran out.
    fn logout(&mut self, idle: bool) {
        let Some(name) = self.session.person().map(Name::new) else {
            return;
        };
        let detail: &[&[u8]] = if idle {
            &[b"logout ", name.get(), b" idle"]
        } else {
            &[b"logout ", name.get()]
        };
        let mut d = [0u8; 64];
        let n = join(detail, &mut d);
        self.record(audit::action::LOGOUT, None, &d[..n]);
        self.session.end();
        self.tenant = 0;
        self.asks
            .iter_mut()
            .for_each(|a| (a.seen, a.next) = (false, 0));
        self.say(&[
            b"logged out ",
            name.get(),
            if idle { b" (idle)" } else { b"" },
        ]);
    }

    /// `ASK` (#324, approval.md): copies the bytes from the buffer at once
    /// and clears it, so nothing the runtime writes later is shown or
    /// hashed; then shows the first page. Bytes that do not parse as
    /// `kind`, or an ask for two approvers (#326, not yet), are refused.
    #[allow(clippy::too_many_arguments)]
    fn ask(
        &mut self,
        t: u8,
        number: u16,
        name: &[u8],
        task: u32,
        kind: trust::Kind,
        approvers: u8,
        length: usize,
        wait_ms: u32,
    ) {
        let mut bytes = alloc::vec![0u8; length];
        let copied = self.ask_buffers[usize::from(t)].as_ref().is_some_and(|b| {
            b.len() >= length && {
                b.read_bytes(0, &mut bytes);
                b.write_bytes(0, &alloc::vec![0u8; length]);
                true
            }
        });
        let mut b = [0u8; 20];
        let n = &shown_number(t, number);
        let id = decimal(u64::from(task), &mut b);
        let raw = name;
        let shown_name = shown(t, raw);
        let name = &shown_name[..];
        let parts = approval::parts(kind, &bytes).filter(|_| copied);
        let Some((head, _, _)) = parts else {
            self.say(&[
                b"ask #",
                n,
                b": ",
                name,
                b" task ",
                id,
                b" sent an ask that cannot be shown; refused",
            ]);
            let _ = self.tell_runtime(
                t,
                &agents::Request::Answer {
                    number,
                    yes: false,
                    digest: None,
                },
            );
            return;
        };
        // A policy load has a slot of its own, so agents' asks cannot fill
        // them all and refuse it in the person's name (M6.6 review F5);
        // each tenant's are its own (#379).
        if !self.rt.open(t, number, kind == trust::Kind::Policy) {
            let _ = self.tell_runtime(
                t,
                &agents::Request::Answer {
                    number,
                    yes: false,
                    digest: None,
                },
            );
            return;
        }
        let owner = self.rt.owner(t, raw);
        let what: &[u8] = match kind {
            trust::Kind::Send => b" wants to send to ",
            trust::Kind::Https => b" wants an HTTPS request on route ",
            // #382: the same request went before, and no one knows whether
            // the server acted on it.
            trust::Kind::Retry => {
                b" wants to retry an HTTPS request whose outcome is unknown, on route "
            }
            // The server never receives the key: it cannot tell this from
            // a new request, so it may act twice.
            trust::Kind::RetryNoKey => {
                b" wants to retry an HTTPS request of unknown outcome, and the server gets no key: it may act twice; route "
            }
            trust::Kind::Policy => b"",
        };
        let mut line = [0u8; TX_BUFFER];
        // A policy load (#337) is no agent's: its first line is the
        // runtime's header, which the approved bytes hold too.
        let policy: [&[u8]; 5] = [b"ask #", n, b": load policy ", head, b", 1 approver"];
        let k = if kind == trust::Kind::Policy {
            output::line(&policy, &mut line)
        } else {
            output::line(
                &[
                    b"ask #",
                    n,
                    b": ",
                    name,
                    b" task ",
                    id,
                    b" (owner ",
                    owner.as_ref().map_or(&b"?"[..], Name::get),
                    b")",
                    what,
                    head,
                    if approvers == 2 {
                        b", 2 approvers"
                    } else {
                        b", 1 approver"
                    },
                ],
                &mut line,
            )
        };
        let header = alloc::vec::Vec::from(&line[..k]);
        let digest = approval::digest(&bytes);
        self.asks.push(Asked {
            tenant: t,
            number,
            kind,
            bytes,
            digest,
            next: 0,
            seen: false,
            needed: approvers,
            by: alloc::vec::Vec::new(),
            owner,
            header,
            until: uptime().saturating_add(u64::from(wait_ms) * 1000),
            answered: false,
            task,
            agent: Name::new(raw),
        });
        self.page(t, number, true);
    }

    /// Ends each ask past its deadline (review F3), as the runtime does,
    /// whether or not its `RESOLVED` comes; how long until the next one.
    fn expire_asks(&mut self) -> u64 {
        let now = uptime();
        let due: alloc::vec::Vec<(u8, u16)> = (self.asks.iter())
            .filter(|a| a.until <= now)
            .map(|a| (a.tenant, a.number))
            .collect();
        for (t, number) in due {
            self.asks.retain(|a| (a.tenant, a.number) != (t, number));
            self.rt.close(t, number);
            self.say(&[b"ask #", &shown_number(t, number), b": no answer; refused"]);
        }
        (self.asks.iter())
            .map(|a| a.until.saturating_sub(now).max(1))
            .min()
            .unwrap_or(pharos_user::FOREVER)
    }

    /// Shows ask `number`'s next page (`more`), or its first (`show`),
    /// every line written by `trust` from its copy; after the last page,
    /// the hash line, which marks it seen by the person logged in.
    fn page(&mut self, t: u8, number: u16, first: bool) {
        let n = &shown_number(t, number);
        let Some(i) = (self.asks.iter()).position(|a| a.tenant == t && a.number == number) else {
            return self.say(&[b"no ask #", n]);
        };
        let pages = approval::pages(self.asks[i].bytes.len());
        if first {
            self.asks[i].next = 0;
        }
        let page = self.asks[i].next;
        if page >= pages {
            return self.say(&[b"ask #", n, b": no more pages; show ", n]);
        }
        // A page with a line the console could not take is not shown:
        // no hash line, so it cannot be approved from it.
        self.asks[i].next = 0;
        // The first page comes with the ask's first line (review F5).
        let header = (page == 0).then(|| self.asks[i].header.clone());
        if let Some(h) = header
            && !self.say_all(&[&h])
        {
            return self.say(&[b"ask #", n, b": the console was full; show ", n, b" again"]);
        }
        for l in page * approval::PAGE_LINES..(page + 1) * approval::PAGE_LINES {
            if l * approval::LINE >= self.asks[i].bytes.len() {
                break;
            }
            let mut out = [0u8; approval::LINE_TEXT];
            let line = approval::line(&self.asks[i].bytes, l, &mut out);
            let line = alloc::vec::Vec::from(line);
            if !self.say_all(&[&line]) {
                self.say(&[b"ask #", n, b": the console was full; show ", n, b" again"]);
                return;
            }
        }
        self.asks[i].next = page + 1;
        let (mut b, mut c, mut d) = ([0u8; 20], [0u8; 20], [0u8; 20]);
        if page + 1 < pages {
            let p = decimal(page as u64 + 1, &mut b);
            let all = decimal(pages as u64, &mut c);
            let _ = self.say_all(&[b"#", n, b": page ", p, b" of ", all, b"; more ", n]);
            return;
        }
        let hex = approval::hex8(&self.asks[i].digest);
        let len = decimal(self.asks[i].bytes.len() as u64, &mut d);
        self.asks[i].seen = self.say_all(&[
            b"#",
            n,
            b": ",
            len,
            b" bytes, sha256 ",
            &hex,
            b"; yes ",
            n,
            b" ",
            &hex,
            b" / no ",
            n,
        ]) && self.session.person().is_some();
    }

    /// `yes <n> <hash>` (#324): approved only by a person shown the hash
    /// line since their login, with its digits; the runtime gets the
    /// digest of the bytes shown, and checks it against its own copy.
    fn approve(&mut self, t: u8, number: u16, hash: [u8; 4]) {
        let n = &shown_number(t, number);
        let this = |a: &&Asked| a.tenant == t && a.number == number;
        // Only a person of the agent's tenant (#379).
        if self.asks.iter().any(|a| this(&a))
            && !self.of_tenant(t, audit::action::APPROVE, &[&b"ask #"[..], n].concat())
        {
            return;
        }
        let Some(ask) = self.asks.iter().find(this) else {
            return self.say(&[b"no ask #", n]);
        };
        // Approved and told to the runtime: one decision gives one use
        // (review F2).
        if ask.answered {
            return self.say(&[b"ask #", n, b": approved; waiting for the runtime"]);
        }
        // A restarted `trust` cannot tell the runtime (review F9): it
        // gives the gateway nothing either.
        if self.rt.get(t).channel.is_none() {
            return self.say(&[
                b"ask #",
                n,
                b": trust restarted and cannot tell the runtime; nothing approved",
            ]);
        }
        let digest = ask.digest;
        let (task, agent) = (ask.task, Name::new(&shown(t, ask.agent.get())));
        let route = match ask.kind {
            trust::Kind::Https | trust::Kind::Retry | trust::Kind::RetryNoKey => {
                approval::parts(ask.kind, &ask.bytes).map(|(r, _, _)| Name::new(r))
            }
            trust::Kind::Send | trust::Kind::Policy => None,
        };
        let refusal: Option<&[u8]> = match approval::check_yes(ask.seen, &digest, hash) {
            Ok(()) => None,
            Err(approval::NotApproved::NotSeen) => Some(b": read it to its last page first"),
            Err(_) => Some(b": those digits are not its sha256; nothing approved"),
        };
        if let Some(why) = refusal {
            return self.say(&[b"ask #", n, why]);
        }
        // Two distinct people, neither the requester (#326, D-037).
        let person = Name::new(self.session.person().unwrap_or_default());
        let needed = ask.needed;
        let before = ask.by.len();
        let allowed = {
            let by: alloc::vec::Vec<&[u8]> = ask.by.iter().map(Name::get).collect();
            let not_theirs = self.not_theirs.iter().any(|n| n.get() == person.get());
            let owner = ask.owner.as_ref().map(Name::get);
            approval::may_approve(needed, owner, &by, person.get(), not_theirs)
        };
        let hex = approval::hex8(&digest);
        match allowed {
            Ok(()) => {}
            Err(why) => {
                let (said, noted): (&[u8], &[u8]) = match why {
                    approval::NotApproved::Again => (b" already approved it", b" again"),
                    approval::NotApproved::NotTheirs => (
                        b"'s passphrase was set by someone else; set your own first",
                        b" not theirs",
                    ),
                    _ => (b" is its requester; two others must approve", b" requester"),
                };
                self.say(&[b"ask #", n, b": ", person.get(), said]);
                let d = approval::answer_detail(number, Some(&hex), agent.get(), noted);
                let refused = audit::outcome::REFUSED;
                return self.record_task(audit::action::APPROVE, None, refused, task, &d);
            }
        }
        // Of two, each yes says which it is (#330): `1 of 2`, `2 of 2`.
        let mut of = [0u8; 8];
        let of: &[u8] = if needed >= 2 {
            let (mut a, mut b) = ([0u8; 20], [0u8; 20]);
            let nth = decimal(before as u64 + 1, &mut a);
            let k = join(
                &[b" ", nth, b" of ", decimal(u64::from(needed), &mut b)],
                &mut of,
            );
            &of[..k]
        } else {
            b""
        };
        let detail = approval::answer_detail(number, Some(&hex), agent.get(), of);
        let ok = audit::outcome::OK;
        if let Some(ask) = (self.asks.iter_mut()).find(|a| a.tenant == t && a.number == number) {
            ask.by.push(person);
        }
        if usize::from(needed) > before + 1 {
            self.record_task(audit::action::APPROVE, None, ok, task, &detail);
            return self.say(&[
                b"ask #",
                n,
                b": approved by ",
                person.get(),
                b", 1 more needed",
            ]);
        }
        // The gateway keeps the approval first (#325): without it the
        // request would be refused there, so nothing is approved.
        if let Some(Err(code)) = route.map(|r| self.tell_gateway(t, r.get(), needed, digest)) {
            self.forget_approver(t, number, &person);
            let mut c = [0u8; 20];
            return self.say(&[
                b"ask #",
                n,
                b": the gateway did not take the approval (status ",
                decimal(u64::from(code), &mut c),
                b"); nothing approved",
            ]);
        }
        let answer = agents::Request::Answer {
            number,
            yes: true,
            digest: Some(digest),
        };
        if !self.tell_runtime(t, &answer) {
            self.forget_approver(t, number, &person);
            return self.say(&[b"answer: the runtime is not answering; stop works"]);
        }
        if let Some(ask) = (self.asks.iter_mut()).find(|a| a.tenant == t && a.number == number) {
            ask.answered = true;
        }
        self.record_task(audit::action::APPROVE, None, ok, task, &detail);
        self.close_policy(t, number);
    }

    /// Frees a policy load's slot once the runtime has its answer, which
    /// ends the load: its `RESOLVED` may be lost while `trust` is busy,
    /// and the next load must not find the slot taken (M6.6 review F5).
    fn close_policy(&mut self, t: u8, number: u16) {
        let policy =
            |a: &Asked| a.tenant == t && a.number == number && a.kind == trust::Kind::Policy;
        if self.asks.iter().any(policy) {
            self.asks.retain(|a| !policy(a));
            self.rt.get_mut(t).open[POLICY_SLOT] = 0;
        }
    }

    /// Takes back a yes that did not reach the gateway or the runtime.
    fn forget_approver(&mut self, t: u8, number: u16, person: &Name) {
        if let Some(ask) = (self.asks.iter_mut()).find(|a| a.tenant == t && a.number == number) {
            ask.by.retain(|b| b.get() != person.get());
        }
    }

    fn whoami(&mut self) {
        let Some(name) = self.session.person().map(Name::new) else {
            return;
        };
        let p = self
            .people
            .as_mut()
            .and_then(|f| people::read(f, name.get()).ok().flatten());
        let mut roles = [0u8; 264];
        let n = p.map_or(0, |p| roles_text(&p, &mut roles));
        let mut d = [0u8; 20];
        self.say(&[
            name.get(),
            b" roles ",
            if n == 0 { b"none" } else { &roles[..n] },
            tenant_text(p.map_or(0, |p| p.tenant), &mut d),
        ]);
    }

    fn list_people(&mut self) {
        let Some(f) = self.people.as_mut() else {
            return self.say(&[b"people: the store is not answering"]);
        };
        let Ok(names) = people::names(f) else {
            return self.say(&[b"people: the store is not answering"]);
        };
        if names.is_empty() {
            return self.say(&[b"no people"]);
        }
        for name in names {
            let p = self
                .people
                .as_mut()
                .and_then(|f| people::read(f, &name).ok().flatten());
            let mut roles = [0u8; 264];
            let n = p.map_or(0, |p| roles_text(&p, &mut roles));
            let mut d = [0u8; 20];
            self.say(&[
                b"person ",
                &name,
                b" roles ",
                if n == 0 { b"none" } else { &roles[..n] },
                tenant_text(p.map_or(0, |p| p.tenant), &mut d),
            ]);
        }
    }

    fn person_add(&mut self, name: &[u8], roles: &[u8]) {
        if !identity::valid_person(name) {
            return self.say(&[b"person add: ", name, b" is reserved"]);
        }
        if Person::new(name, roles, [0; 32], 1, [0; 32]).is_none() {
            return self.say(&[b"person add: roles are up to 8 names, comma-separated"]);
        }
        let shown: &[u8] = if roles.is_empty() { b"none" } else { roles };
        if !people::recordable(&[b"person add ", name, b" roles ", shown]) {
            return self.say(&[b"person add: too long to record; use fewer or shorter roles"]);
        }
        let Some(f) = self.people.as_mut() else {
            return self.say(&[b"person add: the store is not answering"]);
        };
        match people::names(f) {
            Ok(n) if n.iter().any(|n| n == name) => {
                return self.say(&[b"person add: ", name, b" exists"]);
            }
            Ok(n) if n.len() >= identity::MAX_PEOPLE => {
                return self.say(&[b"person add: no room for more people"]);
            }
            Ok(_) => {}
            Err(_) => return self.say(&[b"person add: the store is not answering"]),
        }
        // Of the tenant of whoever adds them (#379); tenant 0's people
        // move them with `person tenant`.
        self.prompt = Prompt::New {
            name: Name::new(name),
            roles: Some(Name64::new(roles)),
            first: None,
            tenant: self.tenant,
        };
        self.say(&[b"new passphrase for ", name, b":"]);
    }

    fn person_roles(&mut self, name: &[u8], roles: &[u8]) {
        let Some(f) = self.people.as_mut() else {
            return self.say(&[b"person roles: the store is not answering"]);
        };
        let Ok(Some(mut p)) = people::read(f, name) else {
            return self.say(&[b"person roles: no person ", name]);
        };
        if !self.manages(p.tenant, b"person roles", name) {
            return;
        }
        if !p.set_roles(roles) {
            return self.say(&[b"person roles: roles are up to 8 names, comma-separated"]);
        }
        let Some(f) = self.people.as_mut() else {
            return self.say(&[b"person roles: the store is not answering"]);
        };
        if people::write(f, &p).is_err() {
            return self.say(&[b"person roles: the store refused"]);
        }
        let mut d = [0u8; 64];
        let n = join(&[b"person roles ", name, b" ", roles], &mut d);
        self.record(audit::action::IDENTITY, None, &d[..n]);
        self.say(&[b"person ", name, b" roles ", roles]);
    }

    fn person_passphrase(&mut self, name: &[u8]) {
        let found = (self.people.as_mut()).and_then(|f| people::read(f, name).ok().flatten());
        let Some(p) = found else {
            return self.say(&[b"person passphrase: no person ", name]);
        };
        if !self.manages(p.tenant, b"person passphrase", name) {
            return;
        }
        self.prompt = Prompt::New {
            name: Name::new(name),
            roles: None,
            first: None,
            tenant: p.tenant,
        };
        self.say(&[b"new passphrase for ", name, b":"]);
    }

    /// Ends a pending passphrase prompt, wiping what it holds.
    fn end_prompt(&mut self) {
        // Dropping a `Name64` wipes it (#319).
        self.prompt = Prompt::None;
    }

    fn person_remove(&mut self, name: &[u8]) {
        // An agent's owner stays a person (identity.md, #311).
        if self.owners.iter().any(|o| o.get() == name) {
            return self.say(&[b"person remove: ", name, b" owns an agent"]);
        }
        let Some(f) = self.people.as_mut() else {
            return self.say(&[b"person remove: the store is not answering"]);
        };
        // Another tenant's person stays (#379), and one whose record could
        // not be read is not removed unchecked (M6.10 review R8).
        match tenancy::removal(&people::read(f, name)) {
            tenancy::Removal::Check(t) if !self.manages(t, b"person remove", name) => return,
            tenancy::Removal::Unread => {
                return self.say(&[b"person remove: the store refused"]);
            }
            _ => {}
        }
        let Some(f) = self.people.as_mut() else {
            return self.say(&[b"person remove: the store is not answering"]);
        };
        match people::remove(f, name) {
            Ok(Removed::Done) => {
                let mut d = [0u8; 64];
                let n = join(&[b"person remove ", name], &mut d);
                self.record(audit::action::IDENTITY, None, &d[..n]);
                self.say(&[b"removed ", name]);
                if self.session.person() == Some(name) {
                    self.logout(false);
                }
            }
            Ok(Removed::NotFound) => self.say(&[b"person remove: no person ", name]),
            Ok(Removed::Last) => self.say(&[b"person remove: ", name, b" is the last person"]),
            Err(_) => self.say(&[b"person remove: the store refused"]),
        }
    }

    /// Whether the person logged in may change a person of tenant
    /// `tenant` (#379): if not, says so and records the refusal.
    fn manages(&mut self, tenant: u8, word: &[u8], name: &[u8]) -> bool {
        if tenancy::may_manage(self.tenant, tenant) {
            return true;
        }
        self.say(&[word, b": ", name, b" is of another tenant"]);
        let detail = [word, b" ", name, b" other tenant"].concat();
        let detail = &detail[..detail.len().min(audit::MAX_DETAIL)];
        self.record_as(
            audit::action::IDENTITY,
            None,
            audit::outcome::REFUSED,
            detail,
        );
        false
    }

    /// `person tenant <name> <t>` (#379): the tenant a person acts for,
    /// set by tenant 0's people only ([`tenancy::may_type`]). An agent
    /// they own in another tenant fails its next start (`OWNER`).
    fn person_tenant(&mut self, name: &[u8], t: u8) {
        let Some(f) = self.people.as_mut() else {
            return self.say(&[b"person tenant: the store is not answering"]);
        };
        let Ok(Some(mut p)) = people::read(f, name) else {
            return self.say(&[b"person tenant: no person ", name]);
        };
        p.tenant = t;
        if people::write(f, &p).is_err() {
            return self.say(&[b"person tenant: the store refused"]);
        }
        let mut d = [0u8; 20];
        let tn = decimal(u64::from(t), &mut d);
        let detail = [&b"person tenant "[..], name, b" ", tn].concat();
        self.record(audit::action::IDENTITY, None, &detail);
        self.say(&[b"person ", name, b" tenant ", tn]);
        if self.session.person() == Some(name) {
            self.tenant = t;
        }
    }

    /// A line typed after a `passphrase:` prompt. The caller wipes the
    /// line after this returns.
    fn passphrase(&mut self, line: &[u8]) {
        match core::mem::replace(&mut self.prompt, Prompt::None) {
            Prompt::None => {}
            Prompt::Discard => self.say(&[b"login: not tried"]),
            Prompt::Login(name) => {
                let found = match self.people.as_mut().map(|f| people::read(f, name.get())) {
                    Some(Ok(found)) => found,
                    // Not a refusal: no one was checked.
                    _ => {
                        return self.say(&[b"login: the identity store did not answer; try again"]);
                    }
                };
                // A name with no record is answered as a wrong passphrase,
                // after as long (#320).
                let checked =
                    people::check_with(found.as_ref(), line, |p, salt, n| self.hash(p, salt, n));
                if checked {
                    self.session.start(name.get(), uptime());
                    // Checked, so a record was found (#379).
                    self.tenant = found.map_or(0, |p| p.tenant);
                    self.asks
                        .iter_mut()
                        .for_each(|a| (a.seen, a.next) = (false, 0));
                    let mut d = [0u8; 64];
                    let n = join(&[b"login ", name.get()], &mut d);
                    self.record(audit::action::LOGIN, None, &d[..n]);
                    self.say(&[b"logged in as ", name.get()]);
                } else {
                    self.session.refused(name.get(), uptime());
                    let mut d = [0u8; 64];
                    let n = join(&[b"login refused ", name.get()], &mut d);
                    self.record_as(audit::action::LOGIN, None, audit::outcome::REFUSED, &d[..n]);
                    self.say(&[b"login refused"]);
                }
            }
            Prompt::New {
                name,
                roles,
                first: None,
                tenant,
            } => {
                if !identity::valid_passphrase(line) {
                    return self
                        .say(&[b"a passphrase is 8 to 64 printable characters; not changed"]);
                }
                self.prompt = Prompt::New {
                    name,
                    roles,
                    first: Some(Name64::new(line)),
                    tenant,
                };
                self.say(&[b"again:"]);
            }
            Prompt::New {
                name,
                roles,
                first: Some(mut first),
                tenant,
            } => {
                let same = first.get() == line;
                first.wipe();
                if !same {
                    return self.say(&[b"the passphrases differ; not changed"]);
                }
                let roles = roles.as_ref().map(Name64::get);
                self.set_passphrase(name.get(), roles, tenant, line);
            }
        }
    }

    /// Writes `name`'s record with a new passphrase: a new person when
    /// `roles` is given (`person add`), else the same roles.
    fn set_passphrase(&mut self, name: &[u8], roles: Option<&[u8]>, tenant: u8, passphrase: &[u8]) {
        if self.people.is_none() {
            return self.say(&[b"person: the store is not answering"]);
        }
        let salt = people::salt(
            name,
            clock_real().unwrap_or(0),
            uptime(),
            pharos_user::entropy::rdseed64(),
        );
        let hash = self.hash(passphrase, &salt, ITERATIONS);
        let Some(f) = self.people.as_mut() else {
            return self.say(&[b"person: the store is not answering"]);
        };
        let (word, done): (&[u8], Result<bool, StoreFailed>) = match roles {
            Some(roles) => match Person::new(name, roles, salt, ITERATIONS, hash) {
                Some(mut p) => {
                    p.tenant = tenant;
                    (b"person add ", people::add(f, &p).map(|a| a == Added::Done))
                }
                None => (b"person add ", Ok(false)),
            },
            None => match people::read(f, name) {
                Ok(Some(mut p)) => {
                    (p.salt, p.iterations, p.hash) = (salt, ITERATIONS, hash);
                    (b"person passphrase ", people::write(f, &p).map(|()| true))
                }
                _ => (b"person passphrase ", Ok(false)),
            },
        };
        if done != Ok(true) {
            return self.say(&[word, name, b": not changed"]);
        }
        // Set by someone else, it is known to them too (review F1).
        self.not_theirs.retain(|n| n.get() != name);
        if self.session.person() != Some(name) && self.not_theirs.len() < identity::MAX_PEOPLE {
            self.not_theirs.push(Name::new(name));
        }
        let mut d = [0u8; 64];
        let n = match roles {
            Some(r) => join(
                &[
                    word,
                    name,
                    b" roles ",
                    if r.is_empty() { b"none" } else { r },
                ],
                &mut d,
            ),
            None => join(&[word, name], &mut d),
        };
        self.record(audit::action::IDENTITY, None, &d[..n]);
        self.say(&[word, name, b": done"]);
    }

    /// `start`, `stop service`, or `restart` (#170): `init` decides and
    /// reports the action itself (`SERVICE`); only a refusal is said here.
    fn manage(&mut self, action: Action, name: &[u8]) {
        let word: &[u8] = match action {
            Action::Start => b"start: ",
            Action::Stop => b"stop: ",
            Action::Restart => b"restart: ",
        };
        let mut out = [0u8; 256];
        let req = listing::Request::Manage { action, name };
        let answer = self.ask_init(&req, &mut out).map(Managed::parse);
        match answer {
            Some(Some(Managed::Ok)) => {}
            Some(Some(Managed::Unknown)) => self.say(&[word, b"no service ", name]),
            Some(Some(Managed::Busy)) => {
                self.say(&[word, b"not now (booting, updating, or in recovery)"])
            }
            Some(Some(Managed::Protected)) => self.say(&[
                word,
                name,
                b" is protected: it can be restarted, not stopped",
            ]),
            Some(Some(Managed::Running)) => self.say(&[word, name, b" is running"]),
            Some(Some(Managed::NotRunning)) => self.say(&[word, name, b" is not running"]),
            Some(Some(Managed::Needs(d))) => self.say(&[word, name, b" needs ", d]),
            Some(Some(Managed::NoAudit)) => {
                self.say(&[word, b"not done: the audit trail does not take records"])
            }
            Some(None) => self.say(&[word, b"refused"]),
            None => self.say(&[word, b"init is not answering"]),
        }
    }

    /// Asks `init` (on the report capability) and returns its answer.
    fn ask_init<'a>(&self, req: &listing::Request, out: &'a mut [u8; 256]) -> Option<&'a [u8]> {
        let mut msg = [0u8; 48];
        let n = listing::encode(req, &mut msg)?;
        match call_timeout(REPORT, &msg[..n], self.reply?, out, INIT_US) {
            Ok(Received::Message { len, .. }) => Some(&out[..len.min(256)]),
            _ => None,
        }
    }

    /// After a restart (#170): the running runtime's process capability
    /// from `init`, before any typed command, so `stop all` works at once.
    /// At boot the runtime does not run yet; it is registered when it
    /// starts (`RUNTIME` from `init`).
    ///
    /// Each tenant's in turn (#379); if `init` does not answer for one, it
    /// is not asked for the rest, so a stop waits at most [`INIT_US`] here.
    fn ask_runtime(&mut self) {
        let Some(reply) = self.reply else {
            return;
        };
        for tenant in 0..TENANTS as u8 {
            let (mut out, mut msg) = ([0u8; 8], [0u8; 8]);
            let Some(n) = listing::encode(&listing::Request::Runtime { tenant }, &mut msg) else {
                return;
            };
            let Ok(Received::Message { cap, len, .. }) =
                call_timeout(REPORT, &msg[..n], reply, &mut out, INIT_US)
            else {
                return;
            };
            if out[..len.min(8)] == [status::OK] && cap != 0 && process_status(cap).is_ok() {
                if let Some(old) = self.rt.get_mut(tenant).process.replace(cap) {
                    let _ = delete(old);
                }
                self.say(&[b"registered ", &runtime_label(tenant)]);
            } else if cap != 0 {
                let _ = delete(cap);
            }
        }
    }

    /// The mode, the image running, and each slot, from `init` (#164).
    fn system(&mut self) {
        let mut out = [0u8; 256];
        let Some(sys) = self
            .ask_init(&listing::Request::System, &mut out)
            .and_then(System::parse)
        else {
            self.say(&[b"system: init is not answering"]);
            return;
        };
        let active: &[u8] = match sys.active {
            1 => b"A",
            2 => b"B",
            _ => b"none",
        };
        let mut d = [0u8; 20];
        self.say(&[
            b"system: ",
            sys.mode_word(),
            b" mode, running ",
            trust::image::name(sys.image.into()),
            b", active slot ",
            active,
            b", ",
            decimal(sys.incoming.into(), &mut d),
            b" incoming",
        ]);
        for (name, slot) in [(b"A", sys.slots[0]), (b"B", sys.slots[1])] {
            if slot.state == 0 {
                self.say(&[b"system: slot ", name, b" empty"]);
                continue;
            }
            let mut d = [[0u8; 20]; 2];
            let [a, b] = &mut d;
            let mut hex = [0u8; 16];
            for (i, byte) in slot.sha256.iter().enumerate() {
                hex[2 * i] = b"0123456789abcdef"[usize::from(byte >> 4)];
                hex[2 * i + 1] = b"0123456789abcdef"[usize::from(byte & 15)];
            }
            self.say(&[
                b"system: slot ",
                name,
                b" ",
                slot.word(),
                b", version ",
                decimal(slot.version, a),
                b", attempts ",
                decimal(slot.attempts.into(), b),
                b", sha256 ",
                &hex,
            ]);
        }
    }

    /// Asks `init` to boot the next time in `mode` (1 safe, 2 recovery).
    fn next_boot(&mut self, mode: u8) {
        let word: &[u8] = if mode == 1 { b"safe" } else { b"recovery" };
        let mut out = [0u8; 256];
        match self.ask_init(&listing::Request::Next { mode }, &mut out) {
            Some([status::OK]) => {
                self.say(&[b"next boot: ", word, b" mode"]);
                self.record(audit::action::SYSTEM, None, &[b"next boot ", word].concat());
            }
            Some([listing::managed::NO_AUDIT]) => {
                self.say(&[b"next boot: not done: the audit trail does not take records"])
            }
            Some(_) => self.say(&[b"next boot: the slot record cannot be written"]),
            None => self.say(&[b"next boot: init is not answering"]),
        }
    }

    /// Asks `init` to check the incoming images (#165); the offers come
    /// as `OFFER`s.
    fn update(&mut self) {
        let mut out = [0u8; 256];
        let mut d = [0u8; 20];
        match self.ask_init(&listing::Request::Update, &mut out) {
            Some([status::OK, 0]) => self.say(&[b"update: nothing incoming"]),
            Some([status::OK, n]) => {
                let n = decimal(u64::from(*n), &mut d);
                self.say(&[b"update: checking ", n, b" incoming"]);
            }
            Some([status::BUSY]) => {
                self.say(&[b"update: not now (booting, updating, or not in normal mode)"])
            }
            Some(_) => self.say(&[b"update: refused"]),
            None => self.say(&[b"update: init is not answering"]),
        }
    }

    /// The user's answer to update offer `number` (#165).
    fn update_answer(&mut self, number: u16, apply: bool) {
        let mut out = [0u8; 256];
        let mut d = [0u8; 20];
        let n = decimal(u64::from(number), &mut d);
        let req = listing::Request::Answer { number, apply };
        match self.ask_init(&req, &mut out) {
            Some([status::OK]) => {
                let (word, what): (&[u8], &[u8]) = if apply {
                    (b"apply #", b": applying; the services start again")
                } else {
                    (b"discard #", b": discarded")
                };
                self.say(&[b"update #", n, what]);
                let detail = [word, n].concat();
                self.record(audit::action::SYSTEM, None, &detail);
            }
            Some([status::NOT_FOUND]) => self.say(&[b"update: no offer #", n]),
            Some([status::CANCELLED]) => self.say(&[
                b"update #",
                n,
                b": not answered within 60 s; not applied (ask again with update)",
            ]),
            Some([status::BUSY]) => {
                self.say(&[b"update: not now (booting, updating, or not in normal mode)"])
            }
            Some([listing::managed::NO_AUDIT]) => {
                self.say(&[b"update: not done: the audit trail does not take records"])
            }
            Some(_) => self.say(&[b"update: refused"]),
            None => self.say(&[b"update: init is not answering"]),
        }
    }

    /// Back to the other slot (#165).
    fn rollback(&mut self) {
        let mut out = [0u8; 256];
        match self.ask_init(&listing::Request::Rollback, &mut out) {
            Some([status::OK]) => {
                self.say(&[b"rollback: the services start again"]);
                self.record(audit::action::SYSTEM, None, b"rollback");
            }
            Some([status::NOT_FOUND]) => self.say(&[b"rollback: no good slot to roll back to"]),
            Some([status::BUSY]) => {
                self.say(&[b"rollback: not now (booting, updating, or not in normal mode)"])
            }
            Some([listing::managed::NO_AUDIT]) => {
                self.say(&[b"rollback: not done: the audit trail does not take records"])
            }
            Some(_) => self.say(&[b"rollback: the slot record cannot be written"]),
            None => self.say(&[b"rollback: init is not answering"]),
        }
    }

    /// An incoming image `init` checked (#165), written from its fields.
    fn offer(&mut self, o: trust::Offer<'_>) {
        let mut d = [[0u8; 20]; 3];
        let [a, b, c] = &mut d;
        let n = decimal(u64::from(o.number), a);
        if let Some(reason) = o.refused {
            let why = (trust::image::REASONS.get(usize::from(reason)))
                .copied()
                .unwrap_or(b"unknown reason");
            let (lead, n, sep): (&[u8], &[u8], &[u8]) = if o.number == 0 {
                (b"update: ", b"", b"")
            } else {
                (b"update #", n, b": ")
            };
            // A refused configuration names its line (M4.5).
            let mut l = [0u8; 20];
            let line: &[u8] = if why == b"bad configuration" && o.version > 0 {
                &[&b", line "[..], decimal(o.version, &mut l)].concat()
            } else {
                b""
            };
            self.say(&[lead, n, sep, o.name, b" refused: ", why, line]);
            return;
        }
        let mut hex = [0u8; 16];
        for (i, byte) in o.sha256.iter().enumerate() {
            hex[2 * i] = b"0123456789abcdef"[usize::from(byte >> 4)];
            hex[2 * i + 1] = b"0123456789abcdef"[usize::from(byte & 15)];
        }
        let (now, of): (&[u8], &[u8]) = if o.image == 1 || o.image == 2 {
            (b" version ", decimal(o.now, c))
        } else {
            (b"", b"")
        };
        self.say(&[
            b"update #",
            n,
            b": ",
            o.name,
            b" version ",
            decimal(o.version, b),
            b" (sha256 ",
            &hex,
            b"), now ",
            trust::image::name(o.image.into()),
            now,
            of,
            b"; apply? (apply ",
            n,
            b" / discard ",
            n,
            b")",
        ]);
    }

    /// The configuration in use, as `init` answers it (M4.5).
    fn config(&mut self) {
        let mut out = [0u8; 256];
        let answer = self
            .ask_init(&listing::Request::Config, &mut out)
            .map(Settings::parse);
        let s = match answer {
            Some(Some(s)) => s,
            _ => return self.say(&[b"config: init is not answering"]),
        };
        let from: &[u8] = if s.image == listing::COMPILED {
            b"compiled values"
        } else {
            trust::image::name(s.image.into())
        };
        let all: &[u8] = if s.total == 0 {
            b"; every compiled value"
        } else {
            b""
        };
        self.say(&[b"config: from ", from, all]);
        for e in s.iter() {
            let mut d = [[0u8; 20]; 2];
            let [a, b] = &mut d;
            let off: &[u8] = if e.off { b" start = no" } else { b"" };
            let (r, rn): (&[u8], &[u8]) = match e.restarts {
                Some(n) => (b" restarts = ", decimal(n.into(), a)),
                None => (b"", b""),
            };
            let (dl, dn): (&[u8], &[u8]) = match e.delay_ms {
                Some(ms) => (b" delay_ms = ", decimal(ms.into(), b)),
                None => (b"", b""),
            };
            self.say(&[b"config: ", e.name, off, r, rn, dl, dn]);
        }
        if s.count < s.total {
            let mut d = [0u8; 20];
            self.say(&[
                b"config: and ",
                decimal((s.total - s.count).into(), &mut d),
                b" more",
            ]);
        }
    }

    /// Each agent's process as the kernel reports it (M4.5): what it is
    /// and what it used, so it is shown even if the runtime is stuck.
    fn agent_health(&mut self, label: &[u8], process: Handle) {
        let cpu = process_usage(process, Use::CpuMicros).unwrap_or(0) / 1000;
        let pages = process_usage(process, Use::Pages).unwrap_or(0);
        let (mut a, mut b) = ([0u8; 20], [0u8; 20]);
        let (cpu, pages) = (
            decimal(cpu, &mut a).to_vec(),
            decimal(pages, &mut b).to_vec(),
        );
        let label = [&b"health: agent "[..], label].concat();
        self.status(&label, process, b"");
        self.say(&[&label, b": cpu ", &cpu, b" ms, ", &pages, b" pages"]);
    }

    /// Each service's state, as `init` answers it (#152), one line each;
    /// with `health` (M4.5), its uptime and last health check, then each
    /// agent.
    fn services(&mut self, health: bool) {
        if health {
            self.services_page(true);
            for t in 0..TENANTS as u8 {
                let r = *self.rt.get(t);
                if let Some(runtime) = r.process {
                    self.agent_health(&runtime_label(t), runtime);
                }
                for a in r.agents.iter().flatten() {
                    self.agent_health(&shown(t, a.name.get()), a.process);
                }
            }
        } else {
            self.services_page(false);
        }
    }

    fn services_page(&mut self, health: bool) {
        let mut from = 0u8;
        loop {
            let (mut msg, mut out) = ([0u8; 8], [0u8; 256]);
            let req = listing::Request::Services { from };
            let answer = match (self.reply, listing::encode(&req, &mut msg)) {
                (Some(reply), Some(n)) => {
                    match call_timeout(REPORT, &msg[..n], reply, &mut out, INIT_US) {
                        Ok(Received::Message { len, .. }) => Reply::parse(&out[..len.min(256)]),
                        _ => None,
                    }
                }
                _ => None,
            };
            let Some(page) = answer else {
                self.say(&[b"services: init is not answering"]);
                return;
            };
            for e in page.iter() {
                let mut d = [[0u8; 20]; 4];
                let [a, b, c, q] = &mut d;
                let lead: &[u8] = if health { b"health: " } else { b"services: " };
                let up: [&[u8]; 3] = if health && e.up_s > 0 {
                    [b", up ", decimal(e.up_s.into(), c), b" s"]
                } else {
                    [b""; 3]
                };
                let checked: [&[u8]; 3] = match (health, e.quiet_s) {
                    (false, _) => [b""; 3],
                    (true, listing::NOT_CHECKED) => [b", not checked", b"", b""],
                    (true, listing::NO_ANSWER) => [b", no answer yet", b"", b""],
                    (true, s) => [b", answered ", decimal(s.into(), q), b" s ago"],
                };
                self.say(&[
                    lead,
                    e.name,
                    b" ",
                    e.state.word(),
                    b", restarts ",
                    decimal(e.restarts.into(), a),
                    b" of ",
                    decimal(e.limit.into(), b),
                    up[0],
                    up[1],
                    up[2],
                    checked[0],
                    checked[1],
                    checked[2],
                ]);
            }
            from = from.saturating_add(page.count);
            if page.count == 0 || from >= page.total {
                return;
            }
        }
    }

    /// Marks `scope/key` version `version` verified if its hash starts
    /// with `prefix` (#144); shows its author, never its content.
    fn verify(&mut self, scope: &[u8], key: &[u8], version: u32, prefix: [u8; 4]) {
        let mut d = [[0u8; 20]; 2];
        let [v, t] = &mut d;
        let v = decimal(u64::from(version), v);
        let Some(number) = knowledge::scope_number(scope) else {
            self.say(&[b"verify: no scope ", scope]);
            return;
        };
        let req = knowledge::Request::Verify {
            scope: number,
            key,
            version,
            prefix,
        };
        let (mut msg, mut out) = ([0u8; 256], [0u8; 256]);
        let reply: &[u8] = match (self.reply, knowledge::encode(&req, &mut msg)) {
            (Some(reply), Some(n)) => {
                match call_timeout(KNOWLEDGE, &msg[..n], reply, &mut out, KNOWLEDGE_US) {
                    Ok(Received::Message { len, .. }) => &out[..len.min(256)],
                    _ => &[],
                }
            }
            _ => &[],
        };
        match reply {
            [status::OK, author @ ..] => {
                let by: [&[u8]; 4] = match knowledge::parse_author(author) {
                    Some(Author::Agent { name, task }) => {
                        [b"agent ", name, b" task ", decimal(u64::from(task), t)]
                    }
                    Some(Author::User) => [b"user", b"", b"", b""],
                    None => [b"?", b"", b"", b""],
                };
                let what = [scope, b"/", key, b" version ", v].concat();
                self.say(&[b"verified ", &what, b" by ", by[0], by[1], by[2], by[3]]);
                self.record(
                    audit::action::VERIFY,
                    None,
                    &what[..what.len().min(audit::MAX_DETAIL)],
                );
            }
            [status::NOT_FOUND, ..] => self.say(&[b"verify: no version"]),
            [knowledge::code::HASH_DIFFERS, ..] => self.say(&[b"verify: hash differs"]),
            [] => self.say(&[b"verify: the knowledge service is not answering"]),
            _ => self.say(&[b"verify: refused"]),
        }
    }

    /// A message on the endpoint; what the runtime's makes `trust` say is
    /// limited (#228).
    fn message(&mut self, msg: &[u8], cap: Handle, badge: u32) {
        self.limited = runtime_tenant(badge);
        self.handle(msg, cap, badge);
        self.limited = None;
    }

    /// Keeps the capability only for a valid request from the badge
    /// allowed to send it. A runtime's request reads and changes only its
    /// own tenant's state, the tenant its badge names (#379).
    fn handle(&mut self, msg: &[u8], cap: Handle, badge: u32) {
        // `init`'s health check (M4.5): any answer counts.
        if badge == INIT && cap != 0 && msg == [trust::VERSION, pharos_proto::op::INFO] {
            let _ = try_send(cap, &[status::OK]);
            let _ = delete(cap);
            return;
        }
        let valid = cap != 0 && process_status(cap).is_ok();
        // The runtime's tenant, if a runtime sent it; `t` is used only
        // then.
        let runtime = runtime_tenant(badge);
        let t = runtime.unwrap_or(0);
        let runtime = runtime.is_some();
        match parse(msg) {
            // A runtime sends this once at start, before any request: what
            // an earlier one left open can no longer be answered, and its
            // numbers start again at 1 (#206).
            Ok(Request::Channel) if runtime && cap != 0 && !valid => {
                let (old, closed) = self.rt.channel(t, cap);
                if let Some(old) = old {
                    let _ = delete(old);
                }
                for number in closed {
                    let asked = (self.asks.iter()).any(|a| a.tenant == t && a.number == number);
                    let label: &[u8] = if asked { b"ask #" } else { b"approve #" };
                    self.say(&[label, &shown_number(t, number), b": the runtime ended"]);
                }
                self.asks.retain(|a| a.tenant != t);
            }
            Ok(Request::Approve {
                number,
                name,
                task,
                permission,
                for_ms,
            }) if runtime && number != 0 => {
                self.rt.open(t, number, false);
                let (mut b, mut c) = ([0u8; 20], [0u8; 20]);
                let n = &shown_number(t, number);
                let name = &shown(t, name);
                let id = decimal(u64::from(task), &mut b);
                let mut text = [0u8; pharos_proto::permission::TEXT];
                let p = permission.text(&mut text);
                let mut how = [0u8; 40];
                let how: &[u8] = if for_ms == 0 {
                    b"for this task"
                } else {
                    let ms = decimal(u64::from(for_ms), &mut c);
                    let k = 4 + ms.len() + 3;
                    how[..4].copy_from_slice(b"for ");
                    how[4..4 + ms.len()].copy_from_slice(ms);
                    how[4 + ms.len()..k].copy_from_slice(b" ms");
                    &how[..k]
                };
                self.say(&[
                    b"approve #",
                    n,
                    b": ",
                    name,
                    b" task ",
                    id,
                    b" wants ",
                    p,
                    b" ",
                    how,
                    b"? (yes ",
                    n,
                    b" / no ",
                    n,
                    b")",
                ]);
                if cap != 0 {
                    let _ = delete(cap);
                }
            }
            // What came of `policy` (#337): printable, checked by the codec.
            Ok(Request::Policy { line }) if runtime => {
                if cap != 0 {
                    let _ = delete(cap);
                }
                self.say(&[b"policy", &tenant_note(t), b": ", line]);
            }
            Ok(Request::Ask {
                number,
                name,
                task,
                kind,
                approvers,
                length,
                wait_ms,
            }) if runtime && number != 0 => {
                if cap != 0 {
                    let _ = delete(cap);
                }
                let len = usize::from(length);
                self.ask(t, number, name, task, kind, approvers, len, wait_ms);
            }
            // Only for an approval it showed and has open (#193): any other
            // number would put a line on the trusted console the runtime made up.
            // Its own tenant's only (#379).
            Ok(Request::Resolved { number, resolution })
                if runtime && self.rt.is_open(t, number) =>
            {
                self.rt.close(t, number);
                let this = |a: &Asked| a.tenant == t && a.number == number;
                let asked = self.asks.iter().any(this);
                self.asks.retain(|a| !this(a));
                let n = &shown_number(t, number);
                let what: &[u8] = match resolution {
                    trust::Resolution::Granted if asked => b"approved",
                    trust::Resolution::Granted => b"granted",
                    trust::Resolution::Refused => b"refused",
                    trust::Resolution::Unanswered => b"no answer; refused",
                    trust::Resolution::Ended => b"the task ended",
                };
                let label: &[u8] = if asked { b"ask #" } else { b"approve #" };
                self.say(&[label, n, b": ", what]);
                if cap != 0 {
                    let _ = delete(cap);
                }
            }
            Ok(Request::Revoked {
                outcome,
                name,
                permission,
            }) if runtime => {
                let mut text = [0u8; pharos_proto::permission::TEXT];
                let p = permission.text(&mut text);
                let name = &shown(t, name);
                match outcome {
                    Outcome::Revoked => self.say(&[b"revoked ", p, b" from ", name]),
                    Outcome::NotHeld => self.say(&[name, b" does not hold ", p]),
                    Outcome::NoAgent => self.say(&[b"no agent ", name, b" runs"]),
                }
                if cap != 0 {
                    let _ = delete(cap);
                }
            }
            Ok(Request::Used { name, task, used }) if runtime => {
                let mut d = [[0u8; 20]; 7];
                let [i, c, p, k, s, b, r] = &mut d;
                self.say(&[
                    b"usage: ",
                    &shown(t, name),
                    b" task ",
                    decimal(u64::from(task), i),
                    b": cpu ",
                    decimal(u64::from(used.cpu_ms), c),
                    b" ms, ",
                    decimal(u64::from(used.pages), p),
                    b" pages, ",
                    decimal(u64::from(used.tokens), k),
                    b" tokens, ",
                    decimal(u64::from(used.sends), s),
                    b" datagrams of ",
                    decimal(u64::from(used.bytes), b),
                    b" bytes, ",
                    decimal(u64::from(used.requests), r),
                    b" requests",
                ]);
                if cap != 0 {
                    let _ = delete(cap);
                }
            }
            Ok(Request::GroupUsed {
                name,
                running,
                pages,
                tokens,
                bytes,
            }) if runtime => {
                let mut d = [[0u8; 20]; 4];
                let [a, p, k, b] = &mut d;
                self.say(&[
                    b"usage: group ",
                    &shown(t, name),
                    b": ",
                    decimal(u64::from(running), a),
                    b" running, ",
                    decimal(u64::from(pages), p),
                    b" pages, ",
                    decimal(u64::from(tokens), k),
                    b" tokens and ",
                    decimal(u64::from(bytes), b),
                    b" bytes this minute",
                ]);
                if cap != 0 {
                    let _ = delete(cap);
                }
            }
            Ok(Request::Service {
                event,
                name,
                numbers,
                names,
            }) if badge == INIT => {
                self.service(event, name, numbers, names);
                if cap != 0 {
                    let _ = delete(cap);
                }
            }
            Ok(Request::Offer(offer)) if badge == INIT => {
                self.offer(offer);
                if cap != 0 {
                    let _ = delete(cap);
                }
            }
            Ok(Request::Runtime { tenant }) if badge == INIT && valid => {
                if let Some(old) = self.rt.get_mut(tenant).process.replace(cap) {
                    let _ = delete(old);
                }
                self.say(&[b"registered ", &runtime_label(tenant)]);
            }
            // A guest agent's has no process (#298).
            Ok(Request::Register {
                slot,
                name,
                group,
                task,
                attempt,
                owner,
            }) if runtime && (valid || cap == 0) => {
                let a = Agent {
                    owner: Name::new(owner),
                    name: Name::new(name),
                    group: Name::new(group),
                    process: cap,
                    task,
                    attempt,
                };
                if let Some(old) = self.rt.register(t, slot, a) {
                    let _ = delete(old.process);
                }
                self.say(&[b"registered ", &shown(t, name)]);
            }
            // Answered on the reply capability the runtime's `call` passed
            // (#326): `WRITE` on the ask buffer, which it writes next.
            Ok(Request::Buffer) if runtime && cap != 0 => {
                let buffer = &mut self.ask_buffers[usize::from(t)];
                if buffer.is_none() {
                    *buffer = mem_map(trust::MAX_PAYLOAD as u64).ok();
                }
                if let Some(memory) = buffer.as_ref().and_then(|b| mem_share(b).ok()) {
                    let _ = try_send_cap(cap, &[status::OK], memory, READ | WRITE, 0);
                    let _ = delete(memory);
                } else {
                    let _ = try_send(cap, &[status::NOT_FOUND]);
                }
                let _ = delete(cap);
            }
            // The one request answered (#311): on the reply capability the
            // runtime's `call` passed. `BUSY` if no one could be checked;
            // `NO_ACCESS` for a person of another tenant (#379).
            Ok(Request::Owner { name }) if runtime && cap != 0 => {
                let read = self.people.as_mut().map(|f| people::read(f, name));
                // Kept only for `OK` (M6.10 review R7).
                let (answer, keep) = tenancy::owner_answer(read, t);
                let _ = try_send(cap, &[answer]);
                let _ = delete(cap);
                if keep
                    && !self.owners.iter().any(|o| o.get() == name)
                    && self.owners.len() < identity::MAX_PEOPLE
                {
                    self.owners.push(Name::new(name));
                }
            }
            // Only the guest attempt it names (#304): a late `ENDED` never
            // drops the slot's next registration.
            Ok(Request::Ended {
                slot,
                task,
                attempt,
            }) if runtime => {
                self.rt.ended(t, slot, task, attempt);
                if cap != 0 {
                    let _ = delete(cap);
                }
            }
            _ => {
                if cap != 0 {
                    let _ = delete(cap);
                }
            }
        }
    }
}

impl Trust {
    /// A service event or the system's state from `init` (#151), written
    /// from its fields: names from `init`'s table, numbers, fixed words.
    fn service(&mut self, event: Event, name: &[u8], n: [u32; 3], names: Names<'_>) {
        let mut d = [[0u8; 20]; 3];
        let [a, b, c] = &mut d;
        let [n0, n1, n2] = n.map(u64::from);
        // A device's PCI ID as `vendor:device` (#171).
        let mut hex = [0u8; 9];
        for (k, nibble) in [12, 8, 4, 0, 28, 24, 20, 16].into_iter().enumerate() {
            hex[k + usize::from(k >= 4)] = b"0123456789abcdef"[((n[1] >> nibble) & 15) as usize];
        }
        hex[4] = b':';
        let driven = names.iter().next().is_some();
        // At most 9 fixed parts, then 2 per listed name.
        let mut parts: [&[u8]; 9 + 2 * MAX_NAMES] = [b""; 9 + 2 * MAX_NAMES];
        let fixed: &[&[u8]] = match event {
            Event::Ready => &[b"system ready: ", decimal(n0, a), b" services"],
            // D-048, #217: what to do comes from fixed words only.
            Event::AuditFull => &[
                b"audit: the trail is ",
                decimal(n0, a),
                b"% full; export it on the host (cargo xtask store export), then audit rotate <code>",
            ],
            // #348: the evidence collector has taken no batch for n0 s.
            Event::EvidenceSilent => &[
                b"evidence: the collector has not answered for ",
                decimal(n0, a),
                b" s",
            ],
            Event::NotReady => &[b"system not ready: ", decimal(n0, a), b" failed"],
            Event::Exited => &[b"service ", name, b" exited ", decimal(n0, a)],
            Event::Killed => &[b"service ", name, b" killed ", decimal(n0, a)],
            Event::NoReady => &[b"service ", name, b" sent no ready within 10 s; stopped"],
            Event::Skipped => &[b"service ", name, b" skipped: a service it needs failed"],
            Event::Restarting => &[
                b"service ",
                name,
                b" restarting ",
                decimal(n0, a),
                b" of ",
                decimal(n1, b),
                b" in ",
                decimal(n2, c),
                b" ms",
            ],
            Event::GivenUp => &[b"service ", name, b" not restarted: restarts used up"],
            Event::Never => &[b"service ", name, b" not restarted: restart policy never"],
            Event::Stopped => &[b"service ", name, b" stopped; not restarted"],
            Event::Unresponsive => &[
                b"service ",
                name,
                b" unresponsive for ",
                decimal(n0, a),
                b" s; stopped",
            ],
            Event::DeviceAdded if driven => &[b"device ", &hex, b" added to slot ", decimal(n0, a)],
            Event::DeviceAdded => &[
                b"device ",
                &hex,
                b" in slot ",
                decimal(n0, a),
                b" has no free driver",
            ],
            Event::DeviceRemoved => &[b"device ", &hex, b" removed from slot ", decimal(n0, a)],
            Event::ByUser => match n[0] {
                trust::by_user::STOPPED => &[b"service ", name, b" stopped by the user"],
                trust::by_user::STARTED => &[b"service ", name, b" started by the user"],
                trust::by_user::READY => &[b"service ", name, b" ready"],
                _ => &[b"service ", name, b" restarted by the user"],
            },
            Event::Image => {
                let image = trust::image::name(n[1]);
                match n[0] {
                    trust::image::RUNNING => &[b"system: running ", image],
                    trust::image::REFUSED => &[
                        b"system: ",
                        image,
                        b" refused: ",
                        (trust::image::REASONS.get(n2 as usize))
                            .copied()
                            .unwrap_or(b"unknown reason"),
                    ],
                    trust::image::UPDATED => &[b"system: update applied; running ", image],
                    trust::image::ROLLED_BACK => &[b"system: rolled back; running ", image],
                    trust::image::MODE if n1 == 1 => {
                        &[b"system: safe mode: the agent runtime is not started"]
                    }
                    trust::image::MODE => &[
                        b"system: recovery mode: the agent runtime is not started, slots not used",
                    ],
                    _ => &[
                        b"system: ",
                        image,
                        b" not ready within 20 s; its services stopped",
                    ],
                }
            }
            Event::NotStarted => match n[0] {
                trust::not_started::MISSING_PROGRAM => {
                    &[b"service ", name, b" not started: missing program"]
                }
                trust::not_started::NO_DEVICE => &[b"service ", name, b" not started: no device"],
                _ => &[
                    b"service ",
                    name,
                    b" not started: spawn error ",
                    decimal(n1, b),
                ],
            },
        };
        parts[..fixed.len()].copy_from_slice(fixed);
        let mut k = fixed.len();
        let lead: &[u8] = if matches!(event, Event::DeviceAdded | Event::DeviceRemoved) {
            b"; driver "
        } else if matches!(event, Event::Restarting | Event::ByUser) {
            b"; used by "
        } else {
            b": "
        };
        for (i, n) in names.iter().enumerate() {
            parts[k] = if i == 0 { lead } else { b", " };
            parts[k + 1] = n;
            k += 2;
        }
        self.say(&parts[..k]);
    }
}

fn decimal(mut v: u64, out: &mut [u8; 20]) -> &[u8] {
    let mut at = out.len();
    loop {
        at -= 1;
        out[at] = b'0' + (v % 10) as u8;
        v /= 10;
        if v == 0 {
            return &out[at..];
        }
    }
}

fn main(arg: u64) -> u64 {
    let Ok(irq) = irq_create(DEVICE, 0) else {
        return 1;
    };
    if irq_notify(irq, SERVICE, 0).is_err() {
        return 2;
    }
    let Ok(console) = Console::init(DEVICE, 0, BASE, Sizes::TRUSTED) else {
        return 3;
    };
    let mut t = Trust {
        console,
        rt: Runtimes::new(),
        asks: alloc::vec::Vec::new(),
        ask_buffers: [mem_map(trust::MAX_PAYLOAD as u64).ok(), None, None, None],
        not_theirs: alloc::vec::Vec::new(),
        reply: endpoint_create().ok(),
        owners: alloc::vec::Vec::new(),
        lines: tenancy::Lines::new(),
        limited: None,
        people: None,
        // Argument: the idle limit in seconds, 0 for 15 minutes (#313).
        session: Session::with_idle(arg),
        tenant: 0,
        prompt: Prompt::None,
        deferred: Default::default(),
    };
    if send(REPORT, b"ready", 0, 0, 0).is_err() {
        return 4;
    }
    t.say(&[b"trust: ready; ", HELP_LOGIN]);
    // No one to log in as: the host seeds the first person (#310).
    let none = match IdStore::open() {
        Ok(mut f) => {
            let none = matches!(people::names(&mut f).as_deref(), Ok([]));
            t.people = Some(f);
            none
        }
        Err(why) => {
            t.say(&[
                b"trust: the identity store is not answering (",
                why,
                b"); only stop all works",
            ]);
            false
        }
    };
    if none {
        t.say(&[b"trust: no people; seed the store with cargo xtask identity first"]);
    }
    t.audit();
    t.ask_runtime();
    let mut lines = Lines::new();
    let mut msg = [0u8; 256];
    let mut bytes = [0u8; RX_BUFFER];
    loop {
        // A session runs out after 15 idle minutes (#310).
        let now = uptime();
        let wait = t
            .session
            .idle_at()
            .map_or(pharos_user::FOREVER, |at| at.saturating_sub(now).max(1));
        let wait = wait.min(t.expire_asks());
        // A pending prompt runs out too, logged in or not (#317).
        let wait = if matches!(t.prompt, Prompt::None) {
            wait
        } else {
            wait.min(t.session.prompt_at().saturating_sub(now).max(1))
        };
        let got = t.next_event(&mut msg, wait);
        if t.session.idle(uptime()) {
            // A part-typed passphrase goes too (#319).
            t.end_prompt();
            lines.wipe();
            t.logout(true);
        }
        // A line typed just after the deadline may still be a passphrase:
        // the next line is discarded, until the discard runs out too.
        let now = uptime();
        if !matches!(t.prompt, Prompt::None) && t.session.prompt_ended(now) {
            if matches!(t.prompt, Prompt::Discard) {
                t.prompt = Prompt::None;
            } else {
                t.end_prompt();
                lines.wipe();
                t.prompt = Prompt::Discard;
                t.session.discard(now);
                t.say(&[b"passphrase prompt timed out; the next line is not read"]);
            }
        }
        match got {
            Ok(Received::Notification(_)) => {
                if t.console.reclaim().is_err() {
                    return 5;
                }
                loop {
                    match t.console.recv(&mut bytes) {
                        Ok(Some(n)) => {
                            let mut secret = false;
                            for &b in &bytes[..n] {
                                match lines.push(b) {
                                    Line::Done(len) => {
                                        let mut line = [0u8; Lines::MAX];
                                        line[..len].copy_from_slice(lines.line(len));
                                        t.session.touch(uptime());
                                        let stop = trust::is_stop(&trust::command(&line[..len]));
                                        if stop {
                                            // A stop ends any prompt (no
                                            // passphrase is one).
                                            t.end_prompt();
                                        }
                                        if matches!(t.prompt, Prompt::None) {
                                            t.command(&line[..len]);
                                        } else {
                                            // A passphrase: wiped from
                                            // every buffer it passed.
                                            t.passphrase(&line[..len]);
                                            lines.wipe();
                                            secret = true;
                                            line.fill(0);
                                            core::hint::black_box(&line);
                                        }
                                        // Idle from the answer, not the
                                        // line: a passphrase hash takes
                                        // seconds (#313).
                                        t.session.touch(uptime());
                                    }
                                    // Over 64 bytes, no passphrase: the
                                    // prompt ends, and the bytes are
                                    // wiped (`Lines` keeps none, #319).
                                    Line::TooLong if !matches!(t.prompt, Prompt::None) => {
                                        t.session.touch(uptime());
                                        t.end_prompt();
                                        secret = true;
                                        t.say(&[b"line too long; passphrase prompt ended"]);
                                        t.session.touch(uptime());
                                    }
                                    Line::TooLong => t.say(&[b"line too long"]),
                                    Line::None => {}
                                }
                            }
                            // With a prompt pending, a passphrase may
                            // be split across chunks (#319).
                            if secret || !matches!(t.prompt, Prompt::None) {
                                bytes.fill(0);
                                core::hint::black_box(&bytes);
                            }
                        }
                        Ok(None) => break,
                        // A device that breaks the queue rules is not
                        // trusted further.
                        Err(_) => return 6,
                    }
                }
            }
            Ok(Received::Message { len, cap, badge }) => {
                t.message(&msg[..len.min(256)], cap, badge)
            }
            _ => {}
        }
    }
}

/// `parts` joined into `out`, cut to fit; the length.
fn join(parts: &[&[u8]], out: &mut [u8]) -> usize {
    let mut n = 0;
    for p in parts {
        let k = p.len().min(out.len() - n);
        out[n..n + k].copy_from_slice(&p[..k]);
        n += k;
    }
    n
}

/// `p`'s roles, comma-separated, into `out`; the length.
fn roles_text(p: &Person, out: &mut [u8; 264]) -> usize {
    let mut n = 0;
    for i in 0..p.role_count {
        let r = p.role(i);
        if i > 0 {
            out[n] = b',';
            n += 1;
        }
        out[n..n + r.len()].copy_from_slice(r);
        n += r.len();
    }
    n
}

/// How the console names tenant `t`'s runtime: `runtime` for tenant 0, as
/// before, `runtime <t>` for the others (#379).
fn runtime_label(t: u8) -> alloc::vec::Vec<u8> {
    if t == 0 {
        return b"runtime".to_vec();
    }
    alloc::vec![b'r', b'u', b'n', b't', b'i', b'm', b'e', b' ', b'0' + t]
}

/// ` (tenant <t>)` after a line of tenant 1 to 3's runtime; nothing for
/// tenant 0's (#379).
fn tenant_note(t: u8) -> alloc::vec::Vec<u8> {
    if t == 0 {
        return alloc::vec::Vec::new();
    }
    [&b" (tenant "[..], &[b'0' + t], b")"].concat()
}

/// ` tenant <t>` after a person of tenant 1 to 3; nothing for tenant 0's
/// (#379).
fn tenant_text(t: u8, out: &mut [u8; 20]) -> &[u8] {
    if t == 0 {
        return b"";
    }
    out[..8].copy_from_slice(b" tenant ");
    out[8] = b'0' + t;
    &out[..9]
}

/// `bytes` in lowercase hex.
fn hex(bytes: &[u8; 32]) -> [u8; 64] {
    let mut out = [0u8; 64];
    for (i, byte) in bytes.iter().enumerate() {
        out[2 * i] = b"0123456789abcdef"[usize::from(byte >> 4)];
        out[2 * i + 1] = b"0123456789abcdef"[usize::from(byte & 15)];
    }
    out
}
