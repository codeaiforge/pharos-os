//! The trusted service's interface, version 1 (agents.md, D-018), and the
//! commands the user types on the trusted path.
//!
//! Messages carry a process capability (`STOP` and `WAIT`) and nothing
//! else is asked of the service:
//! - `RUNTIME` `[version, op]`, from `init` only: the agent runtime, of
//!   tenant 0; `[version, op, tenant]` for tenant 1 to 3's (#379,
//!   tenants.md);
//! - `REGISTER` `[version, op, slot, name length, name, group length,
//!   group, task (4), attempt, owner length, owner]`, from the runtime
//!   only: an agent and its policy entry's group (empty for none; #136),
//!   before the runtime grants it anything, the attempt it runs (#304),
//!   and its owner (#311). A Tier 3 guest's carries no capability (#298).
//!
//! And from the runtime only (#105):
//! - `CHANNEL` `[version, op]`, carrying `SEND` on the runtime's endpoint
//!   badged [`crate::agents::TRUST`], on which `trust` sends `REVOKE`
//!   without ever waiting;
//! - `REVOKED` `[version, op, outcome, name length, name, permission]`,
//!   the runtime's answer to a `REVOKE`, carrying no capability;
//! - `APPROVE` `[version, op, number (2), name length, name, task (4),
//!   permission, for_ms (4)]` (#106): ask the user; `trust` writes the
//!   prompt itself from these fields;
//! - `RESOLVED` `[version, op, number (2), result]`: how request `number`
//!   ended, decided by the runtime (granted, refused, or not answered in
//!   time);
//! - `ASK` `[version, op, number (2), name length, name, task (4), kind,
//!   approvers, length (2), wait_ms (4)]` (#324, approval.md): ask for
//!   approval, within `wait_ms`, the runtime's deadline, which `trust`
//!   keeps too (M6.4 review F3), of
//!   `length` bytes the runtime wrote at the start of the buffer `trust`
//!   gave it (`BUFFER`): the approved bytes of one action of
//!   [`Kind`], which `trust` copies at once, then shows, every byte,
//!   escaped and paged, and hashes. `RESOLVED` ends it as for `APPROVE`.
//!   It replaced `CONFIRM` (op 9, #128), which showed only the
//!   destination and the size;
//! - `ENDED` `[version, op, slot, task (4), attempt]` (#304): the guest
//!   attempt registered in `slot` ended. `trust` drops the registration
//!   only if it names that attempt;
//! - `BUFFER` `[version, op]` (#326): sent with `call`, answered `[OK]`
//!   with `WRITE` on `trust`'s ask buffer, of [`MAX_PAYLOAD`] bytes. The
//!   runtime asks before each `ASK`, so a restarted `trust`'s is the one
//!   it writes;
//! - `POLICY` `[version, op, length, line]` (#337, policy.md): what came of
//!   the user's `policy`, a refusal or the load's end, which `trust`
//!   shows; at most [`MAX_POLICY_LINE`] printable bytes. A bundle that
//!   passes its checks is asked with `ASK`, kind [`Kind::Policy`];
//! - `OWNER` `[version, op, name length, name]` (#311, identity.md): is
//!   `name` a current person? Sent with `call`, the one request `trust`
//!   answers: one byte, [`crate::status::OK`], [`crate::status::NOT_FOUND`],
//!   [`crate::status::NO_ACCESS`] for a person of another tenant than the
//!   runtime's (#379), or [`crate::status::BUSY`] when it cannot read its
//!   people. `trust`
//!   then refuses `person remove` of each owner it was asked about.
//!
//! And from `init` only:
//! - `SERVICE` (#151): a service event or the system's state;
//! - `OFFER` `[version, op, number (2), refused, name length, name,
//!   version (8), sha256 (8), image, image version (8)]` (#165): an
//!   incoming image the user may apply (`refused` 0, `number` not 0) or
//!   one refused (`refused` 1 + an index into [`image::REASONS`], `number`
//!   0 when it was never offered), with the image running and its version;
//!   `trust` writes the prompt from these fields.
//!
//! The badge says who sends: [`INIT`] or a runtime, one badge per tenant
//! ([`RUNTIMES`], #379), which names the tenant whose state the request
//! reads and changes. Except to `OWNER`
//! and `BUFFER`, there is no reply:
//! the sender's blocking `send` returns once the service has the message,
//! and the service never refuses a valid one (it replaces a slot's entry).

use crate::permission::Permission;
use crate::service::Action;
use crate::{Reader, Refused, Writer, split};

pub const NAME: &[u8] = b"trust";
pub const VERSION: u8 = 1;

/// How long `trust` waits on each call it makes (M4.6 review F1): to
/// `init` (each page of `SERVICES`, `RUNTIME`), to the audit service, to
/// the knowledge service, and for a stopped process to end. `INIT_US`
/// is twice [`INIT_STOP_US`], so a `start` typed right after a `stop` is
/// answered after `init`'s wait (#201: 739 ms for a 1 GiB `infer`).
pub const INIT_US: u64 = 2_000_000;
pub const AUDIT_US: u64 = 1_000_000;
pub const KNOWLEDGE_US: u64 = 1_000_000;
pub const STOP_WAIT_US: u64 = 1_000_000;
/// How long `init` waits for a service it stops to end, serving no
/// request meanwhile (`stop_one`): the process frees its own memory.
pub const INIT_STOP_US: u64 = 1_000_000;
// `trust` waits for `init` longer than `init` waits for a stopped service,
// with time left to answer (#201); the build fails otherwise.
const _: () = assert!(INIT_US >= 2 * INIT_STOP_US);
/// How long `trust` keeps offering a message to the runtime, which may be
/// busy or hung.
pub const RUNTIME_SEND_US: u64 = 2_000_000;
/// How long `init` keeps an event (`SERVICE`) or offer for `trust`, which
/// it never waits on: longer than any one wait above, so an event is not
/// lost while `trust` waits (M4.6 review F1; it was 100 ms).
pub const EVENT_US: u64 = 2_500_000;

/// Operation codes.
pub mod op {
    pub const RUNTIME: u8 = 1;
    pub const REGISTER: u8 = 2;
    pub const CHANNEL: u8 = 3;
    pub const REVOKED: u8 = 4;
    pub const APPROVE: u8 = 5;
    pub const RESOLVED: u8 = 6;
    /// What one running attempt uses, and one group (#119).
    pub const USED: u8 = 7;
    pub const GROUP_USED: u8 = 8;
    // 9 was `CONFIRM` (#128), replaced by `ASK` (#324).
    /// A service event or the system's ready state, from `init` (#151).
    pub const SERVICE: u8 = 10;
    /// An incoming image offered or refused, from `init` (#165).
    pub const OFFER: u8 = 11;
    /// A guest attempt ended, from the runtime (#304).
    pub const ENDED: u8 = 12;
    /// Is a name a current person (#311)? Answered.
    pub const OWNER: u8 = 13;
    /// Approve the bytes of one action, in `trust`'s buffer (#324).
    pub const ASK: u8 = 14;
    /// The ask buffer, for the runtime (#326). Answered.
    pub const BUFFER: u8 = 15;
    /// A line about the user's `policy`, from the runtime (#337).
    pub const POLICY: u8 = 16;
}

/// What an `ASK` approves (approval.md, "What is approved"): the kinds of
/// action whose bytes an agent chose.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum Kind {
    /// A gateway request: `route ‖ 0 ‖ target ‖ 0 ‖ body`.
    Https = 1,
    /// The `send` tool: `address:port ‖ 0 ‖ data`.
    Send = 2,
    /// A runtime policy bundle's load (#337, policy.md): `header ‖ 0 ‖
    /// diff`, the header its version, SHA-256 prefix, and the policy in
    /// force, the diff `pharos_proto::policy::diff`'s lines.
    Policy = 3,
    /// A gateway request again, as [`Kind::Https`]'s bytes, whose earlier
    /// sending's outcome is unknown (#382, tenants.md): the page says so.
    Retry = 4,
    /// A [`Kind::Retry`] on a route whose server never receives the key
    /// (no `key_header`): it cannot tell the retry from a new request and
    /// may act twice, and the page says that too.
    RetryNoKey = 5,
}

/// Longest `POLICY` line (#337): it fits `tell_trust`'s message.
pub const MAX_POLICY_LINE: usize = 80;

/// Most approved bytes in one `ASK` (approval.md, open question 1): 8
/// pages of 512 bytes, the size of `trust`'s buffer.
pub const MAX_PAYLOAD: usize = 4096;
/// Most approvers an action needs (`two`, D-037).
pub const MAX_APPROVERS: u8 = 2;

/// What happened to a service, or to the system (#151, D-026).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum Event {
    /// Exited with `numbers[0]`.
    Exited = 0,
    /// Killed by vector `numbers[0]`.
    Killed = 1,
    /// Sent no `ready` within 10 s, so stopped.
    NoReady = 2,
    /// A service it depends on failed.
    Skipped = 3,
    /// Restart `numbers[0]` of `numbers[1]` in `numbers[2]` ms; `names`
    /// are the services that depend on it.
    Restarting = 4,
    /// Not restarted: its restarts are used up.
    GivenUp = 5,
    /// Not restarted: its policy is never.
    Never = 6,
    /// Stopped by the user; never restarted.
    Stopped = 7,
    /// The system is ready: `numbers[0]` services (no name).
    Ready = 8,
    /// The system is not ready: `numbers[0]` failed, `names` (no name).
    NotReady = 9,
    /// Could not be started (#152): `numbers[0]` is a [`not_started`]
    /// reason, and for a spawn error `numbers[1]` its code.
    NotStarted = 10,
    /// The image the system runs (#163, no name): `numbers` are an
    /// [`image`] step, the image, and for a refusal its reason.
    Image = 11,
    /// The user's action on the service (#170): `numbers[0]` a
    /// [`by_user`] code; `names` are its dependents, which keep running.
    ByUser = 12,
    /// A device arrived in a hotplug slot (#171, no name): `numbers` the
    /// slot and the PCI ID (vendor in the low half); `names` the driver
    /// started for it, none if no driver is free.
    DeviceAdded = 13,
    /// A device left its slot (no name): `numbers` as for
    /// [`Self::DeviceAdded`]; `names` the driver stopped first, if any.
    DeviceRemoved = 14,
    /// It answered no health check for `numbers[0]` seconds (M4.5):
    /// stopped, and then handled by its restart policy.
    Unresponsive = 15,
    /// The audit trail crossed a warning level (D-048, #217, no name):
    /// `numbers[0]` the level in percent, from the audit service's report.
    AuditFull = 16,
    /// The evidence collector has not taken a batch for `numbers[0]`
    /// seconds (evidence.md, #348, no name), from the `evidence` service's
    /// report, once a minute while it lasts.
    EvidenceSilent = 17,
}

/// What [`Event::ByUser`] reports.
pub mod by_user {
    pub const STOPPED: u32 = 0;
    pub const STARTED: u32 = 1;
    pub const RESTARTED: u32 = 2;
    /// A daemon the user started or restarted sent `ready`.
    pub const READY: u32 = 3;
}

/// What [`Event::Image`] reports (boot.md section 8): `numbers[0]` a step,
/// `numbers[1]` the image (0 factory, 1 slot A, 2 slot B), `numbers[2]`
/// for [`REFUSED`](image::REFUSED) an index into [`REASONS`](image::REASONS).
pub mod image {
    /// The services run from the image.
    pub const RUNNING: u32 = 0;
    /// The image failed its checks.
    pub const REFUSED: u32 = 1;
    /// Not every service was ready within 20 s: its services were stopped.
    pub const NOT_READY: u32 = 2;
    /// The boot's mode (#164), the second number: 1 safe, 2 recovery.
    pub const MODE: u32 = 3;
    /// An approved update reached ready (#165): it runs.
    pub const UPDATED: u32 = 4;
    /// An approved update was not ready, or the user rolled back: the
    /// image named runs instead.
    pub const ROLLED_BACK: u32 = 5;

    /// Why a slot was refused: read, record, and mount failures, then
    /// `pharos_image::Error::reason` for each signature check.
    pub const REASONS: &[&[u8]] = &[
        b"cannot be read",
        b"not the image the record names",
        b"filesystem check failed",
        b"no key to verify it with",
        b"truncated",
        b"not a Pharos image",
        b"unknown header version",
        b"reserved bytes set",
        b"image over 16 MiB",
        b"length does not match",
        b"bad signature",
        b"SHA-256 does not match",
        b"version too old",
        // #165: an update with the image of a bad slot.
        b"the image of a bad slot",
        b"changed since it was offered",
        // M4.5: its `etc/system.conf` was refused; the offer's `version`
        // holds the line (0: the whole file).
        b"bad configuration",
    ];

    /// The image's name: `factory image`, `slot A`, `slot B`, `recovery
    /// copy`.
    pub fn name(image: u32) -> &'static [u8] {
        match image {
            1 => b"slot A",
            2 => b"slot B",
            3 => b"recovery copy",
            _ => b"factory image",
        }
    }
}

/// Why a service could not be started ([`Event::NotStarted`]).
pub mod not_started {
    pub const MISSING_PROGRAM: u32 = 0;
    pub const NO_DEVICE: u32 = 1;
    pub const SPAWN_ERROR: u32 = 2;
}

impl Event {
    fn from_code(c: u8) -> Option<Self> {
        use Event::*;
        [
            Exited,
            Killed,
            NoReady,
            Skipped,
            Restarting,
            GivenUp,
            Never,
            Stopped,
            Ready,
            NotReady,
            NotStarted,
            Image,
            ByUser,
            DeviceAdded,
            DeviceRemoved,
            Unresponsive,
            AuditFull,
            EvidenceSilent,
        ]
        .get(usize::from(c))
        .copied()
    }

    /// True for the system's state, which names no service.
    pub fn system(self) -> bool {
        matches!(
            self,
            Self::Ready
                | Self::NotReady
                | Self::Image
                | Self::DeviceAdded
                | Self::DeviceRemoved
                | Self::AuditFull
                | Self::EvidenceSilent
        )
    }
}

/// Most names one `SERVICE` lists.
pub const MAX_NAMES: usize = 8;

/// A list of names on the wire: a count, then each name's length and
/// bytes, each a [`valid_name`]. Built with [`Names::build`], read with
/// [`Names::iter`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Names<'a>(&'a [u8]);

impl<'a> Names<'a> {
    /// `names` in wire form in `out`; `None` if one is not a valid name,
    /// there are more than [`MAX_NAMES`], or they do not fit.
    pub fn build(names: &[&[u8]], out: &'a mut [u8]) -> Option<Self> {
        if names.len() > MAX_NAMES || !names.iter().all(|n| valid_name(n)) {
            return None;
        }
        let mut w = Writer::new(out);
        w.bytes(&[names.len() as u8])?;
        for n in names {
            w.bytes(&[n.len() as u8])?;
            w.bytes(n)?;
        }
        let len = w.len();
        Some(Self(&out[..len]))
    }

    fn read(r: &mut Reader<'a>) -> Option<Self> {
        let start: &'a [u8] = r.0;
        let count = usize::from(r.u8()?);
        if count > MAX_NAMES {
            return None;
        }
        // No names reads back as the default, as it was built.
        if count == 0 {
            return Some(Self::default());
        }
        for _ in 0..count {
            let len = usize::from(r.u8()?);
            r.take(len).filter(|n| valid_name(n))?;
        }
        Some(Self(&start[..start.len() - r.0.len()]))
    }

    pub fn iter(self) -> impl Iterator<Item = &'a [u8]> {
        let mut rest = self.0.get(1..).unwrap_or(&[]);
        core::iter::from_fn(move || {
            let (&len, tail) = rest.split_first()?;
            let (name, tail) = tail.split_at(usize::from(len));
            rest = tail;
            Some(name)
        })
    }
}

/// How an approval request ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum Resolution {
    Granted = 0,
    Refused = 1,
    /// No answer within the runtime's timeout: refused.
    Unanswered = 2,
    /// The task ended first.
    Ended = 3,
}

/// What a `REVOKE` did.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum Outcome {
    /// Taken from at least one running agent of that name.
    Revoked = 0,
    /// Agents of that name run, but none held it.
    NotHeld = 1,
    /// No agent of that name runs.
    NoAgent = 2,
}

/// The badge `init` sends with: none. `init` created the endpoint and is
/// the only holder of an unbadged `SEND` on it; it grants `trust` only
/// `RECEIVE` and every other sender a badged copy, which cannot be
/// re-badged. (A process cannot badge its own copy: sending it to itself
/// would block.)
pub const INIT: u32 = 0;
/// The badge tenant 0's agent runtime sends with.
pub const RUNTIME: u32 = 2;
/// Most tenants, each with one runtime (tenants.md; `pharos_services`'
/// `MAX_TENANTS`).
pub const TENANTS: usize = 4;
/// The badge each tenant's runtime sends with, by tenant (#379;
/// `pharos_services::TENANT_BADGES`' `trust`).
pub const RUNTIMES: [u32; TENANTS] = [RUNTIME, 3, 4, 5];

/// The tenant whose runtime sends with `badge`, or `None` for any other
/// sender (#379, tenants.md: `trust::runtime_tenant(badge)`).
pub fn runtime_tenant(badge: u32) -> Option<u8> {
    RUNTIMES.iter().position(|b| *b == badge).map(|t| t as u8)
}
/// Agent slots (the runtime's, agents.md).
pub const SLOTS: u8 = 16;
/// Longest agent name.
pub const MAX_NAME: usize = 32;

/// A valid agent name: 1 to 32 letters, digits, `-`, or `_`.
/// A stop the trusted console answers whatever else is going on: logged
/// out (#310), and during a passphrase prompt, which it ends (the M6.5
/// review's Gemini finding: a pending prompt took `stop all` as a
/// passphrase).
pub fn is_stop(c: &Command<'_>) -> bool {
    matches!(
        c,
        Command::StopAll
            | Command::Stop(_)
            | Command::StopGroup(_)
            | Command::StopTenant(_)
            | Command::Manage(Action::Stop, _)
    )
}

/// What `trust` does with a message that comes while it waits on its own
/// work: sending to the runtime, or hashing a passphrase (#315).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WhileBusy {
    /// A call its sender waits on, answered now: the runtime's `OWNER`,
    /// which an attempt's start waits on for up to 5 s, its `BUFFER`, and
    /// `init`'s health check.
    Answer,
    /// `BUFFER` while an `ASK` written into the buffer is still kept:
    /// answered `NOT_FOUND` now, so the runtime does not wait, and the
    /// kept ask's bytes are not overwritten before `trust` reads them.
    Refuse,
    /// Anything else, kept for the main loop, in order.
    Keep,
}

/// [`WhileBusy`] for `msg`, sent with `badge`, with a reply capability if
/// `reply`; `ask_kept` if an `ASK` from the same runtime is among the
/// messages kept.
pub fn while_busy(msg: &[u8], badge: u32, reply: bool, ask_kept: bool) -> WhileBusy {
    if !reply {
        return WhileBusy::Keep;
    }
    if badge == INIT && msg == [VERSION, crate::op::INFO] {
        return WhileBusy::Answer;
    }
    let runtime = runtime_tenant(badge).is_some();
    match parse(msg) {
        Ok(Request::Owner { .. }) if runtime => WhileBusy::Answer,
        Ok(Request::Buffer) if runtime && ask_kept => WhileBusy::Refuse,
        Ok(Request::Buffer) if runtime => WhileBusy::Answer,
        _ => WhileBusy::Keep,
    }
}

/// `const`, so compiled policy tables check their owners (#311).
pub const fn valid_name(name: &[u8]) -> bool {
    if name.is_empty() || name.len() > MAX_NAME {
        return false;
    }
    let mut i = 0;
    while i < name.len() {
        let b = name[i];
        if !(b.is_ascii_alphanumeric() || b == b'-' || b == b'_') {
            return false;
        }
        i += 1;
    }
    true
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Request<'a> {
    /// A tenant's runtime (0 to 3, #379).
    Runtime {
        tenant: u8,
    },
    Register {
        slot: u8,
        name: &'a [u8],
        /// Its policy entry's group, or empty (#136).
        group: &'a [u8],
        /// The task and attempt it runs (#304): what `STOP_GUEST` and
        /// `ENDED` name for a guest.
        task: u32,
        attempt: u8,
        /// Its policy entry's owner (#311).
        owner: &'a [u8],
    },
    /// The guest attempt in `slot` ended (#304).
    Ended {
        slot: u8,
        task: u32,
        attempt: u8,
    },
    Channel,
    /// `trust`'s ask buffer, on the reply (#326).
    Buffer,
    /// Is `name` a current person (#311)?
    Owner {
        name: &'a [u8],
    },
    Approve {
        number: u16,
        name: &'a [u8],
        task: u32,
        permission: Permission,
        for_ms: u32,
    },
    Resolved {
        number: u16,
        resolution: Resolution,
    },
    /// What came of the user's `policy` (#337): printable text, at most
    /// [`MAX_POLICY_LINE`] bytes, `trust` shows after `policy: `.
    Policy {
        line: &'a [u8],
    },
    /// Approve `length` bytes of a `kind` action, in `trust`'s buffer,
    /// by `approvers` people (#324).
    Ask {
        number: u16,
        name: &'a [u8],
        task: u32,
        kind: Kind,
        approvers: u8,
        length: u16,
        /// How long the runtime waits for it: `trust` ends it then too,
        /// whether or not `RESOLVED` reaches it (M6.4 review F3).
        wait_ms: u32,
    },
    Revoked {
        outcome: Outcome,
        name: &'a [u8],
        permission: Permission,
    },
    /// What a running attempt has used (#119), from the runtime.
    Used {
        name: &'a [u8],
        task: u32,
        used: Used,
    },
    /// What a group's running attempts hold and used this minute.
    GroupUsed {
        name: &'a [u8],
        running: u32,
        pages: u32,
        tokens: u32,
        bytes: u32,
    },
    /// A service event or the system's state, from `init` (#151): `name`
    /// is the service's table name (empty for the system), and `trust`
    /// writes the line from these fields.
    Service {
        event: Event,
        name: &'a [u8],
        numbers: [u32; 3],
        names: Names<'a>,
    },
    /// An incoming image (#165), from `init`.
    Offer(Offer<'a>),
}

/// An incoming image offered to the user, or refused, as `init` checked
/// it: numbers and its file's name only.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Offer<'a> {
    /// 0 when it was refused before it was offered.
    pub number: u16,
    /// `None` if offered, else an index into [`image::REASONS`].
    pub refused: Option<u8>,
    pub name: &'a [u8],
    pub version: u64,
    pub sha256: [u8; 8],
    /// What runs now (0 factory, 1 A, 2 B, 3 the recovery copy) and its
    /// version (0 for the factory image).
    pub image: u8,
    pub now: u64,
}

/// An attempt's usage, as numbers only: `trust` writes the text.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Used {
    pub cpu_ms: u32,
    pub pages: u32,
    pub tokens: u32,
    pub sends: u32,
    pub bytes: u32,
    pub requests: u32,
}

pub fn parse(msg: &[u8]) -> Result<Request<'_>, Refused> {
    let (code, body) = split(msg, VERSION)?;
    let mut r = Reader::new(body);
    let req = match code {
        // Tenant 0's carries no byte, as before #379; a byte of 0 is not
        // another way to say it.
        op::RUNTIME if r.is_empty() => Some(Request::Runtime { tenant: 0 }),
        op::RUNTIME => (r.u8())
            .filter(|t| (1..TENANTS).contains(&usize::from(*t)))
            .map(|tenant| Request::Runtime { tenant }),
        op::REGISTER => (|| {
            let slot = r.u8().filter(|s| *s < SLOTS)?;
            let len = usize::from(r.u8()?);
            let name = r.take(len).filter(|n| valid_name(n))?;
            let len = usize::from(r.u8()?);
            let group = r.take(len).filter(|g| g.is_empty() || valid_name(g))?;
            let (task, attempt) = (r.u32()?, r.u8()?);
            let len = usize::from(r.u8()?);
            Some(Request::Register {
                slot,
                name,
                group,
                task,
                attempt,
                owner: r.take(len).filter(|o| valid_name(o))?,
            })
        })(),
        op::OWNER => (|| {
            let len = usize::from(r.u8()?);
            let name = r.take(len).filter(|n| valid_name(n))?;
            Some(Request::Owner { name })
        })(),
        op::ENDED => (|| {
            Some(Request::Ended {
                slot: r.u8().filter(|s| *s < SLOTS)?,
                task: r.u32()?,
                attempt: r.u8()?,
            })
        })(),
        op::CHANNEL => Some(Request::Channel),
        op::BUFFER => Some(Request::Buffer),
        op::POLICY => (|| {
            let len = usize::from(r.u8()?);
            let line = r.take(len).filter(|l| policy_line(l))?;
            Some(Request::Policy { line })
        })(),
        op::APPROVE => (|| {
            let number = r.u16()?;
            let len = usize::from(r.u8()?);
            let name = r.take(len).filter(|n| valid_name(n))?;
            Some(Request::Approve {
                number,
                name,
                task: r.u32()?,
                permission: Permission::read(&mut r)?,
                for_ms: r.u32()?,
            })
        })(),
        op::ASK => (|| {
            let number = r.u16()?;
            let len = usize::from(r.u8()?);
            let name = r.take(len).filter(|n| valid_name(n))?;
            Some(Request::Ask {
                number,
                name,
                task: r.u32()?,
                kind: match r.u8()? {
                    1 => Kind::Https,
                    2 => Kind::Send,
                    3 => Kind::Policy,
                    4 => Kind::Retry,
                    5 => Kind::RetryNoKey,
                    _ => return None,
                },
                approvers: r.u8().filter(|a| (1..=MAX_APPROVERS).contains(a))?,
                length: r
                    .u16()
                    .filter(|n| (1..=MAX_PAYLOAD).contains(&usize::from(*n)))?,
                wait_ms: r.u32()?,
            })
        })(),
        op::RESOLVED => (|| {
            let number = r.u16()?;
            let resolution = match r.u8()? {
                0 => Resolution::Granted,
                1 => Resolution::Refused,
                2 => Resolution::Unanswered,
                3 => Resolution::Ended,
                _ => return None,
            };
            Some(Request::Resolved { number, resolution })
        })(),
        op::USED => (|| {
            let len = usize::from(r.u8()?);
            let name = r.take(len).filter(|n| valid_name(n))?;
            let task = r.u32()?;
            let used = Used {
                cpu_ms: r.u32()?,
                pages: r.u32()?,
                tokens: r.u32()?,
                sends: r.u32()?,
                bytes: r.u32()?,
                requests: r.u32()?,
            };
            Some(Request::Used { name, task, used })
        })(),
        op::GROUP_USED => (|| {
            let len = usize::from(r.u8()?);
            let name = r.take(len).filter(|n| valid_name(n))?;
            Some(Request::GroupUsed {
                name,
                running: r.u32()?,
                pages: r.u32()?,
                tokens: r.u32()?,
                bytes: r.u32()?,
            })
        })(),
        op::REVOKED => (|| {
            let outcome = match r.u8()? {
                0 => Outcome::Revoked,
                1 => Outcome::NotHeld,
                2 => Outcome::NoAgent,
                _ => return None,
            };
            let len = usize::from(r.u8()?);
            let name = r.take(len).filter(|n| valid_name(n))?;
            let permission = Permission::read(&mut r)?;
            Some(Request::Revoked {
                outcome,
                name,
                permission,
            })
        })(),
        op::SERVICE => (|| {
            let event = Event::from_code(r.u8()?)?;
            let len = usize::from(r.u8()?);
            let name = r.take(len)?;
            if event.system() != name.is_empty() || !(name.is_empty() || valid_name(name)) {
                return None;
            }
            let numbers = [r.u32()?, r.u32()?, r.u32()?];
            let names = Names::read(&mut r)?;
            Some(Request::Service {
                event,
                name,
                numbers,
                names,
            })
        })(),
        op::OFFER => (|| {
            let number = r.u16()?;
            let refused = match r.u8()? {
                0 => None,
                n if usize::from(n) <= image::REASONS.len() => Some(n - 1),
                _ => return None,
            };
            let len = usize::from(r.u8()?);
            let name = r.take(len).filter(|n| valid_name(n))?;
            let offer = Offer {
                number,
                refused,
                name,
                version: r.u64()?,
                sha256: r.take(8)?.try_into().ok()?,
                image: r.u8().filter(|i| *i <= 3)?,
                now: r.u64()?,
            };
            (refused.is_some() || number != 0).then_some(Request::Offer(offer))
        })(),
        _ => None,
    };
    match req {
        Some(req) if r.is_empty() => Ok(req),
        _ => Err(Refused::Bad),
    }
}

/// 1 to [`MAX_POLICY_LINE`] printable ASCII bytes (#337).
fn policy_line(line: &[u8]) -> bool {
    (1..=MAX_POLICY_LINE).contains(&line.len()) && line.iter().all(|b| (b' '..=b'~').contains(b))
}

pub fn encode(req: &Request<'_>, out: &mut [u8]) -> Option<usize> {
    let mut w = Writer::new(out);
    match *req {
        Request::Runtime { tenant: 0 } => w.bytes(&[VERSION, op::RUNTIME])?,
        Request::Runtime { tenant } if usize::from(tenant) < TENANTS => {
            w.bytes(&[VERSION, op::RUNTIME, tenant])?
        }
        Request::Runtime { .. } => return None,
        Request::Register {
            slot,
            name,
            group,
            task,
            attempt,
            owner,
        } => {
            if slot >= SLOTS
                || !valid_name(name)
                || !(group.is_empty() || valid_name(group))
                || !valid_name(owner)
            {
                return None;
            }
            w.bytes(&[VERSION, op::REGISTER, slot, name.len() as u8])?;
            w.bytes(name)?;
            w.bytes(&[group.len() as u8])?;
            w.bytes(group)?;
            w.u32(task)?;
            w.bytes(&[attempt, owner.len() as u8])?;
            w.bytes(owner)?;
        }
        Request::Owner { name } => {
            if !valid_name(name) {
                return None;
            }
            w.bytes(&[VERSION, op::OWNER, name.len() as u8])?;
            w.bytes(name)?;
        }
        Request::Ended {
            slot,
            task,
            attempt,
        } => {
            if slot >= SLOTS {
                return None;
            }
            w.bytes(&[VERSION, op::ENDED, slot])?;
            w.u32(task)?;
            w.bytes(&[attempt])?;
        }
        Request::Channel => w.bytes(&[VERSION, op::CHANNEL])?,
        Request::Buffer => w.bytes(&[VERSION, op::BUFFER])?,
        Request::Policy { line } => {
            if !policy_line(line) {
                return None;
            }
            w.bytes(&[VERSION, op::POLICY, line.len() as u8])?;
            w.bytes(line)?;
        }
        Request::Approve {
            number,
            name,
            task,
            permission,
            for_ms,
        } => {
            if !valid_name(name) {
                return None;
            }
            w.bytes(&[VERSION, op::APPROVE])?;
            w.u16(number)?;
            w.bytes(&[name.len() as u8])?;
            w.bytes(name)?;
            w.u32(task)?;
            permission.write(&mut w)?;
            w.u32(for_ms)?;
        }
        Request::Ask {
            number,
            name,
            task,
            kind,
            approvers,
            length,
            wait_ms,
        } => {
            if !valid_name(name)
                || !(1..=MAX_APPROVERS).contains(&approvers)
                || !(1..=MAX_PAYLOAD).contains(&usize::from(length))
            {
                return None;
            }
            w.bytes(&[VERSION, op::ASK])?;
            w.u16(number)?;
            w.bytes(&[name.len() as u8])?;
            w.bytes(name)?;
            w.u32(task)?;
            w.bytes(&[kind as u8, approvers])?;
            w.u16(length)?;
            w.u32(wait_ms)?;
        }
        Request::Resolved { number, resolution } => {
            w.bytes(&[VERSION, op::RESOLVED])?;
            w.u16(number)?;
            w.bytes(&[resolution as u8])?;
        }
        Request::Revoked {
            outcome,
            name,
            permission,
        } => {
            if !valid_name(name) {
                return None;
            }
            w.bytes(&[VERSION, op::REVOKED, outcome as u8, name.len() as u8])?;
            w.bytes(name)?;
            permission.write(&mut w)?;
        }
        Request::Used { name, task, used } => {
            if !valid_name(name) {
                return None;
            }
            w.bytes(&[VERSION, op::USED, name.len() as u8])?;
            w.bytes(name)?;
            w.u32(task)?;
            for v in [
                used.cpu_ms,
                used.pages,
                used.tokens,
                used.sends,
                used.bytes,
                used.requests,
            ] {
                w.u32(v)?;
            }
        }
        Request::GroupUsed {
            name,
            running,
            pages,
            tokens,
            bytes,
        } => {
            if !valid_name(name) {
                return None;
            }
            w.bytes(&[VERSION, op::GROUP_USED, name.len() as u8])?;
            w.bytes(name)?;
            for v in [running, pages, tokens, bytes] {
                w.u32(v)?;
            }
        }
        Request::Service {
            event,
            name,
            numbers,
            names,
        } => {
            if event.system() != name.is_empty() || !(name.is_empty() || valid_name(name)) {
                return None;
            }
            w.bytes(&[VERSION, op::SERVICE, event as u8, name.len() as u8])?;
            w.bytes(name)?;
            for v in numbers {
                w.u32(v)?;
            }
            w.bytes(if names.0.is_empty() { &[0] } else { names.0 })?;
        }
        Request::Offer(o) => {
            let refused = match o.refused {
                None if o.number != 0 => 0,
                Some(i) if usize::from(i) < image::REASONS.len() => i + 1,
                _ => return None,
            };
            if !valid_name(o.name) || o.image > 3 {
                return None;
            }
            w.bytes(&[VERSION, op::OFFER])?;
            w.u16(o.number)?;
            w.bytes(&[refused, o.name.len() as u8])?;
            w.bytes(o.name)?;
            w.u64(o.version)?;
            w.bytes(&o.sha256)?;
            w.bytes(&[o.image])?;
            w.u64(o.now)?;
        }
    }
    Some(w.len())
}

/// An approval request's number as typed (#379): `<n>` for tenant 0's
/// runtime, `<t>/<n>` for tenant `t`'s, since each runtime numbers its own
/// from 1.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Num {
    pub tenant: u8,
    pub number: u16,
}

impl Num {
    /// Tenant 0's request `number`.
    pub const fn of(number: u16) -> Self {
        Self { tenant: 0, number }
    }
}

/// An agent or group as typed (#379): `<name>`, in whichever tenant has
/// it, or `<t>/<name>`, tenant `t`'s only. `None` if it is neither.
pub fn agent_ref(text: &[u8]) -> Option<(Option<u8>, &[u8])> {
    match text {
        [t @ b'0'..=b'9', b'/', name @ ..] if usize::from(t - b'0') < TENANTS => {
            valid_name(name).then_some((Some(t - b'0'), name))
        }
        name => valid_name(name).then_some((None, name)),
    }
}

/// A command typed on the trusted path.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Command<'a> {
    /// `list`: the registered agents and whether each runs.
    List,
    /// `stop <agent>`, the agent as [`agent_ref`] reads it.
    Stop(&'a [u8]),
    /// `stop all`: every runtime, so every agent (the emergency stop).
    StopAll,
    /// `stop group <name>`: every agent registered in that group (#136),
    /// the group as [`agent_ref`] reads it.
    StopGroup(&'a [u8]),
    /// `stop tenant <t>`: tenant `t`'s runtime and its agents (#379).
    StopTenant(u8),
    /// `start <service>`, `restart <service>`, and `stop service
    /// <service>` (#170): `init`'s table names.
    Manage(Action, &'a [u8]),
    /// `revoke <agent> <permission>` (#105), the agent as [`agent_ref`]
    /// reads it.
    Revoke(&'a [u8], Permission),
    /// `yes <n>` or `no <n>`: the answer to approval request `n` (#106).
    Answer(Num, bool),
    /// `yes <n> <hash>`: approves ask `n` (#324, approval.md); `hash` is
    /// the first 8 hexadecimal digits of the SHA-256 of its bytes, as 4
    /// bytes, from the line after its last page.
    Approve(Num, [u8; 4]),
    /// `more <n>`: the next page of ask `n` (#324).
    More(Num),
    /// `show <n>`: ask `n` again from its first page (#324).
    Show(Num),
    /// `audit`: the audit trail's boot, record count, and chain head (#107).
    Audit,
    /// `audit rotate <code>`: free the earlier streams once exported
    /// (D-048, #217); the code is 16 hexadecimal digits, as 8 bytes.
    AuditRotate([u8; 8]),
    /// `usage`: what the runtime, each running agent, and each group use
    /// (#119).
    Usage,
    /// `verify <scope> <key> <version> <hash>`: marks a knowledge version
    /// verified (#144); `hash` is the first 8 hexadecimal digits of its
    /// content's SHA-256, as 4 bytes.
    Verify {
        scope: &'a [u8],
        key: &'a [u8],
        version: u32,
        prefix: [u8; 4],
    },
    /// `services`: each service's state, from `init` (#152).
    Services,
    /// `health`: each service's state, uptime, and last health check,
    /// and each agent's process (M4.5).
    Health,
    /// `config`: the configuration in use (M4.5).
    Config,
    /// `system`: the mode, the image running, and each slot, from `init`
    /// (#164).
    System,
    /// `safe` or `recovery`: that mode for the next boot (#164); the
    /// mode's code (1 or 2).
    NextBoot(u8),
    /// `update`: check and offer the incoming images (#165).
    Update,
    /// `apply <n>` or `discard <n>`: the answer to update offer `n`.
    UpdateAnswer(u16, bool),
    /// `rollback`: back to the other slot, if it is good.
    Rollback,
    /// `policy`: check the staged runtime policy and show its diff
    /// (#337, policy.md).
    Policy,
    /// `login <name>`: the next line is the passphrase (#310, identity.md).
    Login(&'a [u8]),
    /// `logout`, `whoami`, `people` (#310).
    Logout,
    Whoami,
    People,
    /// `person add <name> [<roles>]`, `person roles <name> <roles>`,
    /// `person passphrase <name>`, `person remove <name>` (#310); roles
    /// are comma-separated names, checked by `identity::Person`.
    PersonAdd(&'a [u8], &'a [u8]),
    PersonRoles(&'a [u8], &'a [u8]),
    PersonPassphrase(&'a [u8]),
    PersonRemove(&'a [u8]),
    /// `person tenant <name> <t>` (#379): the tenant a person acts for.
    PersonTenant(&'a [u8], u8),
    /// Anything else: the service answers with the commands it knows.
    Help,
}

/// Parses one line (without its newline). Spaces around words are
/// ignored; anything else is [`Command::Help`].
pub fn command(line: &[u8]) -> Command<'_> {
    let mut words = line
        .split(|b| *b == b' ' || *b == b'\t')
        .filter(|w| !w.is_empty());
    let mut all: [&[u8]; 5] = [b""; 5];
    let mut count = 0;
    for w in words.clone() {
        if count == all.len() {
            return Command::Help;
        }
        all[count] = w;
        count += 1;
    }
    if let [b"verify", scope, key, version, hash] = &all[..count] {
        return match (version_number(version), hash_prefix(hash)) {
            (Some(version), Some(prefix)) if valid_name(scope) && valid_name(key) => {
                Command::Verify {
                    scope,
                    key,
                    version,
                    prefix,
                }
            }
            _ => Command::Help,
        };
    }
    match &all[..count] {
        [b"person", b"add", name] if valid_name(name) => return Command::PersonAdd(name, b""),
        [b"person", b"add", name, roles] if valid_name(name) => {
            return Command::PersonAdd(name, roles);
        }
        [b"person", b"roles", name, roles] if valid_name(name) => {
            return Command::PersonRoles(name, roles);
        }
        [b"person", b"passphrase", name] if valid_name(name) => {
            return Command::PersonPassphrase(name);
        }
        [b"person", b"remove", name] if valid_name(name) => return Command::PersonRemove(name),
        [b"person", b"tenant", name, t] if valid_name(name) => {
            return tenant_number(t).map_or(Command::Help, |t| Command::PersonTenant(name, t));
        }
        [b"person", ..] => return Command::Help,
        _ => {}
    }
    if let [b"revoke", name, rest @ ..] = &all[..count] {
        return match Permission::parse(rest) {
            Some(p) if agent_ref(name).is_some() => Command::Revoke(name, p),
            _ => Command::Help,
        };
    }
    match (words.next(), words.next(), words.next()) {
        (Some(b"list"), None, None) => Command::List,
        (Some(b"login"), Some(name), None) if valid_name(name) => Command::Login(name),
        (Some(b"logout"), None, None) => Command::Logout,
        (Some(b"whoami"), None, None) => Command::Whoami,
        (Some(b"policy"), None, None) => Command::Policy,
        (Some(b"people"), None, None) => Command::People,
        (Some(b"audit"), None, None) => Command::Audit,
        (Some(b"audit"), Some(b"rotate"), Some(code)) if words.next().is_none() => {
            match hex_bytes::<8>(code) {
                Some(code) => Command::AuditRotate(code),
                None => Command::Help,
            }
        }
        (Some(b"usage"), None, None) => Command::Usage,
        (Some(b"services"), None, None) => Command::Services,
        (Some(b"health"), None, None) => Command::Health,
        (Some(b"config"), None, None) => Command::Config,
        (Some(b"system"), None, None) => Command::System,
        (Some(b"safe"), None, None) => Command::NextBoot(1),
        (Some(b"recovery"), None, None) => Command::NextBoot(2),
        (Some(b"update"), None, None) => Command::Update,
        (Some(b"rollback"), None, None) => Command::Rollback,
        (Some(word @ (b"apply" | b"discard")), Some(n), None) => match request_number(n) {
            Some(n) => Command::UpdateAnswer(n, word == b"apply"),
            None => Command::Help,
        },
        (Some(b"stop"), Some(b"all"), None) => Command::StopAll,
        (Some(b"stop"), Some(b"tenant"), Some(t)) if words.next().is_none() => {
            tenant_number(t).map_or(Command::Help, Command::StopTenant)
        }
        (Some(b"stop"), Some(b"service"), Some(name))
            if valid_name(name) && words.next().is_none() =>
        {
            Command::Manage(Action::Stop, name)
        }
        (Some(b"start"), Some(name), None) if valid_name(name) => {
            Command::Manage(Action::Start, name)
        }
        (Some(b"restart"), Some(name), None) if valid_name(name) => {
            Command::Manage(Action::Restart, name)
        }
        (Some(b"stop"), Some(b"group"), Some(name))
            if agent_ref(name).is_some() && words.next().is_none() =>
        {
            Command::StopGroup(name)
        }
        (Some(b"stop"), Some(name), None) if agent_ref(name).is_some() => Command::Stop(name),
        (Some(word @ (b"yes" | b"no")), Some(n), None) => match request_ref(n) {
            Some(n) => Command::Answer(n, word == b"yes"),
            None => Command::Help,
        },
        (Some(b"yes"), Some(n), Some(hash)) if words.next().is_none() => {
            match (request_ref(n), hex_bytes::<4>(hash)) {
                (Some(n), Some(hash)) => Command::Approve(n, hash),
                _ => Command::Help,
            }
        }
        (Some(word @ (b"more" | b"show")), Some(n), None) => match request_ref(n) {
            Some(n) if word == b"more" => Command::More(n),
            Some(n) => Command::Show(n),
            None => Command::Help,
        },
        _ => Command::Help,
    }
}

/// An approval request's number as typed: `<n>` or `<t>/<n>` ([`Num`]).
fn request_ref(v: &[u8]) -> Option<Num> {
    match v {
        [t @ b'0'..=b'9', b'/', n @ ..] if usize::from(t - b'0') < TENANTS => Some(Num {
            tenant: t - b'0',
            number: request_number(n)?,
        }),
        n => request_number(n).map(Num::of),
    }
}

/// A tenant's index: one digit, 0 to 3.
fn tenant_number(v: &[u8]) -> Option<u8> {
    match v {
        [t @ b'0'..=b'9'] if usize::from(t - b'0') < TENANTS => Some(t - b'0'),
        _ => None,
    }
}

/// An approval request's number: 1 to 65535, no leading zero.
fn request_number(v: &[u8]) -> Option<u16> {
    if v.is_empty() || v.len() > 5 || v[0] == b'0' || !v.iter().all(u8::is_ascii_digit) {
        return None;
    }
    let n = v.iter().fold(0u32, |n, b| n * 10 + u32::from(b - b'0'));
    u16::try_from(n).ok()
}

/// A version number: 1 to `u32::MAX`, no leading zero.
fn version_number(v: &[u8]) -> Option<u32> {
    if v.is_empty() || v.len() > 10 || v[0] == b'0' || !v.iter().all(u8::is_ascii_digit) {
        return None;
    }
    let n = v.iter().fold(0u64, |n, b| n * 10 + u64::from(b - b'0'));
    u32::try_from(n).ok()
}

/// Exactly 8 hexadecimal digits, either case.
fn hash_prefix(v: &[u8]) -> Option<[u8; 4]> {
    hex_bytes(v)
}

/// Exactly `2 * N` hexadecimal digits as `N` bytes.
fn hex_bytes<const N: usize>(v: &[u8]) -> Option<[u8; N]> {
    let digit = |b: u8| char::from(b).to_digit(16).map(|d| d as u8);
    let mut out = [0u8; N];
    if v.len() != 2 * N {
        return None;
    }
    for (o, pair) in out.iter_mut().zip(v.as_chunks::<2>().0) {
        *o = digit(pair[0])? << 4 | digit(pair[1])?;
    }
    Some(out)
}

/// Collects typed bytes into lines of at most [`Lines::MAX`] bytes. A line
/// ends at `\n` or `\r`; other control bytes are dropped; a longer line is
/// thrown away whole and reported as [`Line::TooLong`].
pub struct Lines {
    buf: [u8; Lines::MAX],
    len: usize,
    over: bool,
}

/// What one typed byte completed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Line {
    None,
    Done(usize),
    TooLong,
}

impl Lines {
    pub const MAX: usize = 64;

    /// Zeroes the line buffer: after a passphrase (#310).
    pub fn wipe(&mut self) {
        self.buf.fill(0);
        self.len = 0;
        core::hint::black_box(&self.buf);
    }

    pub const fn new() -> Self {
        Self {
            buf: [0; Self::MAX],
            len: 0,
            over: false,
        }
    }

    /// The line a [`Line::Done`] of length `n` completed (valid until the
    /// next [`Self::push`]).
    pub fn line(&self, n: usize) -> &[u8] {
        &self.buf[..n.min(Self::MAX)]
    }

    /// Adds `b`.
    pub fn push(&mut self, b: u8) -> Line {
        match b {
            b'\n' | b'\r' => {
                let (len, over) = (self.len, self.over);
                self.len = 0;
                self.over = false;
                match (over, len) {
                    // It may be a passphrase: none of it is kept (M6.5
                    // review F9, #319).
                    (true, _) => {
                        self.wipe();
                        Line::TooLong
                    }
                    (false, 0) => Line::None,
                    (false, n) => Line::Done(n),
                }
            }
            b' '..=b'~' | b'\t' if !self.over => {
                if self.len == Self::MAX {
                    self.over = true;
                } else {
                    self.buf[self.len] = b;
                    self.len += 1;
                }
                Line::None
            }
            _ => Line::None,
        }
    }
}

impl Default for Lines {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `init` offers each event longer than `trust` ever waits (M4.6
    /// review F1).
    #[test]
    fn init_outlasts_every_wait_of_trust() {
        for wait in [
            INIT_US,
            AUDIT_US,
            KNOWLEDGE_US,
            STOP_WAIT_US,
            RUNTIME_SEND_US,
        ] {
            assert!(EVENT_US > wait, "{EVENT_US} <= {wait}");
        }
    }

    #[test]
    fn requests_round_trip() {
        let long = [b'a'; MAX_NAME];
        for req in [
            // Tenant 1 to 3's, cut by its byte, is tenant 0's: each is
            // tested in `each_tenant_s_runtime_has_its_badge_and_registration`.
            Request::Runtime { tenant: 0 },
            Request::Register {
                slot: 0,
                name: b"summarize",
                group: b"",
                task: 0,
                attempt: 0,
                owner: b"alice",
            },
            Request::Register {
                slot: SLOTS - 1,
                name: &long,
                group: &long,
                task: u32::MAX,
                attempt: u8::MAX,
                owner: &long,
            },
            Request::Owner { name: b"alice" },
            Request::Owner { name: &long },
            Request::Ended {
                slot: 3,
                task: 7,
                attempt: 2,
            },
            Request::Ended {
                slot: SLOTS - 1,
                task: u32::MAX,
                attempt: u8::MAX,
            },
            Request::Channel,
            Request::Buffer,
            Request::Policy { line: b"x" },
            Request::Policy {
                line: &[b'~'; MAX_POLICY_LINE],
            },
            Request::Used {
                name: &long,
                task: u32::MAX,
                used: Used {
                    cpu_ms: 1,
                    pages: 2,
                    tokens: 3,
                    sends: 4,
                    bytes: 5,
                    requests: u32::MAX,
                },
            },
            Request::GroupUsed {
                name: b"pair",
                running: 1,
                pages: 64,
                tokens: 0,
                bytes: u32::MAX,
            },
            Request::Approve {
                number: 3,
                name: b"asker",
                task: 12,
                permission: Permission::Model(2),
                for_ms: 2_000,
            },
            Request::Resolved {
                number: u16::MAX,
                resolution: Resolution::Ended,
            },
            Request::Ask {
                number: 4,
                name: &long,
                task: u32::MAX,
                kind: Kind::Send,
                approvers: 1,
                length: 1,
                wait_ms: 5_000,
            },
            Request::Ask {
                number: u16::MAX,
                name: b"fetcher",
                task: 7,
                kind: Kind::Https,
                approvers: MAX_APPROVERS,
                length: MAX_PAYLOAD as u16,
                wait_ms: u32::MAX,
            },
            // A retry of an unknown outcome (#382).
            Request::Ask {
                number: 5,
                name: b"fetcher",
                task: 8,
                kind: Kind::Retry,
                approvers: 1,
                length: 18,
                wait_ms: 5_000,
            },
            Request::Revoked {
                outcome: Outcome::NotHeld,
                name: b"worker",
                permission: Permission::DataWrite,
            },
            Request::Revoked {
                outcome: Outcome::NoAgent,
                name: &long,
                permission: Permission::Net {
                    addr: [1, 2, 3, 4],
                    port: 9,
                },
            },
        ] {
            let mut buf = [0u8; 128];
            let n = encode(&req, &mut buf).unwrap();
            assert_eq!(parse(&buf[..n]), Ok(req));
            assert_eq!(parse(&buf[..n + 1]), Err(Refused::Bad), "{req:?} + byte");
            assert!(parse(&buf[..n - 1]).is_err(), "{req:?} truncated");
            let mut other = buf;
            other[0] = VERSION + 1;
            assert_eq!(parse(&other[..n]), Err(Refused::Version));
        }
    }

    #[test]
    fn service_events_round_trip_and_bad_ones_are_refused() {
        let long = [b'a'; MAX_NAME];
        let mut wire = [0u8; 300];
        let eight: [&[u8]; 8] = [
            &long,
            &long,
            &long,
            b"d",
            b"e",
            b"f",
            b"g",
            b"after-crasher",
        ];
        let names = Names::build(&eight, &mut wire).unwrap();
        assert_eq!(names.iter().collect::<std::vec::Vec<_>>(), eight);
        let ev = |event, name, names| Request::Service {
            event,
            name,
            numbers: [1, u32::MAX, 1600],
            names,
        };
        let mut few = [0u8; 40];
        let two = Names::build(&[b"infer", b"client"], &mut few).unwrap();
        for req in [
            ev(Event::Restarting, &b"store"[..], names),
            ev(Event::Restarting, b"store", two),
            ev(Event::Killed, &long, Names::default()),
            ev(Event::Ready, b"", Names::default()),
            ev(Event::NotReady, b"", two),
            ev(Event::NotStarted, b"missing", Names::default()),
            ev(Event::Image, b"", Names::default()),
            ev(Event::ByUser, b"knowledge", two),
            ev(Event::DeviceAdded, b"", two),
            ev(Event::DeviceRemoved, b"", Names::default()),
            ev(Event::AuditFull, b"", Names::default()),
            ev(Event::EvidenceSilent, b"", Names::default()),
        ] {
            let mut buf = [0u8; 256];
            let n = encode(&req, &mut buf).unwrap();
            assert_eq!(parse(&buf[..n]), Ok(req));
            assert_eq!(parse(&buf[..n + 1]), Err(Refused::Bad), "{req:?} + byte");
            for cut in 0..n {
                assert!(parse(&buf[..cut]).is_err(), "{req:?} cut at {cut}");
            }
        }
        let nine: [&[u8]; 9] = [b"a"; 9];
        assert_eq!(Names::build(&nine, &mut [0; 40]), None, "nine names");
        assert_eq!(Names::build(&[b"a b"], &mut [0; 40]), None, "a space");
        for bad in [
            ev(Event::Ready, b"store", Names::default()),
            ev(Event::Exited, b"", Names::default()),
            ev(Event::Exited, b"a b", Names::default()),
        ] {
            assert_eq!(encode(&bad, &mut [0; 256]), None, "{bad:?}");
        }
        // On the wire: an unknown event, nine names, and a bad listed name.
        let msg = |event: u8, list: &[u8]| {
            let mut m = std::vec![VERSION, op::SERVICE, event, 1, b's'];
            m.extend_from_slice(&[0; 12]);
            m.extend_from_slice(list);
            m
        };
        assert!(parse(&msg(4, &[1, 1, b'a'])).is_ok());
        assert_eq!(parse(&msg(11, &[0])), Err(Refused::Bad), "event 11");
        assert!(parse(&msg(12, &[0])).is_ok(), "event 12");
        assert_eq!(
            parse(&msg(14, &[0])),
            Err(Refused::Bad),
            "a device event with a name"
        );
        assert!(parse(&msg(15, &[0])).is_ok(), "event 15");
        assert_eq!(parse(&msg(16, &[0])), Err(Refused::Bad), "event 16");
        let mut many = std::vec![9];
        for _ in 0..9 {
            many.extend_from_slice(&[1, b'a']);
        }
        assert_eq!(parse(&msg(4, &many)), Err(Refused::Bad), "nine names");
        assert_eq!(parse(&msg(4, &[1, 3, b'a', b' ', b'b'])), Err(Refused::Bad));
        crate::fuzz(100_000, 6, |m| {
            let mut v = std::vec![VERSION, op::SERVICE];
            v.extend_from_slice(m);
            if let Ok(Request::Service {
                event, name, names, ..
            }) = parse(&v)
            {
                assert!(event.system() == name.is_empty());
                assert!(names.iter().all(valid_name) && names.iter().count() <= MAX_NAMES);
            }
        });
    }

    #[test]
    fn offers_round_trip_and_bad_ones_are_refused() {
        let offered = Offer {
            number: 7,
            refused: None,
            name: b"summarize-1",
            version: u64::MAX,
            sha256: [0xab; 8],
            image: 1,
            now: 6,
        };
        let refused = Offer {
            number: 0,
            refused: Some(image::REASONS.len() as u8 - 1),
            ..offered
        };
        for o in [offered, refused] {
            let mut buf = [0u8; 256];
            let n = encode(&Request::Offer(o), &mut buf).unwrap();
            assert_eq!(parse(&buf[..n]), Ok(Request::Offer(o)));
            for cut in 0..n {
                assert!(parse(&buf[..cut]).is_err(), "cut at {cut}");
            }
        }
        let mut buf = [0u8; 256];
        for bad in [
            Offer {
                number: 0,
                ..offered
            },
            Offer {
                refused: Some(image::REASONS.len() as u8),
                ..offered
            },
            Offer {
                name: b"a/b",
                ..offered
            },
            Offer {
                image: 4,
                ..offered
            },
        ] {
            assert_eq!(encode(&Request::Offer(bad), &mut buf), None, "{bad:?}");
        }
        let n = encode(&Request::Offer(offered), &mut buf).unwrap();
        // On the wire: a reason past the list, an offer numbered 0, an
        // unknown image.
        for (at, value) in [(4, image::REASONS.len() as u8 + 1), (2, 0), (n - 9, 4)] {
            let mut b = buf;
            if at == 2 {
                b[3] = 0;
            }
            b[at] = value;
            assert_eq!(parse(&b[..n]), Err(Refused::Bad), "byte {at} = {value}");
        }
        crate::fuzz(100_000, 11, |m| {
            let _ = parse(m);
        });
    }

    #[test]
    fn asks_with_a_bad_kind_approvers_or_length_are_refused() {
        let ask = |kind: u8, approvers: u8, length: u16| {
            let mut m = std::vec![VERSION, op::ASK, 0, 1, 1, b'a', 0, 0, 0, 1, kind, approvers];
            m.extend_from_slice(&length.to_le_bytes());
            m.extend_from_slice(&60_000u32.to_le_bytes());
            m
        };
        let good = ask(2, 1, 5);
        assert!(
            matches!(parse(&good), Ok(Request::Ask { length: 5, .. })),
            "{good:?}"
        );
        assert!(matches!(
            parse(&ask(3, 1, 5)),
            Ok(Request::Ask {
                kind: Kind::Policy,
                ..
            })
        ));
        assert!(matches!(
            parse(&ask(4, 1, 5)),
            Ok(Request::Ask {
                kind: Kind::Retry,
                ..
            })
        ));
        assert!(matches!(
            parse(&ask(5, 1, 5)),
            Ok(Request::Ask {
                kind: Kind::RetryNoKey,
                ..
            })
        ));
        // A `POLICY` line: printable, 1 to MAX_POLICY_LINE bytes.
        let line = |text: &[u8]| [&[VERSION, op::POLICY, text.len() as u8][..], text].concat();
        assert!(parse(&line(b"refused version 3: not newer than 3")).is_ok());
        for bad in [&b""[..], b"a\nb", b"\x7f", &[b'a'; MAX_POLICY_LINE + 1]] {
            assert_eq!(parse(&line(bad)), Err(Refused::Bad), "{bad:?}");
            assert!(encode(&Request::Policy { line: bad }, &mut [0u8; 128]).is_none());
        }
        assert_eq!(
            parse(&[VERSION, op::POLICY, 3, b'a']),
            Err(Refused::Bad),
            "short"
        );
        for (bad, why) in [
            (ask(0, 1, 5), "kind 0"),
            (ask(6, 1, 5), "kind 6"),
            (ask(2, 0, 5), "no approver"),
            (ask(2, 3, 5), "three approvers"),
            (ask(2, 1, 0), "empty"),
            (ask(2, 1, MAX_PAYLOAD as u16 + 1), "too long to show"),
        ] {
            assert_eq!(parse(&bad), Err(Refused::Bad), "{why}");
        }
        let mut buf = [0u8; 64];
        let req = |approvers, length| Request::Ask {
            number: 1,
            name: b"a",
            task: 1,
            kind: Kind::Send,
            approvers,
            length,
            wait_ms: 1,
        };
        assert!(encode(&req(0, 5), &mut buf).is_none());
        assert!(encode(&req(1, 0), &mut buf).is_none());
        assert!(encode(&req(1, MAX_PAYLOAD as u16 + 1), &mut buf).is_none());
    }

    #[test]
    fn bad_requests_are_refused() {
        let reg_in = |slot: u8, name: &[u8], group: &[u8]| {
            let mut m = std::vec![VERSION, op::REGISTER, slot, name.len() as u8];
            m.extend_from_slice(name);
            m.push(group.len() as u8);
            m.extend_from_slice(group);
            m.extend_from_slice(&[7, 0, 0, 0, 1, 5]);
            m.extend_from_slice(b"alice");
            m
        };
        let reg = |slot: u8, name: &[u8]| reg_in(slot, name, b"");
        assert!(parse(&reg(0, b"a")).is_ok());
        assert_eq!(
            parse(&reg_in(0, b"a", b"a b")),
            Err(Refused::Bad),
            "bad group"
        );
        assert_eq!(
            parse(&reg_in(0, b"a", &[b'g'; 33])),
            Err(Refused::Bad),
            "long group"
        );
        assert_eq!(
            parse(&reg(0, b"a")[..5]),
            Err(Refused::Bad),
            "no group length"
        );
        assert_eq!(
            parse(&reg(0, b"a")),
            Ok(Request::Register {
                slot: 0,
                name: b"a",
                group: b"",
                task: 7,
                attempt: 1,
                owner: b"alice",
            }),
            "the attempt after the group (#304), then the owner (#311)"
        );
        let r = reg(0, b"a");
        assert_eq!(parse(&r[..r.len() - 7]), Err(Refused::Bad), "no attempt");
        assert_eq!(parse(&r[..r.len() - 6]), Err(Refused::Bad), "no owner");
        assert_eq!(parse(&r[..r.len() - 1]), Err(Refused::Bad), "short owner");
        let mut r = reg(0, b"a");
        r.truncate(r.len() - 6);
        r.push(0);
        assert_eq!(parse(&r), Err(Refused::Bad), "empty owner");
        for bad in [&b""[..], b"a b", &[b'o'; 33]] {
            let mut m = std::vec![VERSION, op::OWNER, bad.len() as u8];
            m.extend_from_slice(bad);
            assert_eq!(parse(&m), Err(Refused::Bad), "OWNER {bad:?}");
            assert_eq!(encode(&Request::Owner { name: bad }, &mut [0; 80]), None);
        }
        assert_eq!(
            parse(&[VERSION, op::OWNER, 1, b'a', b'b']),
            Err(Refused::Bad),
            "OWNER trailing"
        );
        assert_eq!(
            parse(&[VERSION, op::ENDED, SLOTS, 7, 0, 0, 0, 1]),
            Err(Refused::Bad),
            "ENDED for slot 16"
        );
        let ended = Request::Ended {
            slot: SLOTS,
            task: 7,
            attempt: 1,
        };
        assert_eq!(encode(&ended, &mut [0; 80]), None);
        assert_eq!(parse(&reg(SLOTS, b"a")), Err(Refused::Bad), "slot 16");
        assert_eq!(parse(&reg(0, b"")), Err(Refused::Bad), "empty name");
        assert_eq!(parse(&reg(0, &[b'a'; 33])), Err(Refused::Bad), "long name");
        assert_eq!(parse(&reg(0, b"a b")), Err(Refused::Bad), "space");
        assert_eq!(parse(&reg(0, b"a\n")), Err(Refused::Bad), "newline");
        assert_eq!(parse(&[VERSION, 9]), Err(Refused::Bad), "unknown op");
        let mut revoked = std::vec![VERSION, op::REVOKED, 3, 1, b'w'];
        revoked.extend_from_slice(&[1, 2, 0, 0, 0, 0, 0]);
        assert_eq!(parse(&revoked), Err(Refused::Bad), "unknown outcome");
        let bad = Request::Register {
            slot: 0,
            name: b"x y",
            group: b"",
            task: 0,
            attempt: 0,
            owner: b"alice",
        };
        assert_eq!(encode(&bad, &mut [0; 80]), None);
        let bad = Request::Register {
            slot: 0,
            name: b"x",
            group: b"x\n",
            task: 0,
            attempt: 0,
            owner: b"alice",
        };
        assert_eq!(encode(&bad, &mut [0; 80]), None);
        let bad = Request::Register {
            slot: 0,
            name: b"x",
            group: b"",
            task: 0,
            attempt: 0,
            owner: b"",
        };
        assert_eq!(encode(&bad, &mut [0; 80]), None, "no owner");
        crate::fuzz(100_000, 6, |m| {
            let mut v = [0u8; 302];
            v[0] = VERSION;
            v[1..1 + m.len()].copy_from_slice(m);
            match parse(&v[..1 + m.len()]) {
                Ok(Request::Register {
                    name,
                    slot,
                    group,
                    owner,
                    ..
                }) => {
                    assert!(valid_name(name) && slot < SLOTS && valid_name(owner));
                    assert!(group.is_empty() || valid_name(group));
                }
                Ok(Request::Owner { name }) => assert!(valid_name(name)),
                _ => {}
            }
            let _ = parse(m);
            let _ = command(m);
        });
    }

    #[test]
    fn commands_parse() {
        assert_eq!(command(b"list"), Command::List);
        // Sessions and people (#310).
        assert_eq!(command(b"login alice"), Command::Login(b"alice"));
        assert_eq!(command(b"login"), Command::Help);
        assert_eq!(command(b"login al/ce"), Command::Help);
        assert_eq!(command(b"login alice bob"), Command::Help);
        assert_eq!(command(b"logout"), Command::Logout);
        assert_eq!(command(b"whoami"), Command::Whoami);
        assert_eq!(command(b" policy "), Command::Policy);
        assert_eq!(command(b"policy load"), Command::Help);
        assert_eq!(command(b"people"), Command::People);
        assert_eq!(command(b"person add bob"), Command::PersonAdd(b"bob", b""));
        assert_eq!(
            command(b"person add bob ops,approver"),
            Command::PersonAdd(b"bob", b"ops,approver")
        );
        assert_eq!(
            command(b"person roles bob ops"),
            Command::PersonRoles(b"bob", b"ops")
        );
        assert_eq!(command(b"person roles bob"), Command::Help);
        assert_eq!(
            command(b"person passphrase bob"),
            Command::PersonPassphrase(b"bob")
        );
        assert_eq!(command(b"person remove bob"), Command::PersonRemove(b"bob"));
        assert_eq!(command(b"person remove bob now"), Command::Help);
        assert_eq!(command(b"person delete bob"), Command::Help);
        assert_eq!(command(b"person add b@b"), Command::Help);
        assert_eq!(command(b"  list "), Command::List);
        assert_eq!(
            command(b"yes 3 ada84318"),
            Command::Approve(Num::of(3), [0xad, 0xa8, 0x43, 0x18])
        );
        assert_eq!(
            command(b"yes 3 ADA84318"),
            Command::Approve(Num::of(3), [0xad, 0xa8, 0x43, 0x18])
        );
        for bad in [
            &b"yes 3 ada8431"[..],
            b"yes 3 ada843189",
            b"yes 3 ada8431g",
            b"yes 0 ada84318",
            b"yes 3 ada84318 x",
            b"no 3 ada84318",
            b"more 0",
            b"more",
            b"show 3 4",
        ] {
            assert_eq!(command(bad), Command::Help, "{bad:?}");
        }
        assert_eq!(command(b"more 3"), Command::More(Num::of(3)));
        assert_eq!(command(b"show 65535"), Command::Show(Num::of(65_535)));
        assert_eq!(command(b"stop all"), Command::StopAll);
        assert_eq!(command(b"stop\tworker-1"), Command::Stop(b"worker-1"));
        assert_eq!(command(b"stop group crew"), Command::StopGroup(b"crew"));
        assert_eq!(
            command(b"stop group"),
            Command::Stop(b"group"),
            "an agent named group"
        );
        assert_eq!(command(b"stop group a b"), Command::Help);
        assert_eq!(
            command(b" stop  service net "),
            Command::Manage(Action::Stop, b"net")
        );
        assert_eq!(
            command(b"stop service"),
            Command::Stop(b"service"),
            "an agent named service"
        );
        assert_eq!(
            command(b"start knowledge"),
            Command::Manage(Action::Start, b"knowledge")
        );
        assert_eq!(
            command(b"restart trust"),
            Command::Manage(Action::Restart, b"trust")
        );
        for bad in [
            &b"start"[..],
            b"restart",
            b"start a b",
            b"restart a;b",
            b"stop service a b",
            b"stop service a;b",
            b"Start net",
        ] {
            assert_eq!(command(bad), Command::Help, "{bad:?}");
        }
        assert_eq!(command(b"stop group a;b"), Command::Help);
        assert_eq!(command(b"yes 3"), Command::Answer(Num::of(3), true));
        assert_eq!(command(b"audit"), Command::Audit);
        assert_eq!(
            command(b"audit rotate 0123456789abcDEF"),
            Command::AuditRotate([0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef])
        );
        for bad in [
            &b"audit rotate"[..],
            b"audit rotate 0123456789abcde",
            b"audit rotate 0123456789abcdef0",
            b"audit rotate 0123456789abcdeg",
            b"audit rotate 0123456789abcdef x",
        ] {
            assert_eq!(command(bad), Command::Help, "{bad:?}");
        }
        assert_eq!(command(b" usage "), Command::Usage);
        assert_eq!(command(b"usage all"), Command::Help);
        assert_eq!(command(b" services "), Command::Services);
        assert_eq!(command(b"health"), Command::Health);
        assert_eq!(command(b"config"), Command::Config);
        assert_eq!(command(b"config net"), Command::Help);
        assert_eq!(command(b"services x"), Command::Help);
        assert_eq!(command(b" system "), Command::System);
        assert_eq!(command(b"system a"), Command::Help);
        assert_eq!(command(b"safe"), Command::NextBoot(1));
        assert_eq!(command(b" recovery"), Command::NextBoot(2));
        assert_eq!(command(b"safe mode"), Command::Help);
        assert_eq!(command(b" update "), Command::Update);
        assert_eq!(command(b"update 1"), Command::Help);
        assert_eq!(command(b"rollback"), Command::Rollback);
        assert_eq!(command(b"rollback A"), Command::Help);
        assert_eq!(command(b"apply 3"), Command::UpdateAnswer(3, true));
        assert_eq!(
            command(b"discard 65535"),
            Command::UpdateAnswer(65_535, false)
        );
        for bad in [
            &b"apply"[..],
            b"apply 0",
            b"apply 01",
            b"discard x",
            b"apply 1 2",
        ] {
            assert_eq!(command(bad), Command::Help, "{bad:?}");
        }
        assert_eq!(command(b"stop safe"), Command::Stop(b"safe"));
        assert_eq!(command(b"audit x"), Command::Help);
        assert_eq!(
            command(b" no  65535"),
            Command::Answer(Num::of(65_535), false)
        );
        assert_eq!(
            command(b"revoke worker model 2"),
            Command::Revoke(b"worker", Permission::Model(2))
        );
        assert_eq!(
            command(b" revoke  w  net 10.0.2.2:47000 "),
            Command::Revoke(
                b"w",
                Permission::Net {
                    addr: [10, 0, 2, 2],
                    port: 47_000
                }
            )
        );
        assert_eq!(
            command(b"verify notes vendor 3 0aB1c2D3"),
            Command::Verify {
                scope: b"notes",
                key: b"vendor",
                version: 3,
                prefix: [0x0a, 0xb1, 0xc2, 0xd3],
            }
        );
        assert_eq!(
            command(b"revoke w knowledge read notes"),
            Command::Revoke(b"w", Permission::knowledge(b"notes", false).unwrap())
        );
        for line in [
            &b""[..],
            b"verify notes vendor 3",
            b"verify notes vendor 0 0ab1c2d3",
            b"verify notes vendor 03 0ab1c2d3",
            b"verify notes vendor 4294967296 0ab1c2d3",
            b"verify notes vendor 3 0ab1c2d",
            b"verify notes vendor 3 0ab1c2d3e",
            b"verify notes vendor 3 0ab1c2dg",
            b"verify no;tes vendor 3 0ab1c2d3",
            b"verify notes ven/dor 3 0ab1c2d3",
            b"lis",
            b"list x",
            b"stop",
            b"stop a b",
            b"stop wor;ker",
            b"STOP all",
            b"revoke worker",
            b"revoke worker model",
            b"revoke worker model 0",
            b"revoke wor;ker data read",
            b"revoke worker data read extra",
            b"yes",
            b"yes 0",
            b"yes 03",
            b"no 65536",
            b"yes 1 2",
            b"Yes 1",
        ] {
            assert_eq!(command(line), Command::Help, "{line:?}");
        }
    }

    #[test]
    fn lines_collect_and_bound() {
        let mut l = Lines::new();
        fn feed(l: &mut Lines, bytes: &[u8]) -> Option<Line> {
            bytes.iter().map(|b| l.push(*b)).last()
        }
        assert_eq!(feed(&mut l, b"li\x07st\r"), Some(Line::Done(4)));
        assert_eq!(l.line(4), b"list");
        assert_eq!(feed(&mut l, b"\n"), Some(Line::None), "an empty line");
        assert_eq!(feed(&mut l, &[b'x'; Lines::MAX]), Some(Line::None));
        assert_eq!(
            feed(&mut l, b"\n"),
            Some(Line::Done(Lines::MAX)),
            "exactly the maximum"
        );
        assert_eq!(feed(&mut l, &[b'x'; Lines::MAX + 1]), Some(Line::None));
        assert_eq!(
            feed(&mut l, b"yy\n"),
            Some(Line::TooLong),
            "the whole line is dropped"
        );
        assert_eq!(
            feed(&mut l, b"stop all\n"),
            Some(Line::Done(8)),
            "the next line is whole"
        );
        assert_eq!(l.line(8), b"stop all");
    }

    #[test]
    fn only_calls_are_answered_while_trust_is_busy() {
        let mut buf = [0u8; 64];
        let mut enc = |r: &Request<'_>| {
            let n = encode(r, &mut buf).unwrap();
            buf[..n].to_vec()
        };
        let owner = enc(&Request::Owner { name: b"alice" });
        let buffer = enc(&Request::Buffer);
        let channel = enc(&Request::Channel);
        let info = [VERSION, crate::op::INFO];
        assert_eq!(while_busy(&owner, RUNTIME, true, false), WhileBusy::Answer);
        assert_eq!(while_busy(&owner, RUNTIME, true, true), WhileBusy::Answer);
        assert_eq!(while_busy(&buffer, RUNTIME, true, false), WhileBusy::Answer);
        assert_eq!(while_busy(&buffer, RUNTIME, true, true), WhileBusy::Refuse);
        assert_eq!(while_busy(&info, INIT, true, false), WhileBusy::Answer);
        // Not a call, or not from whom it may come: kept, in order.
        assert_eq!(while_busy(&owner, RUNTIME, false, false), WhileBusy::Keep);
        assert_eq!(while_busy(&owner, INIT, true, false), WhileBusy::Keep);
        assert_eq!(while_busy(&buffer, INIT, true, false), WhileBusy::Keep);
        assert_eq!(while_busy(&info, RUNTIME, true, false), WhileBusy::Keep);
        assert_eq!(while_busy(&channel, RUNTIME, true, false), WhileBusy::Keep);
    }

    #[test]
    fn each_tenant_s_runtime_has_its_badge_and_registration() {
        // #379, tenants.md: badges 2 to 5, one per tenant, none other.
        for (t, b) in RUNTIMES.iter().enumerate() {
            assert_eq!(runtime_tenant(*b), Some(t as u8));
        }
        for b in [INIT, 1, 6, crate::agents::CONTROL, u32::MAX] {
            assert_eq!(runtime_tenant(b), None, "{b}");
        }
        // Tenant 0's registration is the one before #379.
        assert_eq!(
            parse(&[VERSION, op::RUNTIME]),
            Ok(Request::Runtime { tenant: 0 })
        );
        for t in 1..TENANTS as u8 {
            assert_eq!(
                parse(&[VERSION, op::RUNTIME, t]),
                Ok(Request::Runtime { tenant: t })
            );
        }
        for bad in [&[0u8][..], &[4], &[255], &[1, 1]] {
            let msg = [&[VERSION, op::RUNTIME][..], bad].concat();
            assert_eq!(parse(&msg), Err(Refused::Bad), "{bad:?}");
        }
        assert_eq!(encode(&Request::Runtime { tenant: 4 }, &mut [0; 8]), None);
    }

    #[test]
    fn tenant_s_runtimes_are_answered_while_trust_is_busy() {
        // #379: every runtime's `OWNER` and `BUFFER` are calls it waits on.
        let mut buf = [0u8; 64];
        let n = encode(&Request::Owner { name: b"bob" }, &mut buf).unwrap();
        for b in RUNTIMES {
            assert_eq!(while_busy(&buf[..n], b, true, false), WhileBusy::Answer);
        }
        assert_eq!(while_busy(&buf[..n], 6, true, false), WhileBusy::Keep);
    }

    #[test]
    fn commands_name_a_tenant_s_agents_numbers_and_runtime() {
        // #379: `<t>/<name>`, `<t>/<n>`, and `stop tenant <t>`.
        assert_eq!(agent_ref(b"worker"), Some((None, &b"worker"[..])));
        assert_eq!(agent_ref(b"1/worker"), Some((Some(1), &b"worker"[..])));
        assert_eq!(agent_ref(b"0/worker"), Some((Some(0), &b"worker"[..])));
        for bad in [
            &b"4/worker"[..],
            b"1/",
            b"/worker",
            b"1/a/b",
            b"12/w",
            b"a/w",
        ] {
            assert_eq!(agent_ref(bad), None, "{bad:?}");
        }
        assert_eq!(command(b"stop 2/worker"), Command::Stop(b"2/worker"));
        assert_eq!(command(b"stop group 3/crew"), Command::StopGroup(b"3/crew"));
        assert_eq!(command(b"stop 4/worker"), Command::Help);
        assert_eq!(
            command(b"revoke 1/w model 2"),
            Command::Revoke(b"1/w", Permission::Model(2))
        );
        assert_eq!(command(b"stop tenant 2"), Command::StopTenant(2));
        assert_eq!(command(b" stop  tenant 0 "), Command::StopTenant(0));
        for bad in [&b"stop tenant 4"[..], b"stop tenant x", b"stop tenant 1 2"] {
            assert_eq!(command(bad), Command::Help, "{bad:?}");
        }
        assert_eq!(command(b"stop tenant"), Command::Stop(b"tenant"));
        assert!(is_stop(&command(b"stop tenant 1")));
        let one = Num {
            tenant: 1,
            number: 7,
        };
        assert_eq!(command(b"yes 1/7"), Command::Answer(one, true));
        assert_eq!(command(b"no 1/7"), Command::Answer(one, false));
        assert_eq!(
            command(b"yes 1/7 ada84318"),
            Command::Approve(one, [0xad, 0xa8, 0x43, 0x18])
        );
        assert_eq!(command(b"more 1/7"), Command::More(one));
        assert_eq!(command(b"show 0/7"), Command::Show(Num::of(7)));
        for bad in [
            &b"yes 4/7"[..],
            b"yes 1/0",
            b"yes 1/",
            b"more /7",
            b"no 1/07",
        ] {
            assert_eq!(command(bad), Command::Help, "{bad:?}");
        }
        assert_eq!(
            command(b"person tenant bob 1"),
            Command::PersonTenant(b"bob", 1)
        );
        for bad in [
            &b"person tenant bob 4"[..],
            b"person tenant bob",
            b"person tenant b@ 1",
        ] {
            assert_eq!(command(bad), Command::Help, "{bad:?}");
        }
    }

    #[test]
    fn a_line_too_long_is_not_kept() {
        let mut l = Lines::new();
        for b in [b'p'; Lines::MAX + 6].iter().chain(b"\n") {
            l.push(*b);
        }
        assert_eq!(l.buf, [0; Lines::MAX], "a passphrase over 64 bytes (#319)");
    }
}
