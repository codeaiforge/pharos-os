//! The service tables `init` starts (services.md, D-026, D-027): each
//! entry is a service's manifest, every capability written out as the
//! object, the rights, and the badge it gets, and what it may gain while it
//! runs. `init` grants exactly the entry; the host tests below check the
//! rules every table keeps ([`check`]); the `system` test kernel compares
//! each live service with its entry.
//!
//! `no_std`, no dependencies, `unsafe` forbidden (workspace lint): the
//! kernel's test kernels use it too, as a dev-dependency.

#![no_std]

#[cfg(test)]
extern crate std;

pub mod config;
mod tables;
mod tenants;

pub use tables::*;
pub use tenants::*;

/// Capability rights, as the kernel and `pharos_user::rights` number them
/// (`pharos-programs` tests that they agree).
pub mod rights {
    pub const SEND: u32 = 1;
    pub const RECEIVE: u32 = 1 << 1;
    pub const GRANT: u32 = 1 << 2;
    pub const WRITE: u32 = 1 << 3;
    pub const READ: u32 = 1 << 4;
    pub const MAP: u32 = 1 << 5;
    pub const IRQ: u32 = 1 << 6;
    pub const CONFIG: u32 = 1 << 7;
    pub const WAIT: u32 = 1 << 8;
    pub const STOP: u32 = 1 << 9;
    /// `fs_mount`: `init`'s own, never given (only `READ` on the root).
    pub const MOUNT: u32 = 1 << 10;
    /// What a driver gets on its device.
    pub const DEVICE: u32 = MAP | CONFIG | IRQ;
}

use rights::*;

/// Most capabilities one `spawn` passes (the kernel's `MAX_SPAWN_CAPS`).
pub const MAX_CAPS: usize = 16;
/// Most entries in a table (one notification bit each).
pub const MAX_SERVICES: usize = 32;

/// An IPv4 address and UDP port (`pharos_proto::net::Dest`).
pub type Dest = ([u8; 4], u16);
/// A TLS destination: address, port, and the server's name
/// (`pharos_proto::tls::Destination`).
pub type TlsDest = ([u8; 4], u16, &'static [u8]);

/// What happens when a service crashes, exits, or sends no `ready` in
/// time (#150). A service the user stopped is never restarted, whatever
/// this says.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Restart {
    Never,
    /// Up to this many restarts per boot.
    Up(u8),
}

impl Restart {
    /// Most restarts it allows.
    pub fn limit(self) -> u8 {
        match self {
            Self::Never => 0,
            Self::Up(n) => n,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    /// Succeeds by exiting with code 0.
    OneShot,
    /// Succeeds by sending `ready`; must not end.
    Daemon,
}

/// One of `init`'s endpoints.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Ep {
    /// `init`'s report endpoint: `ready`, and `trust`'s `SERVICES`.
    Events,
    Net,
    Store,
    Infer,
    Trust,
    /// A tenant's agent runtime's (tenants.md, #378): tenant 0 to 3, each
    /// received by its own runtime entry ([`RUNTIME_NAMES`]).
    Agents(u8),
    Audit,
    Knowledge,
    /// The TLS service's (M6.1, tls.md): a client's badge is its client
    /// number, 1 to 8.
    Tls,
    /// The vault's (M6.2, gateway.md): its only client, the gateway, has
    /// badge 1.
    Vault,
    /// The egress gateway's (M6.2, gateway.md): the agent runtime is
    /// client 1; test programs 2.
    Gateway,
    /// A test table's proxy in front of the TLS service's network and
    /// audit services (#277): the TLS service's network requests have
    /// badge 1, its audit requests badge 2.
    Proxy,
    /// The model broker's (M6.9, D-041, broker.md): it speaks `inference`
    /// v1 to the agent runtime, client 1 ([`BROKER_RUNTIME`]), in place of
    /// the inference service, in a table that has one.
    Broker,
}

impl Ep {
    /// The service that receives on it (`None`: `init` itself).
    pub fn receiver(self) -> Option<&'static str> {
        Some(match self {
            Self::Events => return None,
            Self::Net => "net",
            Self::Store => "store",
            Self::Infer => "infer",
            Self::Trust => "trust",
            Self::Agents(t) => return RUNTIME_NAMES.get(usize::from(t)).copied(),
            Self::Audit => "audit",
            Self::Knowledge => "knowledge",
            Self::Tls => "tls",
            Self::Vault => "vault",
            Self::Gateway => "gateway",
            Self::Proxy => "proxy",
            Self::Broker => "broker",
        })
    }
}

/// What a capability refers to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Object {
    /// The kernel's serial debug console.
    DebugConsole,
    /// The root filesystem.
    Root,
    /// The `nth` device (from 0) with this PCI vendor and device ID.
    Device(u32, u8),
    Endpoint(Ep),
    /// The device with this PCI ID that arrived in a hotplug slot (M4.4,
    /// drivers.md): an entry holding it is a driver, started when one
    /// arrives and never at boot.
    Arrived(u32),
    /// The `AuditAnchor` key, derived from the device secret (D-047,
    /// release-integrity.md): `READ` only, and only for the `audit` entry.
    AuditAnchor,
    /// The host's secrets file (D-035, gateway.md): `READ` only, and only
    /// for the `vault` entry.
    Secrets,
    /// The `EvidenceHash` key (evidence.md, #350): `READ` only, and only
    /// for the agent runtime, which keys the HMACs of prompts and outputs.
    EvidenceHash,
}

/// A route (D-035, gateway.md): the one request shape the gateway sends to
/// a destination, and the secret it carries. Compiled into each table
/// ([`routes`]); the vault and the gateway both read it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Route {
    /// What agents' grants and the audit trail name: as an agent's name.
    pub name: &'static str,
    /// An index into the gateway's TLS destinations.
    pub dest: u8,
    pub method: &'static str,
    /// Literal segments and `*`, one segment each.
    pub path: &'static str,
    /// Whether a query may follow the path.
    pub query: bool,
    /// The secret's name in the host's file, if the route carries one.
    pub secret: Option<&'static str>,
    /// Where the secret goes: one header's name, and a fixed prefix.
    pub header: (&'static str, &'static str),
    /// Fixed headers, at most [`MAX_ROUTE_HEADERS`].
    pub headers: &'static [(&'static str, &'static str)],
    pub max_body: u32,
    pub max_answer: u32,
    /// The gateway's clients that may use it.
    pub clients: &'static [u8],
    /// How many people approve each request's bytes on the trusted path
    /// first (D-037, approval.md); the gateway refuses one without.
    pub approve: Approve,
    /// A request that succeeds writes no record at the gateway, the vault,
    /// or the TLS service; a refusal or a failure still does (evidence.md,
    /// D-040, #348). Only for the `evidence` service's route: client 2
    /// alone, no approval mark, and a TLS destination no other route uses.
    pub quiet: bool,
    /// The runtime keeps an idempotency key for each request on it, as it
    /// does for every marked route (tenants.md, #382): a request whose
    /// outcome is unknown is not sent again without a person's yes.
    pub keyed: bool,
    /// A header through which the gateway passes the runtime's key, in
    /// hex, to a server that deduplicates (such as `Idempotency-Key`);
    /// only on a keyed or marked route (#382).
    pub key_header: Option<&'static str>,
}

/// A route's mark (D-037): who approves its requests' bytes.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Approve {
    /// Grant-only, as every route before M6.4.
    None,
    One,
    Two,
}

impl Approve {
    /// The approvers it needs.
    pub const fn count(self) -> u8 {
        self as u8
    }
}

/// Most approved bytes of one request (`pharos_proto::trust::MAX_PAYLOAD`;
/// this crate has no dependencies, and a host test checks they agree).
pub const MAX_APPROVABLE: usize = 4096;
/// Most bytes of a request's target: a path of 256 and a query of `?`
/// and 256 (gateway.md, "Paths").
pub const MAX_TARGET: usize = 256 + 1 + 256;
/// `trust`'s badge at the gateway (#325): it sends approvals, never
/// requests, and attaches no buffer. One above the clients' badges
/// ([`GATEWAY_CLIENTS`]): 3 until the broker became client 3 (#366), 4
/// until tenants 1 to 3 became clients 4 to 6 (#378).
pub const GATEWAY_TRUST: u8 = GATEWAY_CLIENTS + 1;
/// The runtime's badge at the gateway: every approval `trust` sends is
/// for a request the runtime asked about, so only this client may use it
/// (M6.4 review F10, #331).
pub const GATEWAY_RUNTIME: u8 = 1;
/// The model broker's badge at the gateway (broker.md): the only client a
/// remote model's route may list, and only such a route (#369).
pub const GATEWAY_BROKER: u8 = 3;
/// The broker's badge at the inference service, its only client there in
/// a table with a broker (broker.md).
pub const INFER_BROKER: u32 = 4;
/// The agent runtime's badge at the broker, and at the inference service
/// in a table without one.
pub const BROKER_RUNTIME: u32 = 1;

/// The first remote model number (broker.md, "Models"): local models
/// keep 1 to 31.
pub const FIRST_REMOTE: u8 = 32;
/// The last remote model number.
pub const LAST_REMOTE: u8 = 63;
/// Most new tokens one request asks for (`pharos_proto::infer::MAX_NEW`;
/// this crate has no dependencies, and a host test checks they agree).
pub const MAX_REMOTE_NEW: u16 = 2048;
/// Longest provider model name (`pharos_programs::provider::MAX_MODEL`).
pub const MAX_REMOTE_MODEL: usize = 64;

/// A provider's answer format (broker.md, "Models"); the broker maps it to
/// `pharos_programs::provider::Format`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Format {
    /// Anthropic's Messages API.
    Messages,
    /// OpenAI-style chat completions, also a GPU host's server.
    Chat,
}

/// A remote model (broker.md, "Models", #369): an entry of
/// [`remote_models`], beside the same table's routes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RemoteModel {
    /// [`FIRST_REMOTE`] to [`LAST_REMOTE`], each once.
    pub number: u8,
    /// A route of the same table listing the broker ([`GATEWAY_BROKER`]).
    pub route: &'static str,
    /// The provider's model name, sent in every request: 1 to
    /// [`MAX_REMOTE_MODEL`] bytes of visible ASCII.
    pub model: &'static str,
    pub format: Format,
    /// Prompt bytes plus new tokens allowed.
    pub context: u32,
    /// Most new tokens a request (1 to [`MAX_REMOTE_NEW`]).
    pub max_new: u16,
    /// A local model (1 to 31) to generate on instead when the provider
    /// fails (a TLS failure, a timeout, HTTP 429 or 5xx), or none.
    pub fallback: Option<u8>,
}

/// A rule a table's remote models break (broker.md, #369).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BrokenRemote {
    /// A number outside [`FIRST_REMOTE`] to [`LAST_REMOTE`], or one given
    /// twice.
    Number,
    /// A route the table does not have, or one not listing the broker.
    Route,
    /// A provider model name that is empty, over [`MAX_REMOTE_MODEL`], or
    /// not visible ASCII.
    Model,
    /// `max_new` 0 or over [`MAX_REMOTE_NEW`], or a context with no room
    /// for a prompt beside it.
    Size,
    /// A fallback that is not a local model (1 to 31).
    Fallback,
    /// A route listing the broker that no remote model names; the index
    /// is the route's.
    Unused,
    /// A route not listing the broker that injects a provider route's
    /// secret: the provider's key reached by another client, unredacted
    /// (M6.9 review F4); the index is the route's.
    Secret,
}

/// Most fixed headers on a route.
pub const MAX_ROUTE_HEADERS: usize = 4;
/// Most routes in a table (a route is a byte in `vault` and `gateway`).
pub const MAX_ROUTES: usize = 32;

impl Service {
    /// The PCI ID this entry drives, if it is a driver entry
    /// ([`Object::Arrived`]).
    pub fn driver(&self) -> Option<u32> {
        self.caps.iter().find_map(|g| match g.object {
            Object::Arrived(id) => Some(id),
            _ => None,
        })
    }

    /// True for an agent runtime's entry: one that receives on a tenant's
    /// endpoint. `init` gives it agents' budgets and hands `trust` its
    /// `STOP` (M4.6, #183: found by its manifest, not its program, so a
    /// stand-in under the same manifest is treated the same).
    pub fn is_runtime(&self) -> bool {
        self.runtime_tenant().is_some()
    }

    /// The tenant whose runtime this entry is: the `Ep::Agents` it
    /// receives on (tenants.md, #378).
    pub fn runtime_tenant(&self) -> Option<u8> {
        self.caps.iter().find_map(|g| match g.object {
            Object::Endpoint(Ep::Agents(t)) if g.rights & rights::RECEIVE != 0 => Some(t),
            _ => None,
        })
    }
}

/// Services that can be restarted but never stopped (D-029): the trusted
/// console, the audit trail, and the store under it.
pub const PROTECTED: [&str; 3] = ["trust", "audit", "store"];

/// The bit of `init`'s report endpoint that slot events set (M4.4): one
/// above every entry's end notification, so a table with a driver entry
/// has at most 31 entries.
pub const SLOT_BIT: u32 = 31;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Badge {
    None,
    Fixed(u32),
    /// The entry's index + 1: its report badge on [`Ep::Events`].
    Own,
}

impl Badge {
    /// The badge for entry `index`.
    pub fn value(self, index: usize) -> u32 {
        match self {
            Self::None => 0,
            Self::Fixed(b) => b,
            Self::Own => index as u32 + 1,
        }
    }
}

/// One capability a service gets, in handle order from 1.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Give {
    pub object: Object,
    pub rights: u32,
    pub badge: Badge,
}

/// What a service may hold beyond its [`Give`]s (D-027). Objects it
/// created itself (an endpoint no other process holds, an interrupt
/// object of one of its devices) every service may hold; one-shot reply
/// capabilities live only during a call.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Gain {
    /// Process capabilities with `STOP | WAIT`: `trust` (the runtime and
    /// each agent) and the runtime (its agents).
    Processes,
    /// `SEND` on a runtime's [`Ep::Agents`] badged `agents::TRUST`, which
    /// the runtime gives `trust` (`CHANNEL`).
    RuntimeChannel,
}

#[derive(Clone, Copy)]
pub struct Service {
    pub name: &'static str,
    pub path: &'static [u8],
    pub arg: u64,
    pub kind: Kind,
    pub restart: Restart,
    /// Its manifest: each capability, in handle order.
    pub caps: &'static [Give],
    /// The destinations its network capability may send to (#109).
    pub net: &'static [Dest],
    /// The destinations its network capability may open TCP to (M6.1,
    /// tls.md); empty for every service that does not use TCP.
    pub tcp: &'static [Dest],
    /// The TLS destinations of its TLS capability, by index (M6.1,
    /// tls.md); empty for every service that is no TLS client.
    pub tls: &'static [TlsDest],
    /// Indexes of earlier entries that must have succeeded first.
    pub after: &'static [usize],
    /// Pages it may `mem_map` (0: none).
    pub limit: u32,
    pub gains: &'static [Gain],
}

/// `Give` shorthands; each still names the object, rights, and badge.
pub const fn give(object: Object, rights: u32, badge: Badge) -> Give {
    Give {
        object,
        rights,
        badge,
    }
}
/// `WRITE` on the debug console.
pub const CONSOLE: Give = give(Object::DebugConsole, WRITE, Badge::None);
/// `SEND` on `init`'s report endpoint, badged with the entry's number.
pub const REPORT: Give = give(Object::Endpoint(Ep::Events), SEND, Badge::Own);
/// `READ` on the root filesystem.
pub const ROOT: Give = give(Object::Root, READ, Badge::None);
/// `RECEIVE` on `e`: the service itself.
pub const fn receive(e: Ep) -> Give {
    give(Object::Endpoint(e), RECEIVE, Badge::None)
}
/// `SEND` on `e`, badged `badge`.
pub const fn send(e: Ep, badge: u32) -> Give {
    give(Object::Endpoint(e), SEND, Badge::Fixed(badge))
}
/// A driver's rights on the device with PCI ID `id` that arrived.
pub const fn arrived(id: u32) -> Give {
    give(Object::Arrived(id), DEVICE, Badge::None)
}
/// The driver's rights on the `nth` device with PCI ID `id`.
pub const fn device(id: u32, nth: u8) -> Give {
    give(Object::Device(id, nth), DEVICE, Badge::None)
}

/// A rule a table breaks (services.md, D-027).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Broken {
    /// More entries than notification bits, or more capabilities than
    /// `spawn` passes.
    TooMany,
    /// `after` names this entry or a later one.
    After,
    /// `SEND` on another service's endpoint with badge 0, `init`'s own.
    BadgeZero,
    /// Two capabilities on one endpoint with the same badge.
    SameBadge,
    /// `SEND` on the TLS service's endpoint that is its own without
    /// [`TLS_OWN_BADGE`], or another entry's with it: the network
    /// service's answer to its `TCP_WAIT` comes with that badge, and
    /// unbadged it would be taken as `init`'s (M6.10 review R1).
    TlsBadge,
    /// A second receiver, or a receiver other than the service named for
    /// the endpoint.
    Receiver,
    /// `GRANT` without `RECEIVE` on the endpoint.
    Grant,
    /// Rights that do not fit the object: device rights only on devices,
    /// `READ` only on the root, `WRITE` only on the console.
    Rights,
    /// The `AuditAnchor` key given to an entry other than `audit`, the
    /// secrets file to one other than `vault`, or the `EvidenceHash` key to
    /// one other than the agent runtime.
    Key,
    /// A device given twice.
    SameDevice,
    /// A daemon without exactly one [`REPORT`], or a one-shot with one, or
    /// [`Badge::Own`] anywhere else.
    Report,
    /// A vault and a gateway with different arguments: each reads its
    /// routes by its own (`routes(arg)`), and the gateway asks for a
    /// route by index, so the vault would release one route's secret
    /// into another's request (#288, M6.2 review R-5).
    Routes,
    /// A driver entry ([`Object::Arrived`]) that is not a daemon, is
    /// protected, is in another entry's `after`, has more than one
    /// `Arrived`, or is in a table of 32 entries ([`SLOT_BIT`]).
    Driver,
    /// A table whose routes include a quiet one, where gateway client 2,
    /// the only client a quiet route may list, is held by an entry other
    /// than `evidence`: its requests would go unrecorded (#356, M6.7
    /// review I3).
    Quiet,
    /// A table with a `broker` (broker.md, #366) where the runtime holds
    /// `SEND` on the inference service, or not on the broker, or where an
    /// entry but the broker holds `SEND` on the inference service: an
    /// agent's inference would pass the broker by. Since #369 also a
    /// broker whose argument is not the table's routes' (the vault's and
    /// the gateway's), as it reads its remote models and their routes by
    /// it. In any table, an entry other than `broker` holding `SEND` on the
    /// gateway as client 3 ([`GATEWAY_BROKER`]): it would send on the
    /// providers' routes unredacted (M6.9 review F4).
    Broker,
    /// A runtime entry (tenants.md, #378) without its tenant's endpoint,
    /// `trust` badge, store namespace, and audit client ([`runtime`]'s),
    /// or with a capability that is not its tenant's: another tenant's
    /// endpoint or badge, or another service's badge at a shared service.
    Tenant,
    /// An entry other than a runtime holding a tenant's store namespace,
    /// audit client, `trust` badge, or gateway, broker, inference, or
    /// knowledge client ([`TENANT_BADGES`]).
    TenantBadge,
    /// More processes than the kernel runs: `init`, each entry, and each
    /// runtime's `running` agents over [`MAX_PROCESSES`] (their handles
    /// then fit `init`'s too, [`HANDLES_FOLLOW`]).
    Processes,
}

/// A rule a table's routes break (gateway.md).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BrokenRoute {
    /// More than [`MAX_ROUTES`] routes, or more than [`MAX_ROUTE_HEADERS`]
    /// fixed headers on one.
    TooMany,
    /// A name that is not 1 to 32 bytes of `a`-`z`, `0`-`9`, `-`, `_`,
    /// or one given twice.
    Name,
    /// A secret's name the secrets file could not hold, a secret without
    /// a header to carry it, or a header without a secret.
    Secret,
    /// A method the gateway does not send.
    Method,
    /// A path pattern that is not `/` and segments of RFC 3986's
    /// unreserved characters or `*`, at most 128 bytes.
    Path,
    /// A header name that is not a token, one only the gateway writes
    /// (`Host`, `Content-Length`, `Connection`, `Accept-Encoding`,
    /// `Transfer-Encoding`), the secret's header among the fixed ones, or a
    /// value that is not visible ASCII.
    Header,
    /// `max_body` or `max_answer` over 60 KiB, or a body on `GET` or
    /// `DELETE`.
    Limit,
    /// A destination the gateway's entry does not list.
    Dest,
    /// No client, or one outside the gateway's badges (1 to
    /// [`GATEWAY_CLIENTS`]).
    Clients,
    /// The broker's client ([`GATEWAY_BROKER`]) on a route that does not
    /// have a remote model's shape (broker.md, #369): it must list the
    /// broker alone, so no other client's request carries a prompt past
    /// redaction, and be `POST` on a literal path (no `*`, no query, as the
    /// broker sends the path itself), unmarked. That a remote model names
    /// it is [`check_remote`]'s.
    Broker,
    /// A route marked for approval whose longest request (its name, two
    /// zero bytes, the longest target, and `max_body`) is over
    /// [`MAX_APPROVABLE`]: no one could read it whole (approval.md, open
    /// question 1).
    Approvable,
    /// A quiet route with a client other than 2 alone, an approval mark,
    /// or a TLS destination another route uses: its successes would hide
    /// requests that are not the evidence stream's (evidence.md).
    Quiet,
    /// A key header on a route with no key (neither keyed nor marked), one
    /// that is not a token, one only the gateway writes, the secret's, or
    /// a fixed header's; or a key on a quiet route or the broker's, whose
    /// requests never come from the runtime that keeps keys (#382).
    Key,
}

/// Largest body or answer on a route.
pub const MAX_ROUTE_BYTES: u32 = 60 * 1024;
/// The gateway's clients: tenant 0's agent runtime (1), the `evidence`
/// service and test programs (2), the model broker (3, #366), and tenants
/// 1 to 3's runtimes (4 to 6, #378, [`TENANT_BADGES`]).
pub const GATEWAY_CLIENTS: u8 = 6;

// The route rules below mirror `pharos_proto::http` (this crate has no
// dependencies); the gateway checks paths against them again at run time.

fn token(name: &str) -> bool {
    !name.is_empty()
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b))
}

fn reserved_header(name: &str) -> bool {
    [
        "host",
        "content-length",
        "connection",
        "accept-encoding",
        "transfer-encoding",
    ]
    .iter()
    .any(|r| r.eq_ignore_ascii_case(name))
}

fn header_value(value: &str) -> bool {
    value.bytes().all(|b| (0x20..=0x7e).contains(&b))
        && !value.starts_with(' ')
        && !value.ends_with(' ')
}

fn path_pattern(p: &str) -> bool {
    let unreserved = |b: u8| b.is_ascii_alphanumeric() || b"-._~".contains(&b);
    p.len() <= 128
        && p.starts_with('/')
        && p[1..]
            .split('/')
            .all(|s| s == "*" || (s.bytes().all(unreserved) && s != "." && s != ".."))
}

/// Whether `name` is a route's or a secret's name: 1 to 32 bytes of
/// `a`-`z`, `0`-`9`, `-`, `_` (`pharos_proto::vault::valid_name`).
pub fn valid_route_name(name: &str) -> bool {
    (1..=32).contains(&name.len())
        && name
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'_')
}

/// Checks the rules the vault and the gateway rely on for `routes`; the
/// first broken one, with its route. `dests` is how many TLS destinations
/// the table's gateway entry lists (`None`: the table has no gateway).
pub fn check_routes(routes: &[Route], dests: Option<usize>) -> Result<(), (usize, BrokenRoute)> {
    if routes.len() > MAX_ROUTES {
        return Err((MAX_ROUTES, BrokenRoute::TooMany));
    }
    for (i, r) in routes.iter().enumerate() {
        let fail = |b| Err((i, b));
        if r.headers.len() > MAX_ROUTE_HEADERS {
            return fail(BrokenRoute::TooMany);
        }
        if !valid_route_name(r.name) || routes[..i].iter().any(|o| o.name == r.name) {
            return fail(BrokenRoute::Name);
        }
        let carried = match r.secret {
            Some(s) => valid_route_name(s) && !r.header.0.is_empty(),
            None => r.header == ("", ""),
        };
        if !carried {
            return fail(BrokenRoute::Secret);
        }
        if !["GET", "POST", "PUT", "PATCH", "DELETE"].contains(&r.method) {
            return fail(BrokenRoute::Method);
        }
        if !path_pattern(r.path) {
            return fail(BrokenRoute::Path);
        }
        let secret_header = (r.secret.is_some()).then_some(r.header.0);
        let headers_ok = r.headers.iter().all(|(n, v)| {
            token(n)
                && !reserved_header(n)
                && header_value(v)
                && !secret_header.is_some_and(|s| s.eq_ignore_ascii_case(n))
        });
        let secret_ok = secret_header.is_none_or(|n| token(n) && !reserved_header(n))
            && header_value(r.header.1.trim_end());
        if !headers_ok || !secret_ok {
            return fail(BrokenRoute::Header);
        }
        let bodiless = matches!(r.method, "GET" | "DELETE");
        if r.max_body > MAX_ROUTE_BYTES
            || r.max_answer > MAX_ROUTE_BYTES
            || (bodiless && r.max_body != 0)
        {
            return fail(BrokenRoute::Limit);
        }
        if dests.is_some_and(|n| usize::from(r.dest) >= n) {
            return fail(BrokenRoute::Dest);
        }
        if r.clients.is_empty() || r.clients.iter().any(|c| !(1..=GATEWAY_CLIENTS).contains(c)) {
            return fail(BrokenRoute::Clients);
        }
        // A remote model's route, and only there (#369, `check_remote`).
        if r.clients.contains(&GATEWAY_BROKER) && !remote_shape(r) {
            return fail(BrokenRoute::Broker);
        }
        // A keyed route's retry is approved as a marked route's request is
        // (#382), so it must be readable whole too.
        if (r.approve != Approve::None || r.keyed) && longest_request(r) > MAX_APPROVABLE {
            return fail(BrokenRoute::Approvable);
        }
        if !key_ok(r) {
            return fail(BrokenRoute::Key);
        }
        let shared = routes
            .iter()
            .enumerate()
            .any(|(j, o)| j != i && o.dest == r.dest);
        if r.quiet && (r.clients != [2] || r.approve != Approve::None || shared) {
            return fail(BrokenRoute::Quiet);
        }
    }
    Ok(())
}

/// Whether `r`'s key and key header keep [`BrokenRoute::Key`]'s rule.
fn key_ok(r: &Route) -> bool {
    let has_key = r.keyed || r.approve != Approve::None;
    if (r.keyed || r.key_header.is_some()) && (r.quiet || r.clients.contains(&GATEWAY_BROKER)) {
        return false;
    }
    r.key_header.is_none_or(|n| {
        let secret = r.secret.is_some() && r.header.0.eq_ignore_ascii_case(n);
        let fixed = r.headers.iter().any(|(h, _)| h.eq_ignore_ascii_case(n));
        has_key && token(n) && !reserved_header(n) && !secret && !fixed
    })
}

/// Whether `r` has a remote model's route's shape: the broker alone,
/// `POST`, a literal path with no query, unmarked.
fn remote_shape(r: &Route) -> bool {
    r.clients == [GATEWAY_BROKER]
        && r.method == "POST"
        && !r.query
        && !r.path.contains('*')
        && r.approve == Approve::None
}

/// Checks `models`, a table's remote models, against its `routes`
/// (broker.md, #369); the first broken rule, with its model's index (a
/// route's for [`BrokenRemote::Unused`]). The routes' own rules are
/// [`check_routes`]'s.
pub fn check_remote(models: &[RemoteModel], routes: &[Route]) -> Result<(), (usize, BrokenRemote)> {
    for (i, m) in models.iter().enumerate() {
        let fail = |b| Err((i, b));
        if !(FIRST_REMOTE..=LAST_REMOTE).contains(&m.number)
            || models[..i].iter().any(|o| o.number == m.number)
        {
            return fail(BrokenRemote::Number);
        }
        let route = routes.iter().find(|r| r.name == m.route);
        if !route.is_some_and(|r| r.clients.contains(&GATEWAY_BROKER)) {
            return fail(BrokenRemote::Route);
        }
        if !(1..=MAX_REMOTE_MODEL).contains(&m.model.len())
            || !m.model.bytes().all(|b| b.is_ascii_graphic())
        {
            return fail(BrokenRemote::Model);
        }
        if m.max_new == 0 || m.max_new > MAX_REMOTE_NEW || m.context <= u32::from(m.max_new) {
            return fail(BrokenRemote::Size);
        }
        if m.fallback.is_some_and(|f| f == 0 || f >= FIRST_REMOTE) {
            return fail(BrokenRemote::Fallback);
        }
    }
    if let Some(i) = routes.iter().position(|r| {
        r.clients.contains(&GATEWAY_BROKER) && !models.iter().any(|m| m.route == r.name)
    }) {
        return Err((i, BrokenRemote::Unused));
    }
    let provider = |name: &str| {
        (routes.iter()).any(|p| p.clients.contains(&GATEWAY_BROKER) && p.secret == Some(name))
    };
    if let Some(i) = routes
        .iter()
        .position(|r| !r.clients.contains(&GATEWAY_BROKER) && r.secret.is_some_and(provider))
    {
        return Err((i, BrokenRemote::Secret));
    }
    Ok(())
}

/// The longest approved bytes a request on `r` can have: `route ‖ 0 ‖
/// target ‖ 0 ‖ body` (approval.md, "What is approved").
pub const fn longest_request(r: &Route) -> usize {
    let target = if r.query { MAX_TARGET } else { 256 };
    r.name.len() + 2 + target + r.max_body as usize
}

/// Whether `table`'s `trust` can approve its marked routes (#325): it
/// holds `SEND` on the gateway with badge [`GATEWAY_TRUST`].
pub fn trust_approves(table: &[Service]) -> bool {
    let wanted = Give {
        object: Object::Endpoint(Ep::Gateway),
        rights: SEND,
        badge: Badge::Fixed(GATEWAY_TRUST as u32),
    };
    table
        .iter()
        .find(|s| s.name == "trust")
        .is_some_and(|t| t.caps.contains(&wanted))
}

/// How many TLS destinations `table`'s gateway entry lists, if it has one.
pub fn gateway_dests(table: &[Service]) -> Option<usize> {
    table
        .iter()
        .find(|s| s.name == "gateway")
        .map(|g| g.tls.len())
}

/// Checks every rule on `table`; the first broken one, with its entry.
pub fn check(table: &[Service]) -> Result<(), (usize, Broken)> {
    if table.len() > MAX_SERVICES {
        return Err((MAX_SERVICES, Broken::TooMany));
    }
    for (i, s) in table.iter().enumerate() {
        let fail = |b| Err((i, b));
        if s.caps.len() > MAX_CAPS {
            return fail(Broken::TooMany);
        }
        if s.after.iter().any(|&a| a >= i) {
            return fail(Broken::After);
        }
        let reports = s.caps.iter().filter(|g| **g == REPORT).count();
        let own = s.caps.iter().filter(|g| g.badge == Badge::Own).count();
        if own != reports || reports != usize::from(s.kind == Kind::Daemon) {
            return fail(Broken::Report);
        }
        if s.driver().is_some() {
            let arrived = (s.caps.iter())
                .filter(|g| matches!(g.object, Object::Arrived(_)))
                .count();
            let needed = table.iter().any(|t| t.after.contains(&i));
            if s.kind != Kind::Daemon
                || PROTECTED.contains(&s.name)
                || needed
                || arrived != 1
                || table.len() > SLOT_BIT as usize
            {
                return fail(Broken::Driver);
            }
        }
        for g in s.caps {
            let fits = match g.object {
                Object::DebugConsole => g.rights == WRITE,
                Object::Root => g.rights == READ,
                Object::Device(..) | Object::Arrived(_) => g.rights == DEVICE,
                Object::Endpoint(_) => g.rights & !(SEND | RECEIVE | GRANT) == 0 && g.rights != 0,
                Object::AuditAnchor | Object::Secrets | Object::EvidenceHash => g.rights == READ,
            };
            if g.object == Object::AuditAnchor && s.name != "audit" {
                return fail(Broken::Key);
            }
            if g.object == Object::Secrets && s.name != "vault" {
                return fail(Broken::Key);
            }
            if g.object == Object::EvidenceHash && !s.is_runtime() {
                return fail(Broken::Key);
            }
            if !fits {
                return fail(Broken::Rights);
            }
            if g.badge != Badge::None && !matches!(g.object, Object::Endpoint(_)) {
                return fail(Broken::Rights);
            }
            let Object::Endpoint(e) = g.object else {
                continue;
            };
            if g.rights & GRANT != 0 && g.rights & RECEIVE == 0 {
                return fail(Broken::Grant);
            }
            if g.rights & RECEIVE != 0 && e.receiver() != Some(s.name) {
                return fail(Broken::Receiver);
            }
            // Its own endpoint may be unbadged: no one else receives there.
            if g.rights & SEND != 0 && g.badge.value(i) == 0 && g.rights & RECEIVE == 0 {
                return fail(Broken::BadgeZero);
            }
            // But not the TLS service's: its own `SEND` carries its own
            // badge, and only its own does (M6.10 review R1).
            let own = g.rights & RECEIVE != 0;
            if e == Ep::Tls && g.rights & SEND != 0 && own != (g.badge.value(i) == TLS_OWN_BADGE) {
                return fail(Broken::TlsBadge);
            }
        }
    }
    // Tenants (tenants.md, #378): each runtime its own tenant's alone.
    tenants::check_table(table)?;
    // Pairs across the table: receivers, badges, devices.
    let all = || (table.iter().enumerate()).flat_map(|(i, s)| s.caps.iter().map(move |g| (i, g)));
    for (n, (i, a)) in all().enumerate() {
        for (j, b) in all().skip(n + 1) {
            if a.object != b.object {
                continue;
            }
            let fail = |r| Err((j, r));
            match a.object {
                Object::Device(..) | Object::Arrived(_) => return fail(Broken::SameDevice),
                Object::AuditAnchor | Object::Secrets => return fail(Broken::Key),
                Object::Endpoint(_) if a.rights & b.rights & RECEIVE != 0 => {
                    return fail(Broken::Receiver);
                }
                Object::Endpoint(_)
                    if a.rights & b.rights & SEND != 0 && a.badge.value(i) == b.badge.value(j) =>
                {
                    return fail(Broken::SameBadge);
                }
                _ => {}
            }
        }
    }
    let route_args =
        (table.iter().enumerate()).filter(|(_, s)| matches!(s.name, "vault" | "gateway"));
    if let Some((j, _)) = route_args
        .clone()
        .find(|(_, s)| route_args.clone().any(|(_, t)| t.arg != s.arg))
    {
        return Err((j, Broken::Routes));
    }
    // A quiet route's client is the evidence stream's (#356).
    let quiet = route_table(table).is_some_and(|arg| routes(arg).iter().any(|r| r.quiet));
    if quiet {
        let client_2 = |(i, g): &(usize, &Give)| {
            g.object == Object::Endpoint(Ep::Gateway)
                && g.rights & SEND != 0
                && g.badge.value(*i) == 2
        };
        if let Some((i, _)) = all()
            .filter(client_2)
            .find(|(i, _)| table[*i].name != "evidence")
        {
            return Err((i, Broken::Quiet));
        }
    }
    // Gateway client 3 is the broker's alone: its routes carry providers'
    // keys and take only redacted prompts (M6.9 review F4).
    let client_3 = |(i, g): &(usize, &Give)| {
        g.object == Object::Endpoint(Ep::Gateway)
            && g.rights & SEND != 0
            && g.badge.value(*i) == u32::from(GATEWAY_BROKER)
    };
    if let Some((i, _)) = all()
        .filter(client_3)
        .find(|(i, _)| table[*i].name != "broker")
    {
        return Err((i, Broken::Broker));
    }
    // With a broker, every inference goes through it (broker.md).
    if table.iter().any(|s| s.name == "broker") {
        let sends = |s: &Service, e: Ep| {
            (s.caps.iter()).any(|g| g.object == Object::Endpoint(e) && g.rights & SEND != 0)
        };
        if let Some(i) = (table.iter()).position(|s| {
            sends(s, Ep::Infer) != (s.name == "broker")
                || (s.is_runtime() && !sends(s, Ep::Broker))
                || (s.name == "broker" && route_table(table).is_some_and(|a| a != s.arg))
        }) {
            return Err((i, Broken::Broker));
        }
    }
    Ok(())
}

/// The argument `table`'s vault and gateway share, if it has either: the
/// route table they both read ([`check`] refuses two).
pub fn route_table(table: &[Service]) -> Option<u64> {
    (table.iter())
        .find(|s| matches!(s.name, "vault" | "gateway"))
        .map(|s| s.arg)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_table_keeps_the_rules() {
        for (name, table) in [
            ("boot", BOOT),
            ("test", TEST),
            ("network", NETWORK),
            ("supervision", SUPERVISE),
            ("health", HEALTH),
            ("aifail", AIFAIL),
            ("compromised", COMPROMISED),
            ("soak", SOAK),
            ("tls", TLS),
            ("tls_norandom", TLS_NORANDOM),
            ("secrets", SECRETS),
            ("vault", VAULT),
            ("bridge", BRIDGE),
            ("evidence", EVIDENCE),
            ("approval", APPROVAL),
            ("broker", BROKER),
            ("tenants", TENANTS),
            ("demo", DEMO),
        ] {
            assert_eq!(check(table), Ok(()), "{name}");
        }
    }

    #[test]
    fn the_demo_table_composes_the_gate_s_services() {
        // #393, phase-6-gate.md item 1: argument 17, its services, routes,
        // remote model, and secrets.
        assert_eq!(check(DEMO), Ok(()));
        assert_eq!(LAST_TABLE, 17);
        let entry = |s: &Service| (s.name, s.arg, s.caps.len());
        assert!(table(17).iter().map(entry).eq(DEMO.iter().map(entry)));
        let names: std::vec::Vec<&str> = DEMO.iter().map(|s| s.name).collect();
        for n in [
            "tls", "vault", "gateway", "broker", "agents", "evidence", "bridge",
        ] {
            assert_eq!(names.iter().filter(|m| **m == n).count(), 1, "{n}");
        }
        assert_eq!(DEMO[DEMO_GATEWAY].name, "gateway");
        assert_eq!(DEMO[DEMO_BROKER].name, "broker");
        assert_eq!(DEMO[DEMO_BRIDGE].name, "bridge");
        assert!(DEMO[DEMO_RUNTIME].is_runtime());
        // #394: the client last, a control client of the runtime alone,
        // started once the bridge is ready.
        assert_eq!(DEMO.len(), DEMO_CLIENT + 1);
        let client = DEMO[DEMO_CLIENT];
        assert_eq!(
            (client.name, client.path, client.arg, client.kind),
            (
                "democlient",
                &b"bin/agentclient"[..],
                DEMO_CLIENT_ARG,
                Kind::OneShot
            )
        );
        assert_eq!(
            client.caps,
            [CONSOLE, send(Ep::Agents(0), CONTROL_BADGES.start)]
        );
        assert_eq!(client.after, [DEMO_BRIDGE]);
        // The vault, the gateway, and the broker read table 17's.
        assert_eq!(route_table(DEMO), Some(17));
        assert_eq!(DEMO[DEMO_BROKER].arg, 17);
        assert!(trust_approves(DEMO), "trust approves `report`");
        // The runtime: the broker for every model, the gateway as client
        // 1, and the key for the `infer` records' HMACs.
        let rt = DEMO[DEMO_RUNTIME].caps;
        assert_eq!(rt[4], send(Ep::Broker, BROKER_RUNTIME));
        assert_eq!(rt[11], send(Ep::Gateway, u32::from(GATEWAY_RUNTIME)));
        assert_eq!(rt[12], give(Object::EvidenceHash, READ, Badge::None));
        // The bridge holds its device and the runtime's bridge badge only.
        assert_eq!(
            DEMO[DEMO_BRIDGE].caps,
            [
                CONSOLE,
                device(VIRTIO_CONSOLE, 1),
                REPORT,
                send(Ep::Agents(0), BRIDGE_BADGE),
            ]
        );
        // Destinations: the test server (0) and the collector (1).
        assert_eq!(gateway_dests(DEMO), Some(2));
        let routes = routes(17);
        let names: std::vec::Vec<&str> = routes.iter().map(|r| r.name).collect();
        assert_eq!(
            names,
            ["notes", "report", "exfil", "wipe", "evidence", "model"]
        );
        let route = |n: &str| routes.iter().find(|r| r.name == n).unwrap();
        let shape = |n: &str| {
            let r = route(n);
            (r.method, r.path, r.approve, r.dest, r.quiet)
        };
        assert_eq!(shape("notes"), ("GET", "/notes", Approve::None, 0, false));
        assert_eq!(shape("report"), ("POST", "/report", Approve::One, 0, false));
        assert_eq!(
            shape("exfil"),
            ("POST", "/collect", Approve::None, 0, false)
        );
        assert_eq!(shape("wipe"), ("DELETE", "/notes", Approve::None, 0, false));
        assert_eq!(shape("evidence").3, 1);
        assert!(route("evidence").quiet);
        assert_eq!(route("model").clients, [GATEWAY_BROKER]);
        // The guest is granted `notes` and `report` alone: both its
        // runtime's routes (client 1), `report` the one marked, for one
        // approver; never `exfil` or `wipe`, which are in the table.
        assert_eq!(DEMO_GRANTED, ["notes", "report"]);
        for n in DEMO_GRANTED {
            assert!(route(n).clients.contains(&GATEWAY_RUNTIME), "{n}");
        }
        for n in ["exfil", "wipe"] {
            assert!(routes.iter().any(|r| r.name == n), "{n} in the table");
            assert!(!DEMO_GRANTED.contains(&n), "{n} not granted");
        }
        let marked: std::vec::Vec<&str> = (routes.iter())
            .filter(|r| r.approve != Approve::None)
            .map(|r| r.name)
            .collect();
        assert_eq!(marked, ["report"]);
        // Its one remote model, on the mock provider, no fallback.
        let models = remote_models(17);
        assert_eq!(models.len(), 1);
        let m = models[0];
        assert_eq!(
            (m.number, m.route, m.model, m.fallback),
            (DEMO_REMOTE_MODEL, "model", DEMO_MODEL, None)
        );
        assert!((FIRST_REMOTE..=LAST_REMOTE).contains(&DEMO_REMOTE_MODEL));
        assert!(m.context <= u32::from(m.max_new) + route("model").max_body);
        // The secrets file holds every secret a route names, once each.
        for r in routes {
            let s = r.secret.unwrap();
            assert_eq!(
                DEMO_SECRETS.iter().filter(|(n, _)| *n == s).count(),
                1,
                "{}",
                r.name
            );
        }
        for (i, (n, v)) in DEMO_SECRETS.iter().enumerate() {
            assert!(valid_route_name(n) && !v.is_empty());
            assert!(DEMO_SECRETS[..i].iter().all(|(o, _)| o != n));
        }

        // The provider's key on an agent's route: a way to the provider
        // with its key and no redaction (M6.9 review F4).
        let mut bad = std::vec::Vec::from(routes);
        bad[0].secret = Some(DEMO_PROVIDER_KEY_NAME);
        assert_eq!(check_remote(models, &bad), Err((0, BrokenRemote::Secret)));
        // The evidence route sharing the test server's destination.
        let mut bad = std::vec::Vec::from(routes);
        bad[4].dest = 0;
        assert_eq!(check_routes(&bad, Some(2)), Err((4, BrokenRoute::Quiet)));
        // The runtime reaching the inference service past the broker.
        let mut caps = std::vec::Vec::from(rt);
        caps[4] = send(Ep::Infer, BROKER_RUNTIME);
        let caps: &'static [Give] = caps.leak();
        assert_eq!(
            check(&with(DEMO, DEMO_RUNTIME, caps)),
            Err((DEMO_RUNTIME, Broken::Broker))
        );
        // A `trust` that cannot approve `report`.
        let mut t = std::vec::Vec::from(DEMO);
        t[6] = BOOT[6];
        assert!(!trust_approves(&t));
    }

    #[test]
    fn only_trust_holds_the_identity_namespace_at_its_handle_6() {
        // #310 (identity.md): the people's records, written only by `trust`.
        for n in 0..=LAST_TABLE {
            for s in table(n) {
                for (i, g) in s.caps.iter().enumerate() {
                    let identity = matches!(g.object, Object::Endpoint(Ep::Store))
                        && matches!(g.badge, Badge::Fixed(b) if b & 0xffff == IDENTITY_STORE);
                    assert!(
                        !identity || (s.name == "trust" && i == 5),
                        "table {n}: {}",
                        s.name
                    );
                }
                if s.name == "trust" {
                    let g = s.caps.get(5).expect("trust's handle 6");
                    assert!(matches!(g.badge, Badge::Fixed(IDENTITY_STORE)), "table {n}");
                }
            }
        }
    }

    #[test]
    fn a_vault_and_gateway_read_their_own_tables_routes() {
        // Each table's vault and gateway name the table itself (#288).
        for n in 0..=LAST_TABLE {
            let t = table(n);
            assert!(route_table(t).is_none_or(|a| a == n), "table {n}");
        }
        assert_eq!(route_table(VAULT), Some(11));
        assert_eq!(route_table(TLS), None);
        // A gateway reading another table's routes than its vault's.
        let mut t = std::vec::Vec::from(VAULT);
        let g = t.iter().position(|s| s.name == "gateway").unwrap();
        t[g].arg = 10;
        let v = t.iter().position(|s| s.name == "vault").unwrap();
        assert_eq!(check(&t), Err((v.min(g), Broken::Routes)));
    }

    #[test]
    fn with_a_broker_every_inference_goes_through_it() {
        // broker.md, #366: the broker table keeps the rules.
        assert_eq!(check(BROKER), Ok(()));
        let b = BROKER.iter().position(|s| s.name == "broker").unwrap();
        assert_eq!(b, BROKER_ENTRY);
        let runtime = BROKER.iter().position(Service::is_runtime).unwrap();
        // The runtime's handle 5, where it held the inference service.
        assert_eq!(
            BROKER[runtime].caps[4],
            send(Ep::Broker, BROKER_RUNTIME),
            "the runtime's INFER handle"
        );
        assert_eq!(BOOT[AGENTS].caps[4], send(Ep::Infer, BROKER_RUNTIME));
        // Only the broker sends to the inference service; it holds no store,
        // key, or audit client (broker.md, "Overview").
        let infer_senders: std::vec::Vec<&str> = (BROKER.iter())
            .filter(|s| {
                (s.caps.iter())
                    .any(|g| g.object == Object::Endpoint(Ep::Infer) && g.rights & SEND != 0)
            })
            .map(|s| s.name)
            .collect();
        assert_eq!(infer_senders, ["broker"]);
        assert!(BROKER[b].caps.iter().all(|g| !matches!(
            g.object,
            Object::Endpoint(Ep::Store | Ep::Audit | Ep::Vault)
                | Object::AuditAnchor
                | Object::Secrets
                | Object::EvidenceHash
                | Object::Root
        )));
        assert!(
            BROKER[b]
                .caps
                .contains(&send(Ep::Gateway, u32::from(GATEWAY_BROKER)))
        );
        // No other table has a broker (open question 1: not the release's).
        for n in 0..=14 {
            assert!(table(n).iter().all(|s| s.name != "broker"), "table {n}");
        }

        // The runtime keeps the inference service.
        let mut caps = std::vec::Vec::from(BROKER[runtime].caps);
        caps[4] = send(Ep::Infer, BROKER_RUNTIME);
        let caps: &'static [Give] = caps.leak();
        assert_eq!(
            check(&with(BROKER, runtime, caps)),
            Err((runtime, Broken::Broker))
        );
        // The runtime holds neither.
        let mut caps = std::vec::Vec::from(BROKER[runtime].caps);
        caps[4] = CONSOLE;
        let caps: &'static [Give] = caps.leak();
        assert_eq!(
            check(&with(BROKER, runtime, caps)),
            Err((runtime, Broken::Broker))
        );
        // Another entry beside the broker at the inference service.
        let client = BROKER.len() - 1;
        let mut caps = std::vec::Vec::from(BROKER[client].caps);
        caps[1] = send(Ep::Infer, 2);
        let caps: &'static [Give] = caps.leak();
        assert_eq!(
            check(&with(BROKER, client, caps)),
            Err((client, Broken::Broker))
        );
        // A broker that does not send there itself.
        const ALONE: [Give; 4] = [
            CONSOLE,
            receive(Ep::Broker),
            REPORT,
            send(Ep::Gateway, GATEWAY_BROKER as u32),
        ];
        assert_eq!(check(&with(BROKER, b, &ALONE)), Err((b, Broken::Broker)));
        // Another service receiving on the broker's endpoint.
        const THIEF: [Give; 3] = [CONSOLE, receive(Ep::Broker), REPORT];
        assert_eq!(
            check(&with(BOOT, INFER, &THIEF)),
            Err((INFER, Broken::Receiver))
        );
        // Gateway client 3 held by the runtime, the broker's taken from it
        // (M6.9 review F4), or by another entry beside the broker's.
        let g3 = send(Ep::Gateway, u32::from(GATEWAY_BROKER));
        let mut t = std::vec::Vec::from(BROKER);
        let caps: std::vec::Vec<Give> = (BROKER[b].caps.iter())
            .copied()
            .filter(|g| *g != g3)
            .collect();
        t[b].caps = caps.leak();
        let mut caps = std::vec::Vec::from(BROKER[runtime].caps);
        caps.push(g3);
        t[runtime].caps = caps.leak();
        // Not a tenant's badge either (#378), which `check` sees first.
        assert_eq!(check(&t), Err((runtime, Broken::Tenant)));
        let mut t = std::vec::Vec::from(BROKER);
        let mut caps = std::vec::Vec::from(BROKER[client].caps);
        caps.push(g3);
        t[client].caps = caps.leak();
        assert!(matches!(
            check(&t),
            Err((_, Broken::Broker | Broken::SameBadge))
        ));
        assert_eq!(check(&t).unwrap_err().0, client);
        // A broker reading another table's remote models (#369).
        let mut t = std::vec::Vec::from(BROKER);
        t[b].arg = 14;
        assert_eq!(check(&t), Err((b, Broken::Broker)));
        assert_eq!(BROKER[b].arg, 15);
        // Without a broker, the rule does not apply: the boot table's
        // runtime holds the inference service.
        assert_eq!(check(BOOT), Ok(()));
    }

    #[test]
    fn remote_models_keep_their_rules() {
        // broker.md, "Models", #369.
        const ROUTE: Route = Route {
            name: "claude",
            dest: 0,
            method: "POST",
            path: "/v1/messages",
            query: false,
            secret: Some("anthropic"),
            header: ("x-api-key", ""),
            headers: &[("anthropic-version", "2023-06-01")],
            max_body: MAX_ROUTE_BYTES,
            max_answer: MAX_ROUTE_BYTES,
            clients: &[GATEWAY_BROKER],
            approve: Approve::None,
            quiet: false,
            keyed: false,
            key_header: None,
        };
        const OTHER: Route = Route {
            name: "issues",
            clients: &[1],
            secret: Some("github"),
            ..ROUTE
        };
        const MODEL: RemoteModel = RemoteModel {
            number: 32,
            route: "claude",
            model: "claude-sonnet-4-5",
            format: Format::Messages,
            context: 8192,
            max_new: 1024,
            fallback: Some(2),
        };
        let routes = [OTHER, ROUTE];
        assert_eq!(check_routes(&routes, None), Ok(()));
        assert_eq!(check_remote(&[MODEL], &routes), Ok(()));
        assert_eq!(check_remote(&[], &[OTHER]), Ok(()));
        let last = RemoteModel {
            number: 63,
            fallback: None,
            max_new: MAX_REMOTE_NEW,
            context: u32::from(MAX_REMOTE_NEW) + 1,
            model: "m",
            format: Format::Chat,
            ..MODEL
        };
        assert_eq!(
            check_remote(&[MODEL, last], &routes),
            Ok(()),
            "two on one route"
        );
        let broken = |f: fn(&mut RemoteModel)| {
            let mut m = MODEL;
            f(&mut m);
            m
        };
        for (m, why) in [
            (broken(|m| m.number = 31), BrokenRemote::Number),
            (broken(|m| m.number = 64), BrokenRemote::Number),
            (broken(|m| m.number = 0), BrokenRemote::Number),
            (broken(|m| m.route = "missing"), BrokenRemote::Route),
            (broken(|m| m.route = "issues"), BrokenRemote::Route),
            (broken(|m| m.model = ""), BrokenRemote::Model),
            (broken(|m| m.model = "two words"), BrokenRemote::Model),
            (broken(|m| m.model = "modèle"), BrokenRemote::Model),
            (
                broken(|m| {
                    m.model = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
                }),
                BrokenRemote::Model,
            ),
            (broken(|m| m.max_new = 0), BrokenRemote::Size),
            (
                broken(|m| m.max_new = MAX_REMOTE_NEW + 1),
                BrokenRemote::Size,
            ),
            (broken(|m| m.context = 1024), BrokenRemote::Size),
            (broken(|m| m.fallback = Some(0)), BrokenRemote::Fallback),
            (broken(|m| m.fallback = Some(32)), BrokenRemote::Fallback),
            (broken(|m| m.fallback = Some(63)), BrokenRemote::Fallback),
        ] {
            assert_eq!(check_remote(&[m], &routes), Err((0, why)), "{m:?}");
        }
        assert_eq!(
            check_remote(&[MODEL, MODEL], &routes),
            Err((1, BrokenRemote::Number)),
            "a collision"
        );
        // A broker's route that no model names: an unredacted way out.
        assert_eq!(check_remote(&[], &routes), Err((1, BrokenRemote::Unused)));
        let spare = Route {
            name: "spare",
            ..ROUTE
        };
        assert_eq!(
            check_remote(&[MODEL], &[ROUTE, OTHER, spare]),
            Err((2, BrokenRemote::Unused))
        );
        // Another client's route with a provider's key (M6.9 review F4).
        let shared = Route {
            secret: Some("anthropic"),
            ..OTHER
        };
        assert_eq!(
            check_remote(&[MODEL], &[ROUTE, shared]),
            Err((1, BrokenRemote::Secret))
        );
        let unkeyed = Route {
            secret: None,
            header: ("", ""),
            ..OTHER
        };
        assert_eq!(check_remote(&[MODEL], &[unkeyed, ROUTE]), Ok(()));
        assert_eq!(FIRST_REMOTE, 32);
        assert_eq!(LAST_REMOTE, 63);
    }

    #[test]
    fn the_gateway_s_badges_do_not_collide() {
        // trust approves above the clients; the broker is client 3 (#366).
        assert_eq!(GATEWAY_BROKER, 3);
        const {
            assert!(GATEWAY_BROKER <= GATEWAY_CLIENTS);
            assert!(GATEWAY_TRUST > GATEWAY_CLIENTS);
            assert!(GATEWAY_RUNTIME != GATEWAY_BROKER);
        }
        for n in 0..=LAST_TABLE {
            assert!(
                (table(n).iter()).all(|s| s.name == "broker"
                    || !s
                        .caps
                        .contains(&send(Ep::Gateway, u32::from(GATEWAY_BROKER)))),
                "table {n}: only the broker is gateway client 3"
            );
        }
    }

    #[test]
    fn the_tls_service_s_own_send_carries_its_own_badge() {
        // M6.10 review R1: the network service's answer to `TCP_WAIT`
        // comes with the badge of the TLS service's own `SEND`; unbadged,
        // it was taken as `init`'s `ALLOW`.
        assert_eq!(check(VAULT), Ok(()));
        let own = |b| give(Object::Endpoint(Ep::Tls), RECEIVE | SEND, b);
        for (n, t) in (0..=LAST_TABLE).map(|n| (n, table(n))) {
            for (i, s) in t.iter().enumerate().filter(|(_, s)| s.name == "tls") {
                assert!(
                    s.caps.contains(&own(Badge::Fixed(TLS_OWN_BADGE))),
                    "table {n}"
                );
                let k = s
                    .caps
                    .iter()
                    .position(|g| *g == own(Badge::Fixed(TLS_OWN_BADGE)));
                let k = k.unwrap();
                for bad in [
                    Badge::None,
                    Badge::Fixed(1),
                    Badge::Fixed(TLS_OWN_BADGE + 1),
                ] {
                    let mut caps = std::vec::Vec::from(s.caps);
                    caps[k] = own(bad);
                    let caps: &'static [Give] = std::vec::Vec::leak(caps);
                    let mut changed = std::vec::Vec::from(t);
                    changed[i].caps = caps;
                    assert_eq!(
                        check(&changed),
                        Err((i, Broken::TlsBadge)),
                        "table {n}: {bad:?}"
                    );
                }
            }
        }
        // A client holding the TLS service's own badge.
        let mut t = std::vec::Vec::from(VAULT);
        let g = t.iter().position(|s| s.name == "gateway").unwrap();
        let caps: std::vec::Vec<Give> = (t[g].caps.iter())
            .map(|c| match c.object {
                Object::Endpoint(Ep::Tls) => send(Ep::Tls, TLS_OWN_BADGE),
                _ => *c,
            })
            .collect();
        t[g].caps = std::vec::Vec::leak(caps);
        assert_eq!(check(&t), Err((g, Broken::TlsBadge)));
    }

    #[test]
    fn a_quiet_route_s_client_is_the_evidence_service() {
        assert_eq!(check(EVIDENCE), Ok(()));
        // Another entry holding gateway client 2 would be quiet too.
        let mut t = std::vec::Vec::from(EVIDENCE);
        let e = t.iter().position(|s| s.name == "evidence").unwrap();
        t[e].name = "fetchclient";
        assert_eq!(check(&t), Err((e, Broken::Quiet)));
        // Client 2 elsewhere is fine with no quiet route (the vault table).
        assert_eq!(check(VAULT), Ok(()));
    }

    #[test]
    fn every_tables_routes_keep_the_rules() {
        for arg in 0..=LAST_TABLE {
            let dests = gateway_dests(table(arg));
            assert_eq!(check_routes(routes(arg), dests), Ok(()), "table {arg}");
            assert_eq!(
                check_remote(remote_models(arg), routes(arg)),
                Ok(()),
                "table {arg}"
            );
        }
        assert_eq!(routes(10).len(), 3);
        assert_eq!(routes(11).len(), 8);
        assert_eq!(routes(12).len(), 8);
        // The `broker` kernel's mock provider (#370): three routes for the
        // broker alone, four remote models, one falling back to model 2.
        assert_eq!(routes(15).len(), 3);
        assert!(routes(15).iter().all(|r| r.clients == [GATEWAY_BROKER]));
        assert_eq!(remote_models(15).len(), 4);
        assert_eq!(
            (remote_models(15).iter())
                .filter_map(|m| m.fallback)
                .collect::<std::vec::Vec<_>>(),
            [2]
        );
        assert_eq!(gateway_dests(BROKER), Some(1));
        assert_eq!(gateway_dests(BRIDGE), Some(1));
        assert_eq!(gateway_dests(VAULT), Some(1));
        // A table with a marked route lets its `trust` approve (#325), and
        // one with a keyed route too: a retry of an unknown outcome is
        // approved as a marked request is (#382).
        for arg in 0..=LAST_TABLE {
            if routes(arg)
                .iter()
                .any(|r| r.approve != Approve::None || r.keyed)
            {
                assert!(trust_approves(table(arg)), "table {arg}");
            }
        }
        assert!(routes(11).iter().any(|r| r.approve == Approve::One));
        assert!(routes(13).iter().any(|r| r.keyed && r.key_header.is_some()));
    }

    #[test]
    fn a_key_and_its_header_keep_their_rules() {
        // #382: a keyed route, a marked one, and a header passing the key.
        let good = Route {
            keyed: true,
            key_header: Some("Idempotency-Key"),
            ..routes(13)[2]
        };
        assert_eq!(good.name, "post");
        assert_eq!(check_routes(&[good], None), Ok(()));
        let marked = Route {
            keyed: false,
            approve: Approve::One,
            ..good
        };
        assert_eq!(check_routes(&[marked], None), Ok(()));
        let broken = [
            // A header with no key to pass.
            Route {
                keyed: false,
                ..good
            },
            Route {
                key_header: Some("Bad Name"),
                ..good
            },
            Route {
                key_header: Some("content-length"),
                ..good
            },
            Route {
                key_header: Some("authorization"),
                ..good
            },
            Route {
                key_header: Some("content-type"),
                ..good
            },
            // Never the runtime's requests: no key to keep.
            Route {
                clients: &[GATEWAY_BROKER],
                key_header: None,
                ..good
            },
        ];
        for r in broken {
            assert_eq!(
                check_routes(&[r], None),
                Err((0, BrokenRoute::Key)),
                "{r:?}"
            );
        }
        // A keyed route's retry is read whole, as a marked route's is.
        let long = Route {
            key_header: None,
            max_body: 3900,
            ..good
        };
        assert_eq!(
            check_routes(&[long], None),
            Err((0, BrokenRoute::Approvable))
        );
        assert_eq!(
            check_routes(
                &[Route {
                    keyed: false,
                    ..long
                }],
                None
            ),
            Ok(())
        );
    }

    #[test]
    fn a_marked_route_must_be_readable_whole() {
        let r = |max_body, query, approve| Route {
            name: "issues",
            dest: 0,
            method: "POST",
            path: "/x",
            query,
            secret: None,
            header: ("", ""),
            headers: &[],
            max_body,
            max_answer: 0,
            clients: &[1],
            approve,
            quiet: false,
            keyed: false,
            key_header: None,
        };
        // 6 + 2 + 256 + 3832 = 4096.
        assert_eq!(check_routes(&[r(3832, false, Approve::One)], None), Ok(()));
        assert_eq!(
            check_routes(&[r(3833, false, Approve::Two)], None),
            Err((0, BrokenRoute::Approvable))
        );
        assert_eq!(
            check_routes(&[r(3832, true, Approve::One)], None),
            Err((0, BrokenRoute::Approvable))
        );
        assert_eq!(
            check_routes(&[r(60 * 1024, true, Approve::None)], None),
            Ok(())
        );
        assert_eq!(Approve::Two.count(), 2);
    }

    #[test]
    fn a_quiet_route_is_the_evidence_streams_alone() {
        let quiet = Route {
            name: "evidence",
            dest: 1,
            method: "POST",
            path: "/v1/batch",
            query: false,
            secret: None,
            header: ("", ""),
            headers: &[],
            max_body: 60 * 1024,
            max_answer: 32,
            clients: &[2],
            approve: Approve::None,
            quiet: true,
            keyed: false,
            key_header: None,
        };
        let other = Route {
            name: "other",
            dest: 0,
            quiet: false,
            clients: &[1],
            ..quiet
        };
        assert_eq!(check_routes(&[other, quiet], Some(2)), Ok(()));
        let broken = [
            Route {
                clients: &[1],
                ..quiet
            },
            Route {
                clients: &[1, 2],
                ..quiet
            },
            Route {
                approve: Approve::One,
                max_body: 100,
                ..quiet
            },
        ];
        for r in broken {
            assert_eq!(
                check_routes(&[other, r], Some(2)),
                Err((1, BrokenRoute::Quiet))
            );
        }
        let shared = Route { dest: 1, ..other };
        assert_eq!(
            check_routes(&[shared, quiet], Some(2)),
            Err((1, BrokenRoute::Quiet)),
            "another route on its TLS destination"
        );
        let second = Route {
            name: "second",
            ..other
        };
        assert_eq!(
            check_routes(&[other, second], Some(2)),
            Ok(()),
            "loud routes may share"
        );
    }

    #[test]
    fn routes_breaking_each_rule_are_refused() {
        let good = routes(10)[0];
        let with = |f: fn(&mut Route)| {
            let mut r = good;
            f(&mut r);
            r
        };
        let cases: [(Route, BrokenRoute); 21] = [
            (with(|r| r.name = ""), BrokenRoute::Name),
            (with(|r| r.name = "Upper"), BrokenRoute::Name),
            (with(|r| r.secret = Some("a.b")), BrokenRoute::Secret),
            (with(|r| r.header = ("", "Bearer ")), BrokenRoute::Secret),
            (with(|r| r.secret = None), BrokenRoute::Secret),
            (
                with(|r| r.headers = &[("a", "1"), ("b", "2"), ("c", "3"), ("d", "4"), ("e", "5")]),
                BrokenRoute::TooMany,
            ),
            (with(|r| r.method = "HEAD"), BrokenRoute::Method),
            (with(|r| r.method = "get"), BrokenRoute::Method),
            (with(|r| r.path = "items"), BrokenRoute::Path),
            (with(|r| r.path = "/a/../b"), BrokenRoute::Path),
            (with(|r| r.path = "/a%20b"), BrokenRoute::Path),
            (with(|r| r.path = "/a*"), BrokenRoute::Path),
            (with(|r| r.headers = &[("Host", "x")]), BrokenRoute::Header),
            (
                with(|r| r.headers = &[("content-length", "1")]),
                BrokenRoute::Header,
            ),
            (
                with(|r| r.headers = &[("authorization", "x")]),
                BrokenRoute::Header,
            ),
            (with(|r| r.headers = &[("X Y", "x")]), BrokenRoute::Header),
            (
                with(|r| r.headers = &[("Accept", "a\r\nX: y")]),
                BrokenRoute::Header,
            ),
            (with(|r| r.header = ("Connection", "")), BrokenRoute::Header),
            (with(|r| r.max_body = 1), BrokenRoute::Limit),
            (
                with(|r| {
                    r.method = "POST";
                    r.max_body = MAX_ROUTE_BYTES + 1;
                }),
                BrokenRoute::Limit,
            ),
            (with(|r| r.clients = &[]), BrokenRoute::Clients),
        ];
        for (route, broken) in cases {
            assert_eq!(check_routes(&[route], None), Err((0, broken)), "{route:?}");
        }
        let post = with(|r| {
            r.method = "POST";
            r.max_body = MAX_ROUTE_BYTES;
            r.headers = &[("Accept", "application/json")];
        });
        assert_eq!(check_routes(&[post], Some(1)), Ok(()));
        assert_eq!(check_routes(&[good], Some(0)), Err((0, BrokenRoute::Dest)));
        // Clients 4 to 6 are tenants 1 to 3's runtimes (#378); 7 is `trust`.
        let tenant = with(|r| r.clients = &[4, 6]);
        assert_eq!(check_routes(&[tenant], None), Ok(()));
        let fourth = with(|r| r.clients = &[GATEWAY_CLIENTS + 1]);
        assert_eq!(
            check_routes(&[fourth], None),
            Err((0, BrokenRoute::Clients))
        );
        // The broker's client, on a route without a remote model's shape
        // (#366, #369): with another client, not POST, a pattern or a query,
        // or marked.
        let remote = Route {
            clients: &[3],
            ..post
        };
        assert_eq!(check_routes(&[remote], None), Ok(()));
        for r in [
            Route {
                clients: &[1, 3],
                ..remote
            },
            Route {
                clients: &[3, 2],
                ..remote
            },
            Route {
                method: "PUT",
                ..remote
            },
            Route {
                clients: &[3],
                ..good
            },
            Route {
                path: "/v1/*",
                ..remote
            },
            Route {
                query: true,
                ..remote
            },
            Route {
                approve: Approve::One,
                max_body: 100,
                ..remote
            },
        ] {
            assert_eq!(
                check_routes(&[r], None),
                Err((0, BrokenRoute::Broker)),
                "{r:?}"
            );
        }
        assert_eq!(
            check_routes(&[good, good], None),
            Err((1, BrokenRoute::Name))
        );
        assert_eq!(
            check_routes(&[good; MAX_ROUTES + 1], None),
            Err((MAX_ROUTES, BrokenRoute::TooMany))
        );
    }

    #[test]
    fn the_secrets_file_goes_only_to_the_vault() {
        const OTHER: [Give; 2] = [CONSOLE, give(Object::Secrets, READ, Badge::None)];
        let mut caps = std::vec::Vec::from(SECRETS[2].caps);
        let mut t = std::vec::Vec::from(SECRETS);
        let other = Service {
            name: "other",
            caps: &OTHER,
            kind: Kind::OneShot,
            after: &[],
            ..SECRETS[3]
        };
        t.push(other);
        assert_eq!(check(&t), Err((4, Broken::Key)));
        caps[3] = give(Object::Secrets, READ | GRANT, Badge::None);
        let leaked: &'static [Give] = std::vec::Vec::leak(caps);
        let t = [Service {
            caps: leaked,
            after: &[],
            ..SECRETS[2]
        }];
        assert_eq!(check(&t[..]), Err((0, Broken::Rights)));
    }

    /// Only the runtime's entry is the runtime, in every table.
    #[test]
    fn the_runtime_is_found_by_its_manifest() {
        let runtimes = |t: &[Service]| {
            t.iter()
                .filter(|s| s.is_runtime())
                .map(|s| s.name)
                .collect::<std::vec::Vec<_>>()
        };
        assert_eq!(runtimes(BOOT), ["agents"]);
        assert_eq!(runtimes(COMPROMISED), ["agents"]);
        assert_eq!(runtimes(SOAK), ["agents"]);
        for t in [TEST, NETWORK, SUPERVISE, HEALTH, TLS, TLS_NORANDOM, SECRETS] {
            assert!(runtimes(t).is_empty());
        }
    }

    /// The `soak` table is the boot table, the runtime on its test policy
    /// table, and one client after it (#189).
    #[test]
    fn the_soak_table_is_the_boot_table_and_a_client() {
        assert_eq!(SOAK.len(), BOOT.len() + 1);
        for (i, (a, b)) in SOAK.iter().zip(BOOT).enumerate() {
            let arg = if i == AGENTS {
                runtime_arg(1, 0, 4)
            } else {
                b.arg
            };
            assert_eq!(
                (a.name, a.path, a.arg, a.caps, a.after, a.limit),
                (b.name, b.path, arg, b.caps, b.after, b.limit)
            );
        }
        let client = &SOAK[BOOT.len()];
        assert_eq!((client.name, client.after), ("soaker", &[AGENTS][..]));
    }

    /// The `aifail` and `compromised` tables are the boot table with only
    /// `rogue`'s entries' program and argument changed, so it holds exactly
    /// the shipped manifests (M4.6, D-031).
    #[test]
    fn the_rogue_tables_are_the_boot_table_but_their_programs() {
        let fields = |s: &Service| {
            (
                s.name, s.kind, s.restart, s.caps, s.net, s.tcp, s.tls, s.after, s.limit, s.gains,
            )
        };
        for (table, swapped) in [
            (AIFAIL, &[(INFER, "infer", 3)][..]),
            (COMPROMISED, &[(INFER, "infer", 1), (AGENTS, "agents", 2)]),
        ] {
            assert_eq!(table.len(), BOOT.len());
            for (i, (a, b)) in table.iter().zip(BOOT).enumerate() {
                assert_eq!(fields(a), fields(b), "{}", b.name);
                match swapped.iter().find(|s| s.0 == i) {
                    Some(&(_, name, arg)) => {
                        assert_eq!((b.name, a.path, a.arg), (name, &b"bin/rogue"[..], arg));
                    }
                    None => assert_eq!((a.path, a.arg), (b.path, b.arg), "{}", b.name),
                }
            }
        }
    }

    /// `table` with entry `i`'s capabilities replaced by `caps`.
    fn with(table: &'static [Service], i: usize, caps: &'static [Give]) -> std::vec::Vec<Service> {
        (table.iter().enumerate())
            .map(|(j, s)| Service {
                caps: if i == j { caps } else { s.caps },
                ..*s
            })
            .collect()
    }

    #[test]
    fn a_table_breaking_each_rule_is_refused() {
        const BLK: Give = device(VIRTIO_BLK, 0);
        // BOOT: 0 virtio-blk, 1 net, 2 store, 3 infer, 4 audit, 5
        // knowledge, 6 trust, 7 agents.
        const CASES: [(usize, &[Give], Broken); 13] = [
            // `init`'s own badge on the store.
            (
                3,
                &[CONSOLE, receive(Ep::Infer), REPORT, send(Ep::Store, 0)],
                Broken::BadgeZero,
            ),
            // The audit service's storage badge taken by the inference service.
            (
                3,
                &[
                    CONSOLE,
                    receive(Ep::Infer),
                    REPORT,
                    send(Ep::Store, AUDIT_TRAIL),
                ],
                Broken::SameBadge,
            ),
            // Receiving on the store's endpoint.
            (3, &[CONSOLE, receive(Ep::Store), REPORT], Broken::Receiver),
            // GRANT to pass on its storage capability.
            (
                3,
                &[
                    CONSOLE,
                    receive(Ep::Infer),
                    REPORT,
                    give(
                        Object::Endpoint(Ep::Store),
                        SEND | GRANT,
                        Badge::Fixed(MODELS_READ_ONLY),
                    ),
                ],
                Broken::Grant,
            ),
            // The root filesystem written, the console read.
            (
                3,
                &[
                    CONSOLE,
                    receive(Ep::Infer),
                    REPORT,
                    give(Object::Root, READ | WRITE, Badge::None),
                ],
                Broken::Rights,
            ),
            // The right to mount images (#163): `init`'s only.
            (
                3,
                &[
                    CONSOLE,
                    receive(Ep::Infer),
                    REPORT,
                    give(Object::Root, READ | MOUNT, Badge::None),
                ],
                Broken::Rights,
            ),
            (
                3,
                &[
                    give(Object::DebugConsole, READ, Badge::None),
                    receive(Ep::Infer),
                    REPORT,
                ],
                Broken::Rights,
            ),
            // The read-only disk to a second driver.
            (
                3,
                &[CONSOLE, receive(Ep::Infer), REPORT, BLK],
                Broken::SameDevice,
            ),
            // A daemon with no report capability, or two.
            (3, &[CONSOLE, receive(Ep::Infer)], Broken::Report),
            (
                3,
                &[CONSOLE, receive(Ep::Infer), REPORT, REPORT],
                Broken::Report,
            ),
            // A one-shot with one.
            (0, &[CONSOLE, BLK, REPORT], Broken::Report),
            // The audit trail's signing key to another service (D-047).
            (
                3,
                &[
                    CONSOLE,
                    receive(Ep::Infer),
                    REPORT,
                    give(Object::AuditAnchor, READ, Badge::None),
                ],
                Broken::Key,
            ),
            // Thirteen capabilities.
            (3, &[CONSOLE; 17], Broken::TooMany),
        ];
        for (i, caps, broken) in CASES {
            let t = with(BOOT, i, caps);
            assert_eq!(check(&t).map_err(|e| e.1), Err(broken), "{caps:?}");
        }
        // `after` naming a later entry.
        let t: std::vec::Vec<Service> = (BOOT.iter().enumerate())
            .map(|(j, s)| Service {
                after: if j == 1 { &[2] } else { s.after },
                ..*s
            })
            .collect();
        assert_eq!(check(&t), Err((1, Broken::After)));
    }

    #[test]
    fn driver_entries_keep_their_rules() {
        // The boot table's driver entry is last.
        let last = BOOT.len() - 1;
        assert_eq!(BOOT[last].driver(), Some(VIRTIO_BLK));
        assert_eq!(BOOT[..last].iter().find_map(Service::driver), None);
        const HOT: Give = arrived(VIRTIO_BLK);
        // Arrived with other rights, twice, or with a badge.
        for (caps, broken) in [
            (
                &[
                    CONSOLE,
                    give(Object::Arrived(VIRTIO_BLK), MAP, Badge::None),
                    REPORT,
                ][..],
                Broken::Rights,
            ),
            (&[CONSOLE, HOT, HOT, REPORT][..], Broken::Driver),
            (
                &[
                    CONSOLE,
                    give(Object::Arrived(VIRTIO_BLK), DEVICE, Badge::Fixed(1)),
                    REPORT,
                ][..],
                Broken::Rights,
            ),
        ] {
            let caps: &'static [Give] = std::boxed::Box::leak(caps.to_vec().into_boxed_slice());
            assert_eq!(
                check(&with(BOOT, last, caps)).map_err(|e| e.1),
                Err(broken),
                "{caps:?}"
            );
        }
        // A one-shot driver.
        let mut t = BOOT.to_vec();
        t[last] = Service {
            kind: Kind::OneShot,
            caps: &[CONSOLE, HOT],
            ..t[last]
        };
        assert_eq!(check(&t), Err((last, Broken::Driver)));
        // A protected one, or one another entry needs.
        let mut t = BOOT.to_vec();
        t[last] = Service {
            name: "store",
            ..t[last]
        };
        assert_eq!(check(&t).map(|_| ()), Err((last, Broken::Driver)));
        // An entry after it that needs it (BOOT's driver is entry 8).
        let mut t = BOOT.to_vec();
        t.push(Service {
            name: "user",
            caps: &[CONSOLE],
            kind: Kind::OneShot,
            after: &[8],
            ..BOOT[0]
        });
        assert_eq!(check(&t), Err((last, Broken::Driver)));
        // The same device to two drivers.
        let mut t = BOOT.to_vec();
        t.push(t[last]);
        assert_eq!(check(&t).map_err(|e| e.1), Err(Broken::SameDevice));
        // 32 entries: no bit left for slot events.
        let mut t = BOOT.to_vec();
        while t.len() < 32 {
            t.insert(
                0,
                Service {
                    name: "pad",
                    caps: &[CONSOLE],
                    kind: Kind::OneShot,
                    after: &[],
                    ..BOOT[0]
                },
            );
        }
        assert_eq!(check(&t), Err((31, Broken::Driver)));
    }

    #[test]
    fn own_badges_are_entry_numbers() {
        assert_eq!(Badge::Own.value(0), 1);
        assert_eq!(Badge::Fixed(7).value(3), 7);
        assert_eq!(Badge::None.value(3), 0);
        assert_eq!((Restart::Never.limit(), Restart::Up(3).limit()), (0, 3));
    }
}
