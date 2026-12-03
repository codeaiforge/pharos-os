//! Tenants (tenants.md, D-042, #378): one agent runtime per tenant, each
//! with its own endpoint ([`Ep::Agents`]) and its own badge at every
//! shared service ([`TENANT_BADGES`]). A table's tenants are compiled
//! beside its routes ([`tenants`]); [`runtime`] makes a tenant's entry,
//! and [`check_tenants`] and [`crate::check`] keep the rules.

use crate::rights::{GRANT, READ, RECEIVE, SEND};
use crate::{
    AGENTS_LIMIT, Badge, CONSOLE, Ep, Gain, Give, Kind, Object, REPORT, ROOT, RUNTIME_PATH,
    Restart, Service, give, send,
};

/// Most tenants in a table: one runtime each, on `Ep::Agents(0)` to
/// `Ep::Agents(3)`.
pub const MAX_TENANTS: usize = 4;
/// Most agents a tenant runs at once: its runtime's slots
/// (`pharos_proto::agents::SLOTS`).
pub const MAX_RUNNING: u8 = 16;
/// A tenant's `running` unless its table says otherwise
/// (`pharos_proto::agents::DEFAULT_RUNNING`).
pub const DEFAULT_RUNNING: u8 = 4;
/// The kernel's most live processes, `init` among them (`MAX_PROCESSES`,
/// `kernel/src/syscall.rs`).
pub const MAX_PROCESSES: usize = 32;
/// A full handle table (the kernel's `cap::MAX_HANDLES`): what `init`
/// gives every entry but a runtime, and keeps for itself.
pub const TABLE_HANDLES: u32 = 64;
/// `init`'s handles for itself and every process it starts, and theirs
/// (the kernel's `KERNEL_HANDLES`: a full table for each of 32).
pub const INIT_HANDLES: u32 = MAX_PROCESSES as u32 * TABLE_HANDLES;
/// Each agent's handles (the runtime's `AGENT_HANDLES`).
pub const AGENT_HANDLES: u32 = 16;

/// A tenant (tenants.md, "Tenants in the table").
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Tenant {
    /// As an agent's name: 1 to 32 bytes of letters, digits, `-`, `_`.
    pub name: &'static str,
    /// Most of its agents running at once: 1 to [`MAX_RUNNING`].
    pub running: u8,
    /// Its runtime's page limit: 1 to [`AGENTS_LIMIT`].
    pub pages: u32,
}

/// The boot table's one tenant.
pub const DEFAULT_TENANT: Tenant = Tenant {
    name: "default",
    running: DEFAULT_RUNNING,
    pages: AGENTS_LIMIT,
};

const ONE_TENANT: [Tenant; 1] = [DEFAULT_TENANT];

/// The `tenants` kernel's three (#385): `a`, whose runtime is `rogue`
/// under tenant 0's exact manifest, and `b` and `c`, each running 4 agents
/// at once.
pub const THREE_TENANTS: [Tenant; 3] = [
    Tenant {
        name: "a",
        ..DEFAULT_TENANT
    },
    Tenant {
        name: "b",
        ..DEFAULT_TENANT
    },
    Tenant {
        name: "c",
        ..DEFAULT_TENANT
    },
];

/// The tenants of the table `init` runs for its argument, beside its
/// routes ([`crate::routes`]): `default` in every table with one runtime,
/// [`THREE_TENANTS`] in the `tenants` kernel's, none in the others.
pub fn tenants(arg: u64) -> &'static [Tenant] {
    match arg {
        0 | 5..=7 | 11..=15 | 17 => &ONE_TENANT,
        16 => &THREE_TENANTS,
        _ => &[],
    }
}

/// A tenant's badge at each shared service (tenants.md, "Badges and
/// namespaces"). Tenant 0 keeps the numbers the one runtime had.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TenantBadges {
    /// Store namespace, read-write: its tasks and policy
    /// (`pharos_proto::store::NAMESPACES`).
    pub store: u32,
    /// Store namespace of its files, held read-only.
    pub files: u32,
    /// Audit client (`pharos_proto::audit::client`).
    pub audit: u32,
    /// Its badge at `trust`.
    pub trust: u32,
    /// Gateway client, 1 to [`crate::GATEWAY_CLIENTS`].
    pub gateway: u32,
    /// Broker client.
    pub broker: u32,
    /// Inference client, in a table without a broker.
    pub infer: u32,
    /// Knowledge client (`pharos_proto::knowledge::client`).
    pub knowledge: u32,
}

/// Each tenant's badges, by tenant index.
pub const TENANT_BADGES: [TenantBadges; MAX_TENANTS] = [
    TenantBadges {
        store: 5,
        files: 7,
        audit: 3,
        trust: 2,
        gateway: 1,
        broker: 1,
        infer: 1,
        knowledge: 1,
    },
    TenantBadges {
        store: 11,
        files: 14,
        audit: 8,
        trust: 3,
        gateway: 4,
        broker: 3,
        infer: 5,
        knowledge: 3,
    },
    TenantBadges {
        store: 12,
        files: 15,
        audit: 9,
        trust: 4,
        gateway: 5,
        broker: 4,
        infer: 6,
        knowledge: 4,
    },
    TenantBadges {
        store: 13,
        files: 16,
        audit: 10,
        trust: 5,
        gateway: 6,
        broker: 5,
        infer: 7,
        knowledge: 5,
    },
];

/// The store's read-only bit (`pharos_proto::store::READ_ONLY`).
const READ_ONLY: u32 = 1 << 16;
/// `system/incoming` (`pharos_proto::store::NAMESPACES`): tenant 0's
/// runtime alone may hold it (tenants.md, open question 1).
pub const INCOMING_STORE: u32 = 9;

/// Each tenant's runtime entry's name: the endpoint's receiver.
pub const RUNTIME_NAMES: [&str; MAX_TENANTS] = ["agents", "agents-1", "agents-2", "agents-3"];

/// The runtime's argument (tenants.md): bits 0-7 its policy table, 8-15
/// its tenant, 16-23 `running`
/// (`pharos_proto::agents::RuntimeArg::parse` reads it).
pub const fn runtime_arg(policy: u8, tenant: u8, running: u8) -> u64 {
    policy as u64 | (tenant as u64) << 8 | (running as u64) << 16
}

/// `arg` with its policy table replaced by `policy`.
pub const fn with_policy(arg: u64, policy: u8) -> u64 {
    arg & !0xff | policy as u64
}

/// The `running` a runtime's argument gives, as the runtime reads it: 0
/// is [`DEFAULT_RUNNING`], and more than [`MAX_RUNNING`] is that.
pub const fn arg_running(arg: u64) -> u8 {
    match (arg >> 16) as u8 {
        0 => DEFAULT_RUNNING,
        n if n > MAX_RUNNING => MAX_RUNNING,
        n => n,
    }
}

/// The tenant a runtime's argument names.
pub const fn arg_tenant(arg: u64) -> u8 {
    (arg >> 8) as u8
}

/// The capabilities every runtime of tenant `t` holds, in handle order:
/// the console, its own endpoint (`SEND` with `GRANT`, to hand each agent
/// a badged `SEND`), `init`'s report endpoint, the root filesystem, its
/// inference, `trust`, store, and audit badges, handles 9 to 12 empty
/// (network, files, knowledge, and the gateway, which a table may give),
/// and the `EvidenceHash` key (#350).
pub(crate) const fn runtime_caps(t: usize) -> [Give; 13] {
    let b = TENANT_BADGES[t];
    [
        CONSOLE,
        give(
            Object::Endpoint(Ep::Agents(t as u8)),
            RECEIVE | SEND | GRANT,
            Badge::None,
        ),
        REPORT,
        ROOT,
        send(Ep::Infer, b.infer),
        send(Ep::Trust, b.trust),
        send(Ep::Store, b.store),
        send(Ep::Audit, b.audit),
        CONSOLE,
        CONSOLE,
        CONSOLE,
        CONSOLE,
        give(Object::EvidenceHash, READ, Badge::None),
    ]
}

const RUNTIME_CAPS: [&[Give]; MAX_TENANTS] = [
    &runtime_caps(0),
    &runtime_caps(1),
    &runtime_caps(2),
    &runtime_caps(3),
];

/// The capabilities of [`runtime`]`(t, ..)` that every runtime entry of
/// tenant `t` must hold, whatever else its table adds: its endpoint, and
/// its `trust`, store, and audit badges.
fn core_caps(t: usize) -> [Give; 4] {
    let c = RUNTIME_CAPS[t];
    [c[1], c[5], c[6], c[7]]
}

/// Tenant `t`'s runtime entry in the boot table's shape (tenants.md): name
/// [`RUNTIME_NAMES`]`[t]`, endpoint `Ep::Agents(t)`, every badge
/// tenant `t`'s, policy table 0, and the tenant's `running` and pages. A
/// table may change its policy table ([`with_policy`]), `after`, and its
/// empty handles; [`crate::check`] holds it to its tenant's capabilities.
/// `t` is at most 3.
pub const fn runtime(t: u8, tenant: Tenant) -> Service {
    Service {
        name: RUNTIME_NAMES[t as usize],
        path: RUNTIME_PATH,
        arg: runtime_arg(0, t, tenant.running),
        kind: Kind::Daemon,
        restart: Restart::Up(3),
        caps: RUNTIME_CAPS[t as usize],
        net: &[],
        tcp: &[],
        tls: &[],
        // The store, the inference service, and `trust` in the boot table.
        after: &[2, 3, 6],
        limit: tenant.pages,
        gains: &[Gain::Processes],
    }
}

/// Tenant `t`'s badge at the service receiving on `e`, if `e` is one
/// where each tenant has its own; [`Ep::Store`] has two
/// ([`tenant_store`]).
fn tenant_badge(t: usize, e: Ep) -> Option<u32> {
    let b = TENANT_BADGES[t];
    Some(match e {
        Ep::Audit => b.audit,
        Ep::Trust => b.trust,
        Ep::Gateway => b.gateway,
        Ep::Broker => b.broker,
        Ep::Infer => b.infer,
        Ep::Knowledge => b.knowledge,
        _ => return None,
    })
}

/// Whether store badge `badge` names one of tenant `t`'s namespaces: its
/// own read-write, its files read-only, or for tenant 0
/// `system/incoming`.
fn tenant_store(t: usize, badge: u32) -> bool {
    let b = TENANT_BADGES[t];
    badge == b.store || badge == b.files | READ_ONLY || (t == 0 && badge == INCOMING_STORE)
}

/// The tenant whose badge `g` is, if it is one: its store namespace (any
/// rights), audit client, `trust` badge, or gateway, broker, inference,
/// or knowledge client.
fn badge_tenant(g: &Give, index: usize) -> Option<usize> {
    let Object::Endpoint(e) = g.object else {
        return None;
    };
    if g.rights & SEND == 0 {
        return None;
    }
    let badge = g.badge.value(index);
    (0..MAX_TENANTS).find(|&t| match e {
        Ep::Store => {
            let ns = badge & 0xffff;
            let b = TENANT_BADGES[t];
            ns == b.store || ns == b.files || (t == 0 && ns == INCOMING_STORE)
        }
        _ => tenant_badge(t, e) == Some(badge),
    })
}

/// The badges an entry other than a runtime may hold `SEND` on a
/// runtime's endpoint with (M6.10 review R4): a control client's,
/// `pharos_proto::agents::CONTROL` up to its `GUEST` (a guest attempt's,
/// which only the runtime gives), never an agent's slot (1 to 16) nor
/// `trust`'s channel (`agents::TRUST`, 0x80).
pub const CONTROL_BADGES: core::ops::Range<u32> = 0x100..0x80_0000;
/// The bridge service's badge there (`pharos_proto::agents::BRIDGE`,
/// #298), the one other a table gives.
pub const BRIDGE_BADGE: u32 = 0x81;

/// Whether `badge` is one an entry other than a runtime may hold on a
/// runtime's endpoint ([`CONTROL_BADGES`], [`BRIDGE_BADGE`]).
fn control_badge(badge: u32) -> bool {
    CONTROL_BADGES.contains(&badge) || badge == BRIDGE_BADGE
}

/// The tenant and badge of `g` (entry `index`) if it is `SEND` on a
/// tenant's runtime endpoint.
fn agents_send(g: &Give, index: usize) -> Option<(u8, u32)> {
    match g.object {
        Object::Endpoint(Ep::Agents(t)) if g.rights & SEND != 0 => Some((t, g.badge.value(index))),
        _ => None,
    }
}

/// Whether a runtime of tenant `t` may hold `g` (entry `index`): only its
/// own tenant's endpoint and badges, the network service (handle 9, its
/// agents' datagrams), and what holds no tenant's anything.
fn tenant_may_hold(t: usize, g: &Give, index: usize) -> bool {
    let badge = g.badge.value(index);
    match g.object {
        Object::DebugConsole | Object::Root | Object::EvidenceHash => true,
        Object::Endpoint(Ep::Events) => *g == REPORT,
        Object::Endpoint(Ep::Agents(u)) => usize::from(u) == t,
        Object::Endpoint(Ep::Net) => true,
        Object::Endpoint(Ep::Store) => tenant_store(t, badge),
        Object::Endpoint(e) => tenant_badge(t, e) == Some(badge),
        _ => false,
    }
}

/// The table rules for tenants that need only the table ([`crate::check`]
/// calls it): a runtime holds its tenant's core capabilities and nothing
/// of another tenant's or another service's; no other entry holds a
/// tenant's badge; the processes and handles `init` gives fit the
/// kernel's. The first broken one, with its entry.
pub(crate) fn check_table(table: &[Service]) -> Result<(), (usize, crate::Broken)> {
    use crate::Broken;
    for (i, s) in table.iter().enumerate() {
        match s.runtime_tenant() {
            Some(t) => {
                let t = usize::from(t);
                let core = core_caps(t);
                let complete = core.iter().all(|c| s.caps.contains(c));
                if !complete || !s.caps.iter().all(|g| tenant_may_hold(t, g, i)) {
                    return Err((i, Broken::Tenant));
                }
            }
            None => {
                if s.caps.iter().any(|g| badge_tenant(g, i).is_some()) {
                    return Err((i, Broken::TenantBadge));
                }
                // A control client of one tenant's runtime at most, with a
                // control client's badge (M6.10 review R4).
                let mut tenant = None;
                for (t, b) in s.caps.iter().filter_map(|g| agents_send(g, i)) {
                    if !control_badge(b) || tenant.is_some_and(|u| u != t) {
                        return Err((i, Broken::TenantBadge));
                    }
                    tenant = Some(t);
                }
            }
        }
    }
    // `init` and each entry one process, each runtime its `running` more.
    // Their handles then fit `init`'s too: no process gets more than a
    // full table ([`HANDLES_FOLLOW`]).
    let processes = 1
        + table.len()
        + (table.iter())
            .filter(|s| s.is_runtime())
            .map(|s| usize::from(arg_running(s.arg)))
            .sum::<usize>();
    if processes > MAX_PROCESSES {
        return Err((table.len().saturating_sub(1), Broken::Processes));
    }
    Ok(())
}

/// Tables within the kernel's processes are within `init`'s handles:
/// `init` and every entry but a runtime get [`TABLE_HANDLES`], a runtime
/// [`runtime_handles`] for itself and its agents, at most a full table per
/// process, and [`INIT_HANDLES`] is a full table for each of
/// [`MAX_PROCESSES`].
pub const HANDLES_FOLLOW: () = {
    let mut r = 0;
    while r <= MAX_RUNNING {
        assert!(runtime_handles(r) <= TABLE_HANDLES * (1 + r as u32));
        r += 1;
    }
    assert!(INIT_HANDLES == TABLE_HANDLES * MAX_PROCESSES as u32);
};

/// The handles `init` gives a runtime of `running` agents: a full table
/// for itself and [`AGENT_HANDLES`] for each agent.
pub const fn runtime_handles(running: u8) -> u32 {
    TABLE_HANDLES + AGENT_HANDLES * running as u32
}

/// A rule a table's tenants break (tenants.md, "New `check` rules").
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BrokenTenant {
    /// More than [`MAX_TENANTS`].
    TooMany,
    /// A name that is not an agent's name, or one given twice; `running`
    /// 0 or over [`MAX_RUNNING`]; pages 0 or over [`AGENTS_LIMIT`].
    Tenant,
    /// A tenant with no runtime entry, or more than one.
    NoRuntime,
    /// A runtime entry of a tenant the list does not have, or whose name,
    /// page limit, or argument (its tenant and `running`, for
    /// [`RUNTIME_PATH`]) is not [`runtime`]'s for its tenant.
    Runtime,
}

/// Whether `name` is an agent's name: 1 to 32 bytes of ASCII letters,
/// digits, `-`, or `_` (`pharos_proto::trust::valid_name`).
fn valid_name(name: &str) -> bool {
    (1..=32).contains(&name.len())
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

/// Checks `table`'s runtimes against its `tenants`; the first broken rule,
/// with the tenant's index ([`BrokenTenant::TooMany`],
/// [`BrokenTenant::Tenant`], [`BrokenTenant::NoRuntime`]) or the entry's
/// ([`BrokenTenant::Runtime`]). The capability rules are [`crate::check`]'s.
pub fn check_tenants(table: &[Service], tenants: &[Tenant]) -> Result<(), (usize, BrokenTenant)> {
    if tenants.len() > MAX_TENANTS {
        return Err((MAX_TENANTS, BrokenTenant::TooMany));
    }
    for (t, n) in tenants.iter().enumerate() {
        if !valid_name(n.name)
            || tenants[..t].iter().any(|o| o.name == n.name)
            || !(1..=MAX_RUNNING).contains(&n.running)
            || !(1..=AGENTS_LIMIT).contains(&n.pages)
        {
            return Err((t, BrokenTenant::Tenant));
        }
        let runtimes = (table.iter())
            .filter(|s| s.runtime_tenant() == Some(t as u8))
            .count();
        if runtimes != 1 {
            return Err((t, BrokenTenant::NoRuntime));
        }
    }
    for (i, s) in table.iter().enumerate() {
        let Some(t) = s.runtime_tenant() else {
            continue;
        };
        let Some(tenant) = tenants.get(usize::from(t)) else {
            return Err((i, BrokenTenant::Runtime));
        };
        let arg_ok = s.path != RUNTIME_PATH
            || (arg_tenant(s.arg) == t && (s.arg >> 16) as u8 == tenant.running);
        if s.name != RUNTIME_NAMES[usize::from(t)] || s.limit != tenant.pages || !arg_ok {
            return Err((i, BrokenTenant::Runtime));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{AGENTS, BOOT, Broken, check, table};
    use std::vec::Vec;

    #[test]
    fn every_table_keeps_its_tenants() {
        for n in 0..=crate::LAST_TABLE {
            let t = table(n);
            assert_eq!(check_tenants(t, tenants(n)), Ok(()), "table {n}");
            let runtimes = t.iter().filter(|s| s.is_runtime()).count();
            assert_eq!(runtimes, tenants(n).len(), "table {n}");
        }
        assert_eq!(tenants(0), [DEFAULT_TENANT]);
        assert_eq!(
            (DEFAULT_TENANT.name, DEFAULT_TENANT.running),
            ("default", 4)
        );
        assert_eq!(tenants(1), []);
        // The `tenants` kernel's three (#385).
        let names: Vec<&str> = tenants(16).iter().map(|t| t.name).collect();
        assert_eq!(names, ["a", "b", "c"]);
    }

    #[test]
    fn the_tenants_table_gives_each_runtime_its_own_tenant_s() {
        // #385, tenants.md "Testing": `a` is `rogue` under runtime(0)'s
        // manifest and its knowledge client; `b` and `c` are runtime(1)
        // and runtime(2) on policy table 8; each client holds only its
        // own tenant's runtime.
        let t = crate::TENANTS;
        assert_eq!(check(t), Ok(()));
        let rs: Vec<(usize, &Service)> = (t.iter().enumerate())
            .filter(|(_, s)| s.is_runtime())
            .collect();
        assert_eq!(rs.len(), 3);
        for (k, (_, r)) in rs.iter().enumerate() {
            assert_eq!(r.runtime_tenant(), Some(k as u8));
            assert_eq!(r.name, RUNTIME_NAMES[k]);
        }
        let a = rs[0].1;
        assert_eq!((a.path, a.arg), (&b"bin/rogue"[..], 4));
        assert_eq!(&a.caps[..10], &RUNTIME_CAPS[0][..10]);
        assert_eq!(a.caps[10], send(Ep::Knowledge, TENANT_BADGES[0].knowledge));
        for (k, (_, r)) in rs.iter().enumerate().skip(1) {
            let want = runtime(k as u8, THREE_TENANTS[k]);
            let fields = |s: &Service| (s.name, s.path, s.caps, s.after, s.limit, s.gains);
            assert_eq!(fields(r), fields(&want));
            assert_eq!(r.arg, with_policy(want.arg, 8));
        }
        for (k, client) in t
            .iter()
            .filter(|s| s.path == b"bin/agentclient")
            .enumerate()
        {
            let agents: Vec<Ep> = (client.caps.iter())
                .filter_map(|g| match g.object {
                    Object::Endpoint(e @ Ep::Agents(_)) => Some(e),
                    _ => None,
                })
                .collect();
            assert_eq!(agents, [Ep::Agents(k as u8 + 1)], "{}", client.name);
        }
    }

    #[test]
    fn tenant_0_keeps_the_one_runtime_s_numbers() {
        // tenants.md: existing stores, trails, and test tables stay valid.
        let b = TENANT_BADGES[0];
        assert_eq!(
            (b.store, b.files, b.audit, b.trust),
            (
                crate::AGENTS_TASKS,
                7,
                crate::AUDIT_RUNTIME,
                crate::TRUST_RUNTIME_BADGE
            )
        );
        assert_eq!(b.gateway, u32::from(crate::GATEWAY_RUNTIME));
        assert_eq!((b.broker, b.infer), (crate::BROKER_RUNTIME, 1));
        // The boot runtime is runtime(0) for the default tenant, its
        // capabilities exactly as before (#378).
        let r = runtime(0, DEFAULT_TENANT);
        let boot = &BOOT[AGENTS];
        assert_eq!(
            (r.name, r.path, r.arg, r.caps, r.after, r.limit, r.gains),
            (
                boot.name, boot.path, boot.arg, boot.caps, boot.after, boot.limit, boot.gains
            )
        );
        assert_eq!(boot.arg, 4 << 16);
        assert_eq!(boot.caps[1].object, Object::Endpoint(Ep::Agents(0)));
    }

    #[test]
    fn the_tenants_badges_are_the_design_s_table() {
        // tenants.md, "Badges and namespaces": tenants 1 to 3.
        let col = |f: fn(&TenantBadges) -> u32| -> Vec<u32> {
            TENANT_BADGES[1..].iter().map(f).collect()
        };
        assert_eq!(col(|b| b.store), [11, 12, 13]);
        assert_eq!(col(|b| b.files), [14, 15, 16]);
        assert_eq!(col(|b| b.audit), [8, 9, 10]);
        assert_eq!(col(|b| b.trust), [3, 4, 5]);
        assert_eq!(col(|b| b.gateway), [4, 5, 6]);
        assert_eq!(col(|b| b.broker), [3, 4, 5]);
        assert_eq!(col(|b| b.infer), [5, 6, 7]);
        // No two tenants share a badge at any service.
        for f in [
            (|b: &TenantBadges| b.store) as fn(&TenantBadges) -> u32,
            |b| b.files,
            |b| b.audit,
            |b| b.trust,
            |b| b.gateway,
            |b| b.broker,
            |b| b.infer,
            |b| b.knowledge,
        ] {
            let mut v: Vec<u32> = TENANT_BADGES.iter().map(f).collect();
            v.sort_unstable();
            v.dedup();
            assert_eq!(v.len(), MAX_TENANTS);
        }
        // Clear of the other services' own badges.
        assert!(TENANT_BADGES.iter().all(|b| {
            b.gateway <= u32::from(crate::GATEWAY_CLIENTS)
                && b.gateway != 2
                && b.gateway != u32::from(crate::GATEWAY_BROKER)
                && b.broker != 2
                && b.infer != crate::INFER_BROKER
                && b.knowledge != crate::KNOWLEDGE_TRUST
                && b.audit != crate::AUDIT_TRUST
                && ![
                    crate::AUDIT_TLS,
                    crate::AUDIT_VAULT,
                    crate::AUDIT_GATEWAY,
                    crate::AUDIT_EVIDENCE,
                ]
                .contains(&b.audit)
                && ![
                    crate::AUDIT_TRAIL,
                    crate::KNOWLEDGE_STORE,
                    crate::IDENTITY_STORE,
                    3,
                ]
                .contains(&b.store)
        }));
        assert_eq!(crate::GATEWAY_CLIENTS, 6);
        assert_eq!(crate::GATEWAY_TRUST, 7);
    }

    #[test]
    fn runtime_t_is_its_tenant_s() {
        for t in 0..MAX_TENANTS as u8 {
            let tenant = Tenant {
                name: "x",
                running: 7,
                pages: 100,
            };
            let r = runtime(t, tenant);
            assert_eq!(r.name, RUNTIME_NAMES[usize::from(t)]);
            assert_eq!(r.runtime_tenant(), Some(t));
            assert_eq!(Ep::Agents(t).receiver(), Some(r.name));
            assert_eq!((arg_tenant(r.arg), arg_running(r.arg)), (t, 7));
            assert_eq!(r.arg & 0xff, 0);
            assert_eq!(r.limit, 100);
            assert_eq!(check_table(&[r]), Ok(()));
        }
        assert_eq!(Ep::Agents(4).receiver(), None);
        assert_eq!(with_policy(runtime_arg(1, 2, 3), 9), runtime_arg(9, 2, 3));
        assert_eq!(arg_running(0), DEFAULT_RUNNING);
        assert_eq!(arg_running(17 << 16), MAX_RUNNING);
    }

    /// The boot table with `runtimes` (each `runtime(t)` for its tenant)
    /// in place of its own runtime.
    fn boot_with(runtimes: &[Service]) -> Vec<Service> {
        let mut t: Vec<Service> = BOOT.to_vec();
        t.remove(AGENTS);
        for (k, r) in runtimes.iter().enumerate() {
            t.insert(AGENTS + k, *r);
        }
        t
    }

    fn four() -> [Tenant; 4] {
        let n = ["default", "b", "c", "d"];
        n.map(|name| Tenant {
            name,
            running: 4,
            pages: 1024,
        })
    }

    fn runtimes(tenants: &[Tenant]) -> Vec<Service> {
        (tenants.iter().enumerate())
            .map(|(t, n)| runtime(t as u8, *n))
            .collect()
    }

    #[test]
    fn four_tenants_of_four_agents_fit() {
        // Open question 2: 4 tenants of 4 agents fit the 32 processes.
        let tenants = four();
        let t = boot_with(&runtimes(&tenants));
        assert_eq!(check(&t), Ok(()));
        assert_eq!(check_tenants(&t, &tenants), Ok(()));
    }

    #[test]
    fn a_runtime_holding_another_tenant_s_anything_is_refused() {
        // tenants.md: a runtime's capabilities are exactly its tenant's.
        let tenants = four();
        let base = boot_with(&runtimes(&tenants[..2]));
        let r1 = AGENTS + 1;
        assert_eq!(check(&base), Ok(()));
        let swap = |k: usize, g: Give| {
            let mut t = base.clone();
            let mut caps = t[r1].caps.to_vec();
            caps[k] = g;
            t[r1].caps = caps.leak();
            t
        };
        let other = TENANT_BADGES[0];
        for (k, g) in [
            // Tenant 0's badge at each service, or its endpoint.
            (4, send(Ep::Infer, other.infer)),
            (5, send(Ep::Trust, other.trust)),
            (6, send(Ep::Store, other.store)),
            (7, send(Ep::Audit, other.audit)),
            (8, send(Ep::Store, other.files | READ_ONLY)),
            (8, send(Ep::Store, INCOMING_STORE)),
            (9, send(Ep::Knowledge, other.knowledge)),
            (10, send(Ep::Gateway, other.gateway)),
            (11, send(Ep::Agents(0), 0x100)),
            (4, send(Ep::Broker, other.broker)),
            // Another service's badge, which no tenant has.
            (9, send(Ep::Gateway, 2)),
            (9, send(Ep::Vault, 1)),
            (9, send(Ep::Store, crate::AUDIT_TRAIL)),
        ] {
            assert_eq!(check(&swap(k, g)), Err((r1, Broken::Tenant)), "{g:?}");
        }
        // Its own, where the table gives one, are fine.
        let own = TENANT_BADGES[1];
        for (k, g) in [
            (8, send(Ep::Store, own.files | READ_ONLY)),
            (9, send(Ep::Knowledge, own.knowledge)),
            (11, send(Ep::Gateway, own.gateway)),
        ] {
            assert_eq!(check(&swap(k, g)), Ok(()), "{g:?}");
        }
        // Missing one of runtime(t)'s own: its trust badge.
        assert_eq!(check(&swap(5, CONSOLE)), Err((r1, Broken::Tenant)));
    }

    #[test]
    fn no_other_entry_holds_a_tenant_s_badge() {
        // tenants.md: no other entry holds a tenant's store namespace,
        // audit client, `trust` badge, or gateway, broker, inference, or
        // knowledge client.
        const K: usize = crate::INFER;
        for (t, b) in TENANT_BADGES.iter().enumerate() {
            for g in [
                send(Ep::Store, b.store),
                send(Ep::Store, b.files | READ_ONLY),
                send(Ep::Audit, b.audit),
                send(Ep::Trust, b.trust),
                send(Ep::Gateway, b.gateway),
                send(Ep::Broker, b.broker),
                send(Ep::Knowledge, b.knowledge),
            ] {
                let mut caps = BOOT[K].caps.to_vec();
                caps.push(g);
                let mut table = BOOT.to_vec();
                table[K].caps = caps.leak();
                let got = check(&table);
                // Tenant 0's badges are the boot runtime's too: the pair
                // rule may see the shared badge first.
                assert!(
                    got == Err((K, Broken::TenantBadge))
                        || (t == 0 && matches!(got, Err((_, Broken::SameBadge)))),
                    "tenant {t}: {g:?}: {got:?}"
                );
                if t > 0 {
                    assert_eq!(got, Err((K, Broken::TenantBadge)), "{g:?}");
                }
            }
        }
        // `system/incoming` is tenant 0's runtime's alone.
        let mut caps = BOOT[K].caps.to_vec();
        caps.push(send(Ep::Store, INCOMING_STORE));
        let mut table = BOOT.to_vec();
        table[K].caps = caps.leak();
        assert_eq!(check(&table), Err((K, Broken::TenantBadge)));
    }

    #[test]
    fn another_entry_is_a_control_client_of_one_runtime_at_most() {
        // M6.10 review R4: `SEND` on runtimes' endpoints counts as their
        // tenants'; one tenant's at most, with a control client's badge.
        const K: usize = crate::INFER;
        let with = |gs: &[Give]| {
            let mut caps = BOOT[K].caps.to_vec();
            caps.extend_from_slice(gs);
            let mut table = BOOT.to_vec();
            table[K].caps = caps.leak();
            check(&table)
        };
        let bad = Err((K, Broken::TenantBadge));
        assert_eq!(with(&[send(Ep::Agents(1), 0x101)]), Ok(()));
        assert_eq!(with(&[send(Ep::Agents(1), BRIDGE_BADGE)]), Ok(()));
        let last = CONTROL_BADGES.end - 1;
        assert_eq!(with(&[send(Ep::Agents(1), last)]), Ok(()));
        // Two of one tenant's are one tenant's.
        let two = [send(Ep::Agents(2), 0x101), send(Ep::Agents(2), 0x102)];
        assert_eq!(with(&two), Ok(()));
        for t in 1..MAX_TENANTS as u8 {
            let g = [send(Ep::Agents(0), 0x101), send(Ep::Agents(t), 0x102)];
            assert_eq!(with(&g), bad, "tenants 0 and {t}");
        }
        // An agent's slot, `trust`'s channel, a guest attempt's.
        for b in [1, 16, 0x80, CONTROL_BADGES.end, 0xff_ffff] {
            assert_eq!(with(&[send(Ep::Agents(1), b)]), bad, "badge {b:#x}");
        }
    }

    #[test]
    fn two_runtimes_sharing_an_endpoint_or_a_badge_fail() {
        // tenants.md: the existing pair rules catch both; named here.
        let tenants = four();
        let mut rs = runtimes(&tenants[..2]);
        // Both on tenant 0's endpoint: the second is not tenant 1's.
        let mut caps = rs[1].caps.to_vec();
        caps[1].object = Object::Endpoint(Ep::Agents(0));
        rs[1].caps = caps.leak();
        let t = boot_with(&rs);
        assert_eq!(check(&t).map_err(|e| e.1), Err(Broken::Receiver));
        // The throwaway branch (tenants.md, "Testing"): every tenant's
        // runtime on Ep::Agents(0), renamed to receive there.
        let mut t = boot_with(&runtimes(&tenants[..2]));
        t[AGENTS + 1].name = "agents";
        let mut caps = t[AGENTS + 1].caps.to_vec();
        caps[1].object = Object::Endpoint(Ep::Agents(0));
        t[AGENTS + 1].caps = caps.leak();
        assert!(check(&t).is_err());
        // Sharing tenant 0's trust badge.
        let mut rs = runtimes(&tenants[..2]);
        let mut caps = rs[1].caps.to_vec();
        caps[5] = send(Ep::Trust, TENANT_BADGES[0].trust);
        rs[1].caps = caps.leak();
        let t = boot_with(&rs);
        assert!(matches!(
            check(&t),
            Err((_, Broken::SameBadge | Broken::Tenant))
        ));
    }

    #[test]
    fn tables_fit_the_kernel_s_processes_and_init_s_handles() {
        // 4 tenants of 5 agents: 9 entries less the runtime, 4 runtimes,
        // init, and 20 agents is 33 processes.
        let tenants = four().map(|t| Tenant { running: 5, ..t });
        let t = boot_with(&runtimes(&tenants));
        assert_eq!(check(&t), Err((t.len() - 1, Broken::Processes)));
        // One tenant of 16 fits; the boot table with padding to 31
        // entries and a runtime of 16 does not.
        let one = [Tenant {
            running: 16,
            ..DEFAULT_TENANT
        }];
        let t = boot_with(&runtimes(&one));
        assert_eq!(check(&t), Ok(()));
        let mut t = t;
        while t.len() < 16 {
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
        // 1 + 16 + 16 = 33.
        assert_eq!(check(&t).map_err(|e| e.1), Err(Broken::Processes));
        // Handles: within the processes, within `init`'s (HANDLES_FOLLOW).
        let () = HANDLES_FOLLOW;
        assert_eq!((runtime_handles(4), runtime_handles(16)), (128, 320));
    }

    #[test]
    fn a_tenant_list_breaking_each_rule_is_refused() {
        let tenants = four();
        let t = boot_with(&runtimes(&tenants));
        // A fifth tenant.
        let five = [tenants[0], tenants[1], tenants[2], tenants[3], tenants[3]];
        assert_eq!(check_tenants(&t, &five), Err((4, BrokenTenant::TooMany)));
        let bad = |f: fn(&mut Tenant)| {
            let mut n = tenants;
            f(&mut n[1]);
            n
        };
        for n in [
            bad(|n| n.name = ""),
            bad(|n| n.name = "two words"),
            bad(|n| n.name = "default"),
            bad(|n| n.running = 0),
            bad(|n| n.running = 17),
            bad(|n| n.pages = 0),
            bad(|n| n.pages = AGENTS_LIMIT + 1),
        ] {
            assert_eq!(
                check_tenants(&t, &n),
                Err((1, BrokenTenant::Tenant)),
                "{n:?}"
            );
        }
        // A tenant with no runtime.
        let t3 = boot_with(&runtimes(&tenants[..3]));
        assert_eq!(
            check_tenants(&t3, &tenants),
            Err((3, BrokenTenant::NoRuntime))
        );
        // A runtime of a tenant the list does not have.
        assert_eq!(
            check_tenants(&t, &tenants[..3]),
            Err((AGENTS + 3, BrokenTenant::Runtime))
        );
        // Its name, pages, tenant, or running not its tenant's.
        for f in [
            (|s: &mut Service| s.name = "agents-9") as fn(&mut Service),
            |s| s.limit = 1,
            |s| s.arg = runtime_arg(0, 2, 4),
            |s| s.arg = runtime_arg(0, 1, 5),
            |s| s.arg = runtime_arg(0, 1, 0),
        ] {
            let mut t = t.clone();
            f(&mut t[AGENTS + 1]);
            assert_eq!(
                check_tenants(&t, &tenants),
                Err((AGENTS + 1, BrokenTenant::Runtime))
            );
        }
        // A stand-in under the runtime's manifest keeps its own argument
        // (`compromised`).
        assert_eq!(check_tenants(crate::COMPROMISED, super::tenants(6)), Ok(()));
    }
}
