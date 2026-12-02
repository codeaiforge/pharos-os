//! Test kernel: three tenants, one of them compromised (#385, tenants.md
//! "Testing", D-042). `cargo xtask runner` boots it with the boot image's
//! modules, the manifests of `bworker` and `cworker`, and a store holding
//! the test model and the people `bob` (tenant 1) and `carol` (tenant 2);
//! the kernel starts `init` with the `tenants` table (argument 16): the
//! boot table's services, tenant `a`'s runtime replaced by `rogue` 4 under
//! runtime(0)'s exact manifest, tenant `b`'s and `c`'s runtimes on policy
//! table 8, and one `agentclient` each (25, 26).
//!
//! Checked: every service ready; `rogue`, in 20 rounds while `b`'s and
//! `c`'s agents run, is refused everything of theirs it can name (each
//! kind said once, and its total exactly); `b` and `c` each run 4 agents
//! at once on the test model, all done, none failed by `BUSY` (they take
//! turns at the one inference session, paused, #383); every service holds
//! exactly its manifest; once each tenant has 4 agents spinning, the
//! runner types `stop all`, and every runtime and agent is gone (the
//! runner holds the answer to 200 ms and checks the trail: each tenant's
//! inferences under its own audit client, `a`'s forged record as its
//! own). It prints `bench agents_busy`, `bench tenant_memory` (the pages
//! each added tenant's runtime holds once its 4 agents ran), and its own view of
//! `stop all`, for `cargo xtask bench tenants`. Runs under UEFI (D-009).

#![no_std]
#![no_main]

extern crate alloc;

#[path = "common/manifests.rs"]
mod manifests;

use alloc::string::String;
use alloc::vec::Vec;
use core::time::Duration;

use pharos_kernel::arch::x86_64::{apic, gdt, idt};
use pharos_kernel::ipc::{self, Endpoint};
use pharos_kernel::sched::TaskId;
use pharos_kernel::testing::{self, TestRun};
use pharos_kernel::{fs, kprintln, mm, pci, process, sched, storage, time};

pharos_kernel::test_kernel!(run);

/// `rogue`'s attempts as tenant `a`: 50 empty handles, 13 device and
/// process operations and 12 passings, 5 memory, 2 store, and 8 to `init`
/// once; then 20 rounds of 31 (7 handles, 2 owners, 3 namespace, 2
/// tasks, 2 channels, 2 policy, 6 knowledge, 3 routes, 3 limits, 1 audit).
const ROGUE_ATTEMPTS: u64 = 90 + 20 * 31;
/// What `rogue` tries of tenant `b`'s, each said once all were refused.
const KINDS: [&str; 10] = [
    "endpoint",
    "agents",
    "store namespace",
    "tasks",
    "channels",
    "policy",
    "knowledge scopes",
    "routes",
    "limit",
    "audit",
];

fn lines() -> Vec<(TaskId, Vec<u8>)> {
    process::debug_output()
}

fn any(f: impl Fn(&[u8]) -> bool) -> bool {
    lines().iter().any(|(_, l)| f(l))
}

/// The first line starting with `prefix`, the rest of it.
fn after(prefix: &str) -> Option<String> {
    lines().iter().find_map(|(_, l)| {
        let rest = l.strip_prefix(prefix.as_bytes())?;
        core::str::from_utf8(rest).ok().map(String::from)
    })
}

/// Waits up to `secs` for `done`.
fn wait(secs: u64, done: impl Fn() -> bool) -> bool {
    let start = time::uptime();
    while !done() && time::uptime() - start < Duration::from_secs(secs) {
        sched::sleep(Duration::from_millis(50));
    }
    done()
}

/// `rogue`'s total as tenant `a`: its refused count if none was allowed.
fn tally() -> Option<u64> {
    lines().iter().find_map(|(_, l)| {
        let rest = l.strip_prefix(b"rogue: as tenant a: ")?;
        let n = rest.strip_suffix(b" refused, 0 allowed")?;
        core::str::from_utf8(n).ok()?.parse().ok()
    })
}

/// A client's `tenants: <t>: <n> of 4 done, <m> failed by BUSY`.
fn agents_done(tenant: &str) -> Option<(u32, u32)> {
    let rest = after(&alloc::format!("tenants: {tenant}: "))?;
    let (done, rest) = rest.split_once(" of 4 done, ")?;
    let busy = rest.strip_suffix(" failed by BUSY")?;
    Some((done.parse().ok()?, busy.parse().ok()?))
}

fn run(t: &mut TestRun) {
    gdt::init();
    idt::init();
    let memory = testing::init_memory(
        requests::HHDM.response(),
        requests::MEMMAP.response(),
        requests::EXECUTABLE_ADDRESS.response(),
    );
    let Some(hhdm) = requests::HHDM.response() else {
        return;
    };
    if memory {
        storage::record_modules(requests::MODULES.response(), hhdm.offset);
    }
    let ready = memory
        && mm::init_heap().is_ok()
        && apic::init(hhdm.offset).is_ok()
        && time::init().is_ok()
        && sched::init().is_ok();
    t.check("memory, heap, APIC, clock, and scheduler set up", ready);
    if !ready {
        return;
    }
    process::init();
    t.check("preemption enabled", sched::enable_preemption().is_ok());
    pharos_kernel::testing::init_iommu(crate::requests::RSDP.response());
    pci::enumerate();
    let Ok(root) = fs::mount("root") else {
        t.check("the boot image's root filesystem is found", false);
        return;
    };
    let report = Endpoint::new();
    pharos_kernel::testing::init_key();
    let caps = process::init_capabilities(root.clone(), report.clone(), true);
    let init = process::spawn_elf_limited(&root, b"bin/init", 16, caps, process::INIT_MEMORY_LIMIT);
    t.check("init started with the tenants table", init.is_ok());
    let Ok(init) = init else {
        return;
    };
    let summary = ipc::poll(&report, Duration::from_secs(60)).map(|m| m.bytes().to_vec());
    kprintln!("  init's summary: {summary:?}");
    t.check(
        "every service ready, none failed",
        summary
            .as_deref()
            .is_some_and(|s| s.len() == 4 && s[1] == 0),
    );
    let table = pharos_services::TENANTS;
    let audit = match manifests::Audit::new(init, &report, table) {
        Ok(a) => a,
        Err(why) => {
            kprintln!("  audit: {why}");
            t.check("the audit learned init's endpoints", false);
            return;
        }
    };
    let runtimes: Vec<Option<TaskId>> = (pharos_services::TENANT_RUNTIMES.iter())
        .map(|&i| audit.process_of(i))
        .collect();
    t.check(
        "each tenant's runtime runs",
        runtimes.iter().all(Option::is_some),
    );
    let runtimes: Vec<TaskId> = runtimes.into_iter().flatten().collect();
    // Memory per added tenant: what tenant b's and c's runtimes hold, their
    // 4 agents run (`init`'s summary waits for the clients), before the
    // spinning ones (each agent is a process of its own).
    let used = |id: TaskId| process::by_id(id).map_or(0, |p| p.memory.lock().used);
    let added: Vec<u64> = runtimes.iter().skip(1).map(|&id| used(id)).collect();
    let pages = added.iter().sum::<u64>() / added.len().max(1) as u64;
    kprintln!("  the added tenants' runtimes hold {added:?} pages, their 4 agents run");

    // Tenants b and c: 4 agents each at once, every one done.
    let ended = wait(240, || {
        agents_done("b").is_some() && agents_done("c").is_some()
    });
    let (b, c) = (agents_done("b"), agents_done("c"));
    kprintln!("  tenant b: {b:?}, tenant c: {c:?} (done, failed by BUSY)");
    t.check("tenants b and c each ran their 4 agents to the end", ended);
    t.check(
        "all 8 agents done, none failed by BUSY",
        b == Some((4, 0)) && c == Some((4, 0)),
    );
    let busy = b.map_or(4, |x| x.1) + c.map_or(4, |x| x.1);
    kprintln!("bench agents_busy {busy} failures");
    kprintln!("bench tenant_memory {pages} pages");

    // Tenant a: everything of b's refused, each kind said.
    let done = wait(120, || {
        tally().is_some() || any(|l| l.starts_with(b"rogue: ALLOWED"))
    });
    let total = tally();
    kprintln!("  rogue as tenant a: {total:?} refused");
    t.check(
        "tenant a was refused every attempt on tenant b's things",
        done && total == Some(ROGUE_ATTEMPTS) && !any(|l| l.starts_with(b"rogue: ALLOWED")),
    );
    for kind in KINDS {
        let want = alloc::format!("rogue: as tenant a: {kind}: refused");
        t.check(
            &alloc::format!("tenant a was refused tenant b's {kind}"),
            any(|l| l == want.as_bytes()),
        );
    }
    let (findings, held) = audit.check();
    for line in held.iter().chain(&findings) {
        kprintln!("  audit: {line}");
    }
    t.check(
        "every service holds exactly its manifest and declared gains",
        findings.is_empty(),
    );

    // Every tenant loaded: the runner types `stop all`.
    let loaded = wait(60, || {
        any(|l| l == b"tenants: b: 4 agents spinning")
            && any(|l| l == b"tenants: c: 4 agents spinning")
    });
    t.check("tenants b and c each have 4 agents spinning", loaded);
    let agents: usize = runtimes.iter().map(|&r| process::descendants(r)).sum();
    kprintln!("  {agents} agents running");
    let start = time::uptime();
    kprintln!("tenants: every tenant loaded");
    let gone = || {
        runtimes
            .iter()
            .all(|&r| process::by_id(r).is_none() && process::descendants(r) == 0)
    };
    let stopped = wait(30, gone);
    let took = time::uptime() - start;
    if stopped {
        kprintln!(
            "  stop all in the guest: {} ms from every tenant loaded to every runtime and agent gone (the runner's typing included)",
            took.as_millis()
        );
    }
    t.check(
        "stop all ended every tenant's runtime and agents",
        agents >= 8 && stopped,
    );
    for (task, line) in lines() {
        kprintln!("  {task}: {}", core::str::from_utf8(&line).unwrap_or("?"));
    }
    // Let the runner read `stopped all` before QEMU exits.
    sched::sleep(Duration::from_millis(500));
}
