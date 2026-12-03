//! Test kernel: message channels between agents (#133, coordination.md).
//! The kernel starts `store`, `infer`, `audit`, `trust`, and the runtime as
//! the `permissions` kernel does, and `agentclient` mode 10: `hearer`,
//! `talker` (a channel to `hearer`), `outsider` (no channel), and
//! `spammer` (a channel to `outsider`, 2 messages) at once. The runner
//! refuses `talker`'s request for model 3 on the trusted console, then
//! revokes its channel, and afterwards checks the audit trail. Then
//! (#380) `outsider` receives a message from `spammer` without
//! acknowledging it, and the kernel replaces the runtime under it: the new
//! runtime delivers it again, with its record number, until acknowledged.
//! Then (#381) `outsider`, at a `depth` budget of 1, is refused a message
//! after receiving one from `spammer`; `cargo xtask` checks that every
//! message record carries its correlation, causation, and depth, and that
//! the refusal names the chain it cut. Backpressure (#383): `talker`'s
//! `last` pauses on its full channel until `hearer` acknowledges, then
//! goes through; at the end `talker`'s `stall` (task 10) sends to `hearer`,
//! which no longer runs, until it pauses, and the kernel stops it there,
//! as `trust`'s `stop` does: the runtime must end the paused request and
//! the attempt within a second. `cargo xtask` checks each pause is
//! recorded once at its start and once at its end. Last (#387),
//! `spammer`'s `stamp` and `outsider`'s `time` time one durable message's
//! send and receive calls: the client prints `bench durable_message` for
//! `cargo xtask bench durable`.
//! Runs under UEFI (D-009).

#![no_std]
#![no_main]

extern crate alloc;

use alloc::vec::Vec;
use core::time::Duration;

#[path = "common/agents.rs"]
mod common;

use pharos_kernel::arch::x86_64::{apic, gdt, idt};
use pharos_kernel::testing::{self, TestRun};
use pharos_kernel::{ipc, kprintln, mm, process, sched, storage, time};

pharos_kernel::test_kernel!(run);

/// The runtime's lines about `talker`'s `stall` task (#383).
const STALL: &[u8] = b"agents: talker task 10 ";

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
    let Some(services) = common::setup(t) else {
        return;
    };
    let Some(runtime) = common::start_runtime(t, &services) else {
        return;
    };
    let mut runtimes = alloc::vec![runtime];
    let (client, steps) = common::client(t, &services, 10);
    let mut passed: Vec<Vec<u8>> = Vec::new();
    let mut replaced = None;
    // The paused `stall` attempt (#383): when it was stopped, and when the
    // runtime said its pause and its attempt ended.
    let mut stalled: Option<Duration> = None;
    let mut ended: Option<Duration> = None;
    // Every line the runtimes said, kept here: the kernel's log holds only
    // the newest 64, and the manifests come long before the end.
    let mut heard: Vec<Vec<u8>> = Vec::new();
    let mut seen = 0;
    let start = time::uptime();
    while time::uptime() - start < Duration::from_secs(180) {
        // `outsider` holds a message it did not acknowledge (#380):
        // replace the runtime under it.
        let ready = replaced.is_none()
            && process::debug_output().into_iter().any(|(id, l)| {
                runtimes.contains(&id) && l.ends_with(b"agents: outsider: ready to stop")
            });
        if ready {
            replaced = Some(common::replace_runtime(t, &services, runtime));
            if let Some(Some(new)) = replaced {
                runtimes.push(new);
            }
        }
        let (now_seen, new) = process::debug_output_since(seen);
        seen = now_seen;
        let new = new.unwrap_or_else(process::debug_output);
        heard.extend(
            new.into_iter()
                .filter(|(id, _)| runtimes.contains(id))
                .map(|(_, l)| l),
        );
        // Whether the runtime said `STALL` followed by `what`.
        let said = |what: &[u8]| {
            let want = [STALL, what].concat();
            (heard.iter()).any(|l| l.windows(want.len()).any(|w| w == want))
        };
        if stalled.is_none() && said(b"paused channel") {
            // The runtime's running agent: `talker`'s `stall`, alone.
            let current = runtimes.last().copied();
            let agent = (process::ids().into_iter())
                .filter(|&id| process::by_id(id).is_some_and(|p| p.parent == current))
                .max();
            if agent.is_some_and(process::stop) {
                stalled = Some(time::uptime());
            }
        }
        if let Some(at) = stalled.filter(|_| ended.is_none())
            && said(b"stopped")
            && said(b"ended channel")
        {
            ended = Some(time::uptime() - at);
        }
        match ipc::poll(&steps, Duration::from_millis(100)) {
            Some(m) if m.bytes() == b"done" => break,
            Some(m) => {
                kprintln!("  {}", core::str::from_utf8(m.bytes()).unwrap_or("?"));
                passed.push(m.bytes().to_vec());
            }
            None => {}
        }
    }
    for step in [
        "agents talk only on granted channels, in order, within their budgets",
        "a message kept across a runtime restart is delivered again until acknowledged",
        "a chain past its depth budget is refused",
        "a stop ends an agent paused on a full channel",
        "a durable message is sent and received, each call timed",
    ] {
        let want = alloc::format!("ok {step}");
        t.check(step, passed.iter().any(|l| l == want.as_bytes()));
    }
    t.check(
        "the runtime was replaced while a message was delivered and not acknowledged",
        matches!(replaced, Some(Some(_))),
    );
    kprintln!("  the paused agent stopped, ended by the runtime after {ended:?}");
    t.check(
        "an agent paused on a full channel was stopped, and the runtime ended its pause within 1 s",
        stalled.is_some() && ended.is_some_and(|d| d <= Duration::from_secs(1)),
    );
    let mut exit = None;
    for _ in 0..40 {
        exit = process::exits().into_iter().find(|e| e.task == client);
        if exit.is_some() {
            break;
        }
        sched::sleep(Duration::from_millis(50));
    }
    t.check(
        "the client exited with no failed step",
        exit.is_some_and(|e| e.code == 0),
    );
    let said: Vec<Vec<u8>> = process::debug_output()
        .into_iter()
        .filter(|(id, _)| runtimes.contains(id))
        .map(|(_, l)| l)
        .collect();
    for line in &said {
        kprintln!("  runtime: {}", core::str::from_utf8(line).unwrap_or("?"));
    }
    for name in ["talker", "hearer", "outsider", "spammer"] {
        let want = alloc::format!("agents: {name} manifest accepted");
        t.check(
            &alloc::format!("the runtime accepted {name}'s manifest"),
            heard.iter().any(|l| l == want.as_bytes()),
        );
    }
    // Let the runner read the last answer before QEMU exits.
    sched::sleep(Duration::from_millis(500));
}
