//! Test kernel: runtime policy end to end (#339, M6.6, policy.md). The
//! kernel starts `store`, `infer`, `audit`, `knowledge`, `trust`, the
//! network service, and the runtime on its `policy` table (6: `worker`
//! and `spare`, short approval timeouts), with handle 12 on
//! `system/incoming`, as the `tools` kernel does. `cargo xtask runner`
//! builds the runtime with the test policy key and puts nine bundles in
//! the programs image as `test/policy/<k>`. For each, the kernel stages it
//! with `storeclient` 100 + k, says `policy: staged <k>` on serial, and
//! waits for the runtime's answer, while the runner types `policy` and the
//! answers on the trusted console:
//!
//! 0. version 3 with its signature zeroed: refused;
//! 1. version 3 signed with another key: refused;
//! 7. a 69 KiB file, over the runtime's 68 KiB buffer: refused as too
//!    large, not as a store failure (#342);
//! 2. version 3 over `worker`'s pages ceiling: refused, not narrowed;
//! 3. version 3: `worker`'s tokens, `spare`'s pages, and six budgets of
//!    each narrowed, a diff of three pages. `agentclient` 21 first starts a
//!    `worker` `hold` attempt under the compiled table. While ask #1 is
//!    open, `policy` again is refused, and the kernel stages bundle 8
//!    (version 5, `worker`'s tokens and `spare`'s pages not narrowed)
//!    over it. A `yes` after page 2 is refused; after page 3 it applies
//!    version 3, the bundle diffed.
//!    The `hold` attempt then still has its compiled token budget, a new
//!    `worker` attempt has version 3's 1000 tokens (1001 refused), and
//!    `spare`, below its manifest, does not run (M6.6 review F12);
//! 4. version 2: older, refused;
//! 5. version 4: `spare`'s pages widened back, refused with `no`, then
//!    unanswered, then approved.
//!
//! Then the kernel restarts the runtime, which keeps version 4; writes
//! bundle 6, version 4 with a byte flipped, as `agents/policy`; and
//! restarts it again, which runs the compiled table, recorded and shown on
//! the console; and bundle 3 again is refused, as the failed bundle's
//! version is still the floor; and `agentclient` 23 runs a `worker` task
//! under the compiled table. The runner checks the trail, with that
//! task's `start` record saying `policy compiled`. Runs under UEFI
//! (D-009).

#![no_std]
#![no_main]

extern crate alloc;

use alloc::vec;
use alloc::vec::Vec;
use core::time::Duration;

#[path = "common/agents.rs"]
mod common;

use pharos_kernel::arch::x86_64::{apic, gdt, idt};
use pharos_kernel::cap::{Capability, Object, READ, SEND, WRITE};
use pharos_kernel::process::{self, End};
use pharos_kernel::sched::TaskId;
use pharos_kernel::testing::{self, TestRun};
use pharos_kernel::{ipc, kprintln, mm, sched, storage, time};

pharos_kernel::test_kernel!(run);

/// The runtime's policy table for this kernel.
const TABLE: u64 = 6;
/// Namespace 5, `agents`, read-write (`pharos_proto::store`).
const AGENTS: u32 = 5;

/// Each bundle, the namespace it goes to, and the runtime line that ends
/// its step.
const STEPS: [(u64, u32, &str); 7] = [
    (
        0,
        common::INCOMING,
        "agents: policy: refused: bad signature",
    ),
    (
        1,
        common::INCOMING,
        "agents: policy: refused: bad signature",
    ),
    (
        7,
        common::INCOMING,
        "agents: policy: system/incoming/policy is too large (over 68 KiB); nothing loads",
    ),
    (
        2,
        common::INCOMING,
        "agents: policy: refused version 3: worker pages over its ceiling",
    ),
    (
        3,
        common::INCOMING,
        "agents: policy: version 3 applied; from each agent's next attempt",
    ),
    (
        4,
        common::INCOMING,
        "agents: policy: refused version 2: not newer than 3",
    ),
    (
        5,
        common::INCOMING,
        "agents: policy: version 4 applied; from each agent's next attempt",
    ),
];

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
    let Some(mut services) = common::setup(t) else {
        return;
    };
    // Handle 12, `system/incoming`, comes after the network service's 9.
    if !common::start_net(t, &mut services) {
        return;
    }
    let Some(mut runtime) = common::start_runtime_table(t, &services, TABLE) else {
        return;
    };
    let mut said = Said::default();
    t.check(
        "the runtime started on the compiled table",
        said.wait(runtime, "agents: spare manifest accepted", 10),
    );
    for (k, namespace, until) in STEPS {
        // An attempt running across version 3's load (M6.6 review F12).
        let client = (k == 3).then(|| {
            let c = common::client(t, &services, 21);
            t.check(
                "a worker attempt holds before version 3",
                said.wait(runtime, "agents: worker: holding", 10),
            );
            c
        });
        let staged = stage(&services, k, namespace);
        t.check(&alloc::format!("bundle {k} staged"), staged);
        kprintln!("policy: staged {k}");
        if k == 3 {
            // Ask #1 is open (`policy` again is refused): bundle 8 replaces
            // the staged file; the yes still applies the bytes diffed.
            t.check(
                "a second load is refused while ask #1 is open",
                said.wait(
                    runtime,
                    "agents: policy: a load is already waiting for an answer",
                    60,
                ),
            );
            t.check(
                "bundle 8 staged while ask #1 is open",
                stage(&services, 8, common::INCOMING),
            );
            kprintln!("policy: staged 8");
        }
        t.check(
            &alloc::format!("bundle {k}: {}", &until[16..]),
            staged && said.wait(runtime, until, 60),
        );
        if let Some((client, steps)) = client {
            t.check(
                "version 3 refused spare's manifest",
                said.has(runtime, "agents: spare manifest refused"),
            );
            client_steps(
                t,
                client,
                &steps,
                &[
                    "a running attempt keeps its limits across a load",
                    "an agent runs under the loaded policy",
                    "a policy's token budget is what a task gets",
                    "an agent narrowed below its manifest does not run",
                ],
            );
        }
    }
    // A restart keeps the policy applied.
    runtime = restart(t, &services, runtime);
    t.check(
        "after a restart, version 4 is in force and spare runs",
        said.wait(runtime, "agents: spare manifest accepted", 10)
            && said.wait(runtime, "agents: policy version 4", 10),
    );
    // A stored bundle that no longer verifies: the compiled table.
    t.check("a corrupted bundle stored", stage(&services, 6, AGENTS));
    runtime = restart(t, &services, runtime);
    t.check(
        "a corrupted stored bundle falls back to compiled, recorded",
        said.wait(
            runtime,
            "agents: policy refused: SHA-256 does not match; compiled",
            10,
        ),
    );
    // Its header's version is still the floor (M6.6 review F1): version
    // 3 is older than the stored 4, though the compiled table runs.
    let staged = stage(&services, 3, common::INCOMING);
    t.check("bundle 3 staged again", staged);
    kprintln!("policy: staged 3 again");
    t.check(
        "after the fallback, an older bundle is still refused",
        staged
            && said.wait(
                runtime,
                "agents: policy: refused version 3: not newer than 4",
                60,
            ),
    );
    // The next attempt runs under the compiled table; the runner checks
    // its `start` record says `policy compiled` (M6.6 review F12).
    let (client, steps) = common::client(t, &services, 23);
    client_steps(
        t,
        client,
        &steps,
        &["an agent runs under the compiled table after a fallback"],
    );
    for (id, line) in process::debug_output() {
        if id == runtime {
            kprintln!("  runtime: {}", core::str::from_utf8(&line).unwrap_or("?"));
        }
    }
    // Let the runner read the last answer before QEMU exits.
    sched::sleep(Duration::from_millis(500));
}

/// The runtime's lines seen so far, read as they come.
#[derive(Default)]
struct Said {
    seen: u64,
    lines: Vec<(TaskId, Vec<u8>)>,
    /// Lines already matched by a wait, so the same text twice is two.
    used: usize,
}

impl Said {
    fn read(&mut self) {
        let (now, new) = process::debug_output_since(self.seen);
        self.seen = now;
        self.lines.extend(new.unwrap_or_default());
    }

    /// Waits up to `secs` for a line from `id` equal to `want` after the
    /// last one a wait matched.
    fn wait(&mut self, id: TaskId, want: &str, secs: u64) -> bool {
        let start = time::uptime();
        loop {
            self.read();
            let found = (self.lines.iter().enumerate().skip(self.used))
                .find(|(_, (from, l))| *from == id && l == want.as_bytes());
            if let Some((i, _)) = found {
                self.used = i + 1;
                return true;
            }
            if time::uptime() - start > Duration::from_secs(secs) {
                kprintln!("  no runtime line {want:?}");
                return false;
            }
            sched::sleep(Duration::from_millis(50));
        }
    }

    /// Whether `id` said a line starting with `want`.
    fn has(&mut self, id: TaskId, want: &str) -> bool {
        self.read();
        (self.lines.iter()).any(|(from, l)| *from == id && l.starts_with(want.as_bytes()))
    }
}

/// Writes bundle `k` as `policy` in `namespace` with `storeclient`, a
/// client of its own there (bit 17), so the runtime's buffer under the
/// namespace's badge stays its own.
fn stage(s: &common::Services, k: u64, namespace: u32) -> bool {
    let store = Capability::new(Object::Endpoint(s.store.clone()), SEND);
    let caps = vec![
        Capability::new(Object::DebugConsole, WRITE),
        store.derive_badged(SEND, namespace | 1 << 17).unwrap(),
        Capability::new(Object::Filesystem(s.programs.clone()), READ),
    ];
    let id = process::spawn_elf_limited(&s.programs, b"bin/storeclient", 100 + k, caps, 64);
    id.is_ok_and(exited)
}

/// Waits up to 60 s for control client `client`'s `done`, checks each of
/// `want` passed, and that it exited with no failed step.
fn client_steps(t: &mut TestRun, client: TaskId, steps: &ipc::Endpoint, want: &[&str]) {
    let mut passed: Vec<Vec<u8>> = Vec::new();
    let start = time::uptime();
    while time::uptime() - start < Duration::from_secs(60) {
        match ipc::poll(steps, Duration::from_millis(100)) {
            Some(m) if m.bytes() == b"done" => break,
            Some(m) => passed.push(m.bytes().to_vec()),
            None => {}
        }
    }
    for step in want {
        let ok = alloc::format!("ok {step}");
        t.check(step, passed.iter().any(|l| l == ok.as_bytes()));
    }
    t.check("the client exited with no failed step", exited(client));
}

/// Whether task `id` exits with 0 within 20 s.
fn exited(id: TaskId) -> bool {
    for _ in 0..400 {
        if let Some(e) = process::exits().into_iter().find(|e| e.task == id) {
            return e.code == 0;
        }
        sched::sleep(Duration::from_millis(50));
    }
    false
}

/// Stops the runtime `old` and starts another on the same table.
fn restart(t: &mut TestRun, s: &common::Services, old: TaskId) -> TaskId {
    let record = process::by_id(old).map(|p| p.record.clone());
    process::stop(old);
    for _ in 0..100 {
        if record.as_ref().is_none_or(|r| r.end().is_some()) {
            break;
        }
        sched::sleep(Duration::from_millis(50));
    }
    t.check(
        "the runtime stopped",
        record.is_some_and(|r| r.end() == Some(End::Stopped)),
    );
    common::start_runtime_table(t, s, TABLE).unwrap_or(u64::MAX)
}
