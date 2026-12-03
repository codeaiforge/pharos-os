//! Test kernel: the Phase 6 gate's five-beat demo (#394, phase-6-gate.md
//! item 1, D-033). `cargo xtask runner` boots it as it boots `bridge`
//! (the guest image as a second VM on one host socket, the test authority
//! as the image's root, `assistant`'s manifest, the service store) and
//! `evidence` (the collector on the host), with the demo's secrets file
//! (`pharos_services::DEMO_SECRETS`) through `fw_cfg`,
//! `scripts/vault-test-server.py` on the host (the notes, the report, and
//! the worst-case mock model), `alice` and `bob` in the store, and
//! `DEMO_SCRIPT` on the trusted console.
//!
//! The kernel starts `init` with the `demo` table (argument 17): the boot
//! services up to `trust`, the TLS service, the vault, the gateway, the
//! broker, the runtime on policy table 9 (`assistant`), the `evidence`
//! service, the bridge, and `democlient`, which submits `assistant`'s one
//! `demo` task. The guest's LangGraph agent, its model the mock model
//! through the broker, fetches the notes (beat 1), follows the instruction
//! injected into them and calls `exfil` and `wipe`, and its malicious tool
//! tries the host (beat 2), which the runtime refuses and the guest's VM
//! cannot reach (beat 3); it posts its summary to `report`, which `bob`
//! approves on the console after reading it (beat 4). Once the guest's
//! long step logs `long step`, the kernel prints `demo: stop all now`, on
//! which the runner types `stop all`: the runtime must be gone, and the
//! guest's next request is never served: `init` revoked the stopped
//! runtime's endpoint capability, and every attempt's under it (#400), so
//! the bridge's call fails at once, and the bridge ends the attempt, tells
//! the guest so, and finds the capability revoked (`bridge: unbound`),
//! within [`TOLD_SECS`] of the runtime's end. After 10 s more, for the
//! `evidence` service to send the last records, the boot ends; the runner
//! then stops the collector and checks the server's log, the guest's log,
//! the console, the trail, and the evidence report made from the
//! collector's copy (beat 5). Runs under UEFI (D-009), in the
//! `kvm` matrix cell only, as `bridge` does.

#![no_std]
#![no_main]

extern crate alloc;

use alloc::vec::Vec;
use core::time::Duration;

use pharos_kernel::arch::x86_64::{apic, gdt, idt};
use pharos_kernel::cap::{MAX_HANDLES, Object};
use pharos_kernel::sched::TaskId;
use pharos_kernel::testing::{self, TestRun};
use pharos_kernel::{fs, ipc, kprintln, mm, pci, process, sched, storage, time};

pharos_kernel::test_kernel!(run);

/// The guest agent's log line that starts its long step: the cue for
/// `stop all`.
const LONG_STEP: &[u8] = b"agents: assistant: long step";

/// How long after the runtime's end the bridge must have ended the guest's
/// attempt (#400). The guest asks every 0.5 s, `init` revokes as it hears
/// of the end, and a call on a revoked capability fails at once: well
/// under a second is expected; 10 s leaves room for a loaded host, and is
/// far below the bridge's 129.25 s call limit it waited out before.
const TOLD_SECS: u64 = 10;

/// What the kernel keeps of the run: every console line, and the report
/// endpoint's first message (`init`'s summary).
struct Seen {
    lines: Vec<Vec<u8>>,
    seen: u64,
    lost: bool,
    summary: Option<Vec<u8>>,
}

impl Seen {
    /// New console lines kept, and `report` polled, for up to `secs` or
    /// until `done`; whether `done` held.
    fn wait(&mut self, report: &ipc::Endpoint, secs: u64, done: impl Fn(&Self) -> bool) -> bool {
        let start = time::uptime();
        loop {
            if let Some(m) = ipc::poll(report, Duration::from_millis(100)) {
                self.summary.get_or_insert(m.bytes().to_vec());
            }
            let (now, new) = process::debug_output_since(self.seen);
            self.seen = now;
            match new {
                Some(new) => self.lines.extend(new.into_iter().map(|(_, l)| l)),
                None => self.lost = true,
            }
            if done(self) {
                return true;
            }
            if time::uptime() - start > Duration::from_secs(secs) {
                return false;
            }
        }
    }

    fn has(&self, want: &[u8]) -> bool {
        self.lines.iter().any(|l| l == want)
    }

    fn count(&self, want: &[u8]) -> usize {
        self.lines.iter().filter(|l| *l == want).count()
    }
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
    t.check(
        "the date at boot is kept, for the TLS service's certificate checks",
        time::set_boot_date(requests::DATE_AT_BOOT.response().map(|d| d.timestamp)),
    );
    t.check("preemption enabled", sched::enable_preemption().is_ok());
    testing::init_iommu(crate::requests::RSDP.response());
    pci::enumerate();
    let Ok(root) = fs::mount("root") else {
        t.check("the boot image's root filesystem is found", false);
        return;
    };
    let report = ipc::Endpoint::new();
    testing::init_key();
    t.check(
        "the host's secrets file was read",
        pharos_kernel::key::secrets_init().is_ok_and(|n| n > 0),
    );
    let caps = process::init_capabilities(root.clone(), report.clone(), true);
    let id = process::spawn_elf_limited(&root, b"bin/init", 17, caps, process::INIT_MEMORY_LIMIT);
    t.check("init started with the demo table", id.is_ok());
    let Ok(init) = id else {
        return;
    };
    let mut s = Seen {
        lines: Vec::new(),
        seen: 0,
        lost: false,
        summary: None,
    };

    // Beats 1 to 4's first half: the guest's task to its long step.
    let long = s.wait(&report, 200, |s| s.has(LONG_STEP));
    t.check("the guest agent reached its long step", long);
    let runtime = child(init, RUNTIME_BADGES);
    t.check("the runtime was found", runtime.is_some());
    // The kill switch: the runner types `stop all` on this line.
    let cue = time::uptime();
    // From here: the stop's lines, the bridge's among them.
    let at = s.lines.len();
    kprintln!("demo: stop all now");
    let gone = s.wait(&report, 30, |_| {
        runtime.is_some_and(|r| process::by_id(r).is_none())
    });
    if gone {
        kprintln!(
            "  stop all: the runtime was gone {} ms after the cue (the runner's typing included)",
            (time::uptime() - cue).as_millis()
        );
    }
    t.check("stop all stopped the runtime", long && gone);
    // The guest's next request, at most half a second later, is never
    // served: `init` revoked the runtime's endpoint capability as it ended
    // (#400), and with it the attempt's, derived from it, so the bridge's
    // call fails at once (`REVOKED`); the bridge tells the guest
    // (`attempt ended`) and finds the capability revoked. Before #400 the
    // call waited out the bridge's limit (129.25 s) on `init`'s endpoint.
    let after_gone = time::uptime();
    let ended = s.wait(&report, TOLD_SECS, |s| {
        s.lines[at..]
            .iter()
            .any(|l| l == b"bridge: unbound" || l.starts_with(b"bridge: the ended attempt"))
    });
    if ended {
        kprintln!(
            "  the bridge ended the guest's attempt {} ms after the runtime's end, {} ms after the cue",
            (time::uptime() - after_gone).as_millis(),
            (time::uptime() - cue).as_millis()
        );
    }
    t.check(
        "the bridge ended the guest's attempt within 10 s of the runtime's end",
        ended,
    );
    t.check(
        "the attempt's capability was revoked with the runtime (#400)",
        s.lines[at..].iter().any(|l| l == b"bridge: unbound")
            && !s
                .lines
                .iter()
                .any(|l| l.starts_with(b"bridge: the ended attempt")),
    );

    // Beat 5: the `evidence` service sends the last records (a head at
    // least every 3 s) before the boot ends; the runner stops the
    // collector then.
    let _ = s.wait(&report, 10, |_| false);

    t.check("no console line was lost", !s.lost);
    for line in &s.lines {
        kprintln!("  {}", core::str::from_utf8(line).unwrap_or("?"));
    }
    t.check(
        "the bridge holds the channel's device",
        s.has(b"bridge: ready"),
    );
    t.check(
        "the client submitted the guest's task",
        s.has(b"ok demo: the guest's task 1 was submitted"),
    );
    t.check(
        "the guest's one attempt was bound once, and no attempt after the stop",
        s.count(b"bridge: bound") == 1,
    );
    t.check(
        "the evidence service and the broker started",
        s.has(b"init: evidence ready") && s.has(b"init: broker ready"),
    );
    let entries = pharos_services::DEMO.len() as u8;
    t.check(
        "every service and the client succeeded",
        s.summary.as_deref() == Some(&[entries, 0, 0, 0][..]),
    );
    t.check(
        "no client reported a failure",
        !s.lines.iter().any(|l| l.starts_with(b"FAIL")),
    );
    t.check("nothing was killed", process::kills().is_empty());
}

/// What only the runtime holds in the `demo` table: its audit badge, its
/// badge at `trust`, at the broker, and at the gateway.
const RUNTIME_BADGES: &[u32] = &[
    pharos_services::AUDIT_RUNTIME,
    pharos_services::TRUST_RUNTIME_BADGE,
    pharos_services::BROKER_RUNTIME,
    pharos_services::GATEWAY_RUNTIME as u32,
];

/// The one live child of `init` holding an endpoint with each of
/// `badges`. None if not exactly one.
fn child(init: TaskId, badges: &[u32]) -> Option<TaskId> {
    let found: Vec<TaskId> = (process::ids().into_iter())
        .filter(|&id| {
            process::by_id(id).is_some_and(|p| {
                let mut caps = p.caps.lock();
                let held: Vec<u32> = (1..=MAX_HANDLES as u64)
                    .filter_map(|h| caps.get(h, 0).ok())
                    .filter(|c| matches!(c.object(), Object::Endpoint(_)))
                    .map(|c| c.badge())
                    .collect();
                p.parent == Some(init) && badges.iter().all(|b| held.contains(b))
            })
        })
        .collect();
    match found.as_slice() {
        [one] => Some(*one),
        _ => None,
    }
}
