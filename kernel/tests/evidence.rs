//! Test kernel: the evidence stream end to end (#352, M6.7, evidence.md,
//! D-040). `cargo xtask runner` boots it with the boot image's modules and
//! disks (the store holding the service's test model and the test person),
//! the test authority as the image's root, a secrets file holding the
//! collector's token through `fw_cfg`, and the collector running on the
//! host. The kernel starts `init` with the `evidence` table (argument 14):
//! the boot services up to `trust`, the TLS service, the vault, the
//! gateway with the quiet `evidence` route, the runtime with the
//! `EvidenceHash` key, the `evidence` service, and `agentclient` 22, which
//! runs one `worker` inference.
//!
//! Once the client is done it waits 8 s and prints the window from 4 s
//! after the client to then, `evidence: quiet from <us> to <us>`: the
//! `evidence` service must have sent everything and written nothing in it.
//! It then prints `evidence: stop the collector`, on which the runner stops
//! the collector, and waits 10 s, in which `trust` must say the collector
//! has not answered. The runner then checks the collector's copy against
//! the trail, the verifier against a dropped, a rewritten, and a
//! rolled-back copy, the report, the prompt's HMAC, that the prompt's text
//! is nowhere, and the warning. Runs under UEFI (D-009).

#![no_std]
#![no_main]

extern crate alloc;

use alloc::vec::Vec;
use core::time::Duration;

use pharos_kernel::arch::x86_64::{apic, gdt, idt};
use pharos_kernel::testing::{self, TestRun};
use pharos_kernel::{fs, ipc, kprintln, mm, pci, process, sched, storage, time};

pharos_kernel::test_kernel!(run);

/// Waits `secs`, polling `report` so nothing it sends is lost; the first
/// message, if any.
fn wait(report: &ipc::Endpoint, secs: u64) -> Option<ipc::Message> {
    let until = time::uptime() + Duration::from_secs(secs);
    let mut first = None;
    while time::uptime() < until {
        if let Some(m) = ipc::poll(report, Duration::from_millis(100)) {
            first.get_or_insert(m);
        }
    }
    first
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
    let id = process::spawn_elf_limited(&root, b"bin/init", 14, caps, process::INIT_MEMORY_LIMIT);
    t.check("init started with the evidence table", id.is_ok());
    if id.is_err() {
        return;
    }

    // Every entry ready and the one-shot client ended.
    let start = time::uptime();
    let summary = loop {
        if let Some(m) = ipc::poll(&report, Duration::from_millis(100)) {
            break Some(m);
        }
        if time::uptime() - start > Duration::from_secs(150) {
            break None;
        }
    };
    let entries = pharos_services::EVIDENCE.len() as u8;
    t.check(
        "every service and the client succeeded: 13 ready, 0 failed",
        summary.is_some_and(|m| m.bytes() == [entries, 0, 0, 0]),
    );
    let done = time::uptime();
    let _ = wait(&report, 8);
    let micros = |d: Duration| d.as_micros() as u64;
    kprintln!(
        "evidence: quiet from {} to {}",
        micros(done + Duration::from_secs(4)),
        micros(time::uptime())
    );
    kprintln!("evidence: stop the collector");
    let _ = wait(&report, 10);

    let lines: Vec<Vec<u8>> = process::debug_output()
        .into_iter()
        .map(|(_, l)| l)
        .collect();
    for line in &lines {
        kprintln!("  {}", core::str::from_utf8(line).unwrap_or("?"));
    }
    let has = |want: &[u8]| lines.iter().any(|l| l == want);
    t.check(
        "the worker's inference ran to its end",
        has(b"ok evidence: an inference ran to its end"),
    );
    t.check("the evidence service started", has(b"init: evidence ready"));
    t.check(
        "no client reported a failure",
        !lines.iter().any(|l| l.starts_with(b"FAIL")),
    );
    t.check("nothing was killed", process::kills().is_empty());
}
