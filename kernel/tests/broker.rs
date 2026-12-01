//! Test kernel: the model broker (#366, M6.9, broker.md, D-041). `cargo
//! xtask runner` boots it with the boot image's modules and disks (the
//! store holding the service's test model, its expected text, and the
//! test person), the test authority as the image's root, and the `vault`
//! kernel's secrets file through `fw_cfg`. The kernel starts `init` with
//! the `broker` table (argument 15): the boot services up to `trust`, the
//! TLS service, the vault, the gateway (no routes yet), the broker between
//! the runtime and the inference service, the runtime with `SEND` on the
//! broker at its inference handle, `agentclient` 24, which runs one
//! `worker` inference through it, and `inferclient` 6, the broker's second
//! client, which checks the text against the host's, the refusals (remote
//! model numbers `NO_MODEL`: the table has none until #370), and `ORIGIN`
//! of a local model's session (`NOT_FOUND`, #369).
//!
//! `init` sends the broker `RELEASE` for `inferclient`'s badge when it
//! exits. Then every live service must hold exactly its manifest: the broker its
//! console, endpoint, report endpoint, the inference service, and the
//! gateway as client 3, and no store, key, or audit client. #370 extends
//! this kernel with the mock provider. Runs under UEFI (D-009).

#![no_std]
#![no_main]

extern crate alloc;

#[path = "common/manifests.rs"]
mod manifests;

use alloc::vec::Vec;
use core::time::Duration;

use pharos_kernel::arch::x86_64::{apic, gdt, idt};
use pharos_kernel::testing::{self, TestRun};
use pharos_kernel::{fs, ipc, kprintln, mm, pci, process, sched, storage, time};

pharos_kernel::test_kernel!(run);

/// `inferclient` 6's steps (`ok <step>`).
const CLIENT_STEPS: [&str; 14] = [
    "read the host's expected text",
    "broker INFO: inference v1, the service's 4 models, the test model's context 64",
    "broker version 2: VERSION, supported 1 to 1",
    "broker LIMIT and RELEASE from a client: NO_ACCESS",
    "broker GENERATE with no buffer: NO_BUFFER",
    "broker GENERATE with remote models 32 and 63: NO_MODEL",
    "broker GENERATE with model 9: the service's NO_MODEL",
    "broker GENERATE: a session, 5 prompt tokens",
    "broker NEXT until the token limit",
    "broker: the text is the host's",
    "broker NEXT and CANCEL after the end: NO_SESSION",
    "broker RESULT: model 2 and its SHA-256, 5 + 20 tokens, token limit",
    "broker ORIGIN of a local model's session: NOT_FOUND, of another: NO_SESSION",
    "broker RESULT of another session: NO_SESSION",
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
    let init = process::spawn_elf_limited(&root, b"bin/init", 15, caps, process::INIT_MEMORY_LIMIT);
    t.check("init started with the broker table", init.is_ok());
    let Ok(init) = init else {
        return;
    };

    // Every entry ready and both one-shot clients ended.
    let start = time::uptime();
    let summary = loop {
        if let Some(m) = ipc::poll(&report, Duration::from_millis(100)) {
            break Some(m);
        }
        if time::uptime() - start > Duration::from_secs(200) {
            break None;
        }
    };
    let entries = pharos_services::BROKER.len() as u8;
    t.check(
        "every service and both clients succeeded: 14 ready, 0 failed",
        summary.is_some_and(|m| m.bytes() == [entries, 0, 0, 0]),
    );

    let lines: Vec<Vec<u8>> = process::debug_output()
        .into_iter()
        .map(|(_, l)| l)
        .collect();
    for line in &lines {
        kprintln!("  {}", core::str::from_utf8(line).unwrap_or("?"));
    }
    let has = |want: &[u8]| lines.iter().any(|l| l == want);
    t.check("the broker started", has(b"init: broker ready"));
    t.check(
        "the worker's inference through the broker ran to its end",
        has(b"ok broker: an inference ran to its end"),
    );
    for step in CLIENT_STEPS {
        let want = alloc::format!("ok {step}");
        t.check(step, has(want.as_bytes()));
    }
    // `init` sends the broker `RELEASE` for `inferclient`'s badge when it
    // exits, as it does the store; a refused one would say so.
    t.check(
        "the broker and the store released inferclient's slots",
        has(b"broker: client 2 released")
            && !lines
                .iter()
                .any(|l| l.windows(17).any(|w| w == b"slot not released")),
    );
    t.check(
        "no client reported a failure",
        !lines.iter().any(|l| l.starts_with(b"FAIL")),
    );

    // The capability audit (D-027): the broker holds exactly its manifest.
    match manifests::Audit::new(init, &report, pharos_services::BROKER) {
        Ok(audit) => {
            let (findings, held) = audit.check();
            for line in held.iter().chain(&findings) {
                kprintln!("  audit: {line}");
            }
            t.check(
                "every service holds exactly its manifest and declared gains",
                findings.is_empty(),
            );
            let broker = held.iter().find(|l| l.starts_with("broker: "));
            t.check(
                "the broker holds its endpoint, the inference service, and the gateway",
                broker.is_some_and(|l| {
                    ["Endpoint(Broker)", "Endpoint(Infer)", "Endpoint(Gateway)"]
                        .iter()
                        .all(|w| l.contains(w))
                }),
            );
            t.check(
                "the broker holds no store, key, audit client, or root",
                broker.is_some_and(|l| {
                    ["Store", "Audit", "Key", "Anchor", "Hash", "Secrets", "Root"]
                        .iter()
                        .all(|w| !l.contains(w))
                }),
            );
        }
        Err(why) => {
            kprintln!("  audit: {why}");
            t.check("the audit learned init's endpoints", false);
        }
    }
    t.check("nothing was killed", process::kills().is_empty());
}
