# Implementation roadmap

This is the authoritative plan for Pharos OS. It is ordered by dependency, not by calendar: it contains no dates or effort estimates, because no real project plan supports them yet.

**Phase 1 — Foundation (v0.1.0), Phase 2 — Core System (v0.2.0), Phase 3 — AI Agent Platform (v0.3.0), Phase 4 — Full Operating System (v0.4.0), and Phase 5 — Deployment and Release (v0.5.0, the microVM release) are done. M6.0–M6.10 are done; current: the Phase 6 gate.** The roadmap runs to Phase 8: Phases 6–8 are **planned, not implemented**, and follow D-033 (accepted 2026-11-13).

## How to read this roadmap

- Work is split into eight phases, each made of milestones (`M<phase>.<n>`).
- Each milestone lists: objective and scope, deliverables, prerequisites, acceptance criteria, validation, risks, out-of-scope items, definition of done, and a gate.
- A **gate** states what must pass before work that depends on this milestone starts.
- Status labels: **Current**, **Planned**, **Done** (only after its gate passed), **Superseded** (folded into a later milestone, which is linked).
- Phases 6–8 depend on [D-033](decision-log.md#d-033-repositioning-pharos-as-an-agent-cell-and-authority-broker-and-the-three-tiers), accepted on 2026-11-13; see [Agent tiers](#agent-tiers-d-033).

### Standard definition of done

Every milestone's definition of done includes the following, plus any milestone-specific items:

1. All acceptance criteria are met and demonstrated by the listed validation.
2. `scripts/check.sh` passes locally, and CI passes.
3. Documentation (README, relevant `docs/` pages, `CHANGELOG.md`) reflects the new state honestly.
4. Any `unsafe` code, new dependency, or privilege change has been reviewed per [AGENTS.md](../../AGENTS.md).
5. Related decision-log entries are Accepted, and the [threat model](../security/threat-model.md) is updated if trust boundaries changed.
6. The change has been reviewed and merged by a maintainer.

## Cross-cutting tracks (start early, never "finished")

The phases are not strictly sequential. These tracks run through every phase:

| Track | Starts | What it means |
| --- | --- | --- |
| Testing | M1.4 | Every milestone adds automated tests. QEMU regression tests start at M2.3 and grow with each kernel milestone, long before Phase 5. |
| Security | M1.1 | Threat model updated at every phase gate. Privilege boundaries designed at M2.1, before code depends on them. Agent permissions designed before agents get tools. |
| Documentation | M1.5 | Docs updated in the same change as code. |
| Architecture decisions | M2.1 | Decisions recorded before the milestone that depends on them (see [Open decisions](#open-decisions)). |
| Governed development | M1.1 | Agent-assisted development of this repository follows [AGENTS.md](../../AGENTS.md): focused changes, tests and CI as evidence (an agent's claim that a change works is not evidence), maintainer approval, and no agent commits to shared history, tags, pushes, or publishes without explicit authorization. This is separate from a running Pharos system updating itself, which is M4.3. |
| Host-side prototyping | Phase 3 | Inference and agent-runtime prototypes can run on the Linux host before the kernel can host them, so Phase 3 evaluation may overlap Phase 2. Prototypes must not be presented as running on Pharos. D-020 (accepted): one codebase of `no_std` crates, host-tested and fuzzed on Linux and run unchanged on Pharos; measurements on the host; enforcement counts only when shown on Pharos. |

## Phase overview

| Phase | Name | Status |
| --- | --- | --- |
| 1 | Foundation | Done (v0.1.0) |
| 2 | Core System | Done (v0.2.0) |
| 3 | AI Agent Platform | Done (v0.3.0; gate passed 2026-11-06 with M3.8) |
| 4 | Full Operating System | Done (v0.4.0; gate passed 2026-11-09 with M4.6) |
| 5 | Deployment and Release | Done (v0.5.0; gate passed 2026-11-21 with M5.5) |
| 6 | Authority broker and demo engine (Tier 3) | **Current** (the Phase 6 gate; D-033) |
| 7 | Skins, pilots, and the WASM tier (Tier 2) | Planned (D-033) |
| 8 | Real hardware and long-term targets | Planned (D-033) |

---

## Phase 1 — Foundation

**Status: Done** — gate passed 2026-10-26 (CI green on `main` at commit `38cc424`; maintainer approved the release). Follow-up: the manual fresh-machine run of setup.md has not been performed yet.

- **Objective and scope:** A clean, reproducible host-side Rust workspace with a placeholder kernel crate, a minimal CLI, quality gates, CI, and documentation that lets later work proceed safely.
- **Deliverables:** M1.1–M1.5 below.
- **Prerequisites:** Rust stable toolchain on Linux x86-64.
- **Acceptance criteria:** The workspace builds and all checks pass from a clean clone with only the documented prerequisites.
- **Validation:** Automated: CI on a hosted repository. Manual: a second machine or fresh user account follows [setup.md](../development/setup.md) end to end.
- **Risks and mitigations:** Over-engineering the scaffold → keep std-only, minimal files. Docs drifting from code → honest status labels and review.
- **Out of scope:** Bootable code, `no_std`, targets, QEMU, inference.
- **Definition of done:** Standard, plus every M1.x milestone done.
- **Gate:** CI passes on the hosted repository for the committed scaffold; the maintainer has reviewed the docs and the roadmap.

### M1.1 — Repository and Rust workspace

**Status: Done.**

- **Objective and scope:** Conventional repository layout; Cargo virtual workspace; toolchain and formatting configuration.
- **Deliverables:** Root `Cargo.toml` (resolver 3, shared package metadata, lints), `Cargo.lock`, `rust-toolchain.toml`, `rustfmt.toml`, `.gitignore`, `.editorconfig`, `.gitattributes`, `LICENSE`, `NOTICE`.
- **Prerequisites:** None.
- **Acceptance criteria:** `cargo check --workspace` succeeds on stable Rust with no warnings; `LICENSE` is the verbatim Apache-2.0 text.
- **Validation:** Automated: CI build. Manual: compare `LICENSE` SHA-256 against the canonical text.
- **Risks and mitigations:** New stable release adds lints that break CI → fix promptly, or record a decision to pin a version.
- **Out of scope:** Kernel targets, cross-compilation.
- **Definition of done:** Standard.
- **Gate:** Workspace builds from a clean clone.

### M1.2 — Host-side kernel placeholder

**Status: Done.**

- **Objective and scope:** Reserve `kernel/` as a host-buildable library that clearly states it is not a kernel.
- **Deliverables:** `kernel/Cargo.toml`, `kernel/src/lib.rs`, `kernel/README.md`.
- **Prerequisites:** M1.1.
- **Acceptance criteria:** Builds and tests on the host; documentation explicitly says it does not boot or manage hardware; no `unsafe`, `no_std`, or target configuration.
- **Validation:** Automated: `cargo test -p pharos-kernel`. Manual: doc review for unsupported claims.
- **Risks and mitigations:** Placeholder mistaken for real functionality → explicit status in code, README, and CLI `info` output.
- **Out of scope:** Any OS functionality.
- **Definition of done:** Standard.
- **Gate:** Placeholder status is clear in every place it is mentioned.

### M1.3 — Initial CLI

**Status: Done.**

- **Objective and scope:** A small, deterministic `pharos` CLI with `help`, `version`, `info`, `doctor`.
- **Deliverables:** `tools/pharos-cli` with unit tests; usage in README.
- **Prerequisites:** M1.1.
- **Acceptance criteria:** Version comes from Cargo metadata; end-to-end tests run the real binary; unknown commands and extra arguments exit with status 2 and a message on stderr; `doctor` is read-only and reports unbuilt capabilities as "not checked"; tests cover parsing, output, unknown commands, and exit codes.
- **Validation:** Automated: `cargo test -p pharos-cli`. Manual: run each command and check output and `echo $?`.
- **Risks and mitigations:** CLI growing into a framework → std-only, no plugin system (decision P-002).
- **Out of scope:** Building kernel images, launching QEMU, agent features.
- **Definition of done:** Standard.
- **Gate:** All CLI tests pass; `doctor` makes no unverified claims.

### M1.4 — Formatting, linting, tests, and CI

**Status: Done** — both CI jobs green on `main`. Deliberate-failure check passed on 2026-10-26: CI failed at "Check formatting" on a branch with planted errors ([run 40382690825](https://github.com/codeaiforge/pharos-os/actions/runs/40382690825)).

- **Objective and scope:** Enforce formatting, Clippy with warnings as errors, build, and tests on every push and pull request.
- **Deliverables:** `.github/workflows/ci.yml` with read-only permissions; workspace lint configuration.
- **Prerequisites:** M1.1–M1.3.
- **Acceptance criteria:** CI runs fmt, Clippy (`-D warnings`), build, test, rustdoc, and the link check with `--locked`, plus build and test on the minimum supported Rust (1.85); uses only `actions/checkout`; has `contents: read` permission; does not publish, deploy, or upload artifacts.
- **Validation:** Automated: the CI run itself. Manual: introduce a deliberate formatting error on a throwaway branch and confirm CI fails.
- **Risks and mitigations:** Third-party action compromise → minimal actions, pinned by commit SHA.
- **Out of scope:** QEMU in CI (starts at M2.3), release automation.
- **Definition of done:** Standard, plus one green CI run on the hosted repository.
- **Gate:** CI green on the default branch.

### M1.5 — Project documentation and development workflow

**Status: Done.**

- **Objective and scope:** Documentation that explains the vision, proposed architecture, roadmap, security posture, and how to develop.
- **Deliverables:** README, AGENTS.md, CONTRIBUTING.md, SECURITY.md, CODE_OF_CONDUCT.md, CHANGELOG.md, and `docs/` (project, development, architecture, security).
- **Prerequisites:** M1.1.
- **Acceptance criteria:** All internal links resolve; no document claims unimplemented functionality; README, roadmap, architecture, and AGENTS.md agree.
- **Validation:** Automated: `python3 scripts/check-links.py` (runs in CI). Manual: maintainer read-through.
- **Risks and mitigations:** Generic boilerplate → content specific to Pharos; invented contacts or legal details → none included, gaps stated.
- **Out of scope:** Detailed subsystem designs (written per milestone in Phase 2+).
- **Definition of done:** Standard.
- **Gate:** Maintainer approves documentation.

---

## Phase 2 — Core System

**Status: Done** — gate passed 2026-10-29 with the M2.10 gate: every M2.x gate passed, and the threat model was updated for everything Phase 2 built, with its open limits carried into Phases 3 and 4 ([threat model](../security/threat-model.md#open-limits-carried-out-of-phase-2)). Prepared for release as v0.2.0.

- **Objective and scope:** A minimal x86-64 kernel that boots in QEMU and grows, milestone by milestone, into a system with memory management, scheduling, isolated processes, IPC, storage, drivers, and networking.
- **Deliverables:** M2.1–M2.10.
- **Prerequisites:** Phase 1 gate.
- **Acceptance criteria:** Each milestone's criteria, verified by automated QEMU tests that run in CI.
- **Validation:** Automated: QEMU test harness from M2.3 onward. Manual: GDB-assisted inspection; occasional real-hardware boot only when authorized.
- **Risks and mitigations:** `unsafe` and hardware complexity → small abstractions, `SAFETY:` comments, review; scope creep → strict gates.
- **Out of scope:** AI agents inside the OS; real-hardware support beyond experiments.
- **Definition of done:** Standard, plus a QEMU test suite covering every Phase 2 milestone.
- **Gate:** All M2.x gates passed; threat model updated for kernel/user boundary.

### M2.1 — Architecture and boot-protocol decisions

**Status: Done** — gate passed 2026-10-26: D-001, D-002, D-003 Accepted (design in [boot.md](../architecture/boot.md)); initial D-004 direction recorded (capability-based microkernel, final decision before M2.7).

- **Objective and scope:** Decide how the kernel boots and is built, and set an initial direction for kernel architecture, before writing kernel code.
- **Deliverables:** Accepted decision records D-001, D-002, D-003; initial direction for D-004; `docs/architecture/boot.md`; a throwaway prototype if needed to gather evidence.
- **Prerequisites:** Phase 1 gate.
- **Acceptance criteria:** Each decision lists options, criteria, evidence, and consequences; the chosen build strategy keeps `cargo test --workspace` working for host crates.
- **Validation:** Manual: review of decision records; prototype demonstrates the chosen boot path in QEMU.
- **Risks and mitigations:** Choosing a boot path that limits later work → evaluate licenses, UEFI/BIOS coverage, and maintenance before committing.
- **Out of scope:** Production kernel code.
- **Definition of done:** Standard.
- **Gate:** D-001, D-002, D-003 Accepted.

### M2.2 — Minimal bootable x86-64 kernel

**Status: Done** — gate passed 2026-10-27. From a clean checkout, `cargo xtask run` built a byte-identical image and booted it to the kernel's success signal (QEMU exit status 33) on UEFI and BIOS; boot failures and panics exit with status 35; the GDB breakpoint on `kmain` was verified. The automated, timed boot test in CI moves to M2.3 together with decision D-009.

- **Objective and scope:** Convert the `kernel` crate into a `no_std` kernel that boots via Limine and reaches its entry point in QEMU and halts cleanly, following [boot.md](../architecture/boot.md) and the D-004 constraints on early kernel code.
- **Deliverables:** Kernel entry point; panic handler; build configuration; reproducible bootable image creation without root privileges.
- **Prerequisites:** M2.1.
- **Acceptance criteria:** A single documented command builds the image; QEMU reaches the kernel entry point and halts or exits with a known status; host crates still build and test normally.
- **Validation:** Automated: QEMU boots with a timeout and checks exit status (exit signalling per D-009). Manual: GDB breakpoint on the entry point.
- **Risks and mitigations:** Toolchain or target needs nightly → only if D-003 accepts it; document why.
- **Out of scope:** Interrupts, memory management, output beyond what the gate needs.
- **Definition of done:** Standard, plus `unsafe` blocks each carry `SAFETY:` comments.
- **Gate:** Image builds reproducibly and boots in QEMU on a clean checkout.

### M2.3 — Early serial output and QEMU boot validation

**Status: Done** — gate passed 2026-10-27: the CI `qemu` job passed on `main` with the boot check (UEFI and BIOS) and the `boot_info` test kernel (9 checks), and the CI image hash matched a local build (`f4fc294`, [run 40476613340](https://github.com/codeaiforge/pharos-os/actions/runs/40476613340)). Delivered: D-009 (#13), `cargo xtask test` (#14), logging macros (#15), kernel tests inside QEMU (#16), CI job (#17). A hung boot fails within the time limit; failing, panicking, and empty test kernels fail the run.

- **Objective and scope:** Serial (COM1) output and an automated QEMU test harness that runs in CI.
- **Deliverables:** Serial driver; logging macros; QEMU harness (per D-009) with timeout and serial capture; CI job running it headless.
- **Prerequisites:** M2.2; D-009 Accepted.
- **Acceptance criteria:** Booting prints a known marker (for example `PHAROS: boot ok`) on serial; the harness reports pass/fail deterministically; a hung boot fails within the timeout; kernel tests can report results over serial.
- **Validation:** Automated: CI QEMU job. Manual: run QEMU interactively and read serial output.
- **Risks and mitigations:** Flaky CI from emulator timing → generous timeouts, retries disallowed for real failures, logs saved on failure.
- **Out of scope:** Framebuffer graphics.
- **Definition of done:** Standard, plus the QEMU job required in CI.
- **Gate:** QEMU job green in CI on the default branch. This is the first measurable kernel milestone.

### M2.4 — Exceptions, interrupts, and debugging

**Status: Done** — gate passed 2026-10-27: the CI `qemu` job passed on `main` with the exception tests (`6f1ad22`, [run 40507039495](https://github.com/codeaiforge/pharos-os/actions/runs/40507039495)): six test kernels, 41 checks, including breakpoint, page fault, double fault from a stack overflow, and the local APIC timer. A deliberately broken double-fault stack failed CI on a throwaway branch ([run 40507832079](https://github.com/codeaiforge/pharos-os/actions/runs/40507832079)). Delivered: D-006 (#18), interrupt-safe console (#19), GDT and TSS (#20), IDT and exception handlers (#21), double fault on IST1 with a guarded kernel stack (#22), local APIC timer (#23), debugging docs and CI gate (#24). Design: [interrupts.md](../architecture/interrupts.md).

- **Objective and scope:** IDT, CPU exception handlers, double-fault handling on a separate stack, interrupt controller setup (per D-006), and debugging support.
- **Deliverables:** Exception handlers that log diagnostic state over serial; interrupt controller driver; GDB workflow in [debugging.md](../development/debugging.md).
- **Prerequisites:** M2.3; D-006 (controller) Accepted.
- **Acceptance criteria:** Tests trigger breakpoint, page-fault, and double-fault paths and observe correct handling; a stack overflow causes a reported double fault, not a triple-fault reboot; a hardware interrupt (for example the timer or keyboard) is received.
- **Validation:** Automated: QEMU tests per exception. Manual: GDB session following the documented steps.
- **Risks and mitigations:** Silent triple faults → QEMU `-d int` logging and `-no-reboot` in debugging docs.
- **Out of scope:** Scheduling, SMP.
- **Definition of done:** Standard.
- **Gate:** Exception tests pass in CI.

### M2.5 — Physical and virtual memory management

**Status: Done** — gate passed 2026-10-27: the CI `qemu` job passed on `main` with the memory tests (`850c165`, [run 40516480215](https://github.com/codeaiforge/pharos-os/actions/runs/40516480215)): 13 test kernels, including frames, paging, write protection, no-execute, reclaim, heap, and heap exhaustion; the maintainer reviewed and approved [memory.md](../architecture/memory.md). Read-only data deliberately mapped writable failed CI on a throwaway branch ([run 40516617148](https://github.com/codeaiforge/pharos-os/actions/runs/40516617148)). Delivered: D-005 (#25), frame allocator (#26), the kernel's own page tables with guard pages (#27), reclaim of bootloader memory (#28), kernel heap and `alloc` (#29), page-table debugging docs and CI gate (#30).

- **Objective and scope:** Physical frame allocation from the boot memory map, page-table management, and a kernel heap.
- **Deliverables:** Frame allocator; page mapper; heap allocator enabling `alloc`; `docs/architecture/memory.md`.
- **Prerequisites:** M2.4; D-005 Accepted.
- **Acceptance criteria:** Allocator unit tests (host-run where the logic is target-independent) and QEMU tests pass; mapping and unmapping are verified; out-of-memory is reported, not undefined behavior; `alloc` collections work in the kernel.
- **Validation:** Automated: host unit tests plus QEMU stress tests (many allocations, fragmentation). Manual: inspect page tables in GDB.
- **Risks and mitigations:** Memory corruption from `unsafe` → keep `unsafe` in small, reviewed modules; test-heavy; consider Miri for host-testable logic.
- **Out of scope:** User address spaces (M2.7), swapping.
- **Definition of done:** Standard.
- **Gate:** Memory tests pass in CI; design document reviewed.

### M2.6 — Timers and scheduling

**Status: Done** — gate passed 2026-10-27: the CI `qemu` job passed on `main` with the scheduling tests (`31ff346`, tested as `6d6eee2` before a commit-message rewrite that left the files unchanged, [run 40530704211](https://github.com/codeaiforge/pharos-os/actions/runs/40530704211)). That run had 16 test kernels, among them `timer`, `tasks`, `task_overflow`, and `preemption`; the last shows that a task spinning forever cannot starve the others. Every M2.6 commit passed CI on its first run, with no retries. A scheduler with preemption deliberately removed failed CI on a throwaway branch ([run 40532363163](https://github.com/codeaiforge/pharos-os/actions/runs/40532363163)): its host unit tests failed, and the `preemption` test kernel hung until the time limit. Delivered: D-006 timer part and D-013 (#31), timer calibration and kernel clock (#32), tasks and context switching (#33), preemption, idle task, and sleep (#34), tracing docs and CI gate (#35). Design: [scheduling.md](../architecture/scheduling.md).

- **Objective and scope:** A periodic or one-shot timer (per D-006) and a scheduler for kernel tasks.
- **Deliverables:** Timer driver; task abstraction; context switching; scheduler.
- **Prerequisites:** M2.5.
- **Acceptance criteria:** Multiple kernel tasks run interleaved; the scheduler is preemptive (or the chosen model is documented); a test shows a busy task cannot starve others.
- **Validation:** Automated: QEMU tests with multiple tasks and checked ordering markers. Manual: trace switching via serial logs.
- **Risks and mitigations:** Race conditions → document locking rules; disable interrupts only in minimal sections.
- **Out of scope:** SMP scheduling (later decision), user processes.
- **Definition of done:** Standard.
- **Gate:** Scheduling tests pass in CI.

### M2.7 — Processes, privilege boundaries, system calls, and IPC

**Status: Done** — gate passed 2026-10-27: the CI `qemu` job passed on `main` at `a7e806b` ([run 40564446336](https://github.com/codeaiforge/pharos-os/actions/runs/40564446336)) with 22 test kernels, among them the isolation kernels `address_spaces`, `user_mode`, `syscalls`, `ipc`, and `hardening`: user processes that try to read, write, or jump into kernel memory or another process's memory are killed, invalid system-call arguments are rejected (and `syscall::decode` is fuzzed with 200,000 random calls), and two processes exchange messages and capabilities over IPC. A kernel that made every page user-accessible failed CI on a throwaway branch ([run 40566069746](https://github.com/codeaiforge/pharos-os/actions/runs/40566069746)): the host unit test `paging::tests::leaf_entries` failed, and so did two `address_spaces` checks in QEMU. The maintainer approved the [security review](../security/review-m2.7-kernel-user-boundary.md) of the kernel/user boundary; its findings F1–F5 are fixed. The minimum supported Rust (1.85) build broke on four commits during M2.7 (let chains) and was fixed in `12cc012`. Delivered: D-004 final and D-012 direction (#36), D-014 and the syscalls-ipc design (#37), per-process address spaces (#38), ring 3 execution (#39), system calls and capabilities (#40), IPC with capability passing and revocation (#41), security review and CI gate (#42). Design: [syscalls-ipc.md](../architecture/syscalls-ipc.md).

- **Objective and scope:** User-mode processes in separate address spaces, a minimal system-call interface, and IPC. This is the foundation for isolating services and agents.
- **Deliverables:** Ring 3 execution; per-process address spaces; syscall entry; IPC primitive; `docs/architecture/syscalls-ipc.md`; capability direction from D-012 reflected in the interface.
- **Prerequisites:** M2.6; D-004 Accepted; D-012 direction recorded.
- **Acceptance criteria:** A user process cannot read or write kernel memory or another process's memory (tests attempt it and are stopped); invalid syscall arguments are rejected safely; two processes exchange messages through IPC.
- **Validation:** Automated: QEMU isolation tests; fuzzing of syscall argument handling where practical. Manual: security review of the syscall surface.
- **Risks and mitigations:** Large or ambiguous syscall surface → start minimal; every syscall documented with its capability requirement.
- **Out of scope:** POSIX compatibility.
- **Definition of done:** Standard, plus threat model updated for the kernel/user boundary.
- **Gate:** Isolation tests pass in CI; security review complete.

### M2.8 — Storage abstractions and filesystem

**Status: Done** — gate passed 2026-10-27: the CI `qemu` job passed on `main` at `6ead5e8` ([run 40576869275](https://github.com/codeaiforge/pharos-os/actions/runs/40576869275)) with 25 test kernels, among them the storage kernels `ramdisk`, `fs`, and `files`: files built on the host are read back from a boot RAM disk, each of 12 corrupted images is rejected with its own error while the kernel keeps running, and processes read files only through capabilities. The image parser is fuzzed on the host with 100,000 mutated images. A parser that skipped the file checksum failed CI on a throwaway branch ([run 40577075436](https://github.com/codeaiforge/pharos-os/actions/runs/40577075436)): the `pharos-fs` host tests failed (also on Rust 1.85), and the `fs` test kernel failed at `fs-file-crc`. Every M2.8 commit passed CI on its first run, including the minimum supported Rust. Delivered: D-007 (#43), storage design (#44), image format crate and host tool (#45), RAM disk from Limine modules (#46), kernel filesystem (#47), file capabilities with `open` and `read` (#48), CI gate (#49). Writes stay out of scope (copy-on-write direction in D-007). Design: [storage.md](../architecture/storage.md).

- **Objective and scope:** A block-device abstraction and a filesystem (per D-007), starting read-only.
- **Deliverables:** Block device interface; initial RAM disk or virtio-blk support; filesystem implementation; host tool to build images.
- **Prerequisites:** M2.7; D-007 Accepted.
- **Acceptance criteria:** Files are read from an image built on the host; if writable, data survives a clean reboot in QEMU; corrupt images are rejected without crashing the kernel.
- **Validation:** Automated: QEMU tests with known images, including corrupted ones. Manual: inspect images with host tools.
- **Risks and mitigations:** Data corruption → read-only first; checksums; crash-consistency design before writes.
- **Out of scope:** Full permission model on files beyond capability checks.
- **Definition of done:** Standard.
- **Gate:** Storage tests pass in CI.

### M2.9 — Hardware abstraction and selected drivers

**Status: Done** — gate passed 2026-10-28: the CI `qemu` job passed on `main` at `35ec2cd` ([run 40713610670](https://github.com/codeaiforge/pharos-os/actions/runs/40713610670)) with 31 test kernels, among them the driver kernels `user_elf`, `pci`, `device_caps`, `device_irq`, and `virtio_blk`. A Rust virtio-blk driver runs as a user process with only its device and a console, reads the disk on MSI-X interrupts, and mounts the `pharos-fs` image on it with the kernel's parser. A driver killed mid-request leaves the kernel running and its device stopped, and a wrong device is refused. An MMIO grant that reached past the device's BAR failed CI on a throwaway branch ([run 40713691815](https://github.com/codeaiforge/pharos-os/actions/runs/40713691815)): the kernel's host tests failed (also on Rust 1.85), and the `device_caps` kernel failed at "past the BAR". Every M2.9 commit passed CI on its first run. The security review ([review-m2.9-drivers.md](../security/review-m2.9-drivers.md)) found and fixed four issues and was approved by the maintainer on 2026-10-28. Delivered: D-008 (#50), driver design (#51), Rust user programs and the ELF loader (#52), PCI discovery (#53), device interrupts (#54), device capabilities with MMIO and DMA (#55), the virtio-blk driver (#56), CI gate and security review (#57). Per D-008, virtio-net, a framebuffer, and a keyboard were left out; the IOMMU is a tracked limit. Design: [drivers.md](../architecture/drivers.md).

- **Objective and scope:** A driver model (per D-008) and drivers for a small set of QEMU devices.
- **Deliverables:** Device discovery (PCI/ACPI as needed); drivers such as virtio-blk, virtio-net, and a framebuffer or keyboard.
- **Prerequisites:** M2.7; D-008 Accepted.
- **Acceptance criteria:** Each driver has QEMU tests; a misbehaving device or driver error does not crash the kernel when drivers run in user space (if that option is chosen).
- **Validation:** Automated: QEMU device tests. Manual: optional authorized real-hardware boot.
- **Risks and mitigations:** DMA attacks → IOMMU evaluation; limited device set.
- **Out of scope:** Broad real-hardware support, GPU drivers.
- **Definition of done:** Standard.
- **Gate:** Driver tests pass in CI.

### M2.10 — Networking and basic system services

**Status: Done** — gate passed 2026-10-29: the CI `qemu` job passed on `main` at `ed4d1cb` ([run 40835736689](https://github.com/codeaiforge/pharos-os/actions/runs/40835736689)) with 34 test kernels, among them `spawn`, `services`, `virtio_net`, and `network`, whose client exchanges a UDP datagram with the host echo server at `10.0.2.2:47000`. At boot the kernel starts `init`, which starts the virtio-blk driver and the network service in order and reports each start and failure; the boot passes only if every service succeeded. A UDP parser that accepted headers shorter than 8 bytes failed CI on a throwaway branch ([run 40835882010](https://github.com/codeaiforge/pharos-os/actions/runs/40835882010)): the host tests failed, also on Rust 1.85, while the QEMU job passed, since QEMU never sends such a segment. Every CI run on `main` during M2.10 passed on its first attempt. The security review ([review-m2.10-services-networking.md](../security/review-m2.10-services-networking.md)) found and fixed one issue (reply capabilities now one-shot), recorded a test gap the broken-branch check exposed, and was approved by the maintainer on 2026-10-29. Delivered: D-015 (#58), services and networking design (#59), `spawn` with badges and notifications (#60), `init` (#61), the virtio-net driver (#62), the network service (#63), the host test endpoint (#64), CI gate and security review (#65). Design: [services.md](../architecture/services.md), [networking.md](../architecture/networking.md).

- **Objective and scope:** A minimal network stack and basic user-space services (for example a service manager and logging).
- **Deliverables:** Network stack (implementation or library choice recorded as a decision); basic services.
- **Prerequisites:** M2.9.
- **Acceptance criteria:** QEMU guest exchanges packets with the host over user-mode networking; network access is mediated so it can later be granted as a capability; services start in a defined order and report failures.
- **Validation:** Automated: QEMU network tests against a host-side test endpoint. Manual: packet capture inspection.
- **Risks and mitigations:** Large attack surface → default-deny; minimal protocols first.
- **Out of scope:** TLS and full Internet services.
- **Definition of done:** Standard.
- **Gate:** Phase 2 gate.

---

## Phase 3 — AI Agent Platform

**Status: Done** — gate passed 2026-11-06 with the M3.8 gate: every M3.x gate passed, and the agent isolation review is complete: each milestone's review, with an adversarial test kernel for every way out of an agent (`hostile`, `exhaustion`, `injection`, `deputy`, `poison`), summarized in [review-m3.8-knowledge.md](../security/review-m3.8-knowledge.md#phase-3-agent-isolation); the threat model is updated for agents and inference, with its open limits carried into Phase 4.

Ordering notes:

- **M3.0 comes before anything runs on Pharos.** Phase 2 left Pharos unable to host an inference runtime or an agent: user programs cannot use SIMD, have a 256 KiB heap that never frees, no writable storage, and no timeouts. M3.1 runs on the Linux host alongside M3.0 and sets its targets (model sizes, memory, instruction sets).
- **Permissions and resource limits (M3.4, M3.5) come before tool integration, agent communication, and the knowledge service (M3.6–M3.8)**, so that no agent gets tools, channels, or shared knowledge without enforcement already in place.
- **One agent before many:** groups of agents (M3.7) come only after a single agent is enforced, audited, budgeted, and stoppable (M3.3–M3.5).
- **The control plane proposes; the execution plane decides.** Agents, plans, and model output are untrusted proposals. The kernel and trusted services enforce capabilities, quotas, and audit, and keep working when every agent or model is unavailable or wrong. No agent can gain authority by changing a plan, delegating, writing to shared knowledge, or composing services.

- **Objective and scope:** Local inference and an agent runtime in which agents are untrusted, isolated, resource-limited, and use only granted capabilities. Early milestones may be prototyped on the Linux host.
- **Deliverables:** M3.0–M3.8.
- **Prerequisites:** Phase 2 gate. M3.1 runs on the Linux host; running anything on Pharos requires M3.0.
- **Acceptance criteria:** Each milestone's criteria; agent isolation verified by adversarial tests.
- **Validation:** Automated: unit and integration tests; QEMU tests once on Pharos; prompt-injection test suite. Manual: security review.
- **Risks and mitigations:** AI dominates the TCB → inference stays unprivileged; model output untrusted.
- **Out of scope:** Training or fine-tuning models (a separate research track; correctness of inference engines is shown against open-weight models); cloud or remote inference providers (they need TLS and an outbound network policy, and they open an exfiltration path; reconsider after M3.4 with D-012's per-destination grants); remote agents and federation; agents changing a running Pharos system (M4.3).
- **Definition of done:** Standard, plus threat model updated for agents and inference.
- **Gate:** All M3.x gates; agent isolation security review complete.

### M3.0 — Platform prerequisites for hosting agents

**Status: Done** — gate passed 2026-10-30: the CI `qemu` job passed on `main` at `e1d9694` ([run 41016521842](https://github.com/codeaiforge/pharos-os/actions/runs/41016521842), #107) with 42 test kernels, among them `vector_state`, `vector_state_avx`, `user_memory`, `timeouts`, `shared_memory`, `store`, `store_crash` (20 QEMU kills while writing, the store consistent after each), and `large_file` (a 676 MB GGUF read into one process under 2 GiB, in 49 s). Letting `mem_share` re-share a received mapping failed CI on a throwaway branch ([run 41016950143](https://github.com/codeaiforge/pharos-os/actions/runs/41016950143), #108): the QEMU job failed at `shared_memory`, while the host tests and the Rust 1.85 job passed. Every CI run on `main` during M3.0 passed. The security review ([review-m3.0-platform.md](../security/review-m3.0-platform.md)) found and fixed two issues: a receiver could mint a shared-memory capability its sharer's `revoke` could not reach, and one storage client could take the service's whole limit. The maintainer approved it on 2026-10-30. Delivered: D-016 (#71), D-017 (#72), the design (#73), vector state (#74), user memory (#75), timeouts (#76), the writable store and storage service (#77), shared memory (#80), large files (#78), and the gate (#79). Carried: the IPC round trip over D-004's budget (#81), and the limits in the [threat model](../security/threat-model.md#open-limits-carried-out-of-phase-2).

- **Where it runs (D-020):** Pharos; host tests for on-disk formats and pure logic.
- **Objective and scope:** Give Pharos what an inference runtime and an agent runtime need from the OS, without which no later Phase 3 milestone can run on Pharos.
- **Deliverables:**
  - SIMD for user programs: the kernel saves and restores FPU, SSE, and AVX state per thread (XSAVE where available), with state leaks between processes tested (D-016);
  - user memory: map and unmap anonymous memory under a per-process limit, and a freeing user allocator in place of the bump heap (D-016);
  - timeouts and cancellation: `receive`, `call`, and `irq_wait` with a deadline, and a user-space sleep (D-016);
  - writable persistent storage: virtio-blk writes and a crash-consistent store for durable state, large files (model files), and append-only records (D-017);
  - shared-memory capabilities (`mem_share`, `mem_map_cap`) so large files move between processes without IPC copies (D-017);
  - QEMU runs with enough memory for the M3.1 target model.
  - **Targets set by M3.1 (#70, D-010, D-011):**
    - guest memory 2 GiB for inference runs (other test kernels keep 256 MiB);
    - user programs built for a target with SSE2 enabled (today's `x86_64-unknown-none` has no SSE, so floating point runs in software), and the kernel saving SSE state, and AVX state when AVX2 is used (D-016);
    - a process may hold up to 1 GiB (the inference service; measured peak 662 MiB on the host);
    - a 700 MB model file (Qwen2.5-0.5B-Instruct q8_0, 676 MB) read from disk into one process;
    - no threads and no `mmap`: the engine is single-threaded and borrows weights from the file in memory;
    - the math functions the engine needs (`sqrt`, `exp`, `sin`, `cos`, `powf`) provided in user space (D-016).
- **Prerequisites:** Phase 2 gate; D-016 and D-017 Accepted.
- **Acceptance criteria:**
  - a user program uses SIMD, and a test shows another process never sees its register state;
  - a process maps memory up to its limit and is refused beyond it, and freed memory returns to the kernel;
  - a `call` to a server that never answers returns a timeout error;
  - data written to the store survives a QEMU kill at random points (fault injection) without corruption: either the old or the new state is read back, checked;
  - a model file of the M3.1 target size is read from disk into a process.
- **Validation:** Automated: QEMU test kernels, fault-injection runs, host tests and fuzzing for the store's on-disk format.
- **Risks and mitigations:** Saving vector state adds context-switch cost and a new leak path → measure, test for leaks, keep the save in the hardware layer; storage corruption → checksums, copy-on-write (per D-007), and fault injection in CI.
- **Out of scope:** Multiple CPUs, user threads (one CPU makes them useless for throughput; reconsider with SMP), GPU drivers (D-011), a general POSIX layer.
- **Definition of done:** Standard, plus a security review of the new kernel paths and the threat model updated.
- **Gate:** Prerequisite tests pass in CI; security review approved.

### M3.1 — Requirements and inference-runtime evaluation

**Status: Done** — gate passed 2026-10-29: D-010 accepted. The requirements ([phase3-requirements.md](phase3-requirements.md), #66) set scenario S1 (summarize a granted file) and its targets; D-020 (#67) put enforcement on Pharos and measurement on the host; the benchmark harness (#68) and the evaluation ([inference-evaluation.md](inference-evaluation.md), #69) measured llama.cpp and our own engine, which matched llama.cpp's output on Qwen2.5-0.5B-Instruct q8_0 at 13.7–14.6 tokens/s on one thread; D-010 and D-011's requirements part (#70) chose our own `no_std` engine, GGUF with Q8_0, and that model, and set the M3.0 targets. CI was green on `main` through the last code change, `49ecb68` ([run 40866848930](https://github.com/codeaiforge/pharos-os/actions/runs/40866848930)). candle was dropped with the maintainer's agreement. Open for M3.2: a tokenizer, batched prompt processing (the S1 prompt takes about 16 s token by token, over the 10 s target), and SIMD.

- **Where it runs (D-020):** Host only (evaluation).
- **Objective and scope:** Define target use cases, hardware requirements, and choose an inference runtime and model formats.
- **Deliverables:** Requirements document ([phase3-requirements.md](phase3-requirements.md): target use cases, the first agent scenario, target model sizes; approved 2026-10-29, #66); benchmark results on the reference host; accepted D-010, D-011 (requirements part), and D-020 (accepted 2026-10-29, #67); the memory and instruction-set targets for M3.0.
- **Prerequisites:** Phase 1 gate (can overlap Phase 2).
- **Acceptance criteria:** At least two runtimes evaluated against the D-010 criteria with measurements (tokens/s, memory use) on documented hardware; license review of runtime and candidate models complete.
- **Validation:** Manual: reproducible benchmark scripts reviewed.
- **Risks and mitigations:** Licenses with use restrictions → explicit license review before adoption.
- **Out of scope:** Integration into Pharos.
- **Definition of done:** Standard.
- **Gate:** D-010 Accepted.

### M3.2 — Model compatibility and local inference

**Status: Done** — gate passed 2026-11-01: the CI jobs passed on `main` at `403c5c7` ([run 41316810311](https://github.com/codeaiforge/pharos-os/actions/runs/41316810311)) with 44 test kernels, among them `inference_tiny` (a tiny Qwen2 model on Pharos, identical to the host) and `inference` (the service as `init` starts it: generation identical to the host, `CONTEXT`, `BUSY`, cancel, the idle drop, a changed and a truncated model refused, a stopped service's `TIMED_OUT`, and exactly its granted handles). Removing the model's SHA-256 check failed CI on a throwaway branch ([run 41316879215](https://github.com/codeaiforge/pharos-os/actions/runs/41316879215)): the host tests and the Rust 1.85 job failed at `each_load_check_refuses_its_file`, and the QEMU job at `inference`, where the changed model was accepted. Every CI run on `main` during M3.2 passed. Scenario S1 on Pharos under KVM (`cargo xtask bench-infer`, #90): first token 6.35 s after the request (target 10 s, counted from a loaded model, #86), 14.2 tokens/s (target 5), 686 MiB peak, text identical to the host's. The IPC round trip was re-measured at a 1938 ns median, within D-004's budget. The security review ([review-m3.2-inference.md](../security/review-m3.2-inference.md)) found and fixed one issue: one client could erase another's `RESULT` record. The maintainer approved it, and D-011's implementation part, on 2026-11-01. Delivered: D-019 (#82), the design (#83), `pharos-proto` (#92), the tokenizer (#84), batched prompts (#85), no hand-written SIMD (#86), first inference on Pharos (#87), the inference service (#88), failure tests (#89), S1 under KVM (#90), and the gate (#91). Carried: the limits in the [threat model](../security/threat-model.md#open-limits-carried-out-of-phase-2), and faster model loading (6.7 s on the first request after boot; not profiled).

- **Where it runs (D-020):** Engine crate host-tested, fuzzed, and compared with llama.cpp on the host, in parallel with M3.0; done only when the service runs on Pharos.
- **Objective and scope:** Run inference locally as an unprivileged service (host prototype first, then on Pharos, per D-020).
- **Deliverables:** Inference service behind a stable provider interface (D-019), so the agent runtime is not bound to one runtime or model; model capability discovery; model and runtime versions recorded with every result; model loading with integrity verification (checksums).
- **Prerequisites:** M3.1; for Pharos: M3.0 (the engine crate can start before M3.0 is done).
- **Acceptance criteria:** A supported model produces output through the service; an unsupported model or configuration is refused with a clear error; a model file failing integrity checks is refused; memory use stays within a configured limit; the service has no privileges beyond its granted capabilities; when the service is down, callers get an error, not a hang.
- **Validation:** Automated: integration tests with a small test model; malformed-model tests. Manual: resource monitoring.
- **Risks and mitigations:** Parser exploits in model loaders → sandbox the service; fuzz loaders where possible.
- **Out of scope:** GPU acceleration unless D-011 supports it.
- **Definition of done:** Standard.
- **Gate:** Inference integration tests pass.

### M3.3 — Agent lifecycle and orchestration

**Status: Done** — gate passed 2026-11-03: the CI jobs passed on `main` at `f5968e1` ([run 41483828684](https://github.com/codeaiforge/pharos-os/actions/runs/41483828684)) with 50 test kernels, among them `process_stop` (the `STOP` right, children stopped with their parent), `trust` (the emergency stop from typed commands while the runtime spins, two agents of one name stopped by name), `agents` (start, crash, hang, exit, and restart up to the attempt limit, inference through the runtime, idempotency keys, checkpoints, and a runtime replaced mid-task), `agents_crash` (QEMU killed 6 times while a task counts), `agents_store` (a task stranded by a storage crash restarts once the store is back), and `supervision` (ready timeouts, bounded restarts, a stopped daemon left stopped, the storage and inference services killed and restarted). Making `BEGIN` stop recording its idempotency key failed CI on a throwaway branch ([run 41519185407](https://github.com/codeaiforge/pharos-os/actions/runs/41519185407)): the host tests and the Rust 1.85 job failed at `keys_answer_go_done_unknown` and `every_store_write_cut`, and the QEMU job at `agents`. Every CI run on `main` during M3.3 passed. The IPC round trip was re-measured at a 1989 ns median, within D-004's budget (11 ns of margin). The security review ([review-m3.3-agents.md](../security/review-m3.3-agents.md)) found and fixed one issue: `stop <agent>` stopped only the first process registered under the name. The maintainer approved it on 2026-11-03. Delivered: D-018 (#93), the design (#94), the `STOP` right (#95), the trusted path (#96), manifests (#97), the agent runtime (#98), durable tasks (#99), supervision (#100), and the gate (#101). Carried: the limits in the [threat model](../security/threat-model.md#open-limits-carried-out-of-phase-2).

- **Where it runs (D-020):** Pharos; task-state and manifest logic host-tested.
- **Objective and scope:** Start, stop, supervise, and restart agents, and keep their work durable across restarts.
- **Deliverables:**
  - agent runtime; agent manifest format (D-019); lifecycle states and events;
  - durable tasks: task state, dependencies, checkpoints, and bounded retries kept in the M3.0 store, with idempotency keys for consequential operations (no exactly-once promise);
  - timeouts and cancellation for every agent request;
  - emergency stop: the user stops an agent and revokes its capabilities through the trusted path (D-018), which works without any agent or model cooperating.
- **Prerequisites:** M3.0 for Pharos; M3.2; D-018 and D-019 Accepted; permission-model design (M3.4) started.
- **Acceptance criteria:** Agents can be started and stopped deterministically; a crashed or hung agent is detected and handled per policy; agents start with zero capabilities; after an agent or runtime restart, task state is recovered and a consequential operation is not repeated (its idempotency key is checked); a stopped agent leaves no running work behind; the emergency stop works while the agent runtime itself is hung.
- **Validation:** Automated: lifecycle tests including crash, hang, and restart cases; fault injection during task checkpoints.
- **Risks and mitigations:** Runaway agents → hard stop always available to the user, outside the agent runtime.
- **Out of scope:** Tool use.
- **Definition of done:** Standard.
- **Gate:** Lifecycle tests pass.

### M3.4 — Permissions, sandboxing, auditability, and isolation

**Status: Done** — gate passed 2026-11-04: the CI jobs passed on `main` at `cef4ece` ([run 41708829549](https://github.com/codeaiforge/pharos-os/actions/runs/41708829549)) with 54 test kernels, among them `hostile` (an agent trying every way past its one capability, each refused and each kind recorded once while the agent beside it completes), `permissions` (grants from the policy table, approval on the trusted console, revocation, expiry, and `NO_AUDIT` with the audit service killed), `audit` (stamped badges, chains, and the anchor `trust` shows), `agents_net` (default-deny networking with per-destination grants, revoked with a late reply dropped), `network` (destination lists from `init`), and `shared_memory` and `device_caps` (revoked mappings become zeroed pages). Removing the runtime's `SEND_TO` grant check failed CI on a throwaway branch ([run 41708137358](https://github.com/codeaiforge/pharos-os/actions/runs/41708137358)) at `agents_net`. One CI run on `main` failed during M3.4 (`6798458`, [run 41652628559](https://github.com/codeaiforge/pharos-os/actions/runs/41652628559)): `trust` hung on a lost wakeup in kernel-side IPC, review finding F2, fixed. The IPC round trip was re-measured at a 1,963 ns median, within D-004's budget. The security review ([review-m3.4-permissions.md](../security/review-m3.4-permissions.md)) found and fixed two issues: `RECEIVE_FROM` needed no grant (F1) and the lost wakeup (F2). The maintainer approved it on 2026-11-04. D-012 and D-018 are final. Delivered: D-012 (#102), the design (#103), kernel revocation of mapped memory and devices (#104), runtime permissions (#105), approval on the trusted path (#106), the audit service (#107), auditing every grant and consequential action (#108), agent networking (#109), adversarial tests (#110), and the gate (#111). Carried: the limits in the [threat model](../security/threat-model.md#open-limits-carried-out-of-phase-2).

- **Where it runs (D-020):** Pharos; audit-record format host-tested.
- **Objective and scope:** Enforce explicit, least-privilege capabilities for agents, sandbox them, and record grants and sensitive actions in a protected audit trail.
- **Deliverables:**
  - capability grant and revoke mechanism (per D-012 and D-018): authority comes only from capabilities; identities (agent, model, tool, user) are recorded for attribution and never grant access by themselves; delegation only narrows rights;
  - sandbox;
  - audit as a trusted service: append-only, integrity-checked records in the M3.0 store (D-017), linking each consequential action to who initiated it, the capability used, the services invoked, and the outcome; consequential actions are refused while the audit trail cannot be written;
  - `docs/architecture/capabilities.md`.
- **Prerequisites:** M3.3; M2.7 (for kernel enforcement on Pharos); D-017 and D-018 Accepted.
- **Acceptance criteria:** Adversarial tests show an agent cannot access files, processes, devices, or network endpoints without a capability, whatever it claims to be; revocation takes effect immediately; every grant and revocation appears in the audit log; tampering with an audit record is detected; an investigator can reconstruct a consequential operation from the audit trail alone.
- **Validation:** Automated: adversarial test suite. Manual: security review.
- **Risks and mitigations:** Permission fatigue → sensible grouped grants; clear prompts.
- **Out of scope:** Multi-user policy.
- **Definition of done:** Standard, plus threat model updated.
- **Gate:** D-012 Accepted; adversarial tests pass; security review complete.

### M3.5 — Resource accounting and limits

**Status: Done** — gate passed 2026-11-05: the CI jobs passed on `main` at `066a9c9` ([run 41916822517](https://github.com/codeaiforge/pharos-os/actions/runs/41916822517)) with 58 test kernels, among them `exhaustion` (agents spinning, taking pages and handles until refused, and going past their rate, tokens, datagrams, bytes, and files all at once, beside a services-class process mapping, sharing, and freeing 320 MiB, while a trusted task wakes within 40 ms and the trusted console answers `usage` and `stop all` within 200 ms), `classes` (a higher class always first, the emergency stop at once), `budgets` (per-agent and per-group budgets, refused or stopped, each recorded), `fairness` (a stalled service answered `BUSY` at once, the request rate, one approval request per agent), and `spawn`, `user_memory`, and `shared_memory` (carved limits, stops and revocations during batched mappings). Removing the runtime's per-attempt token check failed CI on a throwaway branch ([run 41980883296](https://github.com/codeaiforge/pharos-os/actions/runs/41980883296)) in a host unit test and at `budgets`. No CI run on `main` failed during M3.5. The review fix and the IPC change after `066a9c9` (`8ff293a`, `666c476`) passed `scripts/check.sh` and the full QEMU suite locally. The IPC round trip had risen to 1,973–2,043 ns, over D-004's budget; with the scheduler lock taken off the system-call path it measured a 1,935 ns median. The security review ([review-m3.5-resources.md](../security/review-m3.5-resources.md)) found and fixed three issues: a stale pause mark (F1), a tick ending a process mid-call (F2), and `mem_map_cap` missing a revocation during its pauses (F3). The maintainer approved it on 2026-11-05. Delivered: D-022 (#112), the design (#113), scheduling classes and CPU time (#114), carved limits (#115), runtime budgets and groups (#116), not holding the runtime (#117), inference admission (#118), usage reporting (#119), exhaustion tests (#120), batched freeing and sharing (#122), and the gate (#121). Carried: the limits in the [threat model](../security/threat-model.md#open-limits-carried-out-of-phase-2).

- **Where it runs (D-020):** Pharos; accounting logic host-tested.
- **Objective and scope:** Per-agent and per-group limits on CPU, memory, storage, network, and inference usage, with resources reserved for essential system functions.
- **Deliverables:** Accounting attributed to each agent and group; enforcement; admission control for inference requests; reservations for the kernel, trusted services, and the emergency-stop path; limit configuration; usage reporting.
- **Prerequisites:** M3.4.
- **Acceptance criteria:** An agent or group exceeding a limit is throttled or stopped per policy without affecting other agents or the system; under full load the emergency stop and trusted services still respond; every unit of usage is attributed to an agent or a system component.
- **Validation:** Automated: resource-exhaustion tests.
- **Risks and mitigations:** Accounting overhead → measure and document.
- **Out of scope:** Billing.
- **Definition of done:** Standard.
- **Gate:** Exhaustion tests pass.

### M3.6 — Controlled tool integration

**Status: Done** — gate passed 2026-11-05: the CI jobs passed on `main` at `219adeb` ([run 42019844812](https://github.com/codeaiforge/pharos-os/actions/runs/42019844812)) with 60 test kernels, among them `tools` (`read_file` on a granted file; a file not granted, a path, text that is not a call, an unknown tool, a tool not listed, and a file past `file_kb` refused and each recorded once; a file approved, then revoked; `send` sent once on the user's yes, refused on a no, without an answer, and when its destination is revoked while it waits, with no payload on the trusted console) and `injection` (a naive agent runs every call in a granted file with injected instructions, in model output, and from the corpus, and gets nothing beyond its grants), and the host injection corpus of 48 calls with 1,000,000 fuzzed texts. Removing the runtime's grant check for tools failed CI on a throwaway branch ([run 42020468290](https://github.com/codeaiforge/pharos-os/actions/runs/42020468290)) at `injection`, with the host and lint jobs passing. No CI run on `main` failed during M3.6. The review fix after `219adeb` (`f3f4f0e`) passed `scripts/check.sh` and the full QEMU suite locally. M3.6 changed no kernel code; the IPC round trip measured a 1,907 ns median. The security review ([review-m3.6-tools.md](../security/review-m3.6-tools.md)) found and fixed one issue: a waiting `send` confirmation not ended when its destination was revoked (F1); no new `unsafe`. The maintainer approved it on 2026-11-05 and chose to keep a `send`'s payload off the trusted console. Delivered: D-023 (#123), the design (#124), the parser and validator (#125), the `TOOL` request (#126), `read_file` and the `file` permission (#127), confirmation (#128), the injection suite (#129), and the gate (#130). Carried: the limits in the [threat model](../security/threat-model.md#open-limits-carried-out-of-phase-2), among them the boot runtime missing its network and files handles (`spawn`'s 8 capabilities).

- **Where it runs (D-020):** Pharos; the tool-call validator host-tested and fuzzed.
- **Objective and scope:** Let agents invoke defined tools only through capability checks.
- **Deliverables:** Tool interface; initial tool set (for example read a granted file); validation of model-generated tool calls.
- **Prerequisites:** M3.4, M3.5.
- **Acceptance criteria:** Tool calls without a capability are refused and logged; malformed or injected tool calls are rejected; sensitive tools require user confirmation.
- **Validation:** Automated: prompt-injection and malformed-call test suite. Manual: review of each tool's permission requirements.
- **Risks and mitigations:** Prompt injection → model output never trusted; least-privilege tools.
- **Out of scope:** Arbitrary shell execution tools.
- **Definition of done:** Standard.
- **Gate:** Injection test suite passes.

### M3.7 — Agent communication and coordination

**Status: Done** — gate passed 2026-11-05: the CI jobs passed on `main` at `adc4655` ([run 42060360807](https://github.com/codeaiforge/pharos-os/actions/runs/42060360807)) with 63 test kernels, among them `channels` (messages only on granted channels, in order, 8 waiting at most, a revoked channel refused at once, no content in the trail), `groups` (a supervisor assigning only its workers; a delegated model used and revoked with its source; crashing and hung workers retried, then failed; a steered worker's result and a goal with failed subtasks not verified; a goal's end cancelling its subtasks; `stop group` ending a goal, its subtasks, and its approval request), and `deputy` (a compromised worker, a passed-on delegation, an injected message and a flood, and a supervisor doing what the message says, each refused and recorded once per kind). Removing the delegation check (a supervisor could delegate what it does not hold) failed CI on a throwaway branch ([run 42084216071](https://github.com/codeaiforge/pharos-os/actions/runs/42084216071)) in the host tests, on Rust 1.85, and at `deputy`. One CI run on `main` failed during M3.7 ([run 42048789818](https://github.com/codeaiforge/pharos-os/actions/runs/42048789818), on `0cebbab`): the `exhaustion` kernel's trusted task woke 43.4 ms late against its 40 ms bound on the shared runner; later runs passed, and the bound is kept. The review fixes after `adc4655` (`3be7ad2`) passed `scripts/check.sh` and the full QEMU suite locally, and are the broken branch's base. M3.7 changed no kernel code; the IPC round trip measured a 1,844 ns median. The security review ([review-m3.7-coordination.md](../security/review-m3.7-coordination.md)) found and fixed two issues: a supervisor could fill the task table with subtasks (F1; now 32 per goal) and could delegate data access (F2); it recorded one (F3: a revocation does not reach a subtask while its supervisor is between attempts); no new `unsafe`. The maintainer approved it on 2026-11-05. Delivered: D-024 (#131), the design (#132), channels (#133), groups and subtasks (#134), delegation (#135), failure and stop (#136), the verifier (#137), the isolation and confused-deputy tests (#138), and the gate (#139). Carried: the limits in the [threat model](../security/threat-model.md#open-limits-carried-out-of-phase-2).

- **Where it runs (D-020):** Pharos; codecs and group-state logic host-tested.
- **Objective and scope:** Agents communicate only through granted channels, and groups of agents work toward a shared goal under explicit authority and budgets.
- **Deliverables:** Message channels built on IPC with typed messages (D-019); coordination patterns (for example supervisor and worker); agent groups with a goal, completion criteria, tasks, delegation, and a group budget, built on M3.3 durable tasks.
- **Prerequisites:** M3.4, M3.5, M3.6.
- **Acceptance criteria:** Agents without a shared channel cannot communicate; messages are logged per policy; a compromised agent cannot gain another agent's capabilities through messaging; joining a group grants nothing, and delegation only narrows authority; a group stays within its budget; a failed or timed-out worker is handled, and stopping a group leaves no running work; results are checked by a non-agent verifier before they count as done.
- **Validation:** Automated: isolation and confused-deputy tests.
- **Risks and mitigations:** Capability leakage via messages → capabilities are not transferable unless explicitly allowed.
- **Out of scope:** Cross-machine agents.
- **Definition of done:** Standard.
- **Gate:** Coordination and isolation tests pass.

### M3.8 — Knowledge service

**Status: Done** — gate passed 2026-11-06: the CI jobs passed on `main` at `f230d70` ([run 42179591254](https://github.com/codeaiforge/pharos-os/actions/runs/42179591254)) with 66 test kernels, among them `knowledge` (versions put, corrected, in conflict, retracted, hidden by evidence, queried, and verified, everything kept across a service restart), `knowledge_agents` (reads and writes only in granted scopes, revoked at once; a query leaving out what the caller cannot read; a private file invisible until promoted; `verify` on the trusted console; every put audited without its content), and `poison` (against the user's host-loaded, verified entries: reading around scopes, forged provenance, rewritten or blindly replaced versions, conflicts and staleness kept marked, and stored instructions obeyed, each refused). Letting a writer replace a version it cannot read (review F1 undone) failed CI on a throwaway branch ([run 42184085979](https://github.com/codeaiforge/pharos-os/actions/runs/42184085979)) in the host tests, on Rust 1.85, and at `poison`; the branch was deleted. No CI run on `main` failed during M3.8. The IPC round trip measured a 1,887 ns median, within D-004's budget. The security review ([review-m3.8-knowledge.md](../security/review-m3.8-knowledge.md)) found and fixed two issues: a writer could replace or retract a version it cannot read (F1), and a version the store kept whose answer was lost could be written over (F2); it recorded two (F3: a reader's status flags show that versions it cannot read exist; F4: a writer learns which keys exist in a scope it writes); no new `unsafe`. The maintainer approved it on 2026-11-06. Delivered: D-025 (#140), the design (#141), the data model (#142), the service (#143), agent access and verification (#144; `MAX_SPAWN_CAPS` 12), private memory and promotion (#145), the poisoned-knowledge tests (#146), and the gate (#147). Carried: the limits in the [threat model](../security/threat-model.md#open-limits-carried-out-of-phase-2). This gate closes Phase 3.

- **Where it runs (D-020):** Pharos; data model and provenance logic host-tested.
- **Objective and scope:** A shared, permission-aware knowledge service with provenance, separate from each agent's private memory.
- **Deliverables:** A small, versioned data model and stable interface (D-019) on the M3.0 store; provenance on every entry (source, author, time, version and scope, verification status); private agent memory kept separate, with promotion to shared knowledge explicit and policy-checked; history kept, so corrections never rewrite the evidence behind earlier decisions.
- **Prerequisites:** M3.4, M3.5; M3.0 for Pharos.
- **Acceptance criteria:** Reads and writes need capabilities, and a query or summary never returns content whose evidence the caller cannot read; verified facts, unverified claims, stale entries, and conflicting entries remain distinguishable; stored content is never treated as instructions or policy (prompt-injection tests); an update is attributable and audited.
- **Validation:** Automated: access-control, provenance, staleness, and injection tests. Manual: security review.
- **Risks and mitigations:** Poisoned knowledge → provenance and verification status on every entry, and no authority from content; premature technology choices → no graph database or semantic search until real queries justify one, recorded in a decision.
- **Out of scope:** Distributed or federated knowledge; semantic retrieval unless justified by measured needs.
- **Definition of done:** Standard, plus threat model updated.
- **Gate:** Phase 3 gate.

---

## Phase 4 — Full Operating System

**Status: Done** — gate passed 2026-11-09 with the M4.6 gate: every M4.x gate passed, and the full threat-model review is complete ([review-m4.6-ai-services.md](../security/review-m4.6-ai-services.md#phase-4-the-threat-model)): every Phase 4 threat has a tested mitigation or a listed limit, and the limits carried to closed milestones have new places in Phase 5. Released as v0.4.0.

- **Objective and scope:** Integrate the kernel, user-space services, and AI platform into a coherent, configurable, recoverable system.
- **Deliverables:** M4.1–M4.6.
- **Prerequisites:** Phase 2 and Phase 3 gates.
- **Acceptance criteria:** A full system boots in QEMU, starts services and the agent platform, and survives defined failure scenarios.
- **Validation:** Automated: end-to-end QEMU scenarios. Manual: exploratory testing; security review.
- **Risks and mitigations:** Integration complexity → integrate one service at a time with tests.
- **Out of scope:** Broad hardware support (Phase 5).
- **Definition of done:** Standard.
- **Gate:** All M4.x gates; full threat-model review.

### M4.1 — Integration of kernel and user-space services

- **Objective and scope:** Boot into a complete user space with services started by a service manager. **Status: Done** — gate passed 2026-11-06: the CI jobs passed on `main` at `e1e4e47` ([run 42233913959](https://github.com/codeaiforge/pharos-os/actions/runs/42233913959)) with 67 test kernels, among them `system` (the boot table to ready, on the trusted console and in the audit trail; the knowledge service killed and restarted after its delay with its dependents named and still running; the network service stopped and never restarted; the inference service killed past its 3 restarts and given up; `services` showing each state; every event one `trust` line and one audit record) and `supervision` (each restart policy and delay, each event one line and one record). Ignoring every service's restart policy failed CI on a throwaway branch ([run 42235010063](https://github.com/codeaiforge/pharos-os/actions/runs/42235010063)) at the `services` kernel (a crashed one-shot whose policy is never restarted); the host tests and Rust 1.85 passed, as the change is only in `init`, and the branch was deleted. No CI run on `main` failed during M4.1. The gate commit's own run then failed at `supervision` ([run 42238649579](https://github.com/codeaiforge/pharos-os/actions/runs/42238649579)): `steady`'s record was in the trail twice, the store killed while writing it (review F2); the runner now allows one copy in the trail, right after its original. The IPC round trip measured a 1,856 ns median, within D-004's budget. The security review ([review-m4.1-services.md](../security/review-m4.1-services.md)) fixed one issue (F1: a restart record's list of dependents could be cut mid-name) and recorded three (F2: records are written at least once, so one can be there twice; F3: at most 32 wait for the audit service; F4: `services` holds the trusted console up to 1 s per page); no new `unsafe`. The maintainer approved it on 2026-11-06. Delivered: D-026 (#148), the design (#149), restart policies (#150), the ready state (#151), failure reporting and `services` (#152), the `system` test (#153), and the gate (#154).
- **Deliverables:** Service manager with declared dependencies and restart policies, building on `init`; integrated system image.
- **Prerequisites:** Phase 2 gate.
- **Acceptance criteria:** System reaches a defined "ready" state in QEMU; each service failure is reported.
- **Validation:** Automated: end-to-end boot test to ready state.
- **Risks and mitigations:** Startup ordering bugs → explicit dependencies.
- **Out of scope:** Graphical user interface.
- **Definition of done:** Standard.
- **Gate:** Ready-state test passes in CI.

### M4.2 — Security model and privilege separation

- **Objective and scope:** Apply the security model system-wide: each service runs with minimal capabilities. **Status: Done** — gate passed 2026-11-06: the CI jobs passed on `main` at `d95da81` ([run 42255081713](https://github.com/codeaiforge/pharos-os/actions/runs/42255081713)) with 67 test kernels, among them `system`, whose capability audit checks at ready and after its faults that every live service holds exactly its manifest (`pharos-services`: each capability's object, rights, and badge) and its declared gains, and host tests for the manifest rules on every table. Giving the knowledge service the root filesystem failed CI on a throwaway branch ([run 42255232391](https://github.com/codeaiforge/pharos-os/actions/runs/42255232391)) at the `system` audit (`knowledge (process 11) holds handle 5, Filesystem …: not in its manifest`); the host tests and Rust 1.85 passed, as the change is only in `init`, and the branch was deleted. No CI run on `main` failed during M4.2. The IPC round trip measured a 1,850 ns median, within D-004's budget. The privilege-separation review ([review-m4.2-privileges.md](../security/review-m4.2-privileges.md)) fixed one issue (F1: the audit would have refused the runtime's own agents' process capabilities) and recorded three (F2: the runtime may pass on its own unbadged endpoint; F3: mapped memory is not audited; F4: only the boot table is audited live); no new `unsafe`. The maintainer approved it on 2026-11-06. Delivered: D-027 (#155), the design (#156), manifests and the narrowed boot runtime (#157), the capability audit (#158), and the gate (#159).
- **Deliverables:** Per-service capability manifests; privilege-separation review.
- **Prerequisites:** M4.1, M3.4.
- **Acceptance criteria:** No user-space service holds capabilities beyond its manifest; tests confirm.
- **Validation:** Automated: capability audit test. Manual: security review.
- **Risks and mitigations:** Over-broad manifests → review each manifest.
- **Out of scope:** Formal verification.
- **Definition of done:** Standard, plus threat model updated.
- **Gate:** Security review complete.

### M4.3 — Reliable boot and recovery

- **Objective and scope:** Detect failed boots and updates and recover to a known-good state. Agents may diagnose and propose repairs, but recovery never depends on them. **Status: Done** — gate passed 2026-11-08: the CI jobs passed on `main` at `43fcf58` ([run 42499743562](https://github.com/codeaiforge/pharos-os/actions/runs/42499743562)) with 70 test kernels, among them `fsmount` (a mount checked and copied, its memory charge given back when deleted, 20 more mounts within a 64-page limit), `recovery` (a corrupt, an unsigned, a failing, and a spinning slot each lead to the other slot or the factory image; safe mode and recovery from Limine and from `trust`), and `update` (an approved update tried in place, a failing one rolled back, `rollback`, a discarded update deleted, an agent's proposal not applied by the agent's own `yes`). Removing `init`'s fallback to the factory image failed CI on a throwaway branch ([run 42500607477](https://github.com/codeaiforge/pharos-os/actions/runs/42500607477)) at the boot check and at `recovery` (`unsigned: no line "init: system: running factory image"`); making a discard apply the update failed ([run 42500610357](https://github.com/codeaiforge/pharos-os/actions/runs/42500610357)) at `update` (`discard: no line "… update discarded: incoming proposer-1"`), and also at clippy (the mutation's `if false`). No CI run on `main` failed during M4.3. The IPC round trip measured a 1,820 ns median, within D-004's budget. The recovery review ([review-m4.3-recovery.md](../security/review-m4.3-recovery.md)) found and fixed five issues (F1: `fs_mount`'s memory charge kept until `init` ended; F2: the version floor counted only good slots; F3: the bytes checked were not the bytes mounted; F4: agent proposals could fill `incoming`; F5: two test-table rows were not QEMU tests); no new `unsafe` in Pharos code. The maintainer approved it on 2026-11-08. Issues #160–#167. D-028 accepted (#160): an update replaces the root image only; a factory image on the boot medium plus A/B slots in the store; `init` verifies Ed25519-signed slots and falls back after 3 attempts without ready; safe mode and recovery automatic, from Limine, or from `trust`; updates need the user's approval. Design approved (#161): [boot.md](../architecture/boot.md#8-recovery-and-updates-m43-d-028). Signed images implemented (#162): `pharos-image` and `cargo xtask image sign`. Boot from a known-good image with fallback implemented (#163): the kernel call `fs_mount`, the slot record, `init` falling back in place, and the `fsmount` and `recovery` test kernels. Recovery and safe mode implemented (#164): the Limine entries `Pharos OS (safe mode)` and `Pharos OS (recovery)`, a `recovery` copy of the factory image the kernel mounts if `root` fails, the record's one-shot mode, safe mode without the agent runtime, recovery when the factory image is not ready, and `trust`'s `system`, `safe`, and `recovery`. Updates staged from the host implemented (#165): `trust`'s `update`, `apply <n>`, `discard <n>`, and `rollback`; an approved update tried in place in the slot that is not active, and rolled back when not ready; the `update` test kernel; an agent's proposal (`PROPOSE`, `update propose`, at most 64 KiB, into `system/incoming` only). Secure Boot evaluated (#166, [boot-evaluation.md](../architecture/boot-evaluation.md#secure-boot-evaluation-166-d-028)): under OVMF with Secure Boot on, the image boots with path hashes, an enrolled config hash, and a signed Limine, and a changed kernel, module, or config is refused; a signed Limine without the config hash checks nothing; enforcement stays in M5.5. Gate: #167.
- **Deliverables:** Recovery mode and safe mode reachable through the trusted path (D-018); known-good image fallback (for example A/B images); signed system updates with rollback; detection of restart and repair loops; Secure Boot evaluation.
- **Prerequisites:** M4.1; M3.0 (writable storage).
- **Acceptance criteria:** Simulated corrupted system image leads to recovery, not an unbootable system; a rejected or failing update is rolled back; an update proposed by an agent cannot be applied without the required approval; a malfunctioning agent cannot disable recovery or the emergency stop.
- **Validation:** Automated: fault-injection boot tests.
- **Risks and mitigations:** Recovery path untested → test it in CI.
- **Out of scope:** Over-the-air updates.
- **Definition of done:** Standard.
- **Gate:** Recovery tests pass.

### M4.4 — Device and service management

- **Objective and scope:** Manage devices and services at runtime (start, stop, restart, status). **Status: Done** — gate passed 2026-11-09: the CI jobs passed on `main` at `c0114cf` ([run 42573363222](https://github.com/codeaiforge/pharos-os/actions/runs/42573363222)) with 72 test kernels, among them `manage` (`restart knowledge` with its dependents named and still running; `stop service` and `start` of `net` and `knowledge`; `trust`, `audit`, and `store` refused `stop`; `trust` restarted 21 times, ending with `stop all`; forged requests under other badges doing nothing; each action one `trust` line and one audit record) and `hotplug` (a virtio-blk disk added to slot 1 twice and removed twice over QMP, its driver started each time, audited holding only that device, and stopped before the slot powered off, once while stopped by the user). Making `init` accept `START`, `STOP`, and `RESTART` from any badge failed CI on a throwaway branch ([run 42575204009](https://github.com/codeaiforge/pharos-os/actions/runs/42575204009)) at `manage` (`the forged requests did nothing … FAILED`); the host tests and Rust 1.85 passed, as the change is only in `init`, and the branch was deleted. No CI run on `main` failed during M4.4. The IPC round trip measured a 1,874 ns median, within D-004's budget. The management review ([review-m4.4-management.md](../security/review-m4.4-management.md)) found and fixed four issues (F1: each driver start kept its device's DMA pages, so 16 `restart trust` commands left no console; F2: the capability audit accepted any device of the right ID as `Arrived`; F3: an unclaimed hot-added device kept bus mastering on; F4: `slot_next` held the slots lock while it worked); no new `unsafe`. The maintainer approved it on 2026-11-09. Issues #168–#173. D-029 accepted (#168): the user manages services from the trusted console only (`init`'s `START`, `STOP`, `RESTART` on `trust`'s badge); `trust`, `audit`, and `store` restart but never stop; dependents keep running and are reported; only compiled table entries start, with their manifests; device add and remove by native PCIe hotplug on QEMU root ports, polled by the kernel, which assigns a new device's BARs in its port's window, subject to an experiment in the design (#169), with driver restart as the fallback. Design approved (#169, 2026-11-08: [services.md](../architecture/services.md#runtime-management-m44-d-029), [drivers.md](../architecture/drivers.md#hotplug-m44-d-029)); the hotplug experiment passed under OVMF and SeaBIOS, so no fallback. Service management implemented (#170: `start`, `restart`, `stop service` on the trusted console; `manage` test kernel). Device add and remove implemented (#171: native PCIe hotplug on two QEMU root ports, the `disk` driver entry; `hotplug` test kernel). Management tests in CI (#172). Gate: #173.
- **Deliverables:** Management interface and CLI.
- **Prerequisites:** M4.1, M2.9.
- **Acceptance criteria:** Services can be restarted without reboot; device add/remove (where QEMU supports it) is handled.
- **Validation:** Automated: QEMU tests.
- **Risks and mitigations:** Management interface as attack surface → capability-protected.
- **Out of scope:** Remote management.
- **Definition of done:** Standard.
- **Gate:** Management tests pass.

### M4.5 — System configuration and diagnostics

- **Objective and scope:** Declarative configuration and diagnostics (logs, health checks). **Status: Done** — gate passed 2026-11-09: the CI jobs passed on `main` at `1e5f82c` ([run 42610090116](https://github.com/codeaiforge/pharos-os/actions/runs/42610090116)) with 73 test kernels, among them `update` (configurations refused at offer with their lines, one applied), `recovery` (a slot with a bad configuration refused at boot), `health` (a silent daemon unresponsive, restarted by its policy, given up), `manage` (every ready daemon answering a check; `health` and `config`), and `budgets` (an agent's process in `health`); a configuration asking more restarts than compiled was accepted on a throwaway branch and failed CI ([run 42610637546](https://github.com/codeaiforge/pharos-os/actions/runs/42610637546)) in the host parser tests and at `update` round `config`; IPC round trip 1,894 ns median; the [configuration review](../security/review-m4.5-configuration.md) approved with F1–F3 fixed. Issues #174–#179. D-030 accepted (#174): configuration holds settings only, never authority: which optional services start (`net`, `infer`, `knowledge`, `agents`), restart limits and delays, and agent policy limits, each within a ceiling compiled into reviewed code; one file, `etc/system.conf`, in the signed root image, so a change is a signed update with the user's yes and rollback (D-028); the manifest format; checked by one host-tested parser when the image is built, when an update is offered, and at boot, and refused, not narrowed; `init` sends each ready daemon `INFO` every 10 s and restarts one that misses two by its policy; `trust` gains `health` and `config`. Design approved (#175, 2026-11-09: [services.md](../architecture/services.md#configuration-and-health-m45-d-030)); it leaves agent limits out (the boot policy table is empty) and gives each service a compiled window of silence before it counts as unresponsive. Configuration implemented (#176): `etc/system.conf` checked by `pharos_services::config` when the image is built or signed, when an update is offered, and at boot; `update` and `recovery` test rounds. Health checks and diagnostics implemented (#177): `init` checks each daemon with `INFO` every 10 s and restarts one silent past its window; `trust`'s `health` and `config`; `health` test kernel. Tests (#178): configuration accepted (`update` round `config` applies `net` off), refused when built (`cargo xtask` builder tests), when offered (`update` round `config`), and at boot (`recovery` round `bad-config`); health of services (`health`, `manage`) and agents (`manage`'s runtime, `budgets`' running task). Gate (#179) passed.
- **Deliverables:** Configuration format and validation; diagnostics tooling.
- **Prerequisites:** M4.4.
- **Acceptance criteria:** Invalid configuration is rejected with a clear error before it is applied; diagnostics report service and agent health.
- **Validation:** Automated: configuration validation tests.
- **Risks and mitigations:** Misconfiguration widening privileges → validation against policy.
- **Out of scope:** Telemetry to external servers.
- **Definition of done:** Standard.
- **Gate:** Configuration tests pass.

### M4.6 — Integration of AI services without unrestricted kernel access

- **Objective and scope:** Run inference and the agent runtime as integrated system services with no privileged access. **Status: Done** — gate passed 2026-11-09: the CI jobs passed on `main` at `52dba2e` ([run 42678715226](https://github.com/codeaiforge/pharos-os/actions/runs/42678715226)) with 75 test kernels in 4 parallel shares, among them `compromised` (hostile stand-ins for `infer` and the runtime under their exact manifests: 83 and 86 attempts refused, the capability audit matching), `aifail` (a hung `infer`, the runtime crashed until given up, a runaway `infer` held off by the trusted reserve, and recovery from the trusted console), and `recovery` (`system ready` on the trusted console in safe mode, review F1); the store ignoring its read-only bit failed CI on a throwaway branch ([run 42680248800](https://github.com/codeaiforge/pharos-os/actions/runs/42680248800)) at `compromised` alone (`rogue: ALLOWED store APPEND to models`), while the host tests, Rust 1.85, and the other three shares passed, as the change is only in the store program; IPC round trip 1,888 ns median; the [AI services review](../security/review-m4.6-ai-services.md) approved with F1 and F2 fixed, F3 and F4 accepted, and F5 carried to M5.1. Issues #180–#185. D-031 accepted (#180): `infer` and the agent runtime keep their M4.2 manifests, each capability justified in the design and any unused one removed; adversarial tests run hostile programs under their exact manifests against kernel memory, other processes, devices, and the other services; failure tests crash, hang, and exhaust each until given up and check the trusted console, storage, knowledge, and audit still work and `start` brings them back; no KPTI and user-mode `rdtsc` are carried to M5.2, required before real-hardware use. Design approved (#181, 2026-11-09: [services.md](../architecture/services.md#ai-services-m46-d-031)): each capability of both services justified, none removed. Gaps closed (#182): the runtime starts beside a hung `infer`, and a trusted memory reserve (D-022 amended) keeps `trust` restartable beside a runaway one. Hostile-service tests (#183, `compromised`), failure tests (#184, `aifail`), and the gate (#185) passed.
- **Deliverables:** AI services under the service manager with capability manifests.
- **Prerequisites:** M4.2, Phase 3 gate.
- **Acceptance criteria:** AI services run unprivileged; adversarial tests show they cannot access kernel memory or resources outside their capabilities; the system remains usable if AI services fail.
- **Validation:** Automated: adversarial and failure tests. Manual: security review.
- **Risks and mitigations:** Pressure to grant broad access for convenience → requires a decision record and security review.
- **Out of scope:** Kernel-resident inference.
- **Definition of done:** Standard, plus threat model updated.
- **Gate:** Phase 4 gate.

---

## Phase 5 — Deployment and Release

**Status: Done** — gate passed 2026-11-21 with the M5.5 gate: every M5.x gate passed (M5.3 folded into M6.10), the release criteria are met on the release commit, and the threat model is updated at the gate: the limits carried to Phase 5 have new places in M6.10 and M8.1. Released as v0.5.0.

- **Objective and scope:** Make the system releasable: broad testing, the KVM microVM reference platform, security review, and reproducible artifacts. Reordered and narrowed on 2026-11-13 with D-033: M5.4 comes next after M5.1; M5.2 is narrowed to the KVM microVM reference platform, with bare metal moved to M8.1; M5.3 is folded into M6.10; M5.5 becomes v0.5, the microVM release.
- **Deliverables:** M5.1, M5.2, M5.4, M5.5 (M5.3 superseded).
- **Prerequisites:** Phase 4 gate (automated QEMU regression testing has run since M2.3).
- **Acceptance criteria:** Documented release criteria are met.
- **Validation:** Automated: full regression suite. Manual: reference-platform testing; a security review independent of the authoring agents (M5.4).
- **Risks and mitigations:** Release pressure overriding quality → release criteria are a hard gate.
- **Out of scope:** Commercial support commitments.
- **Definition of done:** Standard.
- **Gate:** Release criteria met and approved by maintainers.

### M5.1 — QEMU regression and release testing

- **Objective and scope:** Broaden the QEMU regression suite (running since M2.3) into a release test matrix. **Status: Done** — gate passed 2026-11-13: the full matrix with the stability jobs passed on `main` at `1df4b65` ([run 43387408792](https://github.com/codeaiforge/pharos-os/actions/runs/43387408792)), all 38 jobs, the 60-minute soak, the repeat pass, and S1 included; frame addresses cut to 32 bits on a throwaway branch failed CI ([run 43286093713](https://github.com/codeaiforge/pharos-os/actions/runs/43286093713)) in `mem-4g` alone (its other failure, `aifail` in `mem-2g`, was a real bug, #201, fixed); the 2-hour local soak (D-032 amended) passed 708 cycles with free frames 46,457 then 46,456; S1 passed locally under KVM in 39 s, first token 6.34 s and 13.8 tokens/s; the [release-testing review](../development/testing.md#release-testing-review-m51-gate) approved; #193–#201 closed, no `bug` issue open. The 8-hour soak stays required before each release. Issues #186–#192. D-032 accepted (#186): 7 cells, one axis at a time from the push configuration (firmware UEFI or BIOS; memory the smallest that boots, 256 MiB, 2 GiB, 4 GiB; CPU `qemu64`, `Skylake-Client`, `max`), plus KVM as a cell after a trial on a branch, TCG staying the reference; push unchanged, the matrix (`cargo xtask matrix`) weekly, on dispatch, and green on each released commit; a `soak` kernel (1 h scheduled, 8 h before a release) and 3 repeat passes; an S1 scenario kernel with the real model driving an agent, local under KVM at the gate and scheduled in CI; any non-infrastructure failure, flakes included, is a known crash bug with a `bug` issue. Design approved (#187, 2026-11-10: [testing.md](../development/testing.md#release-test-matrix-m51-d-032)): 8 cells, the smallest size measured at 144 MiB, 74 of 75 kernels passing on `Skylake-Client` and `max` in a local trial (`vector_state` tied to `qemu64`), `matrix.yml` weekly and on dispatch, the soak cycle and its checks, the S1 scenario kernel, and the test plan for #188–#192. Matrix implemented (#188); `kvm` runs in CI after the AMD `sysret` fix (#195), so the weekly run has 8 cells. Stability tests implemented (#189): `cargo xtask test --repeat 3` and the `soak` kernel, both passing in CI (run 42996780099, the soak 60 minutes, 356 cycles). S1 end to end implemented (#190): `cargo xtask s1`, the model driving an agent on Pharos, passed locally under KVM; weekly in `matrix.yml`. Known crash bugs triaged (#191, [testing.md](../development/testing.md#known-crash-bugs)): every failure in CI on `main` fixed (#193–#200 and two earlier) or infrastructure; none open.
- **Deliverables:** Test matrix (firmware, memory sizes, CPU models); long-running stability tests.
- **Prerequisites:** Phase 4 gate.
- **Acceptance criteria:** Full matrix passes; no known crash bugs open.
- **Validation:** Automated: matrix in CI or scheduled runs.
- **Risks and mitigations:** CI cost → scheduled runs for long tests.
- **Out of scope:** Real hardware (M5.2).
- **Definition of done:** Standard.
- **Gate:** Matrix green.

### M5.2 — KVM microVM as the reference platform

- **Objective and scope:** Make a standard KVM host the reference platform: Pharos runs as a microVM with virtio devices only, on hosts the maintainer authorizes. **Status: Done** — gate passed 2026-11-18: the release matrix passed on `main` at `39141ca` ([run 44065977107](https://github.com/codeaiforge/pharos-os/actions/runs/44065977107)): all 38 jobs, the 60-minute soak, the repeat pass, and S1 included. The deliverables: the CPU check (#237), `CR4.TSD` (#238), and DMA isolation with QEMU's `intel-iommu` (#239, #241–#244), each with a test kernel; a throwaway branch removing each failed CI ([run 43746088828](https://github.com/codeaiforge/pharos-os/actions/runs/43746088828), [run 43746086046](https://github.com/codeaiforge/pharos-os/actions/runs/43746086046), [run 43745306163](https://github.com/codeaiforge/pharos-os/actions/runs/43745306163)). The [reference platform](../development/reference-platform.md) is written down with a host report (#240: the release matrix on the development host at `fd16c38`, every cell passing but one TCG timing check in `cpu-max` that passed on three reruns; S1 passing). The VT-d driver was reviewed, as the risks below ask, by gemini-3.8-flash and a separate Claude agent ([review-m5.2-iommu.md](../security/review-m5.2-iommu.md)), and the maintainer signed off on 2026-11-18: a failed mapping's buffer freed while still mapped was fixed with a failing-first test (#252, after the matrix run; push CI covers it), and the rest filed (#246–#251, the bare-metal ones for M8.1). The three limits: Meltdown and MDS refused at boot (KPTI carried to M8.1), user-mode `rdtsc` closed, driver DMA mitigated on the reference platform (MSI injection carried to M8.1). Narrowed on 2026-11-13 with D-033: it was "Hardware compatibility testing"; bare metal and its drivers move to M8.1. A KVM host is real hardware, so the limits D-031 requires before real-hardware use stay here: the Meltdown class (KPTI, or refusing to boot on a CPU that reports the vulnerability), `rdtsc` in user mode, and DMA by user-space drivers (a compromised driver can still program its virtio device to write anywhere in guest memory, kernel included). D-044 decides each.
- **Deliverables:** The reference platform written down (host kernel, VMM, required CPU features); the mitigations D-044 chooses; a report from at least one authorized host besides CI's `kvm` cell.
- **Prerequisites:** M5.1; D-044 accepted.
- **Acceptance criteria:** The release matrix and S1 pass on the reference platform; the threat model's KPTI, `rdtsc`, and driver-DMA rows are closed, or carried to M8.1 with the reason D-044 gives.
- **Validation:** Automated: the `kvm` cell; test kernels that check the chosen mitigations (D-044: the CPU check refuses an affected CPU model, `rdtsc` in user mode kills the process, and a driver's device cannot DMA outside its own pages); a throwaway branch that removes each must fail CI. Manual: the host report.
- **Risks and mitigations:** the VT-d driver is new privileged code that every DMA depends on → its own design and change, reviewed as M5.4 reviews the trusted base; a user's host with an affected CPU → Pharos refuses to boot and says why (D-044).
- **Out of scope:** Bare metal, VT-d or AMD-Vi on real hardware (the emulated `intel-iommu` is in scope, D-044), KPTI (M8.1), SMP, other architectures (Phase 8).
- **Definition of done:** Standard.
- **Gate:** Reference platform documented; matrix green on it; the three limits closed or carried by decision.

### M5.3 — Performance, reliability, and resource optimization

**Status: Superseded, folded into [M6.10](#m610--scale-isolation-and-performance)** (2026-11-13, D-033). Performance is measured against the broker's latency and throughput budget in Phase 6, not on its own.

### M5.4 — Security review and threat-model update

- **Objective and scope:** Full security review of the trusted base before release, independent of the agents that wrote it. **Status: Done** — gate passed 2026-11-14: the maintainer signed off on the [review report](../security/review-m5.4-trusted-base.md). Two model reviewers read the trusted base and `pharos-user`'s `unsafe` module from the code and the threat model alone: Claude, the same family as the authoring model, and gemini-3.8-flash, the independent one. The main session checked every finding before filing it. Fixed with a test that fails without the fix: #202–#216 and #218–#220, among them the two highs (#202, a driver's MMIO page accepted as a system-call buffer halted the kernel; #204, a request left queued on the server let the kernel heap grow without bound) and #220 (safe `pharos-user` code could unmap memory still referenced). Each fix but #220 failed CI on its own throwaway branch; #220's test is a `compile_fail` doctest. The lows were filed as #221–#236 or accepted as documented limits; D-046 accepted (#212); dependencies audited (`ed25519-compact` 2.6.0, `libm` 0.2.16: no advisories, no transitive dependencies); `SECURITY.md` reviewed and corrected; the threat model updated. Reordered on 2026-11-13: next after M5.1, ahead of M5.2. The 17 earlier milestone reviews were all AI-assisted by the same tooling that wrote the code, so their evidence shares the code's blind spots. The trusted base (`kernel`, `init`, `trust`, the agent runtime, `audit`, `store`) is reviewed by a human reviewer, or at least by a model family different from the one that wrote the code, given the code and the threat model rather than the earlier reviews' conclusions.
- **Deliverables:** Updated threat model; review report naming the reviewer and how they are independent; fixes; security reporting process reviewed.
- **Prerequisites:** M5.1.
- **Acceptance criteria:** No open critical or high findings; every `unsafe` block reviewed; dependencies audited (`ed25519-compact`, `libm`); the report states the reviewer's independence.
- **Validation:** Manual: the independent review; external audit if resources allow.
- **Risks and mitigations:** Limited reviewer capacity → the trusted base and agent isolation first; waiting for a reviewer → Phase 6 decision records and designs may proceed meanwhile once D-033 is accepted, with no implementation.
- **Out of scope:** Certification (M8.6).
- **Definition of done:** Standard.
- **Gate:** Sign-off by the independent reviewer and the maintainer.

### M5.5 — Reproducible builds, release artifacts, documentation, and release criteria

- **Objective and scope:** Produce verifiable releases: **v0.5, the microVM release** (renamed on 2026-11-13, D-033). **Status: Done** — gate passed 2026-11-21 (#261), all eleven [release criteria](release-criteria.md) met on the release commit `7c3eba0`: the push checks ([run 44719279691](https://github.com/codeaiforge/pharos-os/actions/runs/44719279691)); the release matrix ([run 44719284111](https://github.com/codeaiforge/pharos-os/actions/runs/44719284111): all 38 jobs, the 60-minute soak, the repeat pass, and S1); the 8-hour soak on the development host (2,821 cycles, 33,862 audit records, nothing drifted); S1 under KVM (the model's `read_file` call run, its text equal to the host's; first token 6.65 s against 10 s, 13.3 tokens/s against 5); CI's two builds and the maintainer's local build with the same `SHA256SUMS` (boot measurement `fbf9aa6a…90d8`); a verifier skipping the signature check and an image without path hashes each failed CI on a throwaway branch ([run 44713676203](https://github.com/codeaiforge/pharos-os/actions/runs/44713676203), [run 44713683110](https://github.com/codeaiforge/pharos-os/actions/runs/44713683110)); no open critical or high finding; the release built with the maintainer's Secure Boot keys, signed with the offline release key (`RELEASE-KEY`), verified, and booted under Secure Boot as the [user guide](../user/microvm.md) says; the maintainer's approval. Found at the gate and fixed: two causes of a local build differing from CI's (`7c3eba0`), and the benchmarks' kernel lookup under Cargo 1.100 (`df7d504`). Released as v0.5.0. D-047 accepted (#253, 2026-11-18). Issues: design #254; device secret #255; signed audit head #256; slot record #257; Secure Boot #258; signed artifacts and reproducible builds #259; release criteria and user guide #260; a running system after the boot check #263 (D-049); audit export and rotation #217; gate #261.
- **Deliverables:** Reproducible build procedure; signed artifacts; user documentation for running Pharos as a microVM on the reference platform; written release criteria; Secure Boot enforcement and a secret-keyed audit anchor, moved here from M4.3 (D-028); an authenticated slot record; measured boot, and the audit chain's head signed and exportable, so a verifier outside Pharos can check a trail (anchoring it outside the system is M6.7). A virtual TPM on the reference platform is an option to evaluate; with one, the host is in the trusted base for the anchor, as it is for Tier 3 (D-036).
- **Prerequisites:** M5.2, M5.4.
- **Acceptance criteria:** Two independent builds produce bit-identical artifacts; release criteria documented and met; the 8-hour soak passes on the release commit (D-032 amended); a trail rewritten consistently from the disk is rejected by the verifier.
- **Validation:** Automated: reproducibility check; an anchor test kernel, and a throwaway branch that skips the anchor check must fail CI. Manual: maintainer approval.
- **Risks and mitigations:** Non-determinism in toolchains → pin toolchain for release builds; document environment.
- **Out of scope:** App stores, package-manager distribution.
- **Definition of done:** Standard.
- **Gate:** Phase 5 gate; maintainer approves release.

---

## Agent tiers (D-033)

Phases 6–8 follow D-033, accepted on 2026-11-13. They are planned; nothing in them is started. D-033 repositions Pharos as the execution cell where an agent's limits are a property of the machine, not a promise from software: it runs as a microVM on ordinary KVM hosts, holds all agent authority (capabilities, credentials, approvals, audit), and lets organizations put agents into regulated operations without giving them the keys. Agents run in three tiers:

| Tier | Where the agent runs | For | Guarantee |
| --- | --- | --- | --- |
| **1. Native** | Inside Pharos, as `no_std` Rust under the runtime (implemented) | High-assurance agents written by the project: approvals, signing, the verifier | Enforced by the Pharos kernel end to end |
| **2. WASM** | Inside Pharos, in a WASM runtime run as an unprivileged service (planned, M7.5) | Third-party tools, skills, MCP servers; Python or JavaScript compiled to WASM | A sandbox inside a cell, holding only the capabilities granted |
| **3. Foreign** | In a Linux microVM beside Pharos, with no credentials and no network device (planned, M6.3) | Existing agent frameworks, coding agents, anything that needs a full OS | Every external action goes through a Pharos capability, approval, and audit record. Containment of the guest is the host's VM configuration, so the host kernel and hypervisor are in the trusted base until M8.2 |

Order of delivery: Tier 3 first (Phase 6, which the demo needs), Tier 2 next (Phase 7), Tier 1 throughout. In Tier 3, Pharos's own contribution is the broker, not containment; the claim "a property of the machine" holds end to end only for Tiers 1 and 2 until M8.2.

Rules for every planned milestone below: nothing moves into the kernel (each component is a user-space service or sits outside the system, and a change that seems to need the kernel is an open question for review, not a plan item); model output stays untrusted input (AGENTS.md §7); each names its test kernel or harness and a throwaway branch that must fail CI; each that changes a trust boundary lists a security review; each phase gate updates the threat model.

---

## Phase 6 — Authority broker and demo engine (Tier 3)

**Status: Current** (the Phase 6 gate; D-033). M6.0–M6.10 done. M6.5 came before M6.4, which needs it. The gate's plan, **accepted** on 2026-12-03, is [phase-6-gate.md](phase-6-gate.md) (#390); its issues are #391–#399 and #333. Implemented: the guest's model through the runtime and the broker (#391).

- **Objective and scope:** Pharos brokers all authority for foreign agents in a Linux microVM, reaches real services over TLS without agents ever holding credentials, and produces evidence an auditor can read. The phase ends with a recorded five-beat demo: (1) a real Python agent does useful work; (2) it is attacked or makes a mistake (prompt injection, a malicious tool, a destructive command); (3) Pharos refuses the action; (4) a human approves the legitimate action after seeing its full payload, then pulls the kill switch; (5) Pharos produces a one-page evidence report.
- **Deliverables:** M6.0–M6.10.
- **Prerequisites:** D-033 accepted; M5.2 and M5.4. Decision records and designs for M6.0–M6.3 may start once D-033 is accepted, while M5.4's review runs; implementation starts after M5.4. M5.5 (v0.5) is required before the Phase 6 gate, not before the phase.
- **Acceptance criteria:** The five-beat demo runs end to end on the reference platform with a real Python agent in Tier 3.
- **Validation:** Automated: the demo as a scenario run in the matrix's `kvm` cell. Manual: the recorded demo; independent review of M6.1–M6.4.
- **Risks and mitigations:** Growth into a general-purpose OS → POSIX stays a non-goal (Tier 3 covers it) and every component is a user-space service; overstating Tier 3's containment → D-036 and the threat model say the host is trusted; a demo that only defeats known attacks → an adaptive-attack evaluation at the gate.
- **Out of scope:** POSIX on Pharos; a graphical interface; bare metal (M8.1).
- **Definition of done:** Standard; threat model updated.
- **Gate:** Released as v0.6.0 when it passes (the maintainer's choice, 2026-11-26: one release per phase, as v0.1.0–v0.5.0). The five-beat demo recorded; independent review of M6.1–M6.4 with no open critical or high findings; an adaptive-attack evaluation published, with attacks written against Pharos's own defenses rather than taken from a fixed corpus; M5.5 done.

### M6.0 — Repositioning: vision and architecture

- **Objective and scope:** Update `vision.md` and `architecture.md` for the agent cell, the broker, the three tiers, and the organizational scope. **Status: Done** — gate passed 2026-11-21 (#267): the vision (#264), the architecture (#265), and the comparison (#266), every claimed difference citing a source or a Pharos test; link check clean; approved by the maintainer.
- **Deliverables:** Vision goals and non-goals as D-033 decides; architecture overview; a comparison with the alternatives D-033 weighs (sandboxes on Linux, a runtime on seL4, Windows' agent workspace), every claim sourced.
- **Prerequisites:** D-033 accepted.
- **Acceptance criteria:** Every claimed difference cites a source or a Pharos test; status labels honest; the maintainer approves.
- **Validation:** Manual: maintainer review; link check. No test kernel: documentation only.
- **Risks and mitigations:** Claims ahead of the evidence → each labelled implemented, placeholder, or planned.
- **Out of scope:** Marketing material.
- **Definition of done:** Standard.
- **Gate:** Maintainer approval.

### M6.1 — TCP and TLS as a user-space service

- **Objective and scope:** TCP and TLS as user-space services, `no_std` and fuzzed, so an allowed action reaches an HTTPS service. Agents never hold sockets; they keep holding destination capabilities as today (D-012, D-015). **Status: Done** — gate passed 2026-11-23 (#274): D-034 (#268) and the design (#269), TCP (#270), the TLS client (#271), the fuzz targets (#272), and the `tls` test kernel (#273); `tls` and the fuzzers in CI; the throwaway branch without the name check failed CI; the [security review](../security/review-m6.1-tls.md) found nothing critical and its high findings are fixed; approved by the maintainer.
- **Deliverables:** TCP (in the network service or beside it, per D-034); a TLS client; certificate validation against a pinned root set; host fuzz targets for every new parser (D-020 pattern).
- **Prerequisites:** D-034 accepted; M5.2.
- **Acceptance criteria:** An HTTPS round trip to a test server in a QEMU regression kernel (`tls`); a wrong, expired, or mismatched certificate refused; the fuzzers run in CI for a fixed budget without findings.
- **Validation:** Automated: `tls`; a throwaway branch that skips the name check must fail CI. Manual: security review of the new trust boundary.
- **Risks and mitigations:** The largest parser surface to date → host fuzzing, no `unsafe`, candidates judged on their size in the trusted base (D-034).
- **Out of scope:** TLS servers, HTTP/2, QUIC.
- **Definition of done:** Standard.
- **Gate:** `tls` in CI; review approved.

### M6.2 — Credential vault and egress gateway

- **Objective and scope:** Agents never hold credentials. A vault holds secrets as capabilities; an egress gateway injects them at the boundary into requests an allow-list permits (endpoint, method, path). **Status: Done** — gate passed 2026-11-24 (#285): D-035 (#279) and the design (#280), the vault (#281), the gateway (#282), the fuzz targets (#283), and the `vault` test kernel (#284); `vault` and the fuzzers in CI; the throwaway branch where the gateway echoes the injected header failed CI; the [security review](../security/review-m6.2-vault-gateway.md) found nothing critical or high, fixed four findings, and filed #286–#293; approved by the maintainer.
- **Deliverables:** Vault and gateway services; the allow-list format; rotation; every use and refusal audited, with no secret in the trail.
- **Prerequisites:** D-035 accepted; M6.1.
- **Acceptance criteria:** Test kernel `vault`: a granted request succeeds with its secret injected; the agent never sees the secret through its memory, the response, errors, or audit records; an endpoint, method, or path not listed is refused and audited.
- **Validation:** Automated: `vault`; a throwaway branch where the gateway echoes the injected header back must fail CI. Manual: security review.
- **Risks and mitigations:** A service reflecting the credential → the gateway strips known secret values from responses; secrets reaching a prompt → they never enter an agent's or model's input.
- **Out of scope:** Hardware security modules (a later option in D-035).
- **Definition of done:** Standard.
- **Gate:** `vault` in CI; review approved.

### M6.3 — Foreign-agent bridge (Tier 3)

- **Objective and scope:** A Linux guest running an unmodified agent framework reaches nothing but the Pharos runtime: no network device, no credentials, one channel. Per D-036, Pharos and the Linux guest are two VMs, each with one virtio-serial port, joined by one host unix socket with no relay program; "no network device" and "one channel" are enforced by the host's VM configuration, which the launch tool writes and checks. D-036 states that the host kernel and hypervisor are in the trusted base for this design; removing them is M8.2. **Status: Done** — gate passed 2026-11-25 (#301): D-036 (#294) and the [design](../architecture/bridge.md) (#295), the guest image (#296), the channel and launch tool (#297), the bridge service (#298), the client library and LangGraph agent (#299), and the `bridge` scenario with the hostile-guest suite (#300); `bridge` in CI under KVM; the throwaway branch that gives the guest a network device failed CI; the [security review](../security/review-m6.3-bridge.md) fixed one High, one Medium, and one Low finding, and filed #302–#307; approved by the maintainer.
- **Deliverables:** A guest image (minimal Linux, the framework, a client library for the runtime's protocol); the bridge per D-036 (the channel and the Pharos-side service); a launch tool that refuses a guest configuration with a network device or shared filesystem; a hostile-guest suite.
- **Prerequisites:** D-036 accepted; M6.2.
- **Acceptance criteria:** From inside the guest, the network, other guests, host files, and every Pharos service but the runtime are unreachable; every action through the bridge needs a capability and leaves an audit record.
- **Validation:** Automated: a `bridge` scenario under KVM; a throwaway branch that gives the guest a network device must fail CI. Manual: security review.
- **Risks and mitigations:** The relay is a new trusted component → minimal, framing only, reviewed.
- **Out of scope:** Pharos as the hypervisor (M8.2); GPU passthrough.
- **Definition of done:** Standard.
- **Gate:** `bridge` in CI; review approved.

### M6.4 — Approval of the full payload, routed by risk

- **Objective and scope:** The approver sees the exact bytes an action sends; actions policy marks need two approvers, never the requester. Closes the threat model's reopened limit (the user confirms a `send`'s destination and size, not its payload). Showing a full payload on the trusted path is the hard part: `trust`'s console has 64-byte lines, and the dashboard (M6.8) is outside the trusted base, so it cannot approve. D-037 designs that display. Done after M6.5, which gives it distinct approvers. **Status: Done** — gate passed 2026-11-28 (#329): D-037 (#322) and the [design](../architecture/approval.md) (#323), the payload display (#324), the gateway's check (#325), marks and two approvers (#326), timeouts (#327), and the `approval` test kernel (#328); `approval` in CI (run 46056881506); the throwaway branch where the gateway sends bytes other than those approved failed `approval` (run 46147617447); the [security review](../security/review-m6.4-approval.md) fixed F1–F7, F9, and G1, and filed #330–#332; approved by the maintainer. The threat model's reopened limit (the payload of a `send`) is closed.
- **Deliverables:** Payload display on the trusted path; four-eyes approval; segregation of duties; timeouts that deny.
- **Prerequisites:** D-037 accepted; M6.3, M6.5.
- **Acceptance criteria:** Test kernel `approval`: the bytes sent equal the bytes shown (checked by hash at the gateway); a payload changed after approval is refused; a marked action waits for two distinct approvers, and the requester's approval is refused; no answer denies.
- **Validation:** Automated: `approval`; a throwaway branch where the gateway sends a payload other than the one approved must fail CI. Manual: security review; approvals per task counted in the demo scenarios and held to a budget (approval fatigue).
- **Risks and mitigations:** Approval fatigue → only marked actions reach a human; payloads too long for the console → D-037.
- **Out of scope:** Approval from the dashboard or from mobile devices.
- **Definition of done:** Standard.
- **Gate:** `approval` in CI; review approved; the threat-model limit closed.

### M6.5 — Identity and organization model

- **Objective and scope:** Human principals, roles, tenants, and a named human owner for every agent; every audit actor resolves to a person or an agent, not only a badge. Identity stays attribution, never authority (D-018 item 2). **Status: Done** — gate passed 2026-11-27 (#314): D-038 (#308) and the [design](../architecture/identity.md) (#309), the records and trusted-path commands (#310), owners (#311), actor resolution (#312), and the `identity` test kernel (#313); `identity` in CI (run 45956899434); the throwaway branch where the runtime grants by role failed CI (run 45976522180); the [security review](../security/review-m6.5-identity.md) fixed two Medium findings, one Medium/Low, and, from the independent reviewer, one Medium and one Info, and filed #315–#321; approved by the maintainer. Planned, not built: the tenant's name and the directory import. It came before M6.4, whose prerequisites include it.
- **Deliverables:** Identity records and roles managed from the trusted path; an owner required in agent policy; actor resolution in audit; an import path from an external directory evaluated (Entra ID or LDAP, for example).
- **Prerequisites:** D-038 accepted; M6.3.
- **Acceptance criteria:** Test kernel `identity`: an agent without an owner refused at start; every audit record's actor resolves; a role alone grants no capability.
- **Validation:** Automated: `identity`; a throwaway branch that grants by role must fail CI.
- **Risks and mitigations:** Identity turning into authority → D-018's rule restated and tested.
- **Out of scope:** Single sign-on on Pharos; federation.
- **Definition of done:** Standard.
- **Gate:** `identity` in CI.

### M6.6 — Runtime policy

- **Objective and scope:** Signed, versioned policy loaded without a rebuild, with a dry run and a diff that shows what each change widens; never wider than the compiled ceilings (D-030's rule kept). **Status: Done** — gate passed 2026-11-30 (#340): D-039 (#334) and the [design](../architecture/policy.md) (#335), bundles and their checks (#336), the dry run and the load (#337), the runtime under a loaded policy (#338), and the `policy` test kernel (#339); `policy` in CI (run 46353106418); the throwaway branch that skips the signature check failed `policy` (run 46357754504); the [security review](../security/review-m6.6-policy.md) fixed F1, F3–F7, F9, F11, and G1, documented F2, and filed #342–#345; approved by the maintainer.
- **Deliverables:** Policy format and loader; signature and version checks; dry run; the diff on the trusted console; the language D-039 chooses (Cedar, Rego, or a small custom one, as options).
- **Prerequisites:** D-039 accepted; M6.5.
- **Acceptance criteria:** Test kernel `policy`: an unsigned or older policy refused; a policy above a ceiling refused, not narrowed; the dry run lists exactly the grants that change; a widening needs the user's yes.
- **Validation:** Automated: `policy`; a throwaway branch that accepts an unsigned policy must fail CI. Manual: security review.
- **Risks and mitigations:** A policy engine in the trusted base → its size is a criterion in D-039.
- **Out of scope:** A policy authoring interface.
- **Definition of done:** Standard.
- **Gate:** `policy` in CI; review approved.

### M6.7 — Evidence and observability

- **Objective and scope:** Evidence an auditor can read, anchored outside the system. **Status: Done** — gate passed 2026-11-30 (#353): D-040 (#346) and the [design](../architecture/evidence.md) (#347), the stream (#348), the collector and verifier (#349), HMACs of prompts and outputs (#350), OTLP and the report (#351), and the `evidence` test kernel (#352); `evidence` in CI (run 46420221330); the throwaway branch where `evidence` leaves a record out failed `evidence` (run 46432372444); the [security review](../security/review-m6.7-evidence.md) fixed F1–F6, F8, I1, I2, and G1–G3, documented F7 and I4, and filed #354–#356; approved by the maintainer. The threat model's rollback limit is closed for anchored records.
- **Deliverables:** Export over OTLP using the OpenTelemetry GenAI semantic conventions at a pinned version (the conventions are still marked Development); the audit chain's signed heads (M5.5) anchored outside the system, target per D-040; a one-page evidence report generated from a real run; content-addressed hashes of prompts and outputs linked to audit records, with no content in the trail.
- **Prerequisites:** D-040 accepted; M5.5, M6.1.
- **Acceptance criteria:** Test `evidence`: the report regenerated from exported records matches the trail on Pharos; an outside verifier detects a dropped or rewritten record; no prompt text in any audit record.
- **Validation:** Automated: `evidence`; a throwaway branch whose export skips a record must fail CI.
- **Risks and mitigations:** Private data in telemetry → hashes only by default.
- **Out of scope:** A hosted evidence service.
- **Definition of done:** Standard.
- **Gate:** `evidence` in CI.

### M6.8 — Read-only dashboard

- **Objective and scope:** A web dashboard **outside the trusted base**, fed from the evidence export: agents, grants, pending approvals, spend, refusals, and drift between declared and used capabilities. It displays and proposes; only `trust` commits. Decision: D-040. **Status: Done** — gate passed 2026-11-30 (#362): the [design](../architecture/dashboard.md) (accepted 2026-11-30), the crate and the trail check moved into it (#357), the views (#358), drift and proposals (#359), and the boundary test (#360); in CI (run 46455129078); the throwaway branch where the dashboard opens a socket to Pharos failed the boundary test (run 46458203364); the [security review](../security/review-m6.8-dashboard.md) fixed F1 (on the page), F2–F11, G1, and G2, and documented F12 and F13; approved by the maintainer. #361, recording a permission ask when it opens, is a later change.
- **Deliverables:** The dashboard, outside Pharos; a drift report.
- **Prerequisites:** M6.7.
- **Acceptance criteria:** Everything shown comes from exported records; the dashboard holds no capability or credential for Pharos, and a proposal is a file the user loads through `trust`.
- **Validation:** Automated: the dashboard's tests, including one that fails if it gains a write path into Pharos; a throwaway branch adding one must fail CI.
- **Risks and mitigations:** Users mistaking it for the approval path → every proposal says where it is approved.
- **Out of scope:** Approvals in the dashboard.
- **Definition of done:** Standard.
- **Gate:** Dashboard tests in CI.

### M6.9 — Model broker

- **Objective and scope:** Frontier and local models behind one service: an allow-list of models, redaction before a prompt leaves, costs counted per agent and per tenant, and no agent reaching a provider directly. Model output stays untrusted input: the broker returns text the runtime parses and checks as today (D-023) and never acts on it. Larger local models run off Pharos, for example on a GPU host reached through a capability, an option in D-041; `pharos-infer` stays the small, deterministic local engine and the fallback. This changes the vision's non-goal on cloud inference, through D-033. **Status: Done** — gate passed 2026-12-01 (#371): D-041 accepted (#364), the [design](../architecture/broker.md) (accepted 2026-11-30, #365), the broker (#366), the JSON reader and provider adapters (#367), redaction (#368), remote models with origin, tokens, fallback, and records (#369), grants for models 32–63 (#373), and the `broker` test kernel with a mock provider (#370); in CI (run 46694610760); the throwaway branch with redaction off failed `broker` (run 46703704119); the [security review](../security/review-m6.9-broker.md) fixed F1–F6, G1, and G2, and documented I1 and F3's remaining case; approved by the maintainer.
- **Deliverables:** Broker service; provider adapters through the gateway (M6.2 holds the API keys); redaction; costs in the D-022 budgets.
- **Prerequisites:** D-041 accepted; M6.2.
- **Acceptance criteria:** Test `broker`: a model not listed refused; redaction applied before egress (shown with a mock provider); no provider key reaches an agent; cost recorded per agent and tenant; the local engine answers when no provider is reachable.
- **Validation:** Automated: `broker`; a throwaway branch with redaction off must fail CI. Manual: security review.
- **Risks and mitigations:** Data leaving the system → allow-list, redaction, per-tenant opt-in, audit; remote models changing → the evidence records which model and version answered.
- **Out of scope:** Fine-tuning; hosting models for others.
- **Definition of done:** Standard.
- **Gate:** `broker` in CI; review approved.

### M6.10 — Scale, isolation, and performance

- **Objective and scope:** One runtime per tenant, so a compromised runtime reaches only its own cell; more than 4 concurrent agents; inter-agent messages that survive a runtime restart; a written latency and throughput budget for the broker, met on the reference platform; SMP decided (adopt or defer, with reasons). Absorbs M5.3 (boot time, memory use, stability). **Status: Done** — gate passed 2026-12-03 (#386): CI passed on `main` at `738dd31` ([run 47098897440](https://github.com/codeaiforge/pharos-os/actions/runs/47098897440)) with the `tenants` kernel: three tenants, one runtime replaced by `rogue` 4, which is refused everything of the other two's it can name while each of them runs 4 agents at once, none failed by `BUSY`, and `stop all` ending every runtime and agent. Giving every tenant's runtime tenant 0's agents endpoint failed CI on a throwaway branch ([run 47105180314](https://github.com/codeaiforge/pharos-os/actions/runs/47105180314)): 9 of the `tenants` host tests and `every_table_keeps_the_rules` failed, in the host test job and the Rust 1.91 job, and the `tenants` kernel timed out with `agents-1` and `agents-2` holding `Endpoint(Agents(0))`. The budget is met on the reference host (i9-10900K under KVM, 15 runs): IPC round trip 1849 ns, no agent failed by `BUSY` with 4 per tenant, 188 pages per tenant, `stop all` in 20.3 ms, a durable message in 5.3 ms, the system ready in 2293.7 ms, a remote request's time in Pharos 62.2 ms (113.1 ms before #389), and the broker's first-token overhead -0.1 %; the weekly `kvm` cell runs `bench --check` against these baselines. The security review ([review-m6.10-tenants.md](../security/review-m6.10-tenants.md)) found one High issue, from #389: the network service's answer to `TCP_WAIT` reached the TLS service with `init`'s badge and could change any client's destination; it and R2–R9, R13, and R14 are fixed, and R10–R12 are documented. The maintainer approved it on 2026-12-03. SMP is deferred (D-042). Delivered: D-042 (#376), the design (#377), the tenant table and per-tenant runtimes (#378), `trust` for every tenant and `stop tenant` (#379), durable channels (#380), correlation, causation, and depth (#381), idempotency keys (#382), backpressure as a pause (#383), the benchmark harness (#384), the `tenants` kernel (#385), the remaining metrics and baselines (#387), the TLS service's `TCP_WAIT` (#389), and the gate (#386). Design: [tenants.md](../architecture/tenants.md).
- **Deliverables:** Per-tenant runtimes; durable channels; the performance budget and benchmark tracking; the SMP decision in D-042.
- **Prerequisites:** D-042 accepted; M6.5, M6.9.
- **Acceptance criteria:** Test kernel `tenants`: a hostile runtime in one tenant reaches nothing of another's; the budget met; regressions beyond thresholds fail benchmark tracking.
- **Validation:** Automated: `tenants` and benchmark tracking; a throwaway branch that shares one runtime endpoint across tenants must fail CI.
- **Risks and mitigations:** Optimizations weakening security → security review of performance changes (from M5.3).
- **Out of scope:** Micro-optimizations without measurements.
- **Definition of done:** Standard.
- **Gate:** Budget met; `tenants` in CI.

---

## Phase 7 — Skins, pilots, and the WASM tier (Tier 2)

**Status: Planned** (D-033).

- **Objective and scope:** Turn the demo engine into vertical demos and a pilot package, and move risky third-party code inside Pharos through a WASM tier.
- **Deliverables:** M7.1–M7.8.
- **Prerequisites:** Phase 6 gate.
- **Acceptance criteria:** A pilot runs in shadow mode against a real external system.
- **Validation:** Automated: each skin as a scenario in CI. Manual: the pilot's evidence report reviewed by someone outside the project.
- **Risks and mitigations:** Skins forking the trusted base → a skin is data, never code in the trusted base.
- **Out of scope:** Production deployments with real authority.
- **Definition of done:** Standard; threat model updated.
- **Gate:** First pilot: shadow mode against a real external system, its evidence report reviewed by someone outside the project.

### M7.1 — Skin framework

- **Objective and scope:** A vertical scenario is data, not code: a scenario script, a mock service, and an evidence template. **Status: Planned.**
- **Deliverables:** The skin format and runner.
- **Prerequisites:** Phase 6 gate.
- **Acceptance criteria:** Adding a skin changes nothing in the trusted base.
- **Validation:** Automated: a sample skin as a scenario; a check that fails when a skin touches a trusted-base path, and a throwaway branch that does must fail CI.
- **Risks and mitigations:** Scenario logic creeping into services → the check above.
- **Out of scope:** A skin marketplace.
- **Definition of done:** Standard.
- **Gate:** Sample skin in CI.

### M7.2 — Skins: production gateway and security operations

- **Objective and scope:** (a) A coding agent's "clean up staging" becomes "delete production" and is refused. (b) An injected alert tries to disable an executive's account, is refused, then routed for approval. **Status: Planned.**
- **Deliverables:** Two skins with their mock services and evidence templates.
- **Prerequisites:** M7.1.
- **Acceptance criteria:** Both refusals and the routing shown in their evidence reports.
- **Validation:** Automated: both skins as scenarios; a throwaway branch that allows the destructive call must fail CI.
- **Risks and mitigations:** Demos that only work scripted → the agent is a real framework in Tier 3.
- **Out of scope:** Integrations with named products.
- **Definition of done:** Standard.
- **Gate:** Both skins in CI.

### M7.3 — Skin: banking, and a Plan API for external decision systems

- **Objective and scope:** Reconciliation, then an attempted payment release blocked pending four-eyes approval. A Plan API stub accepts a plan from an external recommender and returns outcomes and evidence. **Status: Planned.**
- **Deliverables:** The banking skin; the Plan API stub.
- **Prerequisites:** M7.1, M6.4.
- **Acceptance criteria:** The release waits for two distinct approvers; the Plan API returns the evidence for each step.
- **Validation:** Automated: the skin as a scenario; a throwaway branch that releases with one approval must fail CI.
- **Risks and mitigations:** The Plan API becoming an authority path → a plan is untrusted input, compiled and approved as in M7.4.
- **Out of scope:** Real payment networks.
- **Definition of done:** Standard.
- **Gate:** The skin in CI.

### M7.4 — Plans, least-privilege compiler, shadow simulation

- **Objective and scope:** A plan (tasks with dependencies) is compiled into exactly the capabilities it needs and shown as a diff for approval; a shadow run records or mocks every capability and reports what the plan would touch, send, and cost before anything real is granted. A plan, whether written by a model or an external system, is untrusted input: the compiler validates it and grants nothing on its own. **Status: Planned.**
- **Deliverables:** Plan format; the compiler; shadow mode.
- **Prerequisites:** M7.1, M6.6.
- **Acceptance criteria:** Test `plans`: the compiled grants are the minimum for the plan; a shadow run touches no real service; a plan asking for more than policy allows is refused.
- **Validation:** Automated: `plans`; a throwaway branch where shadow mode reaches a real endpoint must fail CI.
- **Risks and mitigations:** A compiler bug widening grants → its output checked against policy ceilings by the runtime, not trusted.
- **Out of scope:** Plan optimization.
- **Definition of done:** Standard.
- **Gate:** `plans` in CI.

### M7.5 — WASM runtime (Tier 2) as an unprivileged service

- **Objective and scope:** WASI calls mapped onto Pharos capabilities, with no ambient authority. Runtime options to evaluate in D-043 (wasmi, or wasmtime's `no_std` support, for example), judged on `no_std` fit, size in the trusted base, determinism, and fuzzing. A module's output is untrusted input, as model output is. **Status: Planned.**
- **Deliverables:** The WASM service; the WASI-to-capability mapping; fuel or CPU limits mapped onto D-022.
- **Prerequisites:** D-043 accepted; Phase 6 gate.
- **Acceptance criteria:** A hostile-module suite passes: a module reaches only its granted capabilities, and exhaustion stops it within its budget.
- **Validation:** Automated: `wasm` test kernel; a throwaway branch that maps a WASI call to an ungranted capability must fail CI. Manual: security review.
- **Risks and mitigations:** An interpreter in the trusted path → it runs unprivileged, and its size is a criterion in D-043.
- **Out of scope:** A JIT compiler.
- **Definition of done:** Standard.
- **Gate:** `wasm` in CI; review approved.

### M7.6 — MCP adapter

- **Objective and scope:** MCP tool servers run in Tier 2 or Tier 3 with signed, pinned tool manifests; an unsigned or changed manifest is refused. Tool output is untrusted input. Pharos is the capability-enforcing host: each tool call is a capability, approval, and audit record. **Status: Planned.**
- **Deliverables:** The adapter; manifest signing and pinning.
- **Prerequisites:** M7.5, M6.3.
- **Acceptance criteria:** Test `mcp`: an unsigned or changed manifest refused; a tool description that changes after pinning refused; a call outside the grants refused.
- **Validation:** Automated: `mcp`; a throwaway branch that accepts a changed manifest must fail CI. Manual: security review.
- **Risks and mitigations:** Tool poisoning through descriptions → descriptions pinned with the manifest, shown to the user at grant time.
- **Out of scope:** An MCP registry.
- **Definition of done:** Standard.
- **Gate:** `mcp` in CI; review approved.

### M7.7 — Pilot package

- **Objective and scope:** Shadow mode against a customer's own APIs, on the same codebase as the demo. **Status: Planned.**
- **Deliverables:** Install and teardown documented; evidence export mapped to the customer's regime.
- **Prerequisites:** M7.4, M7.6.
- **Acceptance criteria:** A pilot installs, runs in shadow mode, and tears down by the documented procedure.
- **Validation:** Automated: install and teardown in CI. Manual: a pilot run.
- **Risks and mitigations:** A pilot fork → one codebase, no pilot-only branches.
- **Out of scope:** Support contracts.
- **Definition of done:** Standard.
- **Gate:** Phase 7 gate.

### M7.8 — Information-flow labels

- **Objective and scope:** Label data with its origin and carry the labels through agents, the knowledge service's provenance (D-025), and tool calls, so policy can refuse a flow, for example untrusted content reaching an external send, not only an action. **Status: Planned.**
- **Deliverables:** The label model per D-045; labels on knowledge entries, tool results, and messages; policy rules on flows.
- **Prerequisites:** D-045 accepted; M6.6.
- **Acceptance criteria:** Test `flows`: a send whose payload derives from content labelled untrusted is refused or routed for approval, per policy; labels survive the knowledge service and agent channels.
- **Validation:** Automated: `flows`; a throwaway branch that drops a label in a channel must fail CI. Manual: security review.
- **Risks and mitigations:** Label creep making everything untrusted → D-045 decides how labels are declassified, only by the user on the trusted path.
- **Out of scope:** Labels inside a model's computation.
- **Definition of done:** Standard.
- **Gate:** `flows` in CI; review approved.

---

## Phase 8 — Real hardware and long-term targets

**Status: Planned** (D-033). Each milestone is short until its phase comes near; each gets the full fields then.

- **M8.1 — Bare metal.** The former M5.2 scope: hardware compatibility testing on authorized machines; VT-d or AMD-Vi for driver DMA; any limit D-044 carried here; SMP if M6.10 deferred it.
- **M8.2 — Pharos as the hypervisor for Tier 3 guests,** which removes the host from the trusted base.
- **M8.3 — ARM64 port evaluated.**
- **M8.4 — Industrial protocols** (OPC UA or Modbus, for example) as capability-gated services, for operational technology.
- **M8.5 — Real-time scheduling evaluated,** for robotics and other control loops.
- **M8.6 — Certification readiness:** a gap analysis against IEC 62443 and the EU Cyber Resilience Act.

---

## Open decisions

Full entries are in the [decision log](decision-log.md). D-001 to D-003 were accepted on 2026-10-26; D-009, D-006, D-005, D-013, D-004, D-014, D-007, and D-008 on 2026-10-27; D-015 on 2026-10-28; D-020, D-010, D-011 (requirements part), D-016, and D-017 on 2026-10-29; D-019 and D-021 on 2026-10-31; D-011's implementation part and D-018 on 2026-11-01; D-012 (final, with D-018) on 2026-11-03; D-022 on 2026-11-04; D-023, D-024, and D-025 on 2026-11-05; D-026 to D-032 with their milestones. D-033 was accepted on 2026-11-13; D-034 to D-045 are open.

| ID | Decision | Needed by | Key evaluation criteria |
| --- | --- | --- | --- |
| D-001 | Bootloader and boot protocol | M2.1 | **Accepted:** Limine, Limine protocol, own protocol structures |
| D-002 | BIOS and/or UEFI | M2.1 | **Accepted:** UEFI primary, BIOS secondary |
| D-003 | Rust target, linker, build strategy | M2.1 | **Accepted:** `x86_64-unknown-none` on stable, linker script, `xtask`, ISO, kernel as workspace member |
| D-004 | Kernel architecture and privilege boundaries | M2.1 (direction), M2.7 | **Accepted:** capability-based microkernel, `unsafe` in a small hardware layer; IPC round trip ≤ 2 µs (KVM) |
| D-005 | Memory-management strategy | M2.5 | **Accepted:** bitmap frame allocator per region, own page tables, Limine's HHDM with 2 MiB pages, own bitmap heap, `unsafe` in `mm::raw` |
| D-006 | Interrupt controller and timer | M2.4, M2.6 | **Accepted:** local APIC (xAPIC), PICs masked; APIC timer at 100 Hz calibrated against the PIT, TSC uptime clock |
| D-007 | Filesystem and persistent storage | M2.8 | **Accepted:** read-only RAM disk from a Limine module; small custom format with CRC-32 checksums, one safe `no_std` parser for kernel and host; in the kernel for now, files through capabilities only |
| D-008 | Driver strategy | M2.9 | **Accepted:** user-space drivers with device, interrupt, MMIO, and DMA capabilities; virtio-blk only in M2.9; PCI through config ports, MSI-X; no IOMMU yet (tracked limit) |
| D-009 | QEMU automation and debugging | M2.3 | **Accepted:** status 33 + serial marker, 60 s timeout, test kernels via Cargo runner and `cargo xtask test` |
| D-010 | Inference runtime, model formats, licensing | M3.1 | **Accepted:** our own `no_std` engine on Pharos; GGUF with Q8_0; Qwen2.5-0.5B-Instruct q8_0 for S1; llama.cpp host-only reference; deterministic output required |
| D-011 | CPU/GPU support, memory/VRAM | M3.1, M3.2 | **Requirements accepted:** CPU only; SSE2 required, AVX2 used when present; 1 GiB for the inference service, 2 GiB guest; no threads. **Implementation part accepted (#91):** SSE2 only, no AVX2 or FMA (both S1 targets met); 686 MiB peak within 1 GiB |
| D-015 | Network stack and service model | M2.10 | **Accepted:** own minimal stack (Ethernet, ARP, IPv4, ICMP echo, UDP; no TCP) inside the virtio-net driver's process; badged capabilities as network capabilities (amended, #59); static slirp addresses; the kernel starts `init`, which starts services |
| D-014 | IPC model and system-call mechanism | M2.7 | **Accepted:** `syscall`/`sysret`; synchronous endpoints, 256-byte messages plus one capability, bounded per-thread buffers |
| D-012 | Agent sandboxing, tool permissions, network isolation | M2.7 (direction), M3.4 | **Accepted** (final, #102): kernel-enforced capabilities, policy in the agent runtime; permissions from the policy table, beyond it only by approval on the trusted path for one task; revocation per permission and at once, memory unmapped by the kernel; expiry on runtime grants only; default-deny networking per destination, checked by the runtime and the network service; every consequential action audited, and refused while the trail cannot be written |
| D-016 | User execution environment: SIMD state, user memory, timeouts | M3.0 | **Accepted:** user programs built for `x86_64-unknown-linux-gnu` as `no_std` static programs; eager XSAVE/FXSAVE per thread; `mem_map`/`mem_unmap` with a per-process limit; timeout argument and `TIMED_OUT`; `libm` in user space |
| D-017 | Writable persistent storage and audit integrity | M3.0, M3.4 | **Accepted:** new `pharos-store` crate; copy-on-write with two superblock roots; whole-file objects and append-only streams; SHA-256-chained audit records; storage service in the virtio-blk driver's process; shared-memory capabilities for bulk data |
| D-018 | Authority model: capabilities, identity, human control | M3.3 | **Accepted** (final with D-012, #102): authority only from capabilities; identity for attribution and audit; delegation narrows; a trusted path for emergency stop and revocation that needs no agent or model, on a virtio-console device owned by a trusted service; a `STOP` right that also stops a process's children, held by the agent runtime and by the trusted service; M3.3 grants only from a reviewed table |
| D-019 | Service interfaces and versioning | M3.2, M3.3 | **Accepted:** hand-written codecs in a shared `no_std` crate `pharos-proto` (no interface language); every message starts with interface version and operation, `VERSION` refused with the supported range; common status codes and the common operations `INFO` (discovery) and `ATTACH` (bulk data through shared memory); capabilities handed out by `init`, no registry; per-operation timeouts, long results pulled with `NEXT`/`CANCEL`; network and storage move to it in M3.2 (#92) |
| D-020 | Where Phase 3 runs first | M3.1 | **Accepted:** one codebase of `no_std` crates tested on the host and run on Pharos; measurements on the host; enforcement shown only on Pharos; M3.0 on the critical path from M3.2 |
| D-013 | Scheduling model | M2.6 | **Accepted:** preemptive round-robin on one CPU, 10 ms slice, kernel threads on guarded stacks, no lock held across a switch; amended by D-022 with three scheduling classes |
| D-022 | Resource accounting and limits | M3.5 | **Accepted** (#112): three fixed scheduling classes (trusted, services, agents), a higher class always first; CPU time counted per process by the kernel; pages, processes, and handles carved from the creator's; over a limit refused, requests over the rate throttled, an attempt over its CPU budget stopped; groups named in the policy table; the runtime enforces CPU per attempt, storage, network, inference, and requests |
| D-023 | Tool interface and tool-call validation | M3.6 | **Accepted** (#123): the runtime parses the model's text as a strict JSON subset with a fuzzed `no_std` parser; tools compiled in, one `TOOL` operation, the policy entry listing an agent's tools; `file <name>` grants one file of a read-only `files` namespace; `read_file` and `send`; a sensitive tool confirmed per call on the trusted console, from structured fields |
| D-024 | Agent communication and coordination | M3.7 | **Accepted** (#131): channels through the runtime, granted by policy, carrying data only; groups in policy with a supervisor submitting subtasks to its workers; delegation of a subset of the supervisor's grants to a subtask, recorded and revoked with the source; a compiled-in verifier before a goal is done |
| D-025 | The knowledge service | M3.8 | **Accepted** (#140): a new `knowledge` service on its own store namespace, reached by agents only through the runtime; append-only versions; scopes granted as runtime permissions (`knowledge read`/`write <scope>`), with queries that skip what the caller, or the evidence it cites, cannot read; only the user marks a version verified, on the trusted console |
| D-026 | Service manager: restart policies, ready state, reporting | M4.1 | **Accepted** (#148): a restart policy per table entry (never, or up to N with a growing delay), dependents reported and not restarted, a stopped service never; ready means every boot service and the agent platform, reported to the kernel, the audit trail, and the trusted console; every failure, skip, and restart audited and shown by `trust` from structured fields, with a `services` command |
| D-027 | Per-service capability manifests and how they are checked | M4.2 | **Accepted** (#155): the manifest is `init`'s table entry, each capability's object, rights, and badge written out, plus each service's declared runtime gains; enforced by construction and checked by a capability audit test kernel at ready and after faults; no manifest file, no new kernel call |
| D-028 | Boot recovery, known-good images, and signed updates | M4.3 | **Accepted** (#160): an update replaces only the root image; a factory image on the boot medium plus slots A and B in the store; `init` verifies a slot's Ed25519 signature (`ed25519-compact`, after review) and has the kernel mount it with one new call; an attempt record marked good at ready, 3 failed attempts or a time limit fall back; safe mode and recovery automatic, from Limine, or from `trust`; an update needs a valid signature and the user's yes; Secure Boot evaluated now, enforced in M5.5 |
| D-029 | Runtime management of services and devices | M4.4 | **Accepted** (#168): the trusted console only; `trust`, `audit`, and `store` restartable, not stoppable; dependents keep running and are reported; only compiled table entries start; native PCIe hotplug on root ports, polled, BARs assigned by the kernel in the port's window, after an experiment (fallback: driver restart, hotplug to M5.2); hotplug slots only, protected drivers refuse removal |
| D-030 | System configuration and diagnostics | M4.5 | **Accepted** (#174): settings only, within compiled ceilings; `etc/system.conf` in the signed root image; the manifest format; checked at build, update offer, and boot, refused not narrowed; `INFO` health checks every 10 s, an unresponsive daemon restarted by its policy; `trust`'s `health` and `config` |
| D-031 | AI services as unprivileged system services | M4.6 | **Accepted** (#180): the M4.2 manifests, each capability justified; hostile programs under `infer`'s and the runtime's exact manifests; crash, hang, and exhaust, then the rest checked; KPTI and `rdtsc` carried to M5.2 |
| D-032 | Release test matrix and stability tests | M5.1 | **Accepted** (#186): 7 cells, one axis at a time; KVM a cell, TCG the reference; the matrix weekly, on dispatch, and before each release; soak and repeat passes; an S1 scenario kernel with the real model; any non-infrastructure failure, flakes included, is a known crash bug; amended 2026-11-12 (#192): a 2-hour local soak at the M5.1 gate, 8 hours before each release |
| D-033 | Repositioning: Pharos as an agent cell and authority broker, and the three tiers | M6.0 (and the Phase 5 scope edits) | **Accepted** (2026-11-13): vision goals and non-goals; POSIX stays a non-goal; cloud inference brokered; single user to multi-tenant; what it rules out; licence and Cyber Resilience Act questions |
| D-034 | TCP and TLS stack | M6.1 | **Accepted** (2026-11-21, #268): smoltcp 0.14 in the network service; rustls 0.23, TLS 1.3 only, in its own TLS service; rustls-webpki against a pinned root set; Pharos's own provider on RustCrypto (AES-128-GCM, X25519 and P-256, ECDSA P-256 and Ed25519); the minimum Rust raised to 1.91; host time and a seeded generator, both failing closed |
| D-035 | Credential vault and egress gateway | M6.2 | **Accepted** (2026-11-23, #279): secrets from the host at each boot through `fw_cfg`, held by a vault process; an egress gateway with compiled routes (destination, method, path pattern, secret, header) and its own HTTP/1.1 code; secrets stripped from answers; RSA and P-384 verification added |
| D-036 | Foreign-agent bridge | M6.3 | **Accepted** (2026-11-24, #294): a virtio-serial port on each VM joined by one host unix socket, no relay program; a launch tool that refuses any other guest configuration and checks it through QEMU's monitor; frames parsed only by a Pharos service that speaks for the guest as one agent slot; a pinned Alpine initramfs with LangGraph |
| D-037 | Payload approval and risk routing | M6.4 | **Accepted** (2026-11-27, #322): every byte shown, paged, on `trust`; the approved SHA-256 checked where the bytes leave; approval marked per route; two distinct approvers, neither the requester; no answer denies |
| D-038 | Identity and organization model | M6.5 | **Accepted** (2026-11-25, #308): records in the store changed only from the trusted path, the first administrator in the image; a name and a passphrase at the console; the owner in the compiled policy entry; roles and tenants as data only; actors resolved from the trail; a directory import planned as a signed file |
| D-039 | Runtime policy and its language | M6.6 | **Accepted** (2026-11-28, #334): no new language, a signed bundle of manifest-format entries each checked `within` its compiled ceiling; a policy key of its own; strictly increasing versions; every load shown as a diff and applied only on the user's yes |
| D-040 | Evidence export, observability, and anchoring | M6.7, M6.8 | **Accepted** (2026-11-30, #346): an unprivileged `evidence` service streams records and signed heads through the gateway to an operator's collector off the host, which anchors them; OTLP made outside Pharos, GenAI conventions pinned at v0.1.0; HMAC of prompts and outputs; a one-page Markdown report |
| D-041 | Model broker | M6.9 | **Accepted** (2026-11-30, #364): an unprivileged `broker` speaks the inference interface to the runtime, local models passed on, remote ones from a compiled table through the gateway; every prompt redacted before it leaves; a GPU host is one more provider; explicit, recorded fallback; provider-reported tokens against the budgets, prices off Pharos; the `infer` record names the model that answered |
| D-042 | Multi-tenant runtime and scale | M6.10 | **Accepted** (2026-12-01, #376): one runtime per tenant, its own endpoint and badges at every service; durable channels as a store log per channel with acknowledged offsets; runtime-set correlation and a causation-depth budget; idempotency keys for approved gateway actions; backpressure as a pause; SMP deferred with conditions; a measured latency and throughput budget |
| D-043 | WASM runtime and WASI-to-capability mapping | M7.5 | **Open:** candidates, determinism, fuel or CPU limits on D-022, trusted-base size |
| D-044 | Reference platform and the limits required on a real host | M5.2 | **Accepted** (2026-11-15): refuse to boot on a Meltdown- or MDS-affected CPU (KPTI to M8.1), `CR4.TSD`, QEMU's emulated `intel-iommu` with a VT-d driver, QEMU with KVM as the reference platform |
| D-045 | Information-flow labels | M7.8 | **Open:** label model, propagation through knowledge, channels, and tools, declassification only on the trusted path |
| D-047 | Release integrity: the device secret, the audit anchor, Secure Boot, and signed artifacts | M5.5 | **Accepted** (2026-11-18, #253): a per-VM host key through `fw_cfg` as the device secret (a virtual TPM to M8.1); module hashes in the signed head; Secure Boot enforced with Pharos's keys and the release signed, both keys held offline by the maintainer; the audit head Ed25519-signed with a key derived from the secret, the slot record HMAC-SHA256 |

## Next milestone

Phase 1 passed its gate and was released as v0.1.0. M2.1 passed its gate on 2026-10-26, and M2.2 and M2.3 on 2026-10-27. M2.4, M2.5, M2.6, M2.7, and M2.8 passed their gates on 2026-10-27, M2.9 on 2026-10-28, and M2.10 on 2026-10-29, which closed Phase 2 (prepared for release as v0.2.0). M3.1 passed its gate on 2026-10-29 with D-010 accepted, M3.0 (platform prerequisites) on 2026-10-30, M3.2 (local inference) on 2026-11-01, M3.3 (agent lifecycle) on 2026-11-03, M3.4 (permissions and audit) on 2026-11-04, M3.5 (resource accounting and limits) on 2026-11-05, M3.6 (controlled tool integration) on 2026-11-05, M3.7 (agent communication and coordination) on 2026-11-05, and M3.8 (knowledge service) on 2026-11-06, which closed Phase 3 (released as v0.3.0 at its gate commit, `693c896`, tagged after the fact). M4.1 (integration of kernel and user-space services) and M4.2 (security model and privilege separation) passed their gates on 2026-11-06, M4.3 (reliable boot and recovery) on 2026-11-08, and M4.4 (device and service management), M4.5 (system configuration and diagnostics), and M4.6 (integration of AI services without unrestricted kernel access) on 2026-11-09, which closed Phase 4 (released as v0.4.0). M5.1 (QEMU regression and release testing) passed its gate on 2026-11-13, M5.4 (security review and threat-model update, reordered ahead of M5.2) on 2026-11-14, M5.2 (KVM microVM as the reference platform) on 2026-11-18, and M5.5 (v0.5, the microVM release) on 2026-11-21, which closed Phase 5 (released as v0.5.0); M5.3 is folded into M6.10. M6.0 (repositioning: vision and architecture), the first of Phase 6 (D-033, accepted 2026-11-13), passed its gate on 2026-11-21, M6.1 (TCP and TLS as a user-space service) on 2026-11-23, and M6.2 (credential vault and egress gateway) on 2026-11-24, M6.3 (foreign-agent bridge, Tier 3) on 2026-11-25, and M6.5 (identity and organization model, ahead of M6.4) on 2026-11-27, and M6.4 (approval of the full payload, routed by risk) on 2026-11-28, M6.6 (runtime policy) on 2026-11-30, M6.7 (evidence and observability) on 2026-11-30, M6.8 (read-only dashboard) on 2026-11-30, M6.9 (model broker) on 2026-12-01, and M6.10 (scale, isolation, and performance) on 2026-12-03. What remains of Phase 6 is **its gate**: the recorded five-beat demo, the independent review of M6.1–M6.4, the adaptive-attack evaluation, and the v0.6.0 release. D-004 (final: capability-based microkernel) was accepted and the D-012 direction (kernel-enforced capabilities) recorded on 2026-10-27.
