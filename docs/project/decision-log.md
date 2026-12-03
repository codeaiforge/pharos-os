# Decision log

This log records significant technical decisions. An entry with status **Open** is a question, not a decision. Do not treat open entries as settled, and do not implement against them until they are accepted.

## Statuses

- **Open** — needs evaluation; no choice made.
- **Proposed** — a choice is recommended and awaiting review.
- **Accepted** — approved; implementation may rely on it.
- **Superseded** — replaced by a later entry (link it).

## Template

Copy this block for each new decision. Use the next free ID.

```markdown
### D-NNN: <title>

- **Status:** Open | Proposed | Accepted | Superseded by D-MMM
- **Needed by:** <roadmap milestone>
- **Date accepted:** <YYYY-MM-DD, when accepted>

**Context.** The problem, constraints, and why a decision is needed.

**Options.** Each option with its pros and cons.

**Evaluation criteria.** What the choice is judged on.

**Decision.** The chosen option (empty while Open).

**Consequences.** What this enables, costs, or rules out; follow-up work.

**Evidence.** Prototypes, measurements, or references supporting the choice.
```

## Accepted decisions (Phase 1 scaffold)

These were chosen during the repository bootstrap, reviewed and accepted by the maintainer, and cover only the host-side workspace.

### P-001: Host toolchain and workspace layout

- **Status:** Accepted (Phase 1 scope). The minimum Rust version (1.85) is conditional on the first passing run of the `msrv` CI job; if it fails, fix the code or raise `rust-version`.
- **Needed by:** M1.1
- **Date accepted:** 2026-10-26

**Decision.** Stable Rust tracked via `rust-toolchain.toml` (`channel = "stable"`, not a fixed patch release); edition 2024 with `rust-version = "1.85"` (the edition's minimum, checked by the `msrv` CI job); Cargo resolver 3; a virtual workspace with `kernel` and `tools/pharos-cli`; `Cargo.lock` committed; `unsafe_code = "forbid"` workspace-wide.

**Rationale.** Edition 2024 is the newest stable edition and is supported by the installed toolchain (Rust 1.99.1 at bootstrap). Tracking `stable` avoids a pin that goes stale; `Cargo.lock` plus `--locked` in CI keeps dependency resolution reproducible. A virtual root keeps package boundaries explicit.

**Consequences.** Contributors on older toolchains must update (`rustup update stable`). A new stable release may introduce new Clippy lints that fail CI; fix them or pin a specific version via a new decision if this becomes disruptive. The kernel will need its own target and may need nightly features — that is decision D-003 and must not be assumed. This decision covers host-side crates only; accepting it does not constrain D-003.

**Revisit when.** New stable releases repeatedly break CI through new lints (consider pinning a version), or D-003 requires a different toolchain for the kernel. The workspace-wide `unsafe_code = "forbid"` is expected to be relaxed for the kernel crate only at M2.2.

### P-002: CLI uses only the standard library

- **Status:** Accepted (Phase 1 scope)
- **Needed by:** M1.3
- **Date accepted:** 2026-10-26

**Decision.** The `pharos` CLI parses arguments by hand with `std`; no argument-parsing crate.

**Rationale.** Four commands without options do not justify a dependency.

**Revisit when.** The first CLI command needs options or flags. Candidates then: `lexopt` (tiny, no dependencies) or `clap` (de facto standard, much larger); choose by the CLI's size at that time. If D-003 places kernel build tasks in a separate `xtask` crate, the CLI may never need this.

## Accepted decisions (M2.1)

Accepted by the maintainer on 2026-10-26, based on the [boot evaluation](../architecture/boot-evaluation.md) and its [prototype evidence](../architecture/boot-evaluation.md#prototype-evidence-3). The resulting design is in the [boot design](../architecture/boot.md).

### D-001: Bootloader and boot protocol

- **Status:** Accepted
- **Needed by:** M2.1
- **Date accepted:** 2026-10-26

**Context.** The kernel needs a defined entry state and boot information (memory map, framebuffer, command line).

**Options.** Limine protocol; Multiboot2 (e.g. via GRUB); the Rust `bootloader` crate; a custom UEFI loader.

**Evaluation criteria.** Maturity and maintenance; license compatibility with Apache-2.0; BIOS/UEFI coverage; QEMU support; amount of code added to the TCB; quality of Rust integration; reproducible image creation without root privileges.

**Decision.** Use the **Limine** bootloader and the **Limine boot protocol** (base revision 6). The kernel reads boot information through **protocol structures written in the project** from the 0BSD specification; it does **not** depend on the `limine` crate. Limine binaries come from a **pinned official release**, verified by a committed SHA-256 (and the maintainer's GPG signature when the pin is updated).

**Consequences.** The kernel starts in 64-bit mode in the higher half with a memory map and direct map, so no mode-switch trampoline is needed. The project maintains its own protocol structures and updates them when adopting a new base revision. Limine (BSD-2-Clause) binaries are distributed in boot images, so their license must be reproduced in image notices. Multiboot2 remains the fallback if the Limine protocol becomes unsuitable.

**Evidence.** The prototype booted on UEFI and BIOS in QEMU, got all requested responses, and was rejected as expected when requesting an unsupported revision. Rejected: the `bootloader` crate (needs nightly Rust for images), a custom UEFI loader (largest code and maintenance cost, UEFI only, needs Rust 1.91), and GRUB as the primary loader (32-bit entry needs a trampoline; GPL-3.0 adds distribution obligations). Details: [boot evaluation](../architecture/boot-evaluation.md#d-001--bootloader-and-boot-protocol).

### D-002: BIOS and/or UEFI support

- **Status:** Accepted
- **Needed by:** M2.1
- **Date accepted:** 2026-10-26

**Context.** Determines firmware interfaces, image format, and testing matrix.

**Options.** UEFI only; BIOS only; both.

**Evaluation criteria.** Relevance to modern hardware; QEMU firmware availability (e.g. OVMF for UEFI); testing cost; Secure Boot implications for later phases.

**Decision.** **UEFI is the primary, required path**, tested with OVMF. **BIOS is a secondary path**, tested with SeaBIOS, supported only while it needs no kernel-side code.

**Consequences.** Every boot test runs twice (about one second each). Kernel code must not depend on BIOS-only or UEFI-only facilities without a new decision. Secure Boot stays possible (Limine supports it) and is planned for M4.3. Revisit at M5.2 (hardware compatibility).

**Evidence.** The same kernel and hybrid ISO booted on OVMF and SeaBIOS in the prototype, with the firmware type correctly reported. Details: [boot evaluation](../architecture/boot-evaluation.md#d-002--bios-andor-uefi).

### D-003: Rust target, linker, and build strategy

- **Status:** Accepted
- **Needed by:** M2.1
- **Date accepted:** 2026-10-26

**Context.** A bootable kernel needs a bare-metal target, linker configuration, and a way to build a bootable image.

**Options.** Built-in target (`x86_64-unknown-none`) on stable versus a custom target JSON (nightly `build-std`); linker script versus bootloader-provided layout; Cargo aliases versus an `xtask` crate versus scripts for image building; kernel as a workspace member versus a separate workspace.

**Evaluation criteria.** Works on stable Rust if possible; reproducibility; no root needed; keeps host checks working; clarity for contributors.

**Decision.**

- Target: built-in **`x86_64-unknown-none`** on **stable** Rust, with `-C relocation-model=static` set under `[target.x86_64-unknown-none]` in `.cargo/config.toml`.
- Linker: a project **linker script** placing the kernel at `0xffffffff80000000` and keeping the Limine request sections.
- Build: an **`xtask`** crate (`cargo xtask ...`) builds the kernel, assembles a hybrid BIOS/UEFI **ISO** with `xorriso` and `limine bios-install` (file timestamps pinned for reproducibility), and runs QEMU. The `pharos` CLI stays read-only.
- Layout: the kernel is a **workspace member**, excluded from host commands via `default-members` and `--exclude pharos-kernel`, and checked separately with `--target x86_64-unknown-none`. Target-independent kernel logic goes in a host-testable `no_std` library when there is some.

**Consequences.** CI and the documented host commands gain `--exclude pharos-kernel` when the kernel becomes `no_std` (M2.2). `rust-toolchain.toml` gains `targets = ["x86_64-unknown-none"]` at that point. The workspace `unsafe_code = "forbid"` lint is relaxed for the kernel crate only, as planned in P-001. Editors need the same split: rust-analyzer's on-save check runs `scripts/ra-check.sh` (configured in `.vscode/settings.json`), because a plain `cargo clippy --workspace` builds the kernel for the host and reports false errors. If editor support degrades further, fall back to a separate workspace through a new decision.

**Evidence.** The prototype built on stable Rust; kernel ELF and ISO were byte-identical across clean builds; with the kernel as a member, `--exclude` and `default-members` kept all host commands passing, while plain `--workspace` failed as predicted. rust-analyzer, checked on 2026-10-27 (#9): with its default on-save check it showed two false errors in `kernel/src/main.rs` (duplicate `panic_impl`; unresolved `arch`); with `scripts/ra-check.sh` and the hardware layer compiled on any x86-64 build, the file is clean. Details: [boot evaluation](../architecture/boot-evaluation.md#d-003--rust-target-linker-and-build-strategy).

## Accepted decisions (M2.3)

### D-009: QEMU automation and debugging approach

- **Status:** Accepted
- **Needed by:** M2.3
- **Date accepted:** 2026-10-27

**Context.** M2.2 gave a manual boot check (`cargo xtask run`, success = QEMU exit status 33 through `isa-debug-exit`). M2.3 needs boots and kernel tests that run unattended, locally and in CI, with deterministic results.

**Options.** Test runner via Cargo `runner` configuration, an `xtask` harness, or scripts; exit signalling via QEMU `isa-debug-exit`, serial markers, or both; nightly `custom_test_frameworks` versus stable alternatives for in-kernel tests; GDB via QEMU's `-s -S` stub.

**Evaluation criteria.** Deterministic pass/fail; timeouts; works headless in CI; no root privileges; clear failure output; stable Rust; no new crates.

**Decision.**

1. **Pass rule:** a run passes only if QEMU exits with status 33 **and** the serial log contains an exact marker: `PHAROS: boot ok` for the boot check, `PHAROS: tests ok` for test kernels. Status 35, any other status, a missing marker, or a timeout fails.
2. **Timeout:** 60 seconds per boot under TCG (no KVM). A timeout kills QEMU and fails the run. No automatic retries.
3. **Logs:** serial output goes to `target/xtask/logs/<name>-<firmware>.log`. On failure the harness prints the end of the log, so CI shows it in the job output; no artifacts are uploaded.
4. **Firmware:** the boot check runs under UEFI (OVMF) and BIOS (SeaBIOS) on every run; test kernels run under UEFI only (the primary path, D-002).
5. **Kernel tests on stable Rust:** test kernels are `harness = false` test targets in `kernel/tests/`. `[target.x86_64-unknown-none] runner` in `.cargo/config.toml` points at `cargo xtask runner`, which wraps each binary in its own image and boots it headless. The linker script also applies to test targets (`rustc-link-arg-tests`). Limine request declarations are shared through a macro in the kernel library. `custom_test_frameworks` (nightly) is not used.
6. **One command:** `cargo xtask test` runs the boot check and all test kernels (`cargo test -p pharos-kernel --target x86_64-unknown-none --test '*'`; `--test '*'` keeps Cargo from building the library's unit tests for bare metal).
7. **Reproducibility:** CI builds the ISO twice and compares SHA-256 hashes.
8. **Scope of `scripts/check.sh`:** stays host-only and fast; QEMU tests run through `cargo xtask test` and their own CI job. GDB debugging stays as documented for `cargo xtask run --gdb`.

**Consequences.** Kernel tests need QEMU, OVMF, and xorriso locally and in CI. Each test kernel boots separately (about one second each under TCG locally), so test kernels should group related checks. BIOS-specific behaviour is covered only by the boot check until a test needs BIOS; revisit then. The 60-second timeout may need tuning once CI timings are known.

**Evidence.** Prototype on 2026-10-27 in a throwaway copy of `main` (not committed): a `harness = false` test kernel run with `cargo test -p pharos-kernel --target x86_64-unknown-none --test '*'` through a runner script that called `cargo xtask image --kernel <elf>` and booted QEMU headless.

- The nested `cargo xtask` call did not deadlock; Cargo releases its build lock before running test binaries. The test passed in about 1.3 seconds.
- A test kernel reporting failure produced QEMU status 35 and Cargo's `test failed` error (exit 1).
- A hung test kernel was stopped by the timeout and reported as a failure.

**Amended (2026-11-10, D-032, #195):** TCG stays the reference for push runs and every other cell, but the release matrix's `kvm` cell boots with `-enable-kvm -cpu host`, in CI on hosted runners and locally. Its 60 s timeout is the same. It found a bug TCG cannot show: AMD's `sysret` takes SS's RPL from STAR, which TCG forces to 3 (#195). Passed on AMD and Intel runners in run 42829027222.

## Accepted decisions (M2.4)

### D-006: Interrupt controller and timer design

- **Status:** Accepted (controller part in M2.4, timer part in M2.6)
- **Needed by:** M2.4 (controller), M2.6 (timer)
- **Date accepted:** 2026-10-27 (both parts)

**Context.** M2.4 must receive one hardware interrupt, tested in QEMU under TCG (CI has no KVM). Limine (base revision 6) leaves the legacy PICs fully masked and the local APIC enabled in xAPIC mode with LINT0, LINT1, and the timer masked. Its higher-half direct map (HHDM) covers only memory-map regions, so the local APIC registers at `0xfee00000` are not mapped.

**Options.** Legacy 8259 PIC versus local APIC/IOAPIC (xAPIC or x2APIC); PIT, HPET, APIC timer, or TSC-deadline.

**Evaluation criteria.** Works in QEMU under TCG on UEFI and BIOS; SMP readiness; amount of code; precision needed by the scheduler.

**Decision (controller).**

1. Use the **local APIC in xAPIC mode** (memory-mapped registers). The first hardware interrupt is the **local APIC timer**, which needs no IOAPIC and no input.
2. Keep the legacy PICs masked (as Limine leaves them) and never use them.
3. Before M2.5 replaces Limine's page tables, M2.4 maps the single local APIC register page (uncached, no-execute) into Limine's page tables at `HHDM + 0xfee00000`, using page-table pages reserved statically in the kernel image (no frame allocator). M2.5 takes over this mapping.
4. x2APIC is not used for now: QEMU 8.2 under TCG cannot provide it. Revisit with SMP or a newer QEMU in CI.
5. The IOAPIC (device interrupts such as the keyboard) comes later and needs ACPI MADT parsing; it is not part of M2.4.

**Decision (timer, M2.6).**

1. **Scheduler tick: the local APIC timer, periodic, 100 Hz** (10 ms). Tickless and one-shot modes wait until a need appears. 1000 Hz lost ticks under host load in the prototype (below) and costs more emulation time under TCG.
2. **Calibration against PIT channel 2, polled** (gate on, speaker off, mode 0, no PIT interrupts), at boot with interrupts disabled. Five 10 ms runs; the **smallest** result counts, because a delay while the emulated CPU is descheduled can only inflate a run. The same runs calibrate the TSC.
3. **Uptime clock: the TSC**, converted with the calibrated rate (nanosecond resolution). Counting ticks drifts when ticks are lost; the TSC kept real time in every run. Timer-driven deadlines (sleep, time slices) have tick resolution (10 ms).
4. **Not used for now:** TSC-deadline mode and invariant-TSC checks (QEMU's default CPU under TCG reports neither), the HPET (needs ACPI table parsing, M2.9 or later). Real hardware without an invariant TSC may drift with CPU frequency changes; revisit with real-hardware testing.
5. **Tests** expect timing only within wide bounds (for example a 100 ms sleep takes at least 100 ms and less than 1 s) and check ordering, not exact durations. No automatic retries.

**Consequences.** M2.4 gains a small page-mapping helper in the hardware layer (page-table writes are `unsafe` and stay in `arch::x86_64`). Interrupt handlers send EOI through the mapped register page. No legacy PIC code. SMP later needs per-CPU local APIC setup and the IOAPIC.

**Evidence.** Prototype test kernels on 2026-10-27 (not committed), booted in QEMU 8.2.2 (TCG, `-M q35`, default `qemu64` CPU):

- **x2APIC:** CPUID reports no x2APIC on the default CPU. `-cpu qemu64,+x2apic` prints "TCG doesn't support requested feature: CPUID.01H:ECX.x2apic", and `-cpu max` does not report it either. Ruled out for TCG.
- **PIC + PIT, local APIC as Limine left it:** the PIT fires (PIC IRR bit 0 set) but no interrupt reaches the CPU, matching the masked LINT0 (`0x10700` read back later: ExtINT, masked).
- **PIC + PIT, local APIC globally disabled through `IA32_APIC_BASE`:** still no interrupt; the run hung until the 60-second timeout. In QEMU, PIC interrupts still pass through the masked LINT0 entry. So the PIC needs local APIC register access as well and offers no shortcut.
- **xAPIC timer with a self-made mapping:** mapping the register page into Limine's page tables (1–2 new page-table pages) made the registers readable (version `0x50014`); the periodic timer delivered 50 interrupts to a handler, with 0 spurious ones, under **UEFI (PASS) and BIOS (QEMU status 33)**.

Timer prototype on 2026-10-27 (not committed), same QEMU, under UEFI and BIOS with matching results:

- **CPUID** (default CPU, TCG): TSC present; no TSC-deadline, no invariant TSC; maximum leaf `0xd`, so no CPUID frequency leaves (`0x15`, `0x16`).
- **Idle host:** eight 10 ms PIT calibrations gave 62,518–62,583 APIC ticks (divided by 16) per ms after a first warm-up run of 63,085: QEMU's 1 GHz APIC timer clock, spread under 1%. TSC about 3.696 GHz. Periodic timer at the calibrated rate: 100 ticks at 100 Hz took 1,000 ms by the TSC, 1,000 ticks at 1000 Hz took 1,000–1,002 ms; twenty 50 ms PIT waits took 1,000 ms.
- **Host loaded** (40 busy loops on 20 cores): single calibrations read up to 29% high (80,495), the smallest of eight was correct (62,511). At 1000 Hz, 1,000 ticks took 1,216 ms by the TSC (ticks lost); at 100 Hz, 100 ticks took 1,000 ms; PIT waits stayed accurate (1,004 ms for 1 s).

## Accepted decisions (M2.5)

### D-005: Memory-management strategy

- **Status:** Accepted
- **Needed by:** M2.5
- **Date accepted:** 2026-10-27

**Context.** After M2.4 the kernel runs on Limine's page tables (in bootloader-reclaimable memory) plus one mapping of its own (the local APIC page, D-006). Its stack has a linker-made guard gap; the double-fault stack has none. There is no allocator. D-004 constraint 3 asks for address spaces as first-class objects and a frame allocator whose regions can later be granted and revoked.

**Options.** Frame allocator: bitmap, free list, or buddy. Page tables: keep extending Limine's, or build our own. Heap: own allocator or a crate. Layout: keep Limine's HHDM or choose our own; 4 KiB, 2 MiB, or 1 GiB pages for the direct map; KASLR now or later.

**Evaluation criteria.** Correctness and testability; fragmentation; amount of `unsafe`; support for later isolation of agents and large model memory.

**Decision.**

1. **Frame allocator: one bitmap per region** (one bit per 4 KiB frame), only over usable regions and, after reclaim, bootloader-reclaimable ones. The bitmaps live in frames taken from the largest usable region at boot. Single frames use a next-fit search; contiguous ranges a linear scan. Double frees and frees of unknown frames are errors. A bitmap makes it easy to hand out and take back exact ranges (future memory capabilities, D-004).
2. **One range allocator for both frames and heap.** The bitmap code finds `n` free units with a given alignment. It is plain safe Rust over slices, unit-tested on the host.
3. **Page tables: the kernel builds its own and switches CR3.** 4-level paging. An `AddressSpace` object owns a root table; the kernel half (PML4 entries 256–511) will be shared by later address spaces. Page-table frames come from the frame allocator and are reached through the direct map.
4. **Kernel layout:**
   - **Direct map:** keep Limine's HHDM offset, so addresses computed so far stay valid. Map usable, bootloader-reclaimable, executable, ACPI, and framebuffer regions; 2 MiB pages where both ends are aligned, 4 KiB at the edges; writable and no-execute.
   - **Kernel image:** at its link address, with text read+execute, rodata read-only+no-execute, and data/bss writable+no-execute, using linker symbols. Its physical base comes from Limine's executable-address request.
   - **Stacks:** the kernel stack and the double-fault stack each get an unmapped guard page (the double-fault stack moves to its own linker section after a gap, like the kernel stack).
   - **MMIO:** the local APIC stays at `HHDM + physical address`, uncached, now mapped through the mapper; the M2.4 stopgap tables go.
   - **Heap:** a fixed virtual window at `0xffff_c000_0000_0000`, above any direct map the kernel accepts (physical memory must stay below 64 TiB; checked at boot).
   - KASLR is deferred.
5. **Reclaim:** copy everything the kernel still needs from Limine responses (memory map, HHDM offset, bootloader and firmware info, executable address) into kernel memory early in boot, switch to the kernel's own tables, then add the bootloader-reclaimable regions to the frame allocator. Limine responses are not used after that point.
6. **Heap: own allocator, no crate.** A bitmap over 16-byte units in a fixed 4 MiB heap at first (growth later), using the shared range allocator; sizes come from `Layout` on free, so the heap keeps no headers in allocated memory. Its lock disables interrupts while held, like the console.
7. **`unsafe` boundaries:** page-table and CR3 code stays in `arch::x86_64`. One new module, `mm::raw`, may use `unsafe` for raw memory: turning direct-map ranges into slices, the `GlobalAlloc` implementation, and the lock cell that guards allocator state. Allocator logic stays safe Rust. This adds `mm::raw` to the AGENTS.md list (a reviewed design change, made by this decision).
8. **Out of memory:** the frame allocator returns an error. Heap exhaustion returns null to Rust's allocation machinery, which on stable `no_std` calls the panic handler with `memory allocation of N bytes failed`; acceptable for now (verified in the prototype).
9. **Testing:** allocator and range logic host-tested (Miri optional, local only, since it needs nightly); test kernels for frames, mappings, permissions, guard pages, reclaim, and heap.

**Consequences.** Every kernel memory structure (bitmaps, page tables, heap) is reached through the direct map, so physical memory beyond what the direct map covers cannot be used; fine for now. Bitmap scans are linear; acceptable at today's sizes and replaceable behind the same interface. The heap's fixed size caps kernel allocations until growth is added. A second module joins the `unsafe` list.

**Evidence.** Prototype test kernel on 2026-10-27 (not committed), QEMU 8.2.2, TCG, `-m 256M`, default CPU:

- **Memory map:** 32 entries under UEFI (10 usable regions, the largest 135 MiB) and 20 under BIOS; reserved regions reach up to 1 TiB (`0x0100_0000_0000`). A single bitmap over the whole physical range would need 32 MiB; per-region bitmaps for about 250 MiB of usable and reclaimable memory need about 8 KiB.
- **Limine responses** are in bootloader-reclaimable memory (the memory-map response was at `HHDM + 0xa011000`, inside a reclaimable region), so they must be copied before reclaim.
- **CPU:** no 1 GiB pages (CPUID `0x80000001` EDX bit 26 clear); NX supported and enabled (`EFER = 0xd00`). Hence 2 MiB pages for the direct map.
- **Out of memory:** with a global allocator that always fails, `Vec::with_capacity(64)` reached the kernel's panic handler with `memory allocation of 64 bytes failed` (QEMU status 35).
- **HHDM offset** was `0xffff_8000_0000_0000` under UEFI and BIOS.

## Accepted decisions (M2.6)

### D-013: Scheduling model

- **Status:** Accepted
- **Needed by:** M2.6
- **Date accepted:** 2026-10-27

**Context.** M2.6 needs several kernel tasks running interleaved, preemptively, with a test that a busy task cannot starve others. The kernel has one CPU in use, a heap, a frame allocator, its own page tables, interrupt-safe locks (`IrqMutex`), and a periodic timer (D-006). D-004 constraint 5 asks that the scheduler stay generic over threads and not assume every thread runs in the kernel; constraint 6 limits global mutable state to documented singletons.

**Options.** Cooperative only; preemptive round-robin; priority or fair-share scheduling. Context switch in `global_asm!` or with naked functions (stable since Rust 1.88, above the 1.85 minimum). Switching inside the interrupt handler or by deferring to a return path.

**Evaluation criteria.** Meets the M2.6 acceptance criteria; little code and little `unsafe`; testable in QEMU under TCG; does not block user threads (M2.7) or SMP later.

**Decision.**

1. **Preemptive round-robin, one CPU, fixed time slice of one tick** (10 ms at 100 Hz). One ready queue, first in first out. No priorities until a need appears. *(Amended 2026-11-04 by [D-022](#d-022-resource-accounting-and-limits), #112: three fixed classes, trusted, services, and agents, each its own round robin, a higher class always first.)*
2. **Task = kernel thread:** an ID, a state (ready, running, sleeping, exited), a saved stack pointer, and its own kernel stack. Stacks are 16 KiB *(32 KiB since 2026-10-28, #63: amended with maintainer approval after debug builds of the M2.10 `call` path overflowed 16 KiB; the guard area grew with them)* in a dedicated virtual window (`0xffff_c800_0000_0000`), each with an unmapped guard page below, built from frame-allocator frames and returned on reap. The scheduler sees only the saved kernel context. A user thread (M2.7) will also run on its own kernel stack when it enters the kernel, so it fits without scheduler changes; address-space switching joins then.
3. **Context switch:** a `global_asm!` routine in `arch::x86_64` pushes the callee-saved registers (`rbx`, `rbp`, `r12`–`r15`), stores the stack pointer, loads the next one, pops, and returns. The kernel is soft-float, so there is no FPU or SSE state. A new task starts in a small trampoline that enables interrupts, calls its entry function, and exits when it returns.
4. **Preemption:** the timer handler sends EOI and then, when the slice is used up, switches tasks from inside the handler. The interrupted task's interrupt frame stays on its own stack until it is switched back in and returns with `iretq`. `yield_now`, `sleep`, and exit switch the same way with interrupts disabled.
5. **Locking rules:** switches happen with interrupts disabled and **no lock held**. The scheduler takes its ready-queue lock (`IrqMutex`) to pick the next task, releases it, then switches. A debug check counts held `IrqMutex` guards and fails a switch while any is held. Interrupts stay disabled only inside lock sections and the switch itself.
6. **Idle task:** runs only when nothing else is ready; it halts with interrupts enabled (`sti; hlt`).
7. **Exit:** an exited task cannot free the stack it runs on; the next switch reaps it (stack frames back to the frame allocator, guard mapping removed).
8. **Sleep:** a deadline in ticks; the timer tick moves due sleepers back to the ready queue (10 ms resolution).
9. **The scheduler is a documented singleton** (one CPU) behind `IrqMutex`, allowed by D-004 constraint 6. Queue logic is safe Rust and host-tested; only the switch routine and stack mapping use `unsafe`, in the existing hardware layer.

**Consequences.** Every task costs 16 KiB (32 KiB since #63) plus a virtual guard area. A task that disables interrupts for long blocks preemption; documented as a rule, not enforced. Holding a lock across a switch is caught only in debug builds. SMP needs per-CPU queues and a decision of its own. M2.7 adds address-space switching and the TSS ring-0 stack per task.

**Evidence.** The D-006 timer prototype (100 Hz periodic ticks arrive at the calibrated rate even with the host loaded). The context-switch routine follows the System V AMD64 calling convention (callee-saved registers), so the switch is an ordinary function call on both sides.

## Accepted decisions (M2.7)

### D-004: Kernel architecture and privilege boundaries

- **Status:** Accepted (final decision, issue #36); initial direction recorded 2026-10-26 (M2.1)
- **Needed by:** initial direction at M2.1; final before M2.7
- **Date accepted:** 2026-10-27

**Options.**

- **Microkernel** (reference point: seL4). The kernel provides only address spaces, threads and scheduling, IPC, capabilities, and interrupt delivery. Drivers, filesystems, networking, and AI services run as user-space processes.
- **Hybrid.** A microkernel structure with selected services (for example a filesystem or network stack) moved into the kernel for performance.
- **Monolithic with strict internal module boundaries.** One privileged address space. Isolation comes from module interfaces and Rust's type system. A variant confines all `unsafe` code to a small core and writes the rest of the kernel in safe Rust (reference point: the Asterinas "framekernel").

**Evaluation criteria.** TCB size; isolation of drivers and AI services; IPC performance; implementation complexity for a small team; testability in QEMU.

**Initial direction: capability-based microkernel, with `unsafe` confined to a small hardware layer inside it.**

Rationale:

- **Security goals match.** The project's core requirements are untrusted agents, inference isolated from privileged code, and no ambient authority. A microkernel enforces these with hardware address-space isolation, not just module discipline: a bug in a driver, filesystem, or inference service does not compromise the kernel.
- **Capabilities must be kernel-enforced anyway.** D-012 needs unforgeable, revocable access rights. A capability-based IPC kernel provides that as its central mechanism instead of adding it later.
- **Smallest TCB to review.** A small team can realistically review a small kernel, and all of the kernel's `unsafe` code.
- **Safe/unsafe split inside the kernel.** Borrowing the framekernel idea, hardware access (`asm`, port I/O, page tables, CPU tables) lives in one small module layer with safe interfaces, keeping the reviewed `unsafe` surface minimal.
- **Low cost now.** M2.2 to M2.6 (boot, interrupts, memory, timers, scheduling) are needed by every option. The direction mainly shapes how that code is structured, so committing to it early costs little.

Known costs: IPC overhead on hot paths (notably moving large model data to and from the inference service, which will need shared-memory capabilities, not message copies); more user-space infrastructure before the system is useful; harder debugging across processes.

**Evidence that would change the direction** (to be gathered by M2.7):

- IPC round-trip or shared-memory setup costs, measured in QEMU against a budget set in the M2.7 design document, that cannot be met for the planned inference data paths;
- user-space driver support (IRQ forwarding, I/O port and MMIO grants, DMA restrictions) proving too complex for the team at M2.9 scale. That would argue for a hybrid with specific, documented in-kernel drivers;
- a capability model that cannot express the agent permissions in D-012 without large in-kernel policy.

**Constraints on M2.2–M2.6 code**, so that the final decision is not boxed in:

1. Keep architecture-specific and `unsafe` code in a small hardware layer (for example `arch::x86_64`: port I/O, GDT/IDT, page tables, interrupt entry) with safe interfaces. Other kernel modules use those interfaces.
2. In-kernel drivers are limited to what the kernel itself needs: serial (debug output), interrupt controller, and timer. No storage, network, or display drivers in the kernel before D-004 is final.
3. Model address spaces as first-class objects from M2.5 (no single-global-address-space assumptions), and design the frame allocator so memory regions can later be granted and revoked (future memory capabilities).
4. Route interrupts through a dispatch layer so that IRQs can later be forwarded to user-space drivers.
5. Keep the scheduler generic over threads; do not assume all threads run in the kernel.
6. Avoid kernel-wide mutable global state, except documented singletons in the hardware layer; pass explicit handles where practical.
7. No filesystem, network-stack, or agent-related code in the kernel before D-004 is final.

**Decision (final, M2.7).** Confirm the direction: **a capability-based microkernel, with `unsafe` confined to a small hardware layer inside it.**

1. **In the kernel:**
   - address spaces;
   - threads and scheduling (D-013);
   - IPC;
   - capabilities;
   - interrupt delivery (to user-space drivers from M2.9);
   - the timer (D-006);
   - the interrupt controller;
   - the serial debug console.

   Nothing else: drivers, filesystems, networking, inference, and agents run as user processes (constraints 2 and 7 stay in force).
2. **`unsafe` boundary:** only `arch::x86_64`, `limine`, and `mm::raw` may use `unsafe` (AGENTS.md). User-mode entry, system calls, and page-table changes for processes join the hardware layer; process, IPC, and capability logic is safe Rust.
3. **IPC budget**, judged on the development machine with QEMU and KVM (`-cpu host`), release build. QEMU under TCG is for correctness only: its timings do not reflect hardware.
   - **Message round trip:** call and reply between two user processes with a small message must take **at most 2 µs**.
   - **Shared memory:** granting a 1 MiB region to another process must take **at most 100 µs**.
   - M2.7 (#41) measures the message round trip. The shared-memory path is measured when it exists (inference, M3.x).
   - Missing either budget is the evidence that reopens this decision (see above).
4. **Still open by design:** the user-space driver model (D-008, M2.9) remains the other trigger for revisiting.

**Consequences.** M2.7 builds processes, system calls, and IPC as the main kernel interface and designs them in `syscalls-ipc.md` (#37). Large data (models, buffers) must move through shared-memory capabilities, not message copies. Debugging spans processes. Constraints 1–7 now apply as rules for all kernel code, not only M2.2–M2.6.

**Evidence (final decision).** Prototype test kernel on 2026-10-27 (not committed). It added user segments, user pages, `syscall`/`sysret` and `int 0x80` entry, and ring 3 entry, and ran in QEMU 8.2.2 on an Intel Core i9-10900K. Round trips are averages over 100,000 calls; the task switch over 20,000 round trips:

| Measurement | KVM, `-cpu host`, release | TCG, default CPU, release |
| --- | --- | --- |
| `syscall`/`sysret`, empty handler | 18 ns | 74 ns |
| `syscall`/`sysret` with stack switch, caller-saved registers saved, Rust call | 21 ns | 134 ns |
| `int 0x80`/`iretq` | 138 ns | 397 ns |
| Kernel task switch round trip (two `yield_now`) | 145 ns | 1,275 ns |

Estimate for one IPC round trip:
- two system calls (about 40 ns);
- two task switches (about 150 ns);
- two address-space switches, unmeasured: a CR3 write without PCID flushes the TLB, assumed a few hundred ns each;
- copying a small message.

That is under 1 µs, half the budget.

- **User data access:** a ring 3 read of kernel data faulted with error code `0x5` (user mode, protection violation) and `CS = 0x33`, and the kernel continued into its fault handler. UEFI and BIOS behaved the same.
- **SMEP and SMAP:** QEMU's default CPU under TCG (used by CI) reports neither. `-cpu max` under TCG and `-cpu host` under KVM report both. Limine leaves CR4 at `0x20`, so neither is enabled.
- **Timing under TCG is noisy:** the debug build's empty `syscall` measured faster (43 ns) than the release build.

**Measured against the budget (M2.7, #41, 2026-10-27).** The implemented IPC (synchronous endpoints, D-014) was measured between two user processes, as call and reply with 8-byte messages: ping sends and receives, pong receives and sends.
- **Steady state:** 1.97–2.00 µs per round trip under KVM, release build, i9-10900K (three runs of 100,000 round trips). This meets the 2 µs budget, with no margin.
- **Global kernel pages (added for this):** without them, the 1,000-round-trip test took 2.9 µs per trip; with them, 2.65 µs (both figures include starting the process).
- **If later work pushes it over:** see `syscalls-ipc.md` (open questions).
- **Measured again (#81, 2026-10-31):** it had risen to 2.29–2.32 µs by M3.0. One locked instruction fewer per lock and unlock brought it to medians of 1.87–1.92 µs, every run at or under 2.00 µs; `cargo xtask bench-ipc` now measures it with one command. The budget stands.

### D-014: IPC model and system-call mechanism

- **Status:** Accepted
- **Needed by:** M2.7
- **Date accepted:** 2026-10-27

**Context.** D-004 makes IPC and capabilities the kernel's main interface, with an IPC round trip of at most 2 µs under KVM. D-012 asks for capabilities that move only over IPC. M2.7 needs a system-call entry and one IPC primitive that untrusted processes cannot use to exhaust kernel memory. Design details are in [syscalls-ipc.md](../architecture/syscalls-ipc.md).

**Options.**
- **System-call entry:** `syscall`/`sysret` or a software interrupt (`int 0x80`).
- **IPC:**
  - synchronous endpoints, where sender and receiver meet;
  - asynchronous queues, where the kernel buffers messages;
  - shared-memory rings set up through the kernel.

**Evaluation criteria.** Bounded kernel memory under untrusted use; round-trip cost against the D-004 budget; amount of code and `unsafe`; room for capability passing and a later shared-memory path.

**Decision.**

1. **`syscall`/`sysret`.** Arguments go in registers. The status returns in `rax` and the value in `rdx`. The entry switches to the thread's kernel stack through a scratch slot (one CPU). The stub checks that the return address is canonical before `sysret` (falling back to `iretq`), and the last user page is never mapped (CVE-2012-0217).
2. **Synchronous endpoints.**
   - A message is at most 256 bytes plus one capability.
   - `send` copies the message into a per-thread kernel buffer and blocks until a receiver takes it; `receive` blocks until a message arrives.
   - Queues are first in first out per endpoint. Each thread waits on at most one endpoint, so kernel memory for IPC is bounded by the number of threads.
3. **Large data uses shared-memory capabilities later,** not bigger messages.
4. **No combined `call`/reply in M2.7.** Add it if round-trip measurements need fewer system calls.

**Consequences.**
- Senders block, so a server that never receives stalls its clients. Timeouts or non-blocking variants come when a service needs them.
- Two system calls per direction (send and receive) until `call` exists.
- SMP will need per-CPU entry state (`swapgs`).

**Evidence.** The D-004 prototype (2026-10-27, KVM, release build, i9-10900K):
- `syscall`/`sysret` with a stack switch, register save, and Rust call: 21 ns;
- `int 0x80`/`iretq`: 138 ns;
- task switch round trip: 145 ns.

Two system calls per direction plus two task switches and two address-space switches leave the estimated round trip well under 2 µs.

## Accepted decisions (M2.8)

### D-007: Filesystem and persistent storage

- **Status:** Accepted
- **Needed by:** M2.8
- **Date accepted:** 2026-10-27

**Context.**
- The kernel is a capability-based microkernel (D-004). Processes get kernel objects only through capabilities (D-012 direction), and IPC carries 256 bytes plus one capability (D-014).
- There is no program loader and no shared memory yet, so a user-space filesystem server could not be loaded from storage.
- There are no device drivers yet; device interrupts and PCI come with M2.9 (D-008).
- Limine can load files from the boot image as modules. The kernel already maps module memory read-only and no-execute in the direct map, and never gives it to the frame allocator (memory type "executable and modules").
- A storage image is untrusted input to the kernel.

**Options.**
- **Storage source:** a Limine module used as a read-only RAM disk; or virtio-blk, which needs PCI, interrupts or polling, and DMA.
- **Format:**
  - FAT: interoperable, but large, hard to validate, and without checksums;
  - ext2: simpler, but built for writing and without checksums;
  - a small custom read-only format with checksums.
- **Placement:** the filesystem in the kernel for now; or a user-space server from the start, which needs program loading, shared memory, and bulk IPC first.
- **Writes:** none in M2.8; or now, which needs a journal or copy-on-write.

**Evaluation criteria.** Crash consistency; simplicity; tooling to build images on the host; fit with capability-based access control; how safely the kernel can parse an untrusted image.

**Decision.**

1. **A Limine module is the first block device:** a read-only RAM disk behind a block-device trait. virtio-blk implements the same trait in M2.9.
2. **A small custom read-only format:**
   - a header, a directory table, and file data;
   - CRC-32 checksums on the header, the directory, and each file;
   - fixed limits (entries, name length, sizes);
   - a version field.

   CRC-32 detects corruption; it does not prove where an image came from. Authenticating images belongs with secure boot, later.
3. **One parser for the kernel and the host:** a new `no_std` crate with `unsafe` forbidden and no dependencies. It builds and validates images. It is used by the kernel and by the host tool (`cargo xtask`), and fuzzed on the host. Every check runs before any data is used.
4. **The filesystem runs in the kernel for M2.8,** behind the block-device trait. It moves to a user-space server once program loading and shared memory exist.
5. **Processes reach files only through capabilities:** a filesystem capability opens files; a file capability carries a `READ` right. Both pass over IPC and can be revoked like endpoints.
6. **Read-only in M2.8.** The direction for writes is copy-on-write: new blocks are written first, then the root is switched in one step. The design comes before any write code.

**Consequences.**
- Images need our own host tool and inspector, since no existing tool reads the format.
- The parser joins the kernel's trusted computing base until it moves to a server. Safe Rust, fixed limits, and fuzzing keep that risk small.
- Files are limited to what fits in the boot image and in memory until virtio-blk.
- Moving the filesystem out of the kernel later changes the kernel side only; the capability interface processes use stays the same.

## Accepted decisions (M2.9)

### D-008: Driver strategy

- **Status:** Accepted
- **Needed by:** M2.9
- **Date accepted:** 2026-10-27

**Context.**
- D-004 puts drivers in user processes. The kernel provides address spaces, threads, IPC, capabilities, and interrupt delivery. D-004 names user-space driver support proving too complex as the trigger for a documented hybrid.
- The kernel has ring 3 processes with capabilities and IPC (M2.7), and a read-only filesystem in the kernel (M2.8, a D-007 exception until program loading exists). User programs are small assembly test programs; there is no program loader.
- QEMU 8.2 (local and CI) has modern virtio-blk with MSI-X and an emulated Intel IOMMU (`intel-iommu`).

**Options.**
- **Where drivers run:** in user space, per D-004; in the kernel for now; or a documented hybrid.
- **Device set:** virtio-blk only, or also virtio-net, a framebuffer, or a keyboard.
- **Discovery:** legacy PCI configuration through ports `0xCF8`/`0xCFC`, or PCIe ECAM through the ACPI MCFG table.
- **Device interrupts:** MSI-X (devices write to the local APIC), or the IOAPIC with ACPI routing.
- **DMA isolation:** an IOMMU now, or kernel-allocated pinned buffers with the IOMMU as a tracked limit.

**Evaluation criteria.** TCB size; DMA isolation (IOMMU availability); performance; effort.

**Decision.**

1. **Drivers run in user space.** The kernel adds only what drivers need, each as a capability:
   - a device (one PCI function);
   - its interrupts;
   - mappings of its MMIO BARs;
   - DMA buffers.
2. **virtio-blk is the only driver in M2.9:** the modern PCI transport over MMIO, read-only. Its gate test reads a disk image built on the host and mounts a `pharos-fs` image in user space with the same parser the kernel uses.
3. **Rust user programs:** a `no_std` user crate and system-call library, and a kernel loader for static ELF64 executables, loaded from the boot filesystem. The ELF parser is safe Rust and fuzzed.
4. **Discovery through PCI configuration ports** `0xCF8`/`0xCFC`, in the hardware layer. ECAM can follow when a device needs extended configuration space.
5. **Device interrupts through MSI-X.** The interrupt handler only records the interrupt and wakes the driver's thread; driver code never runs in the handler. The IOAPIC waits for a device that needs it.
6. **DMA through kernel-allocated, pinned buffers.** The driver learns their physical addresses. **No IOMMU in M2.9:** a driver can program its device to reach any physical memory. This is a recorded limit, to be evaluated before real-hardware use.

**Consequences.**
- The kernel gains a program loader, PCI enumeration, MSI-X, and new capability types and system calls. These are its new trusted code and attack surface; the M2.9 security review covers them.
- Until there is an IOMMU, a driver process is effectively trusted with all memory through its device. Drivers stay small, and only the kernel starts them.
- Rust user programs unlock moving the M2.8 filesystem out of the kernel later.
- If user programs or device capabilities prove too large for M2.9, D-004's hybrid fallback applies: a documented, reviewed in-kernel driver.

### D-015: Network stack and service model

- **Status:** Accepted; amended by [D-034](#d-034-tcp-and-tls-stack) on 2026-11-21 (smoltcp in place of the own stack's IP layer, and TCP)
- **Needed by:** M2.10
- **Date accepted:** 2026-10-28

**Context.**
- D-004 keeps networking out of the kernel. M2.9 gave user-space drivers their devices through capabilities and a shared virtio transport (`pharos_programs::virtio`).
- Missing for M2.10:
  - a network driver and stack;
  - a way for a process to start processes (only the kernel does today);
  - a service manager that starts services in order and reports failures.
- IPC is synchronous, with 256-byte messages plus one capability, and carries no sender identity.
- QEMU user-mode networking (slirp) needs no host privileges, so it runs in CI. It provides the guest address `10.0.2.15` and the gateway (and host) `10.0.2.2`.
- `smoltcp` (0BSD) is the usual `no_std` stack. Its releases 0.13 and 0.14 need Rust 1.91; only 0.12 builds on the project's minimum, 1.85 (checked with `cargo info`, 2026-10-28).

**Options.**
- **Stack:**
  - our own minimal stack: Ethernet, ARP, IPv4, ICMP echo, and UDP;
  - `smoltcp` 0.12, which includes TCP but pins an old release or raises the minimum Rust.
- **Placement:** the stack in the virtio-net driver's process, or in a separate process. The second needs shared memory (a new kernel feature) or many messages per frame.
- **Client identity:** one endpoint per client, or IPC badges (a kernel and IPC change).
- **Addresses:** static slirp addresses, or DHCP.
- **Service start:** the kernel starts `init`, which starts the rest; or the kernel starts each service from a fixed list.

**Evaluation criteria.** TCB size (nothing new in the kernel beyond process creation); attack surface; dependency cost and the minimum Rust; effort; whether TCP is needed before Phase 3.

**Decision.**

1. **Our own minimal stack:** Ethernet II, ARP with a bounded cache, IPv4 without fragments, ICMP echo, and UDP. **No TCP in M2.10.** Every parser is safe `no_std` Rust and fuzzed on the host. `smoltcp` is re-evaluated when TCP is needed, together with the minimum Rust.
2. **One network service:** the stack runs in the virtio-net driver's process, so frames never cross IPC. Clients exchange datagrams of at most one IPC message with it.
3. **Network access is a capability:** each client holds a `SEND` capability on the network service's one endpoint, with a **badge** set by `init` that names the UDP port it may use. The kernel delivers the sender's badge with every message, so the service tells clients apart without trusting message contents. *(Amended 2026-10-28, #59, approved by the maintainer. Originally one endpoint per client with no badges. The design found that this needs a call that waits on several endpoints at once, a larger and more race-prone kernel change than a badge field. Interrupts and child exits reach the same blocking point as endpoint notification bits; see [services.md](../architecture/services.md).)*
4. **Static slirp addresses:** `10.0.2.15/24`, gateway `10.0.2.2`. There is no DHCP.
5. **The kernel starts `init`:** `bin/init` from the root filesystem, with the boot capabilities. `init` starts the services in a fixed order, each with only the capabilities it needs, and reports every failure. This needs new system calls to start a process and wait for it; the program file is passed as a file capability.
6. **The test endpoint is on the host:** `cargo xtask` runs a UDP echo server bound to localhost and reached through slirp, and the tests also ping the slirp gateway. No root and no TAP devices.

**Consequences.**
- The kernel gains process creation from user space, its only new trusted code in M2.10; the M2.10 security review covers it.
- The network service is a single point of trust for networking. A bug in it affects only networking, not the kernel or other processes.
- Without TCP, Phase 2 networking is datagrams only. Phase 3 needs (for example model downloads, if any) decide whether TCP or `smoltcp` comes next.
- Badges, endpoint notifications, `call`, and a non-blocking `send` extend the D-014 IPC model ([services.md](../architecture/services.md), [networking.md](../architecture/networking.md)). Each service waits at one blocking point.

## Accepted decisions (M3.0)

### D-016: User execution environment: SIMD state, user memory, and timeouts

- **Status:** Accepted
- **Needed by:** M3.0
- **Date accepted:** 2026-10-29 (issue #71)

**Context.** Phase 2 user programs cannot use x87, SSE, or AVX (`CR0.EM` makes them fault, because the kernel saves no vector state), get a 256 KiB bump heap that never frees, and have no timeouts on IPC or interrupt waits. An inference runtime needs all three.

**Options to evaluate.** Vector state: eager save and restore on every switch, or lazy (on first use after a switch); `XSAVE`/`XSAVEOPT` or `FXSAVE`; which instruction sets to expose (SSE2 baseline, AVX2 if present). User memory: an anonymous-memory map/unmap system call with a per-process page limit, or memory capabilities that a parent grants. Timeouts: a deadline argument on `receive`, `call`, and `irq_wait`, or a separate timer object that sends a notification.

**Evaluation criteria.** No register state visible across processes (including after a kill); context-switch cost measured; every limit checked before allocation; timeouts that cannot leave a half-delivered message; the smallest change to the M2.7 boundary.

**Evidence (2026-10-29, rustc 1.99.1).**

- Building for `x86_64-unknown-none` with `-C target-feature=+sse,+sse2` compiles, but the engine's inner loops still call software routines (`__mulsf3`, `__addsf3`: 24 calls, no SSE instructions): the target also enables LLVM's `soft-float`. Adding `-soft-float` produces SSE code (63 SSE float and 28 integer SIMD instructions, no software calls) but the compiler warns that disabling `soft-float` "will become a hard error in a future release".
- A `no_std`, `no_main` program built for `x86_64-unknown-linux-gnu` and linked with `-nostartfiles -nostdlib -static` and our own linker script is a static ELF with no dynamic section, uses SSE float and integer SIMD instructions, and needs only `memcpy` (and the other memory functions) and a `rust_eh_personality` symbol from us; nothing else from a C library.
- `libm` 0.2.16: MIT, in `rust-lang/compiler-builtins`, no runtime dependencies, minimum Rust 1.63.

**Decision.**

1. **User programs are built for `x86_64-unknown-linux-gnu` as `no_std` static programs** (hard-float calling convention, SSE2 baseline): `-C relocation-model=static` and `-nostartfiles -nostdlib -static -T user.ld`, set by `cargo xtask`. `pharos-user` supplies `memcpy`, `memmove`, `memset`, `memcmp`, and `bcmp` (with `rep movsb`/`rep stosb`, so the compiler cannot turn them into calls to themselves) and an empty `rust_eh_personality`, all in its `syscall` module. No C library is linked, so any accidental libc reference fails at link time. The kernel stays on `x86_64-unknown-none` (soft-float). Rejected: SSE flags on `x86_64-unknown-none` (no effect while `soft-float` is forced, and disabling it is being phased out); a custom target or `x86_64-unknown-linux-none` (both need nightly `build-std`); the UEFI target (PE files, not ELF).
2. **Vector state is saved eagerly on every thread switch**, never lazily: lazy switching (`CR0.TS` and a fault on first use) leaked state between processes on affected CPUs (LazyFP, CVE-2018-3665) and adds a fault path. `XSAVE` with `XCR0` = x87, SSE, and AVX when the CPU has `XSAVE` and AVX; `FXSAVE` otherwise. AVX-512 is not enabled. One save area per thread, 64-byte aligned, sized from CPUID leaf 0xD (refused above 4 KiB). A new process starts from a clean image (`FNINIT` state, `MXCSR` 0x1F80 with all exceptions masked, zero registers). The kernel never uses vector registers, so system calls and interrupts save nothing. SIMD floating-point exceptions (vector 19) and x87 errors kill the process. `CR0.EM` cleared, `CR0.MP` and `NE` set; `CR4.OSFXSR`, `OSXMMEXCPT`, and `OSXSAVE` when used. Tested on QEMU's default CPU (the `FXSAVE` path) and `-cpu max` (`XSAVE` with AVX).
3. **User memory: `mem_map(len)` and `mem_unmap(addr, len)`**: anonymous, zeroed, writable, non-executable, page-granular memory at an address the kernel chooses in a per-process region; unmap only of whole earlier mappings. Frames are allocated when mapped (no demand paging, so no new page-fault path). **A per-process page limit**, set by the creator at `spawn` and at most the creator's own; checked before any frame is allocated. Limits are not carved out of the creator's (that is M3.5, as the M2.10 review recorded). `pharos-user`'s allocator: power-of-two size classes up to 32 KiB from 64 KiB chunks, and larger allocations mapped directly and unmapped when freed, so large buffers (a model file, the key/value cache) return to the kernel. It replaces the bump heap. Rejected: memory capabilities granted by a parent (more objects now; revisit with M3.5 quotas).
4. **Timeouts are an argument**, relative, in microseconds (`u64::MAX`: wait forever; 0: do not block), on `receive`, `call`, and `irq_wait`; a new error `TIMED_OUT`; a `sleep` system call. Resolution is one timer tick, rounded up, so no wait ends early. Expiry removes the waiter with interrupts off, so a message delivered before expiry is returned and one arriving after stays queued; a reply to a timed-out `call` meets the revoked one-shot reply capability (`REVOKED` at the server). Rejected: timer objects (another object type; can be added for periodic timers later).
5. **Math functions from `libm`** (MIT), in user space only, behind `pharos-infer`'s `Math` trait; the dependency is reviewed under AGENTS.md section 6 in #74. Its results are compared with the host's through `pharos-infer`'s output. Rejected: our own implementations (more code and tests for accuracy `libm` already provides).

### D-017: Writable persistent storage and audit integrity

- **Status:** Accepted
- **Needed by:** M3.0 (storage), M3.4 (audit records)
- **Date accepted:** 2026-10-29 (issue #72)

**Context.** D-007 chose a read-only RAM disk and named copy-on-write as the future write strategy. Durable tasks (M3.3), the audit trail (M3.4), the knowledge service (M3.8), and model files need writable storage that survives crashes.

**Options to evaluate.** Extending the `pharos-fs` format with copy-on-write, or a separate log-structured store for records; a storage service in user space over the virtio-blk driver, or in the kernel; append-only audit records with a hash chain, or with periodic signed checkpoints.

**Evaluation criteria.** Crash consistency proven by fault injection; checksums on everything read; one safe parser shared with the host tool; tamper evidence for audit records; defined behaviour when storage is full or failing (consequential actions refused rather than unaudited); capability-only access.

**Findings that shape the choice.**

- **Bulk data does not fit IPC.** A 676 MB model file in 256-byte messages is about 2.6 million messages: seconds under KVM, minutes under the emulation CI uses. Giving the inference service its own disk device instead would hand DMA, and with no IOMMU all of memory, to the process that parses untrusted model files. A way to share memory between processes is needed.
- **Precedent:** D-015 put the network stack in the virtio-net driver's process, so one process owns the device and parses what comes from it; the same shape fits storage.
- **Media are untrusted** (D-007): a disk can be corrupted, swapped, or edited offline, so every block read is checked, and the parser is shared with the host tool and fuzzed.

**Decision.**

1. **A new store, `pharos-store`, separate from `pharos-fs`.** `pharos-fs` stays the packed read-only image for boot modules. The store is a `no_std`, safe-Rust crate (no dependencies) used by the storage service and by `cargo xtask` to build and inspect images.
2. **Format: copy-on-write with two roots.**
   - 4 KiB blocks. Blocks 0 and 1 are superblock slots, each with a magic value, the format version, a generation number, the location and checksum of the index, and its own checksum.
   - Live data is never overwritten: a commit writes new data blocks, then a new index (every object with its extents, length, and checksum), then the superblock in the older slot with the next generation.
   - Blocks referenced by either of the two newest generations stay intact, so the store can always fall back one generation; all other blocks are free and reused.
   - Limits fixed in the format (for example 4,096 objects, paths of at most 104 bytes as in `pharos-fs`).
3. **Objects:** named files written whole (create or replace atomically, any size; model files are stored this way, normally by the host tool when the image is built), and **append-only streams** of records (audit, task logs).
4. **Crash consistency:** write data, flush (virtio-blk `FLUSH`), write the index, flush, write the superblock, flush. On mount, the newest superblock whose index and checksums verify wins; otherwise the previous one. Every block read is checksummed (CRC-32, as `pharos-fs`). Proven two ways: a **host test** that cuts the write sequence at every point (including torn blocks) and mounts, expecting the old or the new state and never a mix; and a **QEMU fault-injection test** that kills QEMU at random points while writing, reboots, and checks the same.
5. **Audit records:** each stream record carries a SHA-256 hash chained to the previous one (our own SHA-256, checked against the FIPS 180-4 test vectors). This makes changes detectable relative to a known chain head. Anchoring the head (keeping it where an attacker with the disk cannot rewrite it, or signing it) is M3.4 work. When the store is full or failing, writes return errors, and M3.4 refuses consequential actions then.
6. **Where it runs: in the virtio-blk driver's process** (a storage service, as D-015 did for networking). Clients get a `SEND` capability on its endpoint, badged by `init` with a namespace (a path prefix) and read-only or read-write; a client sees only its namespace.
7. **Bulk data: shared-memory capabilities** (a kernel addition beside D-016's memory calls): `mem_share` turns a whole `mem_map` mapping into a `Memory` capability (rights: read, write, grant), passed over IPC like any capability; `mem_map_cap` maps it in the receiver, read-only or read-write within its rights. Frames are freed when the last mapping and capability are gone; mapped pages count against the mapper's limit; revocation stops new mappings but does not unmap existing ones, the same limit as device memory. A client reads a file by sharing a buffer with the storage service, which copies blocks into it from its DMA buffers.
8. **QEMU:** a second, writable virtio-blk disk (a fresh image under `target/` for each run, built by `cargo xtask`), so existing tests keep their read-only disk.

**Rejected:** a storage service in the kernel (trusted code for parsing untrusted media); copy-on-write inside `pharos-fs` (a packed image with a different purpose); a log-structured store with a segment cleaner (more code for the same guarantees at M3.0 sizes); signed checkpoints (need key management, M3.4 or later); file data over IPC messages (millions of messages for a model); a disk device granted to the inference service (DMA to all memory for the process parsing untrusted models).

**Limits (accepted):** one commit at a time; the index is rewritten on every commit, which is fine for thousands of objects but not millions; no encryption at rest; the hash chain is not anchored until M3.4.

## Accepted decisions (M3.1)

### D-020: Where Phase 3 runs first

- **Status:** Accepted
- **Needed by:** M3.1
- **Date accepted:** 2026-10-29 (issue #67)

**Context.** The roadmap allows Phase 3 prototypes on the Linux host. Choosing per milestone what runs on the host and what must run on Pharos decides how much the M3.1 evaluation transfers and when M3.0 must be finished.

**Options to evaluate.** Host-first for inference and the agent runtime, then port behind the same interfaces; Pharos-first, with M3.0 on the critical path; a split, for example inference evaluated on the host while the enforcement milestones (M3.4, M3.5) are built only on Pharos.

**Evaluation criteria.** Enforcement claims are tested where enforcement happens (on Pharos, not on Linux); interfaces stay identical across host and Pharos; host results are labelled as such and never presented as running on Pharos; M3.0's scope follows from what must run on Pharos.

**Decision (split, one codebase).**

1. **One codebase, no parallel Linux prototype.** Agent and inference logic is written as `no_std` crates, as Phase 2 did for `pharos-fs`, `pharos-elf`, and `pharos_programs::net`. They are unit-tested and fuzzed on the Linux host, and the same code runs on Pharos as user programs. A Linux-only service that would later be rewritten is not built.
2. **Measurement on the host.** Runtime evaluation, benchmarks, and output comparison against established engines (llama.cpp) run on the host, and their results are labelled as host results.
3. **Enforcement on Pharos only.** Anything that claims to enforce something (the emergency stop, capabilities, audit, budgets, tool-call refusal, channel isolation) counts as done only when a QEMU test on Pharos shows it. A host test of the same logic is supporting evidence, never the proof.
4. **Per milestone:**

   | Milestone | Host (Linux) | Pharos (QEMU) |
   | --- | --- | --- |
   | M3.0 | Host tests of on-disk formats and pure logic | Everything it delivers |
   | M3.1 | All of it (evaluation) | — |
   | M3.2 | The engine crate: unit tests, fuzzing of the model parser, output comparison with llama.cpp; the service interface's codecs | The inference service as a user program, with tier T in CI and tier S under KVM |
   | M3.3 | Task-state and manifest logic (host tests) | Lifecycle, restart recovery, emergency stop |
   | M3.4 | Audit-record format and checks (host tests) | Capabilities, sandbox, audit trail |
   | M3.5 | Accounting logic (host tests) | Budgets, reservations, exhaustion tests |
   | M3.6 | Tool-call validator (host tests, fuzzing, injection corpus) | Tool calls with capability checks and confirmation |
   | M3.7 | Message codecs and group-state logic (host tests) | Channels, groups, isolation |
   | M3.8 | Data model and provenance logic (host tests) | Access control on stored knowledge |

5. **Consequence for M3.0:** it is on the critical path from M3.2 onward. M3.2's engine crate can be built and host-tested in parallel with M3.0, but nothing in M3.2–M3.8 is done until it runs on Pharos.

### D-010: AI inference runtime, model formats, and licensing

- **Status:** Accepted
- **Needed by:** M3.1
- **Date accepted:** 2026-10-29 (issue #70)

**Context.** The inference runtime is large and complex; where and how it runs dominates the security design.

**Options to evaluate.** Rust-native runtimes versus bindings to established C/C++ runtimes; candidate model formats (e.g. GGUF, ONNX, safetensors). Initially this runs on the Linux host; running on Pharos itself depends on M3.0. Established engines such as llama.cpp need a C library, threads, `mmap`, and a C++ runtime, which Pharos does not plan to provide (M3.0 excludes a POSIX layer). The leading option to test is therefore a small native `no_std` Rust engine on Pharos (safe Rust, fuzzable model parser, single-threaded at first), with existing engines used on the host behind the same provider interface (D-019). Correctness is shown by comparing outputs against an established engine on the same open-weight model, not by training a model.

**Evaluation criteria.** Runtime license and model licenses (including use restrictions); memory safety and attack surface; CPU performance; portability to Pharos and its effort; deterministic output (replayable inference records); supply-chain verifiability of model files.

**Evidence.** [inference-evaluation.md](inference-evaluation.md) (#69): llama.cpp `b11609` measured on four GGUF models; the native spike `pharos-infer` byte-identical to llama2.c `run.c` on `stories15M`, and on Qwen2.5-0.5B-Instruct q8_0 identical to llama.cpp under one of its two attention settings for each of four prompts, at 13.7–14.6 generated tokens/s on one thread against llama.cpp's 22–23; candle dropped (it needs a full standard library, and system OpenSSL to build its examples).

**Decision.**

1. **Engine on Pharos: our own** (`pharos-infer`, grown in M3.2): `no_std` safe Rust, no dependencies, checked and fuzzed parsers, single-threaded, weights borrowed from the model file. It is the only candidate that runs on Pharos without a C library, threads, `mmap`, or a C++ runtime, and its whole code is reviewable.
2. **Format: GGUF**, one file with weights, metadata, and the tokenizer; read by our checked parser. **Weights: Q8_0** first (the measured speed meets S1 with margin; the scale model fits the M3.0 memory target). Further quantization types only when memory requires them.
3. **Models:**
   - **Tier S (S1 on Pharos): Qwen2.5-0.5B-Instruct q8_0** (Apache-2.0, license text shipped with the model; 676 MB; SHA-256 `ca59ca7f…44e`, pinned by repository revision).
   - **Tier T (correctness and CI):** generated tiny models in the tests, and `stories15M` (MIT) against `run.c`.
   - **Tier H (host reference only):** Qwen2.5-1.5B-Instruct q4_k_m.
4. **Host reference: llama.cpp** (MIT, pinned build) for output comparison and benchmarks, on the host only; never shipped or ported.
5. **Determinism is a requirement:** the same model, prompt token IDs, and settings give the same tokens, so inference records in the audit trail (M3.4) can be replayed.
6. **Rejected:** llama.cpp on Pharos (C/C++ trusted code and a POSIX-like environment that M3.0 excludes); candle (needs a full standard library); Llama 3.2 (use restrictions in its license); ONNX and safetensors as the primary format (GGUF already carries quantized weights and the tokenizer in one checked file).
7. **Left to M3.2:** a GGUF tokenizer (Qwen2's byte-level BPE; prompts come as token IDs until then), batched prompt processing (needed for the 10 s first-token target: token by token, the S1 prompt takes about 16 s), and SIMD kernels. Where `exp`, `sin`, `cos`, `powf`, and `sqrt` come from on Pharos is decided with D-016.

## Accepted decisions (M3.2)

### D-019: Service interfaces and versioning

- **Status:** Accepted
- **Needed by:** M3.2 (inference interface), M3.3 (agent runtime)
- **Date accepted:** 2026-10-31 (issue #82)

**Context.** Today's IPC carries untyped 256-byte messages, and each service hand-encodes its requests (for example the network service in M2.10). Agents and services that discover and compose each other need typed, versioned contracts.

**Options to evaluate.** A small interface description with generated Rust encoders and decoders, or hand-written codecs with shared host-tested types; a service registry, or capabilities handed out by a manager; how versions are negotiated; how large payloads travel (shared memory capabilities or chunked messages).

**Evaluation criteria.** Every message checked by generated or shared code, fuzzed on the host; finding a service grants no permission; incompatible versions refused with a clear error; structured errors, timeouts, and cancellation in every contract; no new dependency without the AGENTS.md review.

**Evidence (2026-10-31, the two services Pharos has):**
- **The storage service (#77)** uses one shared module, `store_proto`: `parse` and `encode` for every request, used by the service and its clients, with round-trip tests, truncation and trailing-byte tests, and 100,000 random messages. Its reviews found no codec bug.
- **The network service (M2.10)** parses requests inline, at fixed offsets in the service's loop. Its client encodes them in separate functions. Neither side is fuzzed, and its status codes differ from the store's (2 is `TOO_LARGE` there, `NOT_FOUND` in the store).
- Neither service carries a version, so a client built against another layout gets wrong answers instead of a refusal.
- **Cost of a request:** an IPC round trip is about 1.9 µs under KVM (#81). Generating one token of the S1 model takes about 70 ms on the host (#69), so even one round trip per token costs under 0.01 %.
- **Large data:** both services already move bulk data outside messages. The store has one shared buffer per client, attached once (#77), and large files are read through a window (#78).
- **Discovery:** `init` hands every service and client the capabilities its reviewed table lists, badged per client (M2.10). Nothing finds services by name.

**Decision.**

1. **Hand-written codecs in one shared crate, not an interface description.** A new `no_std` crate, `crates/pharos-proto`, with no dependencies and `unsafe` forbidden, holds:
   - a checked reader and writer;
   - the common header, status codes, and common operations (below);
   - one module per service interface, in the style of `store_proto`: a `Request` and a `Reply` type with `parse` and `encode`.

   The service and its clients use the same module. Each module has round-trip tests, truncation and trailing-byte tests, and a fuzz test, and a parser never panics. An interface description language with a generator would add a build tool to review and a second language to read. It pays off only with many interfaces or clients written in other languages, neither of which Pharos has (three interfaces planned by M3.3). Reconsider it then.
2. **Every message starts with two bytes: interface version, then operation.** One endpoint serves one interface, so the endpoint names it. Pharos IPC has no connections, so each request carries its version. A server refuses a version it does not support with status `VERSION` and the range it supports (lowest and highest). A change that changes the meaning of existing bytes needs a new version; a new operation does not.
3. **Common status codes, the same in every interface:** 0 `OK`, 1 `BAD_REQUEST`, 2 `VERSION`, 3 `NO_ACCESS`, 4 `BUSY`, 5 `TOO_LARGE`, 6 `NO_BUFFER`, 7 `NOT_FOUND`, 8 `CANCELLED`, 9 `INTERNAL`. Codes 32 and up are the interface's own. Every reply starts with its status.
4. **Common operations** (codes 0xF0 and up, the same in every interface):
   - `INFO`: the interface name, its supported versions, and a list of the service's capabilities (for inference: models, context lengths, limits). This is model capability discovery (M3.2). It reveals only what the caller's endpoint capability already reaches.
   - `ATTACH`: a `send` carrying a `Memory` capability and its size, the client's buffer for bulk data, as in the store (#77). Large data never travels in messages.
5. **Discovery stays capability-based (D-018).** There is no registry. `init` (later the agent runtime) hands each client the badged endpoint capabilities its table lists, and finding a service grants nothing. A registry, if one comes, returns only capabilities its caller was granted.
6. **Timeouts and cancellation are part of every contract.**
   - Each interface documents a timeout for each operation. Clients always use `call` with a timeout (#76), and servers reply with non-blocking `send`s, never waiting on a client.
   - Long results are pulled. A long operation such as generation returns a session number with its first piece; the client then calls `NEXT` for each further piece, or `CANCEL`. A server drops a session that sees no call within its documented idle time, so a client that dies or stops asking costs nothing for long.
   - Pulling also gives back-pressure: the server produces only what the client asks for.
7. **Existing services move to `pharos-proto` in M3.2 (#92):** the network service's codec is extracted, shared with its client, and fuzzed, and `store_proto` moves into the crate. Both adopt the common header and status codes (a new version 1 of each interface). `init`, the test programs, and the docs change with them.

### D-021: A clock for user programs

- **Status:** Accepted
- **Needed by:** M3.2 (the inference service's result record), M3.4 (audit times)
- **Date accepted:** 2026-10-31 (issue #88, the maintainer's choice)

**Context.** The inference design (#83) puts prompt and generation times in every `RESULT` record. User programs had no way to read a clock: they could only wait (timeouts and `sleep`, #76).

**Options considered.** A system call returning the time since boot; leaving times out of the record and measuring from outside (the test kernel or `cargo xtask` watching the serial log); or reading the CPU's time-stamp counter in `pharos-user`'s `unsafe` module, which gives ticks of a frequency user space does not know.

**Decision.** System call 24 `uptime`: no arguments, returns microseconds since boot from the kernel's calibrated clock (`time::uptime`). It needs no capability. It adds no authority: timeouts already let any program measure time to the 10 ms tick, and a finer clock does not reach anything a program could not reach before. Wall-clock time (a date) is not part of it; there is no real-time clock driver yet.

**Consequences.** `pharos_user::uptime`. A finer clock makes timing side channels easier to measure; Pharos runs one CPU and does not claim protection from them (threat model). Revisit if it does.

## Accepted decisions (M3.5)

### D-022: Resource accounting and limits

- **Status:** Accepted
- **Needed by:** M3.5
- **Date accepted:** 2026-11-04 (issue #112)

**Context.** M3.5 asks for per-agent and per-group limits on CPU, memory, storage, network, and inference, with resources reserved so that under full load the emergency stop and trusted services still respond, and every unit of usage attributed. The M3.3 and M3.4 reviews carried the runtime blocking on its services, the shared approval queue, and the missing rate limit here.

**Evidence (2026-11-04, issue #112):**
- **CPU is shared equally.** One ready queue, round robin, 10 ms slices, no priorities "until a need appears" (D-013); no CPU time is counted. With the 32 processes the kernel allows (`MAX_PROCESSES`) all spinning, `trust` waits up to about 310 ms for each slice, and a spinning agent takes as much CPU as `trust` or `init`.
- **Memory limits do not nest.** A page limit is set at `spawn` and checked against the creator's own limit, but not taken out of it (D-016), so a runtime with a 1 GiB limit can start agents that together hold more. Processes are limited only system-wide (32), and handles at 64 per process; shared-memory bookkeeping sits on the fixed 4 MiB kernel heap.
- **The runtime already sees every agent request.** Every service an agent uses goes through the runtime (D-018, M3.4), which already checks each request against the agent's grants and records it, so storage, network, inference, and request counts can be charged there without kernel changes. It holds each agent's `STOP` right.
- **One inference session at a time.** A `GENERATE` of up to 2,048 tokens holds the service; callers time out.

**Options.** CPU: fixed scheduling classes, kernel CPU budgets per period that throttle, or both. Memory and kernel objects: limits carved from the creator's, or flat per-process limits plus a system reserve. Groups: named in the policy table, one per policy entry, or all agents together. Over a limit: refuse, throttle, or stop, fixed per resource or chosen per policy entry.

**Evaluation criteria.** The emergency stop and trusted services respond under any agent load; least new kernel code and `unsafe`; every unit attributed; host-testable accounting; a well-behaved agent can recover from a refused request.

**Decision (the maintainer chose each recommendation):**

1. **Three fixed scheduling classes in the kernel: trusted, services, agents.** A ready task of a higher class always runs before one of a lower class; round robin with a 10 ms slice within a class, as before. Kernel tasks and `init` are trusted; a process is created in its creator's class or a lower one, never higher. `init` puts `trust` in the trusted class and the other services in the services class; the agent runtime starts agents in the agents class. This amends D-013 item 1. Rejected: kernel CPU budgets that throttle (more kernel code and a second clock in the scheduler, for a throttle the runtime does not need, item 4); budgets without classes (the stop's latency would still grow with the number of runnable processes).
2. **The kernel counts CPU time per process** and reports it to whoever holds the process's capability; the agent runtime charges it to the agent and its group.
3. **Memory and kernel objects are carved from the creator's.** A child's page limit, its share of processes, and its handles are taken out of its creator's when it is started and returned when it ends, so the runtime's own limit bounds all its agents together. Shared-memory bookkeeping is charged to the process that maps it. Rejected: flat limits plus a reserve (a runtime's agents together could still exceed its limit, the limit carried from M2.10 and M3.0).
4. **Over a limit, fixed per resource.** Memory, processes, handles, storage, network, and inference requests over a limit are refused with a new status the agent can recover from. Requests over an agent's rate are delayed (throttled). An attempt over its CPU budget is stopped and counted as a failed attempt. Every limit reached is recorded in the audit trail. Rejected: a choice per policy entry (more policy fields and tests for no current need); stopping on any limit (a refused request is recoverable; a stop loses the agent's work).
5. **Groups are named in the policy table** with their own totals; each policy entry belongs to one group, and its agents share the group's budget as well as their own. Rejected: one group per policy entry (cannot group different agents); one group for all agents (no isolation between sets of agents).
6. **Who enforces what:** the kernel enforces the classes, pages, processes, and handles; the agent runtime enforces CPU per attempt, storage, network, inference, requests, and groups, from the policy table, which a manifest may only narrow; the inference service admits requests within the budget the runtime or `init` sets for each client.

**Consequences.** A spinning trusted or service process starves every lower class: those processes are trusted and reviewed, and spend their time waiting on IPC; the inference service computing a `GENERATE` holds agents off the CPU, which wait on it anyway. CPU budgets are enforced only by stopping, at the runtime's next check, so an agent overruns by up to that interval. The details (units, check intervals, the new status, the policy fields) are in the design (#113).


**Amended (2026-11-09, #182, M4.6 gap 2; the maintainer chose the trusted reserve):** item 3's carving bounds a creator's children, but `init`'s children together could ask for more than memory (`store` and `infer` each 1 GiB, a 256 MiB guest in CI), so a runaway `infer` took every free frame and `trust` could not start. The kernel now keeps a **reserve of 2,048 frames (8 MiB) that only the trusted class may take** (`process::TRUSTED_RESERVE`, checked by `may_take` in `mem_map` and `spawn`): `init` can always start or restart `trust`, so the user can stop the service that took the rest. Rejected: page limits carved from `init`'s so they sum to memory (sizing `store` and `infer` to the machine at boot, a larger change). Accepted: services still share what is left, so a runaway service can starve its peers (`store`, `audit`, `knowledge`) until the user stops it.
### D-023: Tool interface and tool-call validation

- **Status:** Accepted
- **Needed by:** M3.6
- **Date accepted:** 2026-11-05 (issue #123)

**Context.** M3.6 lets agents invoke defined tools only through capability checks, rejects malformed or injected tool calls, and asks the user before sensitive tools run (scenario U3; S1's "read a granted file"). D-020 puts the tool-call validator on the host, with fuzzing and an injection corpus, and the enforcement on Pharos.

**Evidence (2026-11-05, issue #123):**
- **Every agent request already passes the runtime.** An agent holds one capability, `SEND` on the agent runtime; the runtime checks each request against the task's grants, charges its budgets, and audits it (D-012, D-022). A tool can be one more request it serves.
- **The runtime never reads model output.** Inference output reaches the agent as data (agents.md); nothing in trusted code parses it today.
- **No agent can read a file the user chose.** Permissions are `model`, `data read`, `data write`, and `net`; an agent's files are only its own (`data/<agent>/`). The store's namespaces are `test`, `spare`, `models`, `crash`, and `agents`; files reach the store image through the host tool, as models do.
- **Approvals already exist** on the trusted path: `trust` writes the console text from structured fields, an agent picks only which listed permission it asks for, and no answer means no (D-012 item 7).
- **The scenario model writes calls as JSON.** Qwen2.5-Instruct emits `{"name": ..., "arguments": {...}}` between `<tool_call>` tags.

**Options.** Where a call is parsed: in the runtime from the model's text, by the agent into a binary form the runtime checks, or by the runtime running the whole model loop. Tools: compiled-in or declared in policy, invoked by one operation or one per tool. A file grant: a new permission naming one file, or the agent's own files. Sensitive tools: which, and confirmed per call or per task.

**Evaluation criteria.** Model output and agents stay untrusted (D-018); the enforcement point is the code the injection corpus tests; least trusted code; no new kernel code or `unsafe`; a granted call costs no more prompts than its grant warrants.

**Decision (the maintainer chose each recommendation):**

1. **The runtime parses and validates the call.** The agent passes the model's text unchanged in a new runtime operation; the runtime parses it as a strict subset of JSON: one object, `name` a string and `arguments` an object of string and integer values, no nesting, no duplicate keys, at most 1 KiB, nothing after it. The parser is a `no_std` module with `unsafe` forbidden and no dependencies, host-tested, fuzzed, and run against an injection corpus; a parser never panics. Rejected: a binary form built by the agent (the corpus would test the agent's parser, not the enforcement point); the runtime running the model loop (much more runtime code, tied to one prompt format).
2. **Tools are compiled in, invoked with one operation, `TOOL`.** A reviewed table in the runtime gives each tool its name, its argument schema, the permission it needs, and whether it is sensitive. The policy entry lists the tools an agent may use; a manifest may ask for fewer. An unknown tool, a tool not listed, a missing, extra, or oversized argument, and a call without its permission are refused and audited. Rejected: tools declared in policy (each schema becomes configuration to parse and review).
3. **A new permission, `file <name>`, grants reading one file** from a new read-only store namespace, `files`, which the host tool fills when the image is built, as it does models. It comes from the policy table, a manifest within it, or approval, and is revoked like any other (D-012 item 8). Rejected: the agent's own files (`data read` covers all of them, and `data write` could overwrite what the user gave).
4. **M3.6's tools:** `read_file` (needs `file <name>`, not sensitive: the grant is the user's consent) and `send` (one UDP datagram to a destination the agent holds `net` for; sensitive).
5. **A sensitive tool runs only after the user confirms that call** on the trusted console. `trust` writes the prompt from structured fields (the agent, the tool, the destination, the byte count), never from agent or model text. No answer, `no`, or `trust` unreachable mean no; the request and the answer are audited. Rejected: per task (one yes would cover whatever the model sends later); confirming every tool (adds nothing to a read the user already granted).
6. **Tool results reach the agent as data**, as inference output does; the runtime never acts on a result.

**Consequences.** The runtime gains a parser of untrusted text, so its correctness is part of the trusted base; the fuzz test and corpus guard it. An agent can still call a tool without any model, with any text it likes: the checks are the same, which is the point. The details (the operation's fields, the schemas, the size limits, the `files` namespace number, the confirmation timeout) are in the design (#124).

### D-024: Agent communication and coordination

- **Status:** Accepted
- **Needed by:** M3.7
- **Date accepted:** 2026-11-05 (issue #131)

**Context.** M3.7 lets agents communicate only through granted channels, and groups of agents work toward a shared goal under explicit authority and budgets: no channel means no communication, a compromised agent cannot gain another's capabilities through messaging, joining a group grants nothing, delegation only narrows, a group stays within its budget, a failed or timed-out worker is handled, stopping a group leaves no running work, and results are checked by a non-agent verifier before they count as done.

**Evidence (2026-11-05, issue #131):**
- **Agents cannot reach each other.** Each holds one capability, `SEND` on the agent runtime badged with its slot (D-018, M3.3); the `hostile` and `injection` kernels show it holds nothing else.
- **The runtime already mediates and records everything an agent does:** grants per task attempt, revocable at once (D-012), budgets and budget groups (D-022), validated tool calls (D-023), and refusals recorded once per kind.
- **Tasks are durable,** with up to 4 dependencies and recovery after a restart (M3.3), but only control clients submit them; no agent can start work for another.
- **Delegation only narrows** (D-018 item 3); runtime grants may carry a deadline (D-012 item 9).

**Options.** Channels: through the runtime, granted by policy, or kernel endpoints handed to agents; messages that carry data only, or also a permission. Coordination: a supervisor agent submitting subtasks, or fixed pipelines in policy. Delegation: a subset of the supervisor's grants, or nothing. The verifier: compiled-in checks, the user, or a separate service.

**Evaluation criteria.** No path for authority between agents except explicit, narrowing, recorded delegation; the runtime can log, budget, revoke, and stop every conversation; no agent or model text on the trusted console; least new trusted code; no kernel change.

**Decision (the maintainer chose each recommendation):**

1. **Channels go through the runtime and carry data only.** The policy table grants a channel from one named agent to another; agents send and receive typed, bounded messages (D-019) with new runtime requests, as they use every other service. A message never carries a permission or capability. Messages are logged per policy, charged to budgets, and a channel is revocable while the agents run. Rejected: messages that may carry a grant (data and authority on one path, which is the leak M3.7 must prevent); kernel endpoints between agents (the runtime could no longer log, budget, revoke, or stop a conversation, and each agent would hold more than one capability).
2. **A supervisor submits subtasks to its workers.** A group in the policy table names its supervisor, its workers, its budget group (D-022), and its verifier. The supervisor submits subtasks (durable tasks, M3.3) for its workers through the runtime and reads their results; a worker gets only its own entry. Joining a group grants nothing. Rejected: fixed pipelines in policy (no agent could adapt the plan, and the roadmap asks for coordination patterns such as supervisor and worker).
3. **A supervisor may pass a subset of its own grants to a subtask.** It names permissions it holds when it submits; the subtask gets them on top of its worker's entry, never more than the supervisor holds then, recorded in the audit trail, ending with the subtask, and revoked when the supervisor's grant is revoked. Rejected: no delegation (a supervisor could not share a granted file with a worker, and delegation is an M3.7 deliverable).
4. **The verifier is a compiled-in check in the runtime,** named by the group (for example: the result is text within a size, and every subtask it depends on is done and verified). Its decision is recorded; a result it refuses does not count, and the goal is not done. Rejected: the user confirming results (an agent's text would reach the trusted console); a verifier service (a new process, interface, and trust boundary now, for checks the runtime can make).
5. **Failure and stop:** a worker's failed or timed-out subtask is retried within its attempts (M3.3) and then reported to the supervisor as failed; stopping a group, from the trusted console or because its goal failed, stops its supervisor and workers and ends their sessions, pending requests, and subtasks.

**Consequences.** The runtime gains message queues and group state, kept in its store as tasks are, and stays the single place where agents meet. A supervisor's plan is untrusted, like any agent output: it can only start workers its group names, with authority it holds. The details (message fields and sizes, queue limits, the subtask request, the verifier checks) are in the design (#132).

### D-025: The knowledge service

- **Status:** Accepted
- **Needed by:** M3.8
- **Date accepted:** 2026-11-05 (issue #140)

**Context.** M3.8 adds a shared, permission-aware knowledge service with provenance, separate from each agent's private memory: reads and writes need capabilities, a query never returns content whose evidence the caller cannot read, verified facts, unverified claims, stale entries, and conflicting entries stay distinguishable, stored content is never instructions or policy, and every update is attributable and audited. History is kept, so a correction never rewrites the evidence behind an earlier decision.

**Evidence (2026-11-05, issue #140):**
- **The store (M3.0)** gives each client one namespace by badge (`pharos_proto::store::NAMESPACES`, 1 to 7), with crash-consistent writes, appends, and records of at most 200 bytes inline; services speak typed, versioned interfaces (D-019).
- **Agents reach services only through the runtime,** which checks, budgets, and audits every request (D-012, D-022), and already keeps each agent's private files (`data read`/`data write`, under `data/<agent>/` in its namespace).
- **Permissions as runtime grants work for named things:** `file <name>` (#127) and `channel <agent>` (#133) are granted by policy or approval, revocable at once, and recorded.
- **Agent text never reaches the trusted console:** `trust` writes every prompt from structured fields (D-018).
- **The runtime holds nine capabilities at boot,** one past `spawn`'s `MAX_SPAWN_CAPS` (8), so the boot runtime already lacks two of them (a recorded limit, M3.6); one more client capability needs that limit raised.
- **The D-024 verifier checks form only** (text within a size), not truth.

**Options.** Where it runs: its own service, or inside the runtime. History: append-only versions, or a current value with a change log. Access: named scopes granted as runtime permissions, or access lists on each entry. Verification: only the user marks an entry verified, the D-024 verifier may too, or no verified status yet.

**Evaluation criteria.** No authority from stored content; nothing readable without a grant, including through a query or another entry's evidence; history never rewritten; least new trusted code, and no agent text on the trusted console; one place that enforces access; host-testable logic (D-020).

**Decision (the maintainer chose each recommendation):**

1. **A new `knowledge` service** on its own store namespace, with a typed, versioned interface (D-019). Agents reach it only through new runtime requests, which check the agent's grants, charge its budget, and audit each update; the runtime is the service's only agent-facing client and names the author of each write, so an agent cannot claim another's authorship. Later clients (the shell, the user) use the same interface. `MAX_SPAWN_CAPS` is raised so the runtime can hold the new capability. Rejected: knowledge inside the runtime (no new process or kernel change, but the 3,300-line runtime would grow again and become the only way to knowledge).
2. **Append-only versions.** An entry is a key in a scope with a series of immutable versions; a correction adds a version that names the one it replaces, and a retraction is a version too. Nothing is rewritten or deleted, so the evidence an earlier decision used stays readable. Rejected: a current value with a change log (old evidence rebuilt from the log, and the two can disagree after a crash).
3. **Scopes granted as runtime permissions:** `knowledge read <scope>` and `knowledge write <scope>`, given by the policy entry or by approval as `file` and `channel` are, revocable while the agent runs, and recorded. A query or summary skips any entry the caller cannot read, and any entry whose cited evidence is in a scope it cannot read. Rejected: access lists on each entry (finer, but every write would set policy, and agents, which are untrusted, would write those lists).
4. **Only the user marks a version verified,** on the trusted console (`verify <scope> <key> <version>`), which shows names, the version, and a hash, never content. Every entry an agent writes or promotes starts unverified; entries the user loads from the host (as `files` are) start verified. Rejected: the D-024 verifier marking results verified (it checks form, not truth, so verified would mean less); no verified status yet (the roadmap asks for verified and unverified entries to be distinguishable).
5. **Fixed by the roadmap:** each agent's private memory stays its own `data` files, and promotion to shared knowledge is an explicit runtime request that needs `knowledge write <scope>` and is recorded with its provenance; queries are by exact key and tag, with no semantic search or graph database until measured queries justify one; stored content is data, never instructions or policy.

**Consequences.** One new service and store namespace, new runtime requests and two permission kinds, a trusted-console command, and a kernel limit raised. Stale and conflicting entries are derived from versions and provenance (the rules are in the design, #141). A poisoned entry can still mislead an agent that reads it, but it carries its author, source, and unverified status, and gives no authority.

### D-026: Service manager: restart policies, ready state, and reporting

- **Status:** Accepted
- **Needed by:** M4.1
- **Date accepted:** 2026-11-06 (issue #148)

**Context.** M4.1 boots into a complete user space under a service manager: services with declared dependencies and restart policies, a defined "ready" state, and each service failure reported. Most of it exists; this decides what `init` adds.

**Evidence (2026-11-06, issue #148):**
- **`init` (M2.10, #61)** starts a compiled-in table in order, each entry naming the services it depends on; a service whose dependency failed is skipped and reported; after the last one it sends the kernel `[ready, failed]`, and the boot check fails on any failure.
- **Supervision (M3.3, #100):** a daemon that crashes or exits is restarted at once, at most 3 times, on the same endpoints, so clients reach the new one (the storage, inference, and knowledge clients attach their buffers again on `NO_BUFFER`); one the user stopped is never restarted (safe mode).
- **A daemon's `ready` already means its part of the platform is up:** the agent runtime sends it only after loading its policy table and tasks and giving `trust` its channel; `trust` after its console is set up.
- **Reporting today:** a debug-console line per event, and an audit `start` record per service (#108). `init` holds an unbadged capability on `trust` (`trust::INIT`), used only for `RUNTIME`; `trust` writes console lines only from structured fields (D-018).

**Options.** Restarts: a policy per table entry, the global rule kept, or a policy per entry that also restarts dependents. Ready: every boot service and the agent platform, or every boot service only. Reporting: the trusted console and the audit trail, or the debug console and the audit trail.

**Evaluation criteria.** The user sees what failed without a debug console; a crash loop cannot keep the CPU or the trail busy; nothing restarts what the user stopped; no service text on the trusted console; host-testable logic (D-020).

**Decision (the maintainer chose each recommendation):**

1. **A restart policy per table entry:** never, or up to N restarts with a growing delay (for example 0.1, 0.4, 1.6 s), replacing the fixed 3 at once. A restart is reported with the services that depend on it; they are not restarted (they reach the new one on the same endpoint). A service the user stopped is never restarted, whatever its policy. Rejected: the global rule kept (every daemon the same, and a crash loop restarts at once); restarting dependents too (stronger, but every client would need to survive a restart of itself, and one failure would take down the services above it).
2. **Ready means the services and the agent platform:** every boot service succeeded, which includes the agent runtime with its policy table loaded and `trust` answering. `init` reports it, or what is not ready, to the kernel, the audit trail, and the trusted console. Rejected: services only (the same check today, with nothing to say the platform is up).
3. **Failures on the trusted console and in the audit trail:** each failure, skip, restart, and restarts used up is an audit record, and `init` tells `trust`, which prints it from structured fields (service name, event, number); a new `services` command lists each service's state. Rejected: the debug console and the audit trail only (the user would need the serial console or the host tool).

**Consequences.** A `trust` request from `init` for service events and a `services` command; new audit actions; the `supervision` kernel covers each policy; an end-to-end test boots the integrated image to ready and kills services. The table stays compiled-in, reviewed code; per-service capability manifests are M4.2.

### D-027: Per-service capability manifests and how they are checked

- **Status:** Accepted
- **Needed by:** M4.2
- **Date accepted:** 2026-11-06 (issue #155)

**Context.** M4.2 applies the security model to every service: each runs with minimal capabilities, and tests confirm none holds more than its manifest. Agents have manifests (D-012, #97); services do not. This decides what a service's manifest is, where it lives, what a service may gain while it runs, and who checks.

**Evidence (2026-11-06, issue #155):**
- **`init`'s table already lists each service's capabilities** (`caps`, M2.10), and `spawn` passes only those, each derived from one `init` holds with `GRANT`, rights only narrowed (D-015). But the rights and badge of each are implied by its kind in `init`'s `grant` (for example `Storage(badge)` is `SEND` on the store), not written in the entry, and nothing checks afterwards what a service holds.
- **What services gain at runtime:**
  - every `call` hands the server a one-shot reply capability, revoked by the kernel when the call returns;
  - the storage, inference, and knowledge services map a client's attached buffer and delete its capability, keeping only the mapping; the audit service deletes everything it receives;
  - `trust` keeps the runtime's and each agent's process capability (`STOP`, `WAIT`) and its channel to the runtime (`SEND`, badged `TRUST`);
  - the agent runtime keeps one process capability per agent it starts (each agent's badged `SEND` on the runtime is derived inside `spawn` and held only by the agent);
  - each service creates its own objects: endpoints (for replies), interrupt objects.
- **A test kernel can read every process's table:** object, rights, and badge per handle (the `supervision` and `system` kernels already find services this way).

**Options.**
1. *Where the manifest lives:* (a) the table entry in `init`, made explicit: each capability's object, rights, and badge written in the entry, compiled in and reviewed; or (b) a manifest file per service on the root filesystem, parsed and checked by `init`.
2. *What a service may gain:* (a) per service, a declared list of kinds it may hold beyond its manifest (objects it created, one-shot replies, and for `trust` and the runtime the process and channel capabilities above), everything else never; or (b) only the manifest, with every runtime gain an exception found by the audit.
3. *Who checks:* (a) the manifest is enforced by construction (`init` grants exactly it) and verified by a capability audit test kernel, at ready and after faults; (b) also at run time, by a new kernel call that lets `init` list a service's table; or (c) the kernel refuses any capability a process's manifest does not allow.

**Evaluation criteria.** Least privilege that a reviewer can read in one place; no new authority for `init` or a parser in its path; what a service gains while it runs is bounded and visible; host-testable rules (D-020); a test that fails when a service gets one capability too many.

**Decision (the maintainer chose each recommendation):**
1. **(a) The table entry, explicit.** One reviewed place, no parser in the most privileged process, and the root filesystem is a read-only image built from the same reviewed source. A file gains nothing until manifests change without a new image (M4.3's updates); D-027 can be revisited then.
2. **(a) A declared list of runtime gains per service.** The gains above are part of how the services work; declaring them makes each one reviewed, and anything else is a finding.
3. **(a) By construction and a capability audit test.** The audit test boots the boot table and compares every live service's table with its manifest and declared gains, at ready and after the `system` kernel's faults; a mutation granting one capability more must fail it. Rejected: (b) gives `init` a new power to read other processes' tables for a check it cannot act on beyond what it already decides; (c) moves service policy into the kernel (D-015 keeps it out).

**Consequences.** Each `init` table entry states every capability's object, rights, and badge, and its declared runtime gains; `init`'s grants follow the entry, host-tested. Every boot service is narrowed to the least it needs (#157). A new test kernel audits each live service's table at ready and after faults (#158). No new kernel call, no manifest file, and no kernel enforcement; a manifest file can be reconsidered with signed updates (M4.3).

### D-028: Boot recovery, known-good images, and signed updates

- **Status:** Accepted
- **Needed by:** M4.3
- **Date accepted:** 2026-11-06 (issue #160)

**Context.** M4.3 must detect failed boots and updates and recover to a known-good state; agents may diagnose and propose repairs, but recovery never depends on them. This decides what a system image and an update are, where the known-good image lives, who verifies and selects the image, how boot and repair loops are detected, how recovery and safe mode are reached, what an update needs before it is applied, and what M4.3 takes from Secure Boot.

**Evidence (2026-11-06, issue #160):**
- **The boot chain today:** firmware, then Limine 12.9.4 (one entry, `timeout: 0`, no file hashes), loads the kernel ELF and the `root` module from a read-only ISO; the kernel mounts `root` (`pharos-fs`, CRC-32 only) and starts `bin/init` from it (`kernel/src/main.rs`). A corrupt `root` is logged with its `FsError` and the kernel keeps running with no filesystem, so no `init` starts and nothing usable boots. A corrupt kernel fails in Limine.
- **Limine cannot fall back on its own.** A path may carry a BLAKE2b hash (`path#<hash>`), but a mismatch panics, or with `hash_mismatch_panic: no` waits for a key; it has no boot counting. `remember_last_entry` is UEFI only and remembers what the user picked. Secure Boot needs a signed `BOOTX64.EFI` with its key in the firmware and the config hash enrolled (`limine enroll-config`); then every path must carry a hash, the editor is disabled, and `measured_boot` is forced on where a TPM 2.0 exists.
- **The only writable medium is the store** (D-017): copy-on-write with two superblock roots, crash-tested (`store_crash`), 16 MiB in QEMU. The root image is about 1.9 MiB, under `pharos-fs`'s 16 MiB limit, so two copies fit.
- **The kernel reads files only from boot modules.** `Filesystem` objects are built by the kernel over module memory (`fs::mount`); the store is a user-space service in the virtio-blk driver's process (D-008), which the kernel cannot read.
- **What already contains failures:** restart policies with a growing delay, dependents reported and not restarted, a stopped service never restarted (D-026); a ready state reported to the kernel, the audit trail, and `trust`; `stop all` on the trusted console, which needs no agent or model (D-018); each live service checked against its manifest (D-027).
- **Agents reach nothing of the boot path:** no agent holds a capability on `init`, `trust`, the store, or the kernel's process objects of services (M4.2 audit).
- **Cryptography:** SHA-256 exists (`pharos-store`, FIPS 180-4 vectors); there is no signature code. `ed25519-compact` 2.6.0 is MIT, `no_std`, with its optional dependencies (`getrandom`, `ct-codecs`) off when built without default features; its `unsafe` and maintenance are not yet reviewed.

**Options.**
1. *What an image is:* (a) the user-space root image only (`init`, services, programs, policy tables, manifests); the kernel and Limine stay on the boot medium and change only with it; or (b) the kernel and the root image together, which needs a writable boot partition and a rewritten Limine config.
2. *Where the known-good image lives:* (a) a factory image on the boot medium, never written, plus two slots, A and B, in a new store namespace `system`; or (b) A and B slots only.
3. *Who verifies and selects:* (a) `init`, started from the factory image, starts the store, reads the slot record, verifies the chosen slot's image, and has the kernel mount it through a new call that builds a `Filesystem` from a `Memory` capability (the kernel copies the bytes and runs the existing `pharos-fs` checks); the remaining services start from it; (b) the kernel, with its own block driver; or (c) Limine, loading slots from a writable FAT partition.
4. *Signatures:* (a) Ed25519 over the image, verified with `ed25519-compact` (verify only, no default features), the public key compiled into the factory `init`; (b) our own Ed25519; or (c) no signatures, only SHA-256 hashes the user approves.
5. *Loop detection:* (a) a boot-attempt record in `system`: `init` writes the attempt before starting a slot, marks the slot good when the ready state is reached, and after 3 attempts without ready marks it bad and falls back; reaching no ready state within a time limit counts as a failed attempt, handled in place by stopping the slot's services and starting the fallback; or (b) a time limit only.
6. *Recovery and safe mode:* (a) safe mode is the boot services and `trust` without the agent platform; recovery is safe mode from the factory image, ignoring the slots. Both are entered automatically when every fallback failed, from a Limine menu entry (a kernel command line passed to `init`), or with a `trust` command for the next boot; or (b) Limine entries only.
7. *Approval of updates:* (a) an update is applied only if its signature verifies and the user confirms it on the trusted console, which shows its version, SHA-256, and signer from structured fields; an agent can only propose one, through a new runtime permission that stages a file; or (b) a valid signature alone.
8. *Secure Boot:* (a) evaluated and recorded in M4.3, enforcement moved to M5.5 with installation; or (b) adopted in M4.3.

**Evaluation criteria.** Recovery needs no agent, model, or working slot; a corrupted image at worst falls back; no new authority for agents; least new kernel code and `unsafe`; each rule host-testable (D-020); every choice shown by a fault-injection boot test in CI.

**Decision (the maintainer chose each recommendation):**
1. **(a) The root image only.** Everything that agents and services run is in it, and the boot medium stays read-only. Kernel updates come with installation (M5), when there is a writable boot partition. Rejected: (b) adds a writable boot partition and a config rewrite to M4.3, and Limine panics rather than falls back on a bad kernel.
2. **(a) A factory image plus A and B slots.** The factory image survives a corrupted or erased store, so the system always reaches recovery; the slots give the previous update as a rollback target. Rejected: (b) a corrupted store would leave nothing to boot.
3. **(a) `init`, with one new kernel call.** The parser the kernel already trusts checks the image, `init` already decides what starts, and the store stays in user space. `init` and the store always come from the factory image, so a bad slot cannot break the code that falls back. Rejected: (b) puts a block driver back in the kernel (D-008); (c) needs the writable boot partition of 1(b).
4. **(a) Ed25519 with `ed25519-compact`, subject to its dependency review.** One small crate, verify only; signing happens on the host with a key that is never in the repository (test images use a key `xtask` generates under `target/`). Images carry a version, and a version lower than the newest one marked good is refused except as the explicit rollback. Rejected: (b) writing our own signature code; (c) a user cannot judge an image by its hash.
5. **(a) An attempt record and a ready time limit.** It catches crashes, hangs, and kernel faults (the next boot sees the attempt), and the ready state already exists (D-026). A repair loop is bounded the same way: an image marked bad is never tried again unless the user asks.
6. **(a) Automatic, Limine entries, and `trust`.** Release images get a short menu timeout; test images keep `timeout: 0` and pass the mode on the command line. Rejected: (b) a broken system with nobody at the menu would not reach recovery.
7. **(a) Signature and the user's confirmation.** An agent's proposal changes nothing until the user says yes on the trusted path (D-018), as for sensitive tools (D-023). Rejected: (b) anyone holding a signed older or unwanted image could apply it.
8. **(a) Evaluate now, enforce in M5.5.** Enforcement needs our own keys enrolled in the firmware and a signed Limine binary for each release; in M4.3 it would protect only the boot medium, which is read-only already. The evaluation records how OVMF with Secure Boot behaves in QEMU.

**Not decided here.** The secret-keyed audit anchor the threat model moved to M4.3 needs a device secret that whoever holds the disk cannot read (a TPM); signed updates give only a public key. It moves to M5.5 with measured boot.

**Consequences.** An update replaces only the root image; the kernel and Limine change only with the boot medium. The boot medium carries a factory image, and a new store namespace `system` holds slots A and B and the attempt record. `init` and the store always start from the factory image; `init` verifies a slot's Ed25519 signature and version, has the kernel mount it with one new call that builds a `Filesystem` from a `Memory` capability (the existing `pharos-fs` checks, no new parser), and starts the other services from it. After 3 attempts without the ready state, or past its time limit, a slot is marked bad and `init` falls back to the other slot, then the factory image, then recovery. Safe mode (no agent platform) and recovery (factory image only) are entered automatically, from a Limine entry, or from `trust`. An update is applied only with a valid signature and the user's yes on the trusted console; agents can only stage a proposal through a new runtime permission. `ed25519-compact` is adopted only after its dependency review (#162). Secure Boot is evaluated in M4.3 (#166) and enforced in M5.5; the secret-keyed audit anchor moves to M5.5. The details (formats, the kernel call, the time limit, the commands, the permission) are in the design (#161).

**Amended (2026-11-08, #167, M4.3 review F2):** the version floor is above every version a slot records, not only `good` ones, and above the factory image's version (built into `init`), so an older release cannot be installed when no slot is `good`. Stricter than the decision; rollback to an existing slot is unchanged.

### D-029: Runtime management of services and devices

- **Status:** Accepted
- **Needed by:** M4.4
- **Date accepted:** 2026-11-08 (issue #168)

**Context.** M4.4 must let the user start, stop, restart, and query services without a reboot, and handle a device being added or removed where QEMU supports it, through an interface that is capability-protected because it is attack surface. This decides who may manage services and through which capability, what each action does to dependents and restart policies, which services and devices may be managed, and how device add and remove reach the kernel, the driver, and `init`. Remote management is out of scope.

**Evidence (2026-11-08, issue #168):**
- **`init` already serves a management interface, to `trust` only:** `SERVICES`, `SYSTEM`, `NEXT`, `UPDATE`, `ANSWER`, and `ROLLBACK` (`crates/pharos-proto/src/service.rs`), answered only on the kernel-set badge of `trust`'s table entry (M4.3 review). `services` lists each service's state; there is no start, stop, or restart.
- **What `init` can already do to a service:** start it from its table entry with exactly its manifest (D-027), stop it, restart it by its policy with a growing delay, report the services that depend on it without restarting them, and never restart one the user stopped (D-026). Stopping and starting a whole image in place exists for fallback and updates (`stop_image`, `start_all`, M4.3).
- **The boot table:** `store` (in the virtio-blk driver's process, D-008), `audit`, `trust`, `infer`, `net`, `knowledge`, and `agents`, compiled into the factory `init` and audited live (D-027). The audit trail is written through the store; the trusted console is `trust`.
- **Devices are found once, at boot:** `pci::enumerate` scans every bus, device, and function from `kernel_main`, through configuration mechanism #1 (the first 256 bytes, which hold the PCI Express capability and its slot registers). BARs are used as the firmware set them; nothing re-points one (`kernel/src/arch/x86_64/pci.rs`). Revoking a device capability stops the device and turns the driver's mapped registers into zeroed pages (#104).
- **QEMU (8.2.2 here, q35):** the devices sit on the root complex's bus 0, which has no hotplug. A `pcie-root-port` exposes native PCIe hotplug (`hotplug=true`, `x-do-not-expose-native-hotplug-cap=false`) and can ask the firmware to reserve bus numbers and memory for a slot (`bus-reserve`, `mem-reserve`, `pref64-reserve`). q35 also has ACPI hotplug for root ports (`ICH9-LPC.acpi-pci-hotplug-with-bridge-support`), which needs an AML interpreter Pharos does not have. `device_del` under native hotplug presses the slot's attention button and waits for the guest to power the slot off, so removal is cooperative. *Not yet tried on Pharos:* that the firmware reserves the windows under OVMF and SeaBIOS, and how the root port signals a slot event.

**Options.**
1. *Who manages services:* (a) the trusted console only: `init` serves `START`, `STOP`, and `RESTART` on `trust`'s badge, as it does `SERVICES`; no service or agent gets a management capability; (b) a new management capability `init` can grant per service, with rights per action; or (c) the host CLI over the network (remote management, out of scope).
2. *Which services:* (a) every table entry, except that `trust`, `audit`, and `store` may be restarted but not stopped (stopping them would end the console, the audit trail, or both); or (b) every service, any action.
3. *What an action does:* (a) `stop` ends the service and marks it stopped by the user (never restarted by its policy, D-026), and reports its dependents, who keep running; `start` starts a stopped or given-up service from its table entry with its manifest and resets its restart count; `restart` is a stop and a start; every action is an audit record and a `trust` line, like a service event; or (b) stopping or restarting a service also stops its dependents.
4. *What can be started:* (a) only entries in the compiled table, with exactly their manifests; or (b) any program in the image.
5. *Device add and remove:* (a) native PCIe hotplug on q35 root ports (ACPI hotplug off): the kernel watches each hotplug slot's status, gives a device that arrives BARs inside its port's reserved window and a device object, and tells `init`, which starts the driver its table names for that device class; on the attention button, `init` stops the driver, the kernel revokes the device's capabilities (#104) and powers the slot off; (b) ACPI hotplug (needs an AML interpreter in the kernel); or (c) no hotplug: "add and remove" means stopping and restarting a driver for a device present since boot.
6. *Which devices:* (a) devices in hotplug slots only; the boot disks and the trusted console stay on bus 0 and cannot be removed; a removal request for a device whose driver is protected (option 2) is refused on the console and the slot stays powered; or (b) any device.
7. *How the kernel learns of slot events:* (a) the kernel polls each slot's status register on its timer (a few port reads per slot) and queues events for `init`; or (b) the root port's interrupt (MSI or MSI-X), which needs its own vector and handling per port.

**Evaluation criteria.** No new authority for agents or services; nothing that can end the console, the audit trail, or recovery; the least new kernel code and `unsafe`; every rule host-testable (D-020); every action shown by a QEMU test in CI, device add and remove through QEMU's monitor.

**Decision (the maintainer chose each recommendation):**
1. **(a) The trusted console only.** It is the trusted path the user already holds (D-018), `init` already checks its badge, and agents stay without any way to stop a service (they reach none today, M4.2 audit). Rejected: (b) a capability with no holder that needs it yet; (c) remote.
2. **(a) Protect `trust`, `audit`, and `store` from `stop`.** Restarting them is how a stuck one is fixed, and their dependents already survive a restart (D-026, `supervision`). Rejected: (b) one command could leave the user with no console or no audit trail.
3. **(a) Dependents keep running and are reported.** It matches crashes (D-026): clients reach the new service on the same endpoint. Rejected: (b) a restart would ripple through the system.
4. **(a) The compiled table only.** Starting adds no new authority beyond reviewed manifests (D-027), and the live audit still holds. Rejected: (b) a program with no manifest.
5. **(a) Native PCIe hotplug, subject to an experiment in the design (#169).** It is what QEMU and real hardware do without ACPI, and removal is cooperative, so a driver is stopped before its device goes. New kernel code: slot status, power control, and BAR assignment inside a port's window, the first code that writes a BAR, kept in `kernel/src/arch/x86_64/pci.rs` (already allowed `unsafe`). If the experiment shows the windows are not reserved, the fallback is (c) for M4.4 and hotplug moves to M5.2. Rejected: (b) an AML interpreter in the kernel.
6. **(a) Hotplug slots only; protected drivers refuse removal.** The store's disk cannot vanish under the audit trail. Rejected: (b).
7. **(a) Polling.** A few port reads per slot per tick, no new interrupt path; a slot event is not time-critical. Rejected: (b) more kernel and `unsafe` for no gain at this scale.

**Consequences.** New `init` requests `START`, `STOP`, and `RESTART` on `trust`'s badge, and console commands `start`, `stop`, and `restart <service>` (the existing `stop <agent>` keeps its meaning; service names and agent names are told apart as the design says); new audit actions. The QEMU command line gets one or two `pcie-root-port`s with ACPI hotplug off, and test kernels drive `device_add` and `device_del` through QEMU's monitor (QMP). The kernel gains slot handling and BAR assignment, reviewed as hardware-layer code; `init`'s table gains driver entries started on a device's arrival.

### D-030: System configuration and diagnostics

- **Status:** Accepted
- **Needed by:** M4.5
- **Date accepted:** 2026-11-09 (issue #174)

**Context.** M4.5 must add declarative configuration, rejected with a clear error before it is applied, and diagnostics that report service and agent health, without letting a configuration widen privileges. Telemetry to external servers is out of scope. This decides what can be configured, where configuration lives and how it changes, its format, what it is checked against, and what diagnostics show and how health is checked.

**Evidence (2026-11-09, issue #174):**
- **Nothing is configured today except agent manifests.** The service table (programs, capabilities, dependencies, restart policies) is compiled into `init` (`pharos-services`, D-026, D-027), and the agent policy table into the runtime (agents.md). Agent manifests (`agents/<name>.manifest`, `key = value` lines, at most 4 KiB) are checked against the policy table: a manifest asking for more than its entry is refused, not narrowed.
- **The root image is signed and replaced as a whole** (D-028): a file in it changes only through a signed update, applied on the user's yes, tried in place, and rolled back if the system does not reach ready.
- **What diagnostics exist:** `trust`'s `services` (each service's state, D-026), `list` and `usage` (agents and their resource use, #119), and `audit` (the trail). The runtime keeps a health state per service it calls (stalled after a timeout, D-022). `init` creates and holds every service endpoint, and the store, inference, network, knowledge, and agent services answer `INFO`. The kernel's logs (process exits, kills, debug output; the newest 64 each) cannot be read from user space.

**Options.**
1. *What can be configured:* (a) settings only, never authority: which optional services start (`net`, `infer`, `knowledge`, `agents`; never `trust`, `audit`, or `store`), restart limits and delays, and each agent policy entry's limits, each only within a ceiling compiled into reviewed code; capabilities, manifests, and programs stay compiled; (b) the service and policy tables themselves as files; or (c) nothing beyond agent manifests.
2. *Where it lives and how it changes:* (a) one file in the root image, `etc/system.conf`, so a change is a signed update with the user's yes and rollback (D-028); (b) a file in the writable store, changed from the trusted console; or (c) image defaults with store overrides.
3. *Format:* (a) the manifest format: `key = value` lines, `#` comments, `[service <name>]` and `[agent <name>]` sections, at most 4 KiB; an unknown section or key, a duplicate, or a bad value is an error naming the line; (b) TOML, through a crate.
4. *When it is checked:* (a) with one host-tested `no_std` parser and checker in `pharos-services`, in three places: when the image is built (`cargo xtask` refuses it), when `init` offers an update (the offer is refused with the error, so it is never applied), and at boot (a slot whose file fails is bad and the previous image runs, D-028); a file that fails is never partly applied; (b) at boot only.
5. *What it is checked against:* (a) the compiled ceilings: a value over its ceiling, a protected service disabled, or a service disabled that another enabled one needs, is refused with the name, not narrowed, as manifests are; (b) narrowed to the ceiling.
6. *Health checks:* (a) `init` sends `INFO` to each ready daemon every 10 s with a 100 ms timeout; a daemon that misses two in a row is *unresponsive*, reported on `trust` and audited, and restarted by its policy; (b) reported only, not restarted; or (c) no checks: health is the state `init` already keeps.
7. *What diagnostics show:* (a) `trust`'s `health`: each service's state, restarts, uptime, and last check, and each agent's state, attempts, and use from the runtime (`STATUS`, `USAGE`); `config`: the configuration in use and where it came from; recent events stay in `audit`; (b) also the kernel's logs, through a new kernel call.

**Evaluation criteria.** No configuration can grant a capability or exceed reviewed code (M4.2); a bad file can never leave the system unbootable or half-configured (D-028); no new kernel code or `unsafe`; no new dependency in `init`; every rule host-testable (D-020); each rejection and each health report shown by a QEMU test in CI.

**Decision (the maintainer chose each recommendation):**
1. **(a) Settings only, within compiled ceilings.** Privileges stay in reviewed code and the live capability audit (D-027) holds unchanged. Rejected: (b) a file could widen any service; (c) does not meet M4.5.
2. **(a) In the signed root image.** Changing it reuses D-028's approval, trial, and rollback, so a bad configuration that passes every check but breaks the boot is still rolled back. Rejected: (b) a second write path to `init`'s inputs, needing its own rollback; (c) both problems.
3. **(a) The manifest format.** One small parser the project already reviews, with no dependency. Rejected: (b) a dependency in `init` for a few dozen keys.
4. **(a) Checked when built, offered, and booted.** The user sees the error before an update is applied, and a file that slips past is still refused at boot. Rejected: (b) the first error would be a failed boot.
5. **(a) Refused, not narrowed.** As manifests: the system never runs with settings nobody wrote down.
6. **(a) Checked every 10 s, restarted by its policy.** A hung daemon is a failure D-026 already handles; today it is found only by its callers' timeouts. Rejected: (b) leaves a hung service hung; (c) a hang looks ready.
7. **(a) `health` and `config` on the trusted console.** It builds on what `init` and the runtime already keep. Rejected: (b) a new kernel call and capability for logs the user rarely needs; the audit trail already holds every service event.

**Consequences.** `pharos-services` gains a configuration parser and checker, host-tested and fuzzed; `init` reads `etc/system.conf` from the image it runs and checks it before starting anything; `cargo xtask image` and `init`'s update offer refuse a bad file; the agent runtime takes its limits from `init`; `trust` gains `health` and `config`; new audit actions for configuration refused and service unresponsive. A daemon that answers no `INFO` (to be checked in the design, #175) gets an `INFO` handler.

### D-031: AI services as unprivileged system services

- **Status:** Accepted
- **Needed by:** M4.6
- **Date accepted:** 2026-11-09 (issue #180)

**Context.** M4.6 must run inference and the agent runtime as integrated system services with no privileged access: adversarial tests must show they cannot reach kernel memory or resources outside their capabilities, and the system must stay usable if they fail. Kernel-resident inference is out of scope. This decides what each AI service may hold, which adversary the tests play, what "usable" means after a failure, and where the two limits carried to M4.2 and still open (no KPTI, `rdtsc` in user mode) go.

**Evidence (2026-11-09, issue #180):**
- **Both already run in ring 3 under `init`, with compiled manifests audited live** (D-026, D-027; the `system` kernel checks each live table at ready and after faults). `infer`: the debug console, `RECEIVE` on its endpoint, its report endpoint, and the store's `models` namespace read-only; a 1 GiB page limit; no gains. `agents` (the runtime): the debug console, its own endpoint unbadged (`RECEIVE`, `SEND`, `GRANT`; M4.2 review F2), its report endpoint, the root filesystem (to load agent programs), `infer` (badge 1), `trust`'s runtime channel, the store's `tasks` namespace, and `audit` as the runtime; a 64 MiB limit; gains: its agents' process capabilities.
- **Only the runtime depends on `infer`, and nothing depends on the runtime** (boot table: `virtio-blk`, `net`, `store`, `infer`, `audit`, `knowledge`, `trust`, `agents`).
- **The adversary in today's tests is an agent.** `hostile`, `deputy`, `exhaustion`, `injection`, and `poison` attack through the runtime. No test runs a hostile program holding `infer`'s or the runtime's manifest. `user_mode` shows a ring-3 process is killed reading or writing kernel data, jumping into kernel code, or reading another process's page, but as a test program, not with a service's capabilities.
- **Failure is tested service by service, not for what is left.** `system` kills `infer` until it is given up and checks each service's line; `supervision` kills `infer` and `store`; `manage` stops `agents`; `health` gives up a silent daemon. No test checks that the trusted console, storage, knowledge, and audit keep working after both AI services are given up, or that the user can start them again.
- **The runtime is its agents' reference monitor,** so a compromised runtime controls every agent and uses whatever it holds: inference, its `tasks` namespace, audit records as the runtime, and approval prompts on the trusted console (which only the user answers).
- **No KPTI and `rdtsc` in user mode** are listed as carried to M4.2 in the threat model, but M4.2 closed without addressing them. The kernel holds no secret today: the audit chain is unkeyed (M5.5) and `init` holds only the update key's public half (D-028). No user program uses `rdtsc`.

**Options.**
1. *What the AI services hold:* (a) the M4.2 manifests, each capability justified in the design and any found unused removed; (b) also move agent loading to `init`, so the runtime no longer holds the root filesystem.
2. *The adversary:* (a) a compromised service: test tables start hostile programs under `infer`'s and the runtime's exact manifests (the `pharos-services` entries with the path swapped, checked by the capability audit), which try kernel memory, other processes' memory, devices, every handle, and forged requests to `init`, `store`, `audit`, `knowledge`, and `trust`; (b) agents only, as today.
3. *Usable after failure:* (a) tests crash, hang, and exhaust each AI service until `init` gives it up, then check that the trusted console (`services`, `health`, `audit`, `stop all`), storage, knowledge, and audit still answer, and that `start` brings them back; (b) crash only.
4. *Kernel memory and side channels:* (a) architectural access tested as the services (option 2); the Meltdown class and `rdtsc` recarried to M5.2 as limits required before real-hardware use, since Phase 4 runs only in QEMU and the kernel holds no secret; (b) KPTI and `CR4.TSD` now.

**Evaluation criteria.** Meets M4.6's acceptance criteria with tests in CI; no new kernel code or `unsafe` unless an option needs it; no capability added to any service; every test fails when its check is removed (mutation); the threat model has no limit carried to a closed milestone.

**Decision (the maintainer chose each recommendation):**
1. **(a) The M4.2 manifests, justified one by one.** They already pass the live audit; M4.6 makes each line answer "what for", and drops what does not. Rejected: (b) moves a parser of agent programs into `init`, the most privileged process, to take a read-only filesystem from the runtime, which already controls every agent.
2. **(a) A compromised service.** The acceptance criterion is about the services, and the agent tests already cover agents. Swapping the path keeps the manifest exactly the one that ships. Rejected: (b) leaves the criterion untested.
3. **(a) Crash, hang, and exhaust, then the rest.** "Usable" is what the user can still do, so the test checks that, not only the failed service's line. Rejected: (b) a hang and exhaustion are the failures a model is likeliest to cause.
4. **(a) Recarried to M5.2.** KPTI is a large change to the kernel's most sensitive code (every entry and exit, and the TLB), for an attack that needs real hardware and a secret to steal; `CR4.TSD` alone leaves other timers. Rejected: (b) for now. Both stay required before real-hardware use.

**Consequences.** services.md, inference.md, and agents.md gain a manifest table for each AI service with a reason per capability (#181); a `hostile` service program and test tables for `infer` and the runtime; a failure test kernel; the threat model's KPTI and `rdtsc` rows carried to M5.2; the Phase 4 gate (#185) reviews the whole threat model.

### D-032: Release test matrix and stability tests

- **Status:** Accepted
- **Needed by:** M5.1
- **Date accepted:** 2026-11-09 (issue #186)

**Context.** M5.1 must broaden the QEMU regression suite into a release test matrix (firmware, memory sizes, CPU models) with long-running stability tests, run in CI or on a schedule, and close with the full matrix passing and no known crash bugs open. It also carries the S1 scenario run end to end with the model driving an agent on Pharos (M4.6 review F5). Real hardware is M5.2. This decides the matrix's axes and values, what runs on every push and what on a schedule, what the stability tests run and check, how S1 runs with a model that is not in the repository, and what counts as a known crash bug.

**Evidence (2026-11-09, issue #186):**
- **Every test kernel runs in one configuration:** q35, 256 MiB, one CPU, QEMU's default CPU (`qemu64`), UEFI, TCG (`xtask` `qemu_args`; D-009). BIOS runs only the boot check. The only per-kernel exception is `vector_state_avx` on `-cpu max` (`test_qemu_args`).
- **So most of the kernel's CPU paths run in one kernel.** `qemu64` reports no SMEP, SMAP, XSAVE, or AVX, so the kernel turns on SMEP and SMAP (`paging.rs`) and saves vector state with XSAVE (`fpu.rs`) only in `vector_state_avx`; the other 74 kernels and every service run with FXSAVE and without SMEP and SMAP.
- **Memory is 256 MiB except in three runs:** `exhaustion` (1 GiB), `large_file` and S1 (2 GiB) (corrected 2026-11-09, #187: this line first said only S1). Nothing runs with memory above 4 GiB (on q35, a guest of 4 GiB or more has RAM there) or near the smallest size that boots the system table. The trusted reserve is 8 MiB (D-022).
- **One push costs about 27 billed minutes:** run 246 at `9a4e76a` took 6 min, its jobs 98, 355, 320, 293, 348, and 91 s, each rounded up to the minute. The repository is private, so these come out of the account's Actions minutes. One full pass of the test kernels is about 22 minutes across the 4 shares.
- **S1 runs only locally, under KVM:** `cargo xtask bench-infer` boots a 2 GiB guest with `-enable-kvm -cpu host` and the model from `PHAROS_MODEL` (676 MB, pinned by revision and SHA-256 in inference-evaluation.md), and checks the text against the host's (first token 6.35 s, 14.2 tokens/s). It runs inference only, with no agent; the model's own tool calls are checked on the host (`tools::tests::the_scenario_models_own_calls`). Whether hosted runners for private repositories expose `/dev/kvm` has not been tried.
- **No `bug` issue is open, but `main` has failed for reasons other than its own changes:** `exhaustion`'s check "the kernel's trusted task waited at most 40 ms past each 20 ms wait" failed on a docs-only commit (`2f64de8`, run 42640888639) and has not been touched since; one run failed downloading Limine (HTTP 504, run 42581217608, before the cache); two failed with GitHub internal errors and no jobs (`65c770b`, `20da4e2`).
- **No stability test exists:** the longest test kernel runs about 36 s. Nothing checks frames, handles, or processes coming back to a baseline over many cycles, or the audit chain after hours of work.

**Options.**
1. *Matrix axes and values:*
   - (a) one axis changed at a time from today's configuration: firmware {UEFI, BIOS}; memory {the smallest that boots the system table, measured in #187; 256 MiB; 2 GiB; 4 GiB}; CPU {`qemu64`; `Skylake-Client` (SMEP, SMAP, XSAVE, AVX2); `max`}. That gives 7 cells. A kernel that needs one value, such as UEFI for `recovery`'s variable store, is listed with its reason and skipped in the other cells.
   - (b) the full cross product, 24 cells.
2. *KVM:* (a) TCG stays the reference (D-009) and KVM becomes an eighth cell. It is tried on a throwaway branch: if hosted runners give `/dev/kvm`, the cell runs in CI; otherwise it runs locally with the same command. (b) KVM replaces TCG on push.
3. *Push and schedule:* (a) push stays as today. The matrix is one command, `cargo xtask matrix`, run locally or by a weekly scheduled workflow and by `workflow_dispatch`. The M5.1 gate, and each release from then on, needs a green matrix run on the commit being released. (b) The matrix runs on every push.
4. *Stability:*
   - (a) a `soak` kernel boots the system table and loops for a set time: an agent task, a service killed and restarted, `stop` and `start` from the trusted console. Every 5 minutes it checks that free frames, processes, and handles are back within a fixed margin of their values after the first cycle, every service is ready, and the audit chain verifies. It runs for 1 hour in the scheduled run and 8 hours locally before a release. A repeat pass runs every test kernel 3 times in the default cell, to catch flaky results.
   - (b) repeat passes only.
5. *S1 end to end:*
   - (a) a `cargo xtask s1` scenario kernel: the runtime starts an agent whose task is answered by the real model, its `read_file` call validated and run, and its result checked against the host's output for the same greedy prompt. Locally under KVM it also checks S1's speed targets; this run is required at the M5.1 gate. The scheduled run downloads the model at its pinned revision, checks its SHA-256, caches it, and checks the output only.
   - (b) local only.
   - (c) the model committed through Git LFS.
6. *Known crash bug:*
   - (a) any failure in any matrix cell, stability run, or push run that is not shown by its log to be infrastructure. That covers a panic or triple fault, a fault or exit the test did not cause, a hang or timeout, and a result that changes between runs of the same commit. Infrastructure means a download failure or a runner error before QEMU starts. Each gets a `bug` issue in M5.1 and a test that fails without its fix. Retries stay disallowed (D-009).
   - (b) kernel panics only.

**Evaluation criteria.** Covers each axis M5.1 names; exercises kernel paths that today run in one kernel or none; keeps the push run near today's time and cost; one command reproduces any cell locally; no new dependency; every new check fails when broken (mutation); the gate's evidence is a recorded run on the released commit.

**Decision (the maintainer chose each recommendation):**
1. **(a) One axis at a time, 7 cells.** Each failure points at one axis, and the cells reach the CPU and memory paths that today run in one kernel or none. The cross product (b) costs about 24 × 22 minutes a run for mostly duplicated coverage.
2. **(a) TCG the reference, KVM a cell.** KVM changes timing, which is what the timing checks measure, so it adds coverage instead of replacing it; replacing TCG (b) would also hide TCG-only failures such as `exhaustion`'s. This amends D-009 only for the KVM cell.
3. **(a) Push as today; the matrix weekly, on dispatch, and before each release.** About 7 × 22 + 66 + 60 ≈ 280 minutes a run, roughly 1,200 a month weekly. Running it on every push (b) would multiply each push's cost by about 10.
4. **(a) Soak and repeat.** M5.1 asks for long-running tests, and leaks and drift show only over time; repeats alone (b) catch flakes but not leaks.
5. **(a) The scenario kernel, local under KVM and scheduled in CI.** It answers F5 on Pharos with the agent, the tool call, and the model together, and keeps it checked after M5.1. (b) leaves it unchecked between releases. (c) adds a storage and bandwidth quota for a file pinned by hash anyway (Qwen2.5-0.5B-Instruct is Apache-2.0).
6. **(a) Any non-infrastructure failure, flakes included.** With no retries, a flake fails the gate just as a crash does. `exhaustion`'s failure at `2f64de8` becomes the first #191 issue.

**Consequences.** testing.md gains the matrix, its cells, the per-kernel exceptions, and the soak and S1 kernels (#187); `xtask` gains `matrix`, `soak`, and `s1`; a scheduled workflow joins `ci.yml` after the KVM trial on a throwaway branch; D-009 is amended for the KVM cell; #191 opens a `bug` issue per known failure, starting with `exhaustion`'s; the M5.1 gate (#192) records a green matrix run, an 8-hour soak, and a local S1 run on the gate commit.

**Amended (2026-11-12, #192; the maintainer chose it):** the M5.1 gate records a 2-hour local soak instead of 8 hours, and the soak's frame margin is set from that run. The 8-hour local soak stays required before each release, the first of them included. The first 8-hour run was cut off by a power outage at about 7 h 20 min, its log lost with it. The 60-minute soak passed in CI on the gate commit ([run 43168885353](https://github.com/codeaiforge/pharos-os/actions/runs/43168885353)).

## Accepted decisions (filed with the open ones)

D-011, D-012, and D-018 were opened before their milestones and accepted in place; they stay here so their history reads in order.

### D-011: CPU/GPU support and memory/VRAM constraints

- **Status:** Requirements part accepted 2026-10-29 (issue #70); implementation part accepted 2026-11-01 (M3.2 gate, #91)
- **Needed by:** M3.1 (requirements), M3.2 (implementation)

**Context.** GPU acceleration on a custom OS requires drivers that may not exist; CPU-only inference limits model size. The reference host's GPU (NVIDIA GTX 1060, 6 GB) has no realistic driver path on Pharos (NVIDIA's drivers are proprietary), so the expected outcome is CPU-only on Pharos for the foreseeable future, with the GPU used for host measurements only.

**Evaluation criteria.** Minimum and recommended RAM/VRAM; CPU-only viability for target models; driver availability and licensing; isolation of GPU memory between agents.

**Decision (requirements part, accepted 2026-10-29).**

1. **CPU only on Pharos.** No GPU support is planned; the GPU is used for host measurements only. Reconsider only if a GPU with an open, documented interface becomes a target.
2. **CPU: x86-64 with SSE2 required, AVX2 and FMA used when present** (per the Phase 3 requirements). One CPU, as Pharos runs today.
3. **Memory for tier S:** the model file in memory (676 MB; weights borrowed from it), a key/value cache of 24 KiB per token (24 layers × 2 × 128 values × 4 bytes; 48 MiB for 2,048 tokens), and small activations. Measured peak on the host: 662 MiB for a 233-token prompt and 128 generated tokens. **Limit for the inference service: 1 GiB; guest memory for inference runs: 2 GiB.**
4. **Threads:** none needed (one CPU); the engine stays single-threaded, which also keeps its output deterministic.

**Decision (implementation part, accepted 2026-11-01, M3.2 gate #91).** What M3.2 measured on Pharos under KVM (#90, [inference-evaluation.md](inference-evaluation.md)):

1. **CPU only, confirmed.** S1 runs on one CPU: first token 6.35 s after the request (target 10 s), 14.2 tokens/s (target 5), text identical to the host's.
2. **SSE2 only; AVX2 and FMA are not used** (amends item 2 of the requirements part). The compiler-vectorized SSE2 build meets both targets, so M3.2 has no hand-written SIMD and no second build (#86). One build on every CPU keeps output identical everywhere (D-010 item 5). A second build for `x86-64-v3` stays the option if a later model misses a target.
3. **Memory, confirmed:** the service's peak was 686 MiB of its 1 GiB limit (model file 676 MB, cache, 16 MiB store window); 2 GiB of guest memory sufficed. The first-token target counts from a loaded model; the first request after boot also loads it (6.7 s; #86).
4. **No threads**, as in the requirements part.

### D-012: Agent sandboxing, tool permissions, and network isolation

- **Status:** Accepted — direction recorded 2026-10-27 (M2.7, issue #36); final 2026-11-03 (M3.4, issue #102)
- **Needed by:** direction by M2.7 (so syscalls/IPC support it); final at M3.4
- **Date accepted:** 2026-11-03 (issue #102)

**Options.** Kernel-enforced capabilities; user-space policy service; combination. Permission prompts versus pre-declared manifests. Default-deny networking with per-destination grants.

**Evaluation criteria.** No ambient authority; revocation; auditability; usability of permission prompts; resistance to prompt injection leading to privilege escalation.

**Direction (recorded 2026-10-27, M2.7).** The kernel enforces capabilities; user space decides policy.

1. **Mechanism in the kernel:**
   - Each process has a capability table, and user code names capabilities by handle (an index into its own table, meaningless in another process).
   - A capability is a reference to a kernel object (at first an IPC endpoint; later memory regions, processes, interrupts) plus a set of rights (for example send, receive, map, grant).
   - Every system call that touches an object takes a handle and checks its rights.
2. **No ambient authority:** a process starts with only the capabilities its creator gives it. There are no global names or default access.
3. **Delegation:** capabilities move between processes only inside IPC messages, and only with the grant right. The sender can pass on the same or fewer rights.
4. **Revocation:** the holder of the original capability can revoke everything derived from it. M2.7 (#37) chooses how: a derivation tree as in seL4, or revocable indirection objects. Revocation must not depend on the receivers' cooperation.
5. **Policy in user space:** a policy service (the agent runtime, M3.x) decides what each agent gets and records an audit log. Permission prompts versus manifests, and network rules, are decided at M3.4.
6. **M2.7 implements:**
   - capability tables;
   - endpoint capabilities with send and receive rights;
   - passing a capability in a message;
   - deleting a handle;
   - revocation as designed in #37.

   Memory, process, and interrupt capabilities follow with their milestones.

**Evidence (2026-11-03, issue #102, for M3.4):**
- **The mechanism exists.** Capability tables, rights, grant over IPC, and revocation of every derived capability (M2.7); process, device, interrupt, and memory capabilities followed (M2.9, M3.0, M3.3). A revoked capability fails its next lookup, but memory already mapped through it stays mapped: device registers and DMA buffers (M2.9) and shared memory (M3.0), a limit carried to M3.4.
- **Policy is already in user space.** An agent holds one capability, `SEND` on the agent runtime badged with its slot; every service is reached through the runtime, which grants from a compiled-in policy table and a manifest that only asks, refusing anything beyond the table (M3.3, D-018 item 10). Nothing is granted or taken back while an agent runs: stopping it is the revocation.
- **A trusted path exists.** `trust` owns a virtio-console device no other process can reach, and stops agents from typed commands while the runtime is hung (#96). It is the only place a human can be asked.
- **The network grants by port only.** The network service's badge is the one UDP port a client may use; any destination address and port is allowed (carried from M2.10). Agents have no network today.
- **Records can be chained.** The store's append-only streams already chain each record with SHA-256 and check the chain on mount (D-017, M3.0); the head is not anchored, and no service writes audit records yet.

**Decision (final, 2026-11-03; the maintainer chose each recommendation):**

7. **Permissions come from the policy table, and beyond it only by approval, for one task.**
   - Within the agent's policy entry and manifest: granted automatically when its task starts, as in M3.3.
   - Beyond them: the runtime asks `trust`, which shows the request on the trusted console. An approval holds for that one task and is never remembered. No answer within a timeout, a refusal, or an unreachable `trust` means no (D-018 items 4 and 6).
   - Rejected: manifests only (leaves D-018 item 6 unimplemented); remembered approvals (more state to audit and revoke, and one approval silently widens later tasks).
8. **Revocation takes effect at once, per permission, and for memory in the kernel.**
   - A permission (a model, a store namespace, a network destination) is a grant in the runtime, revocable while the agent runs without ending it; the agent's next request that needs it is refused, and any session or buffer opened with it is ended.
   - Revoking a memory or device capability unmaps every mapping made through it or its descendants, in every process, before the call returns (#104).
   - Rejected: revocation only by ending the agent (the roadmap requires revocation to take effect immediately, and killing the agent for every change loses its work).
9. **Expiry on runtime grants only.** A runtime permission may carry a deadline, measured with `uptime` (D-021) and checked on every request that uses it; an approval may be granted until a deadline instead of for the whole task. Kernel capabilities carry no expiry. Rejected: no expiry (D-018 item 3 allows it, and time-limited approvals need it); expiry in the kernel's capability check (a clock read on every lookup, for no use that the runtime cannot cover).
10. **Networking for agents is default-deny, per destination.**
    - An agent has no network unless granted; a grant names one IPv4 address and UDP port.
    - Sends go through the runtime, which checks the grant, and the network service also checks each client's allowed destinations, so a capability handed out by mistake still reaches only its destinations (closing the M2.10 limit).
    - Rejected: no network for agents in M3.4 (leaves the exfiltration and destination-policy rows of the threat model open).
11. **Consequential actions** are every action that leaves the agent: inference, store writes, network sends, and task submissions and cancellations, plus every grant, revocation, approval, and stop. Each is audited, and refused while the audit trail cannot be written (D-017 item 5).
12. **Unchanged from the direction:** the kernel enforces capabilities; policy stays in user space, in the agent runtime, with `trust` as the only path to a human.

### D-018: Authority model: capabilities, identity, and human control

- **Status:** Accepted; final with D-012 on 2026-11-03 (issue #102)
- **Needed by:** M3.3 (final with D-012 at M3.4)
- **Date accepted:** 2026-11-01 (issue #93)

**Context.** Agent platforms often authorize by identity ("this agent may do X"). In a capability system that brings back ambient authority and confused-deputy bugs. Agents, models, tools, and users also need identities for attribution. And the user needs controls that work when every agent is wrong or compromised; Pharos is headless today, so no trusted path to a human exists.

**Decision.**

1. **Authority comes only from capabilities.** A request is allowed because the caller holds a capability with the right, never because of who it claims to be. Badges (M2.10) identify a client to a server, as granted by whoever handed out the capability.
2. **Identity is for attribution.** Agent, model, tool, and user identities are recorded in audit records and task state, and are kept separate from each other; they never grant access by themselves.
3. **Delegation only narrows** rights (as `GRANT` does today), may carry an expiry, and is revocable through the derivation tree.
4. **Failure to establish authority means denial.** There is no fallback to broader access.
5. **A trusted path for the user:** a console or device that only the kernel and a small trusted service read, with commands to stop an agent or group, revoke its capabilities, deny a release, and enter safe mode. It works without any agent or model cooperating, and agents cannot reach it.
6. **Human approval** is required for: granting capabilities beyond an agent's manifest, applying system updates (M4.3), and anything a policy marks sensitive.

**Evaluation criteria.** No ambient authority; revocation independent of the holder; attribution of every consequential action; emergency controls that survive a hung agent runtime; usability of approvals.

**Evidence (2026-11-01, issue #93, for M3.3):**
- **Authority already comes only from capabilities.** Every service decides by the badge on a capability `init` granted: the network service by port (M2.10), the storage service by namespace and read-only bit (M3.0), the inference service by client (M3.2). No service looks up who a caller claims to be.
- **No process can stop another.** The kernel has `spawn` and `process_status` (wait for an end), but no call that ends a process, and it does not record which process spawned which. A stop needs a kernel addition (#95).
- **Console output is attributable, input does not exist.** The kernel prefixes every `debug_write` line with `process <id>:` and replaces control characters, so no process can forge another's line or the kernel's. Fifteen of `init`'s entries hold a console capability. The kernel reads no input: there is no UART receive path and no I/O APIC, so serial input would need new interrupt routing or polling in the kernel. Test kernels write serial output to a log file, which carries no input.
- **A second device costs little.** The user-space virtio transport (`pharos_programs::virtio`, 563 lines) already drives virtio-blk and virtio-net through capabilities (MMIO, DMA, MSI-X; M2.9). A virtio-console driver reuses it; the network service's device code is 255 lines on top of it. QEMU attaches a virtio-console port to any character device, so a test can feed commands through a file or socket of its own, apart from the serial log.

**Decision on the open options (the maintainer chose each recommendation, 2026-11-01):**

7. **Trusted path under QEMU: a virtio-console device, owned by the trusted service** (as the network service owns its device, D-015). It is a channel no other process can read or write: commands in, acknowledgements out. The serial console stays the shared, attributed log. No kernel input path or I/O APIC is needed. On real hardware (M5), the trusted path becomes whatever local input the platform has; this decision covers QEMU.
8. **Stopping: both the agent runtime and the trusted service can, and the trusted service never depends on the runtime.**
   - The kernel's stop call (#95) takes a process capability with a `STOP` right, and stopping a process also stops every process it spawned.
   - `init` starts the trusted service before the agent runtime and gives it `STOP` on the runtime. Stopping the runtime therefore stops every agent, even when the runtime is hung.
   - The runtime starts each agent with no capabilities, hands a `STOP` capability on it to the trusted service, and only then grants the agent anything. An agent the runtime never reported holds nothing, and stopping the runtime ends it too.
9. **Delegation with expiry: left to M3.4, with D-012** (decided there: expiry on runtime grants only, D-012 item 9). M3.3 grants an agent only what a reviewed table allows (below), so it needs no time-limited grants yet.
10. **Human approval in M3.3: none needed, because nothing beyond the reviewed table is granted.** The runtime grants an agent only capabilities listed for it in a compiled-in table, like `init`'s; a manifest asking for more is refused. Approvals for anything beyond it come with M3.4's permission model.

## Open and proposed decisions

Each entry lists the milestone by which it must be decided. **Proposed** entries carry a recommendation but are not decisions until accepted. Decisions may be made earlier if evidence is available.

### D-033: Repositioning: Pharos as an agent cell and authority broker, and the three tiers

- **Status:** Accepted
- **Needed by:** M6.0 (the Phase 5 scope edits of 2026-11-13 follow it too)
- **Date accepted:** 2026-11-13

**Context.** The vision is a local-first, single-user system that runs agents and their model on Pharos. Phases 1–4 and M5.1 built and tested that: a capability microkernel, agents as untrusted processes with revocable grants, default-deny networking, a trusted console no agent can reach, audit-or-refuse, and local inference as an unprivileged service. Two facts limit it as a product. Organizations' agents are Python and TypeScript frameworks that need a full OS, which POSIX on Pharos would bring, and POSIX is a non-goal. And the local engine is CPU-only, SSE2, single-threaded by design (D-011) and runs a 0.5B model, which copies a file rather than summarizing it ([testing.md](../development/testing.md#s1-end-to-end)). The intended scope has grown: Pharos as the execution cell where an agent's limits are a property of the machine, not a promise from software, running as a microVM on ordinary KVM hosts, holding all agent authority (capabilities, credentials, approvals, audit), so organizations can put agents into regulated operations without giving them the keys.

**Options.**
1. *Keep the vision:* a local-first OS that runs its own model and agents. Pros: no change; the guarantees hold end to end. Cons: no path to the agents organizations run; model quality bounded by CPU inference.
2. *An agent cell and authority broker with three tiers* (the [roadmap's table](implementation-roadmap.md#agent-tiers-d-033)): Tier 1 native `no_std` agents (implemented), Tier 2 WASM inside Pharos (M7.5), Tier 3 foreign agents in a Linux microVM beside Pharos, holding nothing (M6.3). Pharos holds every credential, approval, and audit record; models, local or remote, are reached through a broker (M6.9). Pros: reaches existing agents without POSIX; keeps the kernel and trusted base unchanged in kind. Cons: in Tier 3 the guest's containment is the host's VM configuration, so the host kernel and hypervisor join the trusted base until M8.2, and the claim holds end to end only for Tiers 1 and 2.
3. *The same broker as user-space software on Linux.* Pros: far cheaper to adopt; sandboxes on Linux (microVMs, default-deny egress, approval prompts) already cover containment for many users. Cons: ambient authority below the broker, a confirmation path the agent may share, sandboxes that can fail open.
4. *The same runtime on seL4,* whose kernel is formally verified and has Rust bindings and x86_64 support. Pros: a stronger kernel argument. Cons: replaces the Pharos kernel and its tests; the agent runtime, not the kernel, is what is new.

**Evaluation criteria.** Reaches the agents organizations already run; keeps authority below the agent with no ambient authority, no fail-open path, and a confirmation path agents cannot reach; trusted base size; honesty of the guarantee per tier; work for one maintainer; evidence a buyer can check.

**Decision (the maintainer chose the recommendation, 2026-11-13).** Option 2, with the runtime kept portable enough that option 4 stays open. Changes to the vision:
- Goals: the agent cell and broker, the three tiers, and organizational governance (identity, policy, payload approval, evidence).
- Non-goals: POSIX stays a non-goal (Tier 3 covers it). Cloud inference moves from non-goal to brokered (M6.9): never reached by an agent directly, and its output untrusted input. Single user moves to multi-tenant (M6.5, M6.10).
- Ruled out: agents holding credentials or sockets; POSIX or Linux binaries on Pharos; a general-purpose desktop; any component of the broker in the kernel.

**Consequences.** The maintainer also chose, 2026-11-13: the Phase 6 overlap (decision records and designs during M5.4's review, implementation after it); Apache-2.0 kept, the licence decided before the first outside pilot (M7.7); grant or research funding first, so Cyber Resilience Act duties come with a commercial release later. M6.0 rewrites `vision.md` and `architecture.md`; Phases 6–8 become the plan; M5.2 narrows to the KVM reference platform, M5.3 folds into M6.10, and M5.5 becomes v0.5. Still open:
- *Licence:* Apache-2.0 lets anyone embed the broker; to decide before M7.7.
- *Cyber Resilience Act:* a commercial release in the EU brings vulnerability reporting duties (an early warning within 24 hours for an actively exploited vulnerability) and support periods. The first releases are research and grant-funded; the duties are planned for with the first commercial one (M8.6).

**Evidence.** In-model defenses against prompt injection fail under adaptive attack (12 published defenses bypassed, most above 90%: Nasr, Carlini et al., [arXiv 2510.09023](https://arxiv.org/abs/2510.09023)), which favours enforcement outside the model, the design Pharos has. No shipping product or published system was found that combines a capability kernel, inference as an unprivileged service, a console no agent can reach, and audit-or-refuse; agent-OS research reaching the same design in user space (AIOS, [arXiv 2403.16971](https://arxiv.org/abs/2403.16971)) shows the direction is contested. Buyers name over-privileged agents and data leakage as top blockers, in vendor-sponsored surveys only. No buyer was found asking for a new OS. A strategic assessment made outside the repository collected these sources.

### D-034: TCP and TLS stack

- **Status:** Accepted (#268)
- **Needed by:** M6.1
- **Date accepted:** 2026-11-21

**Context.** D-015 chose an own minimal stack with UDP and no TCP. The broker must reach business services over HTTPS. TCP and TLS are the largest parsers Pharos would run, and they sit on the egress path. Two things a TLS client needs are missing today: a wall clock (certificate validity; knowledge.md notes there is none) and a source of randomness (key shares and nonces; the device key is a long-term secret, not fresh randomness).

**Options.** Measured on 2026-11-21 with a probe crate built `no_std` for `x86_64-unknown-linux-gnu`, the target user programs build for (user-environment.md). Lines are `.rs` lines under each crate's `src/`, tests and unused modules included; `unsafe` sites are `unsafe {`, `unsafe fn`, and `unsafe impl` in those files.

- **TCP.**
  - (a1) **smoltcp 0.12.0** (0BSD, Rust 1.80): fits the 1.85 minimum, but 0.13.0 (2026-03-20) fixed two panics a peer can cause (a SYN from the unspecified address to a listening socket, and a SACK sequence-number overflow with overflow checks on), and later TCP fixes are not backported. Refused.
  - (a2) **smoltcp 0.14.0** (0BSD, 2026-08-07, Rust 1.91): `#![deny(unsafe_code)]`; its 18 `unsafe` sites are all in `phy/sys` (raw sockets, TAP, BPF), which a `no_std` build does not compile. With `medium-ethernet`, `proto-ipv4`, and `socket-tcp`: 7 dependencies, about 89,000 lines with them.
  - (b) **TCP in the own stack:** no new dependency, but the largest new code Pharos would write, with retransmission, windows, and congestion control, and no use elsewhere.
- **TLS.**
  - (c) **rustls 0.23.46** (Apache-2.0, ISC, or MIT, Rust 1.71; 0.23 releases monthly, the last 2026-10-14): `#![no_std]` and `#![forbid(unsafe_code)]`; without `std` it offers the unbuffered client API and needs a crypto provider and a time provider from the caller. With **rustls-webpki 0.103** (ISC, `#![no_std]`, no `unsafe`) for certificates: 6 dependencies, about 69,000 lines.
  - (d) **embedded-tls 0.19.0** (Apache-2.0): TLS 1.3 client, no allocator, about 8,400 lines, but one `unsafe` block, its own certificate code (`pki.rs`) or rustls-webpki, and a README that says some features are not implemented.
- **Crypto provider for rustls.**
  - (e) ring or aws-lc-rs, rustls's defaults: C or assembly in the trusted base. Refused.
  - (f) **rustls-rustcrypto 0.1.0-pre.0** (2026-11-09): a pre-release, Rust 1.87. Refused for now.
  - (g) graviola 0.4.5: Rust 1.89; not evaluated further.
  - (h) **Pharos's own provider** in safe Rust on RustCrypto crates: aes-gcm 0.11.1 (2026-08-21), p256 0.14.0 (2026-07-03, ECDSA and ECDH), x25519-dalek 3.0.0, sha2 0.11. With rustls and smoltcp: 56 crates in the built code (build-time macro crates left out), about 345,000 lines and 850 `unsafe` sites, most in heapless (360), aes (60, AES-NI with a software fallback chosen at run time), once_cell (50), byteorder (40), sha2 (39), and hybrid-array (36). All builds succeeded; the highest minimums are aes (1.89) and smoltcp (1.91). The 0.10 and 0.13 RustCrypto lines still meet 1.85 but are superseded. RSA (rsa 0.9.10) adds 29 crates; its README lists RUSTSEC-2023-0071 (Marvin), a private-key attack that verification does not expose.
- **Licences of the proposed set (56 crates):** MIT or Apache-2.0 (47), BSD-3-Clause (3: curve25519-dalek, x25519-dalek, subtle), ISC (2), 0BSD (2), Unlicense or MIT (1), Apache-2.0 or ISC or MIT (1): all compatible with Apache-2.0.

**Evaluation criteria.** `no_std` without `unsafe` in Pharos code; MSRV within the workspace's; licence compatible with Apache-2.0; size in the trusted base; host fuzzing (D-020); certificate validation against a pinned root set; maintenance.

**Decision.** Accepted by the maintainer on 2026-11-21, as proposed:

1. **TCP: smoltcp 0.14** (a2) in the network service, behind its interface: smoltcp takes over Ethernet, ARP, IPv4, ICMP, and UDP from the own stack, so one IP layer and one ARP cache serve the card, and the clients' interface (D-019) stays as it is, with TCP added to it. Features: `medium-ethernet`, `proto-ipv4`, `socket-tcp`, `socket-udp`, `socket-icmp`; no IPv6, DHCP, or DNS.
2. **TLS: rustls 0.23** (c), client only, **TLS 1.3 only** (no `tls12` feature), through the unbuffered API, in its own process, the **TLS service**, so a fault in TLS reaches neither the driver's device capabilities nor an agent. Agents still hold no sockets: the service opens a connection only to a destination its caller holds a capability for (D-012, D-015).
3. **Certificates: rustls-webpki 0.103** against a pinned root set built into the image, no system or bundled roots; rustls checks the name. No revocation checks in M6.1 (a carried limit).
4. **Crypto: Pharos's own provider** (h) in a new crate, `pharos-tls`, safe Rust: the suite `TLS13_AES_128_GCM_SHA256` (the one RFC 8446 requires), key exchange X25519 and secp256r1, signatures ECDSA P-256 with SHA-256 and Ed25519 (`ed25519-compact`, already a dependency). HKDF and HMAC from `pharos-crypto`. RSA and P-384, which public certificate chains use, wait for M6.2, when the egress gateway's real endpoints say which are needed.
5. **The workspace minimum rises from 1.85 to 1.91**, in its own change before the first dependency lands; the pinned toolchain (1.100.0) is unchanged.
6. **Time:** the host gives the wall-clock time at boot, the kernel's monotonic clock advances it, and the TLS service refuses every handshake without it. The host is already trusted (threat model; until M8.2). The mechanism is in the design (#269).
7. **Randomness:** a deterministic random bit generator in the TLS service, seeded from the host's virtio-rng device and mixed with RDSEED where the CPU has it (QEMU's default `qemu64` model has neither RDSEED nor RDRAND, so CPU instructions alone would not cover the matrix). No seed, no handshake. The mechanism is in the design (#269).
8. **Fuzzing** stays on stable Rust (no `cargo-fuzz`, which needs nightly), as every Pharos parser is fuzzed today: generated and mutated inputs in host tests with a fixed seed and count. TLS records and handshakes reach rustls through `pharos-tls`, frames reach the network service's receive path through smoltcp, and the CI budget is the count.

**Consequences.** Seven new direct dependencies (smoltcp, rustls, rustls-webpki, aes-gcm, p256, x25519-dalek, sha2) and 49 transitive ones join the trusted base of the network and TLS services, not the kernel; each is recorded in NOTICE when it lands, with the reasons AGENTS.md section 6 asks. The own stack's IP code is retired, and its interface tests are kept. The network service's tests (`network`, `agents_net`, and the host tests) must still pass on smoltcp. D-015 is amended (TCP, and smoltcp in place of the own stack). New services: virtio-rng, and the host's time source. Limits carried: no revocation; one cipher suite and two signature algorithms, so until RSA lands the client lacks the RSA signatures RFC 8446 section 9.1 also requires and cannot reach a server with an RSA certificate; no TLS 1.2 servers.

**Evidence.** The probe crate and the measurements above (2026-11-21): builds of every option listed as measured; dependency counts from `cargo tree -e normal`; minimums from each crate's `rust-version`; licences from `cargo metadata`; smoltcp's fixes from its CHANGELOG for 0.13.0; release dates from crates.io.

### D-035: Credential vault and egress gateway

- **Status:** Accepted (#279)
- **Needed by:** M6.2
- **Date accepted:** 2026-11-23

**Context.** Agents must never hold credentials, yet their allowed actions need them. Secrets must be injected at the boundary into requests an allow-list permits. What exists at M6.1 (checked 2026-11-23):
- The kernel reads `fw_cfg` files from the host at boot: the device key (D-047) and the boot check (D-049). It derives keys from the device key with HKDF-SHA256 and gives a process only derived keys.
- The store writes whole files, crash-consistently, with no encryption at rest (storage.md).
- The trusted console reads lines of at most 64 printable ASCII bytes, with no hidden entry; no command takes a secret.
- Policy entries and TLS destinations are compiled tables (`agents.rs`, `pharos_services`), changed only by a new signed root image (D-028).
- The TLS service (tls v1) opens connections only to destinations `init` lists, for services, never for the agent runtime. It verifies ECDSA P-256 and Ed25519 signatures only.
- No HTTP code exists in Pharos outside test literals.

**Options.** Measured on 2026-11-23 with a probe crate built `no_std` as in D-034; "adds" counts crates not already in `Cargo.lock`.

- **Where secrets live.**
  - (a) **Sealed in `store`** under a key derived from the device key. The sealed file sits in the store's disk image, which is copied when the store is exported or backed up; sealing needs an AEAD with a nonce that never repeats (the vault would need a random source, or AES-GCM-SIV) and a way to write the secret in; the host, which holds the device key, can unseal it. A secret entered on the trusted console would also need hidden, longer lines (API keys run past 64 bytes).
  - (b) **Delivered by the host at each boot** as one `fw_cfg` file, as the device key is: nothing on Pharos's disk, no AEAD, no random source, no new way to type secrets. The host is already trusted with the device key and the clock (threat model, until M8.2). Rotation is a restart with a new file, not a rebuild.
  - (c) An external vault or HSM: later (M8.2 or a deployment that asks for it).
- **Who holds them.** (d) The gateway itself; or (e) a separate **vault** process that holds the secrets and releases one, audited, per allowed request to the gateway only, so the process that parses servers' responses holds no secret at rest.
- **HTTP.**
  - (f) **httparse 1.10.1** (MIT or Apache-2.0): adds 1 crate, about 4,100 lines, and **78 `unsafe` sites** (its SIMD paths), on the boundary that parses what servers send.
  - (g) **Own HTTP/1.1 code** in safe Rust: Pharos builds every request itself from a route, so only a response parser is needed (status line, headers, `Content-Length` or chunked body).
- **Signatures** (D-034 left these for M6.2). Public certificate chains use RSA and P-384, and RFC 8446 section 9.1 requires RSA signatures of a client.
  - (h) **rsa 0.10.0** (MIT or Apache-2.0, Rust 1.87): adds 8 crates, about 22,400 lines, 5 `unsafe` sites, sharing crypto-bigint with p256 0.14. Its README says the line was previously vulnerable to the Marvin attack, which recovers private keys; verification uses no private key. rsa 0.9.10 would add 25 crates and 1,836 `unsafe` sites. Refused.
  - (i) **p384 0.14.0** (MIT or Apache-2.0, Rust 1.85): adds 1 crate, about 2,100 lines, no `unsafe`.

**Evaluation criteria.** No path from a secret to an agent or model input; rotation without a rebuild; every use and refusal audited without the secret; trusted-base size.

**Decision.** Accepted by the maintainer on 2026-11-23, as proposed:

1. **Secrets come from the host at each boot** (b): one `fw_cfg` file, `opt/org.pharos/secrets`, of at most 16 named secrets and 4 KiB. The kernel reads it at boot as it reads the device key, keeps it for one process, and gives it only to the process `init` names, once; the vault parses it. Nothing is written to Pharos's disk. Rotation: replace the host's file and restart the machine. No secret, no request: a route whose secret is missing is refused.
2. **A vault process** (e) holds the secrets in memory and answers only the gateway. It releases the one secret a route names for each request the gateway has already checked, and records each release and refusal by the route's and the secret's names, never the value.
3. **An egress gateway process** is a TLS client and the only process that builds HTTP. A **route** is a compiled entry in `pharos_services` beside the TLS destinations: a name; a TLS destination; one method; a path pattern; the secret's name and where it goes (one header, with a fixed prefix such as `Bearer `); fixed headers; the largest body sent and answer taken. An agent's policy entry names routes; the runtime checks the grant and the gateway checks it again by badge (D-012). An agent sends a route's name, a path, and a body; it never names a host, a header, or a secret.
4. **Paths:** the pattern is literal segments and `*`, one segment of unreserved characters. `.` and `..` segments, empty segments, percent-encoding, and a query are refused unless the route allows a query. The method, the `Host` header, `Content-Length`, and `Connection: close` are the gateway's.
5. **Answers:** own HTTP/1.1 parsing (g), one request per connection, `Accept-Encoding: identity`; any other `Content-Encoding`, a bad length, or an over-size answer is refused. The agent gets the status, the `Content-Type`, and the body, with every occurrence of the route's secret replaced. Errors name what failed, never a value.
6. **Audit:** the gateway records the intent (agent, route, method, path, the body's length and SHA-256) before it connects and the outcome (status, answer length, how many times the secret was stripped) after; the TLS service records its connection as today.
7. **Signatures:** RSA (PKCS#1 v1.5 and PSS, 2048 to 4096 bits) and ECDSA P-384 verification added to `pharos-tls`'s provider (h, i), so a chain from a public CA validates. Verification only. Roots: the release image's pinned set is chosen at build time for its routes (the design, #280).

**Consequences.**
- New services: vault and gateway (#281, #282); the kernel gains the secrets file, given once.
- New direct dependencies: rsa and p384, with 8 transitive ones, in the TLS service's trusted base, not the kernel; recorded in NOTICE when they land.
- The TLS service sees each request in plaintext, secret included, as it sees all plaintext; a compromised gateway can use the secrets of its routes, toward its routes' destinations only.
- Limits carried:
  - a restart to rotate;
  - only exact matches stripped, so a server that encodes the secret (base64, hashing) is not caught;
  - no secrets at rest, so none survive a host that loses its file;
  - the host stays trusted with every secret until M8.2.
- Sealing in the store (a) and live rotation from the trusted console stay open for when the host is no longer trusted.

**Evidence.** The probe crate and the measurements above (2026-11-23): builds with `default-features = false`; added crates from `cargo metadata` against `Cargo.lock`; lines and `unsafe` sites counted as in D-034; minimums from each crate's `rust-version`; the Marvin note from rsa 0.10.0's README.

### D-036: Foreign-agent bridge

- **Status:** Accepted (#294)
- **Needed by:** M6.3
- **Date accepted:** 2026-11-24

**Context.** Tier 3 agents run in a Linux guest with no network device and no credentials, reaching only the Pharos runtime. virtio-vsock connects a guest to its host, not to another guest: with Pharos and the Linux guest as two microVMs, every message passes through the host, and the guest's containment is the host's VM configuration. The host kernel and hypervisor are therefore in the trusted base for this design. What exists at M6.2 (checked 2026-11-24):
- Pharos has a virtio-console driver (`pharos_programs::virtio_console`, 225 lines over the shared virtio transport's 593) for the trusted console: one `virtio-serial-pci` device, port 0, every used element checked. Its buffer sizes are constants (16 receive buffers of 64 bytes, 16 transmit buffers of 256).
- `cargo xtask` already builds each QEMU command line itself, the trusted console's included (`-chardev pipe` and `virtconsole`).
- An agent's requests reach the runtime as agents v1 messages, on an endpoint badged with its slot, under its manifest's grants, budgets, approvals, and audit. Agents never hold devices.
- CI's hosted runners give `/dev/kvm` (the matrix's `kvm` cell, D-032). This host has QEMU 8.2.2 and `/dev/vhost-vsock` (root and group `kvm` only).

**Options.**
- **The channel.**
  - (a) **vsock to a relay on the host.** Pharos needs a new virtio-vsock driver: three queues, a 44-byte packet header, credit-based flow control, and connection state, all new parsing in Pharos. The host needs a relay process that holds an `AF_VSOCK` connection to each guest and copies between them, and access to `/dev/vhost-vsock` on every host and CI runner.
  - (b) **vhost-user**, or another host-mediated device: a host daemon implements the device backend, maps both guests' memory, and speaks the vhost-user protocol. The relay grows into a device model, in the trusted base.
  - (c) **The guest nested under Pharos:** needs Pharos as a hypervisor (M8.2).
  - (d) **A shared-memory device between the guests** (`ivshmem-plain`, in this QEMU): no host process. But Pharos needs an ivshmem driver and its own ring protocol in memory the guest writes concurrently, so every read must copy first, and a doorbell needs `ivshmem-server` on the host.
  - (e) **A virtio-serial port on each VM, joined by one host unix socket:** Pharos's VM is the socket's server and the guest's VM the client, with no host process but the two QEMUs. Pharos reuses its virtio-console driver, with the buffer sizes made parameters. The guest sees one named port and no network device. The channel is a byte stream, so the Pharos side frames it. Measured 2026-11-24 on this host: two QEMU 8.2.2 processes (q35, `-nodefaults`, one `virtio-serial-pci` each, `virtconsole` and `virtserialport`, one `-chardev socket`) held the two ends of one established unix stream, with no other process in between. Linux limits a socket path to 108 bytes, so the launch tool uses a short one.
- **The guest image.** (f) **Pinned Alpine:** the linux-virt kernel and the minirootfs, each checked against a SHA-256 in the repository, with Python and wheels pinned by hash, loaded as an initramfs so the guest has no disk. (g) Buildroot from pinned sources: most auditable, but a cold build takes tens of minutes in CI. (h) A Debian cloud image: hundreds of MB, and its cloud-init and networking would have to be removed and checked.
- **The framework.** (i) **LangGraph**, the most common in organizations; (j) smolagents; (k) the OpenAI Agents SDK.

**Evaluation criteria.** What the host must guarantee, and how it is checked (the launch tool refuses a network device or shared filesystem); relay size and parsing; new code in Pharos's trusted base; why a trusted host is acceptable for v1; the path to M8.2.

**Decision.** Accepted by the maintainer on 2026-11-24, as proposed:
1. **The channel is a virtio-serial port on each VM, joined by one host unix socket** (e). There is no relay program. The host's part is the kernel's unix socket and the two QEMU processes, which D-033 already trusts.
2. **The launch tool** (`cargo xtask`) writes both QEMU command lines itself and refuses any other configuration with a clear error. For the guest: `-nodefaults`; no `-netdev`, `-nic`, or `-net`; no `-virtfs`, virtiofs, or vhost-user device; no disk (the image is an initramfs); exactly one `virtio-serial-pci` with one `virtserialport`. After start, it asks each QEMU's monitor, which the guest cannot reach, for its PCI devices, and stops both VMs if the list differs from the expected one.
3. **Framing:** length-prefixed, versioned frames with a fixed largest size, parsed only by the Pharos side, as untrusted input, with no `unsafe`, fuzzed. The host never parses them.
4. **The Pharos side:** a user-space service started by `init` holds the channel's device and nothing else of the guest's. Every guest request becomes the runtime request of one agent slot under the guest agent's manifest, so it gets exactly a Tier 1 agent's grants, budgets, approvals, and audit. The guest reaches no other Pharos service. How the service holds the slot is the design's (#295).
5. **The guest** (f): pinned Alpine as an initramfs, whose init starts the agent and nothing else. The versions and hashes are pinned in #296. The downloads are a new host-side input; their licenses go in NOTICE.
6. **The framework:** LangGraph first (i). The client library is Python's standard library only, with LangGraph tools built on it. Until the model broker (M6.9), the agent runs with a scripted model.
7. **A trusted host for v1:** the host is already trusted with the device key, the clock, the secrets file, and the VM configuration (D-033, D-044, D-047), so Tier 3 adds the socket and the guest's QEMU, nothing in kind. On the path to M8.2, Pharos as the hypervisor runs the guest itself and replaces the socket with its own device; the frames and the Pharos-side service stay.

**Consequences.**
- New in Pharos: the bridge service, and a second virtio-serial device handed to it, with the driver's buffer sizes made parameters. There is no new driver and no `unsafe`.
- New on the host: the guest image build and the launch tool's checks. There is no new host daemon.
- The guest's containment is the host's VM configuration. Pharos's own contribution in Tier 3 is the broker, not containment, and the threat model says so.
- A compromised host or QEMU can read and forge everything on the channel, as it can read Pharos's memory today.
- *Amended in implementation (#298, approved by the maintainer on 2026-11-24):* the kernel gains one system call, `derive` (35). It gives a process a child of a capability it holds with `GRANT`, with no more rights and a badge only if the parent has none. The runtime needs it to mint a slot capability for each attempt and revoke it alone: `send` is a rendezvous, so the runtime could not derive one by sending it to itself. It adds no authority, since passing a capability on already derived such a child.

**Evidence.**
- The probe of option (e) above (2026-11-24, QEMU 8.2.2, this host).
- `qemu-system-x86_64 -device help` on the same host lists `vhost-vsock-pci`, `vhost-user-vsock-pci`, `ivshmem-plain`, and `ivshmem-doorbell` for the other options.
- The size of the virtio-console driver above.

### D-037: Payload approval and risk routing

- **Status:** Accepted (#322)
- **Needed by:** M6.4
- **Date accepted:** 2026-11-27

**Context.** The user confirms a `send`'s destination and size, not its payload (accepted at the M3.6 review, reopened 2026-11-13). The approver must see the exact bytes. The trusted console has 64-byte lines, and the dashboard is outside the trusted base, so it cannot approve. This is the hardest part of Phase 6. What exists at M6.5 (checked 2026-11-27):
- Two actions send bytes an agent chose. `send` (tool, #128): the tool call's text is at most 1 KiB; the runtime asks `trust` with `CONFIRM` (agent, task, destination, size), `trust` writes `confirm #<n>: ...` from those fields alone, the user types `yes <n>` or `no <n>`, and the runtime decides, denying with no answer in 60 s (`APPROVE_US`). The gateway's `REQUEST` (#282): a granted route, a path the route's pattern allows, and a body of at most `max_body` (4 KiB by default, at most 60 KiB), with no approval per request (the M6.2 design's open question 4, decided "grants only; M6.4 adds approval of the exact payload"). Its intent record already carries the body's length and the first 8 bytes of its SHA-256.
- `trust` writes lines of at most 256 bytes and reads lines of at most 64. It already asks the user to type a hash prefix in two places: an update is shown with 16 hex digits of its SHA-256, and `verify` takes 8.
- Since M6.5, the console knows which person is typing (D-038), and every agent has an owner, a person.
- `trust` holds no capability on the gateway; the runtime copies the path and the body into the gateway's buffer. A compromised runtime is outside what M6.5 defends against (its review's F11).

**Options.**
- **The display.**
  - (a) **Every byte, paged on `trust`:** the payload copied to `trust`, which writes it itself: 32 bytes a line, printable ASCII as itself and every other byte (and `\`) escaped as `\xNN`, each line prefixed with `| ` and its offset, so no payload line can look like one of `trust`'s; 16 lines a page, `more <n>` for the next. Usable for the payloads that exist (a 4 KiB body is 8 pages), and a payload too long to page is refused, not shortened.
  - (b) **Rendered per content type** (JSON pretty-printed, form fields one per line): easier to read, but a parser per type joins the trusted base, and a renderer can hide bytes. Later, over (a), only for types whose rendering is shown to be lossless.
  - (c) **A hash on the console, the payload elsewhere** (the dashboard, a host terminal): the approver checks bytes on a display that is not trusted, so an attacker who controls it shows other bytes with the same hash claim. Weaker than (a); not taken.
- **The binding of bytes approved to bytes sent.**
  - (d) **The hash of what was shown, checked where the bytes leave:** `trust` hashes the bytes it showed (SHA-256), and the approval names that hash. The sender sends only a payload with that hash, once, and refuses and records anything else. For `REQUEST` the sender is the gateway, and `trust` tells it the approved hash itself (a new `SEND` capability from `trust` to the gateway), so not even a compromised runtime can swap the body. For `send` the sender is the runtime, which checks the hash itself.
  - (e) The runtime alone keeps and checks the hash: simpler, but the runtime that shows the bytes is the one that sends them, so a compromised runtime shows one payload and sends another.
- **How the approver answers.**
  - (f) `yes <n>`, as today.
  - (g) **`yes <n> <8 hex>`:** the first 8 hexadecimal digits of the payload's SHA-256, shown after its last page, as `verify` takes them. An approval cannot be typed without reaching the end of the payload, and an approval that reaches the wrong request (a renumbered `<n>`) does not match.
- **Which actions, and how many approvers.**
  - (h) **Marks in compiled policy:** each gateway route says `approve: none`, `one`, or `two` (default `none`, so existing routes stay grant-only, as decided for M6.2); `send` is always at least `one`; an agent's manifest may ask for more approval than its policy entry, never less (D-030's ceilings). Until M6.6 (D-039) policy is the compiled, reviewed table.
  - (i) Every action needs one approver: most fatigue, and it trains approvers to type `yes`.
  - (j) A risk score computed at run time: hard to review, and a model or an agent shapes its input.
- **Segregation of duties.**
  - (k) **Two distinct people, neither the requester:** an action marked `two` waits for two logged-in people (D-038) who are different, and who are not its requester. The requester is the person who submitted the task, if a person did, and otherwise the agent's owner. Approvers log in one after the other at the one console; a `yes` given stays given when its approver logs out. A role may narrow who can approve a route (a route names a role its approvers must hold), never grant (D-018 item 2, D-038 item 4).
  - (l) The requester may be one of two approvers: four eyes in name only.
- **Timeouts.**
  - (m) **No answer denies:** `one` keeps its 60 s; `two` gets 10 min, within which both must answer, each `yes` recorded as it comes. A `no` from anyone denies at once. A restart of `trust`, the runtime, or the gateway denies everything pending; the agent's attempt sees a refusal, never a wait without end.

**Evaluation criteria.** The bytes sent equal the bytes approved; usable for real payloads; approvals per task (fatigue); no path through which an agent shapes the prompt.

**Decision.** Accepted by the maintainer on 2026-11-27, as proposed:
1. **The approver sees every byte, paged on `trust`** (a): written by `trust` itself, escaped and prefixed so no payload byte can make a line that looks like `trust`'s, 16 lines a page; a payload too long to show is refused. Rendering by content type (b) may come later, over (a); a display outside the trusted base (c) never approves.
2. **The approval names the SHA-256 of the bytes shown, and the sender checks it** (d): the gateway, which hears the approved hash from `trust` directly, for `REQUEST`; the runtime for `send`. A payload with any other hash is refused and recorded; an approval is used once.
3. **The approver types `yes <n>` with the hash's first 8 hex digits** (g), shown after the last page.
4. **Policy marks what needs approval** (h): `none`, `one`, or `two` per gateway route, `none` by default; `send` at least `one`. A manifest may ask for more, never less.
5. **`two` means two distinct people, neither the requester** (k): the person who submitted the task, or else the agent's owner. A role may narrow who approves, never grant.
6. **No answer denies** (m): 60 s for `one`, 10 min for `two`; a `no` denies at once; a restart denies what is pending.
The message formats, the page and line sizes, how the payload reaches `trust`, and the records are the design's (#323).

**Consequences.** The threat-model limit closes at M6.4.
- `trust` grows: the pager, the escaping, SHA-256 over what it shows, two-approver state, and `SEND` on the gateway. The gateway grows a table of approved hashes, each used once and expired with its timeout. No new kernel code, no `unsafe`, no new dependency.
- Approving costs a person reading the payload; only marked actions and `send` reach a human, and the demo's approvals per task are counted and held to a budget (the M6.4 gate).
- A compromised runtime can still refuse to ask, or deny, but cannot have the gateway send a body nobody approved. For `send` it can, since the runtime is its sender: a limit until `send` moves behind a service of its own.
- The M6.2 decision "grants only, no confirmation per request" stays true for unmarked routes.

**Evidence.** The facts above, checked in the code at `2ea37a5` (`trust`'s `CONFIRM` and update prompts, `APPROVE_US`, the gateway's `max_body` and intent record).

### D-038: Identity and organization model

- **Status:** Accepted (#308)
- **Needed by:** M6.5
- **Date accepted:** 2026-11-25

**Context.** Audit actors are badges today. Organizations need people, roles, tenants, and an owner for every agent, without identity becoming authority (D-018). What exists at M6.3 (checked 2026-11-25):
- An audit record's `actor` is a free name: an agent's name (the runtime's records), a service's name from `init`'s table (`init`'s records), `user` for everything typed on the trusted console (`trust`'s and the audit service's records), or empty for a service writing its own records, where its client number (`audit::client`) says who it is.
- The trusted console does not know who is typing. Whoever holds it approves, stops, revokes, and applies updates; that is the trusted path (vision goal 6), and there is one user (vision: "the single user of v0.5.0"; one runtime per tenant is planned for M6.5 and M6.10).
- Agent policy is the runtime's compiled, reviewed `manifest::Entry` for each agent; a manifest in the measured image can only ask for less (D-030's ceilings). Policy loaded at run time is M6.6 (D-039).
- `trust` holds the console device, its endpoint, `init`'s report endpoint, and `SEND` on the audit and knowledge services. It holds no store capability.
- `pharos-crypto` has SHA-256, HMAC-SHA-256, and an HKDF-style `derive`; nothing else is needed for a salted, iterated passphrase hash.
- M6.4 (D-037) needs two distinct approvers, neither the requester. That is only meaningful if the console knows which person is approving.

**Options.**
- **Where identity records live, and how they change.**
  - (a) **In the measured image**, like the TLS roots: reviewed with the image, changed only by a rebuild. The smallest trusted base, but not "managed from the trusted path", and a person leaving needs a new release.
  - (b) **In the store, changed only from the trusted path:** `trust` alone holds `WRITE` on a new store namespace `identity`, and each change (`person add`, `person remove`, `person role`) is a command typed on the trusted console and an audit record. `trust` gains a store capability.
  - (c) **(b), with the first person in the measured image:** the image names the machine's first administrator (`system/identity/first`), so a fresh system has someone to log in as; everything after is (b).
- **Who is at the console.**
  - (d) **A name, no secret:** `login <name>` sets who the following records name. Attribution only, and honest about it, but anyone at the console can be anyone, so M6.4's two approvers are two names typed by one person.
  - (e) **A name and a passphrase:** `login <name>` asks for a passphrase on the trusted console (not echoed), checked against a salted, iterated HMAC-SHA-256 hash in the person's record (PBKDF2's construction on `pharos-crypto`, no new dependency); a wrong one is recorded and slowed. `logout`, and a timeout, end the session; with no one logged in, the console only answers `login` and the emergency stop.
  - (f) **A hardware token** (FIDO2 or a smart card): strongest, but a new USB or NFC driver and protocol in the trusted base. Not before M8.1.
- **An owner for every agent.**
  - (g) **In the compiled policy entry** (`manifest::Entry::owner`, a person's name), reviewed with the rest of the policy until M6.6 loads it at run time. At an agent's start the runtime refuses it, and records why, if it has no owner or the owner is not a current person.
  - (h) In the manifest: untrusted (it only asks), so it cannot be where the owner is decided.
- **Roles and tenants.**
  - (i) **Data only:** a person's roles are names in their record, shown and recorded, and nothing reads a role to grant anything (D-018 item 2). A later decision may use a role to *narrow* (who may approve a marked action, D-037), never to grant. One tenant per runtime, named in the image; several tenants are M6.10's.
  - (j) Roles that grant permissions (role-based access control): the request D-018 forbids.
- **Actor resolution.**
  - (k) **From the trail alone:** every record names its actor (a person's name for console commands, in place of `user`; an agent's name; a service's name), and the records that bind them are in the trail too (`person add`, `login`, an agent's start with its owner). An auditor resolves any actor from the exported trail, without Pharos. Records from before M6.5 name `user`, which resolves to "the console, before identities".
  - (l) A resolution table kept beside the trail: one more thing to export and anchor (M6.7), and it can disagree with the trail.
- **An external directory** (Entra ID or LDAP, for example).
  - (m) **Planned, not built:** an import, when it comes, is a signed file exported from the directory and loaded through D-039's signed-policy path, so it trusts the exporter's key and nothing live. Pharos never talks to the directory.
  - (n) A live directory connection now: an LDAP or OIDC client in the trusted base, and the directory's availability in the boot path.

**Evaluation criteria.** Every actor resolves; no grant by role; trusted-base size; what an import trusts; what M6.4's two approvers need.

**Decision.** Accepted by the maintainer on 2026-11-25, as proposed:
1. **Identity records live in the store** (c), in a namespace only `trust` may write, and change only by commands typed on the trusted console, each an audit record. The measured image names the first administrator, so a fresh system has someone to log in as.
2. **The console knows who is typing by a name and a passphrase** (e): `login <name>`, the passphrase checked against a salted, iterated HMAC-SHA-256 hash in the person's record; failures recorded and slowed; `logout` and a timeout end the session; with no one logged in, the console answers only `login` and the emergency stop.
3. **Every agent has an owner in its compiled policy entry** (g), a current person; the runtime refuses to start an agent without one, and records why.
4. **Roles and tenants are data only** (i): nothing reads a role to grant anything (D-018 item 2); a later decision may use one to narrow, never to grant. One tenant per runtime, named in the image.
5. **Actors resolve from the trail alone** (k): console records name the logged-in person in place of `user`, and the records that bind names (people added, logins, an agent's start with its owner) are in the trail, so an auditor needs nothing from Pharos but the exported trail.
6. **A directory import is planned, not built** (m): when it comes, a signed file exported from the directory, loaded through D-039's signed-policy path. Pharos never talks to a directory.
The record formats, the commands, the session timeout, and the passphrase hash's parameters are the design's (#309).
- *Amended in implementation (#310, approved by the maintainer on 2026-11-26):* item 1's first administrator is written into the store disk by the host before the first boot (`cargo xtask identity first`), not into the measured image: one release image is shared by every install and must build to the same bytes. The fw_cfg route, as for the secrets file, was weighed and not taken, since it needed a new kernel object and system call.

**Consequences.** Owners required in agent policy; four-eyes approval possible (D-037).
- `trust` grows: the login, the identity commands, and `WRITE` on one store namespace. No new kernel code, no `unsafe`, no new dependency.
- Who may change the records is the trusted console's logged-in person, as for every other trusted-path command today. Restricting it by role would make the role an authority; any restriction is D-037's or D-039's to decide.
- The console gains a state with no one logged in. The emergency stop still works in it.
- `user` in older records stays, and is documented as the console before identities.
- The directory import, OIDC, and single sign-on are out of scope (the roadmap's M6.5 out-of-scope list).

### D-039: Runtime policy and its language

- **Status:** Accepted (#334)
- **Needed by:** M6.6
- **Date accepted:** 2026-11-28

**Context.** Policy is compiled in today, within compiled ceilings (D-030). Organizations need signed, versioned policy loaded without a rebuild. What exists at M6.4 (checked 2026-11-28):
- Each agent's policy is a compiled, reviewed `manifest::Entry` in the runtime's policy table (models, data, network, budget, tools, files, channels, knowledge, routes and their approval marks, owner, and what it may ask for). An agent's manifest (v1, `key = value` text, at most 4 KiB) is untrusted: `manifest::parse` refuses unknown, repeated, missing, and out-of-range keys and never panics, and `Manifest::within` refuses a manifest that asks for more than its entry, never narrowing it.
- Signed root images (D-028, `pharos-image`): a 128-byte header with a version, the SHA-256 of the image, and an Ed25519 signature (`ed25519-compact`, verify only on Pharos); a version lower than the newest good one is refused; an update runs only after `trust` shows its version and hash and the user types `apply <n>`.
- `trust` pages bytes it writes itself, escaped and prefixed, and takes a hash prefix in an answer (D-037); its console lines are at most 64 bytes in and 256 out.

**Options.**
- **The language.**
  - (a) **No new language: the policy is data, a bundle of entries in the manifest format** (each agent's grants as `key = value` lines, the keys a policy entry has), parsed by the existing parser's rules and checked per entry with `within` against that agent's compiled entry, its ceiling. A ceiling check of data is a field-by-field subset; no evaluator joins the trusted base, and what a policy grants is read off the file.
  - (b) **Cedar** (`cedar-policy`): an analysable language with a reasoning tool, but a large Rust crate with no `no_std` support in its documentation; on Pharos it would need `std` or a port, and the ceiling check becomes a question about what a program can permit.
  - (c) **Rego** (`regorus`): `no_std` is supported, but its smallest build is about 1.9 MB (its README), about nine times `trust` (211 KB) and more than `trust`, `init`, `agents`, and `gateway` together (1.05 MB; release builds, 2026-11-28); Rego policies are programs, so "never wider than the ceiling" must be proved about a program, not read off data.
- **The signature.**
  - (d) **The `pharos-image` header with its own magic and a policy key:** Ed25519 over the header (version, length, SHA-256 of the bundle), the public half compiled into the measured image, the private half never in the repository (test images use a key `xtask` generates under `target/`, as for images). A policy key apart from the release key: whoever writes policy need not be able to ship code.
  - (e) The release key signs policy too: one key fewer, but every policy author can sign an image.
- **Versions.**
  - (f) **Strictly increasing:** a version not above the one in force is refused; the newest version loaded is kept in the store (as built, `agents/policy`, namespace 5, not `system`: policy.md), so a restart does not take an older signed bundle.
- **What needs the user's yes.**
  - (g) **Every load:** `trust` shows the bundle's version, SHA-256, and the diff against the policy in force (every grant that changes, widenings marked), and loads it only on `apply-policy <n> <8 hex>`; no answer or a `no` leaves the policy in force. As D-028 does for updates.
  - (h) Only a widening: a narrowing applies with its signature alone. Fewer asks, but a signed narrowing can still stop a working agent unseen.
- **Who stages a policy.**
  - (i) **The host only in M6.6** (`cargo xtask store import` into the store, as images); no agent permission to propose one. An agent proposal, like `update propose`, is a later change.
- **Restarts and failures.**
  - (j) **A stored policy that fails its checks is refused and the compiled table used, recorded;** the runtime reads the policy in force at each attempt's start, and the attempt's `start` record names its version.

**Evaluation criteria.** Never wider than the ceilings, refused rather than narrowed; analysability; size; host fuzzing of the parser.

**Recommendation.** (a), (d), (f), (g), (i), (j). The ceilings are data, so a policy that is data is checked by the subset test that already guards manifests, with no new parser shape and no evaluator in the trusted base; (b) and (c) answer questions Pharos's policy does not ask (attribute conditions at run time) at the cost of the size criterion. Rejected: (e), (h).

**Decision.** Accepted by the maintainer on 2026-11-28, as proposed:
1. **No new language: policy is data** (a), a bundle of per-agent entries in the manifest format, each checked with `within` against that agent's compiled entry; an entry above its ceiling refuses the whole bundle, never narrowed. Cedar (b) and Rego (c) are not taken.
2. **Signed with the `pharos-image` header, its own magic, and a policy key** (d), apart from the release key; the public half compiled into the measured image.
3. **Versions strictly increase** (f), the newest loaded kept in the store.
4. **Every load needs the user's yes** (g), after its version, SHA-256, and diff against the policy in force, widenings marked; no answer or a `no` leaves the policy in force.
5. **Only the host stages a policy in M6.6** (i).
6. **A stored policy that fails its checks is refused, the compiled table used, and recorded** (j); each attempt's `start` record names the policy version.
The bundle's layout and size bound, the commands, the diff's lines, and the records are the design's (#335).

**Consequences.** D-030's rule kept; the trusted console shows each change, widenings marked.
- The trusted base grows by the bundle's framing, a second Ed25519 public key, the diff, and `trust`'s load prompt; the parser and the ceiling check are the manifest's, extended to every key an entry has. No new kernel code, no `unsafe`, no new dependency.
- A policy can narrow what the compiled table gives and widen back up to it, never past it: anything past a ceiling still needs a reviewed build.
- A stolen policy key widens nothing without the user's yes, and nothing past the ceilings with it.
- Next: the design (#335), the bundle and its checks (#336), `trust`'s dry run and load (#337), the runtime under loaded policy (#338), the `policy` test kernel (#339).

**Evidence.** Cedar and Regorus documentation through Context7, 2026-11-28: Cedar's `cedar-policy-core` features (no `no_std` mentioned); Regorus's README (`no_std` compatible; 1.9 MB with no default features).

### D-040: Evidence export, observability, and anchoring

- **Status:** Accepted (#346)
- **Needed by:** M6.7, M6.8
- **Date accepted:** 2026-11-30

**Context.** Auditors need evidence outside the system, anchored where Pharos and its disk cannot rewrite it. What exists at M6.6 (checked 2026-11-30):
- **The trail:** a SHA-256 chain per boot (D-017). After each record, `audit` appends a head signed with an Ed25519 key derived from the per-VM device secret, carrying the boot measurement (D-047, #256). The audit protocol has `APPEND`, `HEAD`, and `ROTATE`; nothing reads records back on Pharos.
- **The export:** only offline. With the VM stopped, `cargo xtask store export` checks every stream against its signed head and writes it out, and `cargo xtask store audit --key` checks a trail (D-048). There is no channel from the VM to the host other than the disks and the network.
- **The limit left open:** someone holding the disk can roll the trail back to an older genuine copy, and every head still verifies (release-integrity.md; the threat model). The host can rewrite the trail too, since it holds the device key (M6.6 review, F2). Detecting either needs a later head kept outside both.
- **The network:** TCP and TLS 1.3 as user-space services (M6.1); the gateway sends HTTPS requests on compiled routes and injects the route's secret from the vault, so its clients never hold credentials (M6.2). It serves 2 clients; the runtime is client 1.
- **Content:** prompts go to the inference service in an attached buffer. Its `RESULT` record holds the model's SHA-256, settings, and token counts, not the prompt. No audit record holds a prompt or an output today.
- **The conventions:** the GenAI semantic conventions moved from `open-telemetry/semantic-conventions` to their own repository, `open-telemetry/semantic-conventions-genai`. Its first release, v0.1.0 (2026-11-21), depends on semantic-conventions v1.45.0 and lists breaking changes to spans, attributes, and metrics. The GenAI attributes are marked `development`.

**Options.**
- **How records leave Pharos.**
  - (a) **Offline only, as today:** the host reads `store.img` with the VM stopped. No new code on Pharos, but nothing leaves while it runs, so a rollback between two exports goes unseen and the dashboard (M6.8) is never live.
  - (b) **A new unprivileged `evidence` service streams records and heads out while Pharos runs.** It reads them from `audit` through a new read-only operation served only to it, and sends them through the gateway as gateway client 2, on a compiled route to a collector. The collector's credential stays in the vault. It holds no other capability: no store, no agents, no `trust`.
  - (c) `audit` itself sends: no new service, but the service every other service depends on gains a network path and its failure modes.
- **Where OTLP is produced.**
  - (d) **Outside Pharos:** the collector, or `cargo xtask` on an offline export, maps verified records to OTLP JSON, using the GenAI conventions pinned at v0.1.0. Pharos sends its own record format, which is already stable and versioned. A change in the conventions then changes a host tool, not the trusted base.
  - (e) On Pharos: an OTLP encoder in the trusted base, following conventions that broke in their first release.
- **The anchor.**
  - (f) **A collector run by the operator on a machine other than Pharos's host:** an append-only store of heads that accepts a head only if it verifies and its record count does not go back, for the same boot. A verifier compares an export with the latest head the collector holds: fewer records, or a different chain value at an anchored count, is reported. A small program in this repository (`pharos-collector`, host only), also run by the `evidence` test.
  - (g) A public transparency log (Sigstore Rekor): third party and append-only, but each VM's heads and its record rate become public, it needs the internet, and CI still needs a local stand-in.
  - (h) An RFC 3161 timestamping service: proves that a head existed at a time, not that no later head exists, so it does not detect a rollback alone.
- **How often a head is anchored.**
  - (i) **Every head `evidence` sends, at most one per second, and the latest at least every 60 s;** a collector that does not answer is retried, and `trust` shows `evidence: the collector has not answered for <n> s` once a minute while it lasts. Records never wait for the collector: the trail is the record, the collector a copy.
- **Content addressing.**
  - (j) **HMAC-SHA256 of each prompt and output** with a key derived from the device secret (`pharos evidence v1`, alongside D-047's keys), recorded in the `infer` record. Someone with the content and the key checks it; someone with only the trail cannot confirm a guessed short prompt.
  - (k) Plain SHA-256: anyone can check it, and anyone can confirm a guess.
- **The report.**
  - (l) **One Markdown page from `cargo xtask evidence report` over a verified export and the collector's heads:** the run's boots, the measurement against `SHA256SUMS`, agents and owners, grants, approvals with their digests, refusals, policy versions, stops, and whether every record is anchored. Generated only from records that verified; anything that did not is listed, not summarised.
- **Privacy.**
  - (m) **No prompt or output text in any record, test-checked; the stream carries what the trail holds and nothing more,** over TLS to the operator's collector only.

**Evaluation criteria.** An outside verifier detects a dropped, rewritten, or rolled-back record; no private content by default; a stable format; least new trusted code, no new dependency on Pharos.

**Recommendation.** (b), (d), (f), (i), (j), (l), (m). The heads already carry the proof; what is missing is a copy outside the disk and the host, kept current, which (b) and (f) give with one small unprivileged service and reuse of the gateway and vault. Keeping OTLP out of Pharos (d) leaves the conventions' churn in a host tool. Rejected: (a) as the only path (kept for offline export), (c), (e); (g) and (h) are left for later, as a collector can forward heads to a public log without a change on Pharos.

**Decision.** Accepted by the maintainer on 2026-11-30, as proposed:
1. **An unprivileged `evidence` service streams records and signed heads while Pharos runs** (b), read from the store's `audit` namespace with a read-only capability (corrected 2026-11-30 by the design, #347: this item first said a read-only operation on `audit`; the store's read-only badge does the same with no change to `audit`), and sent through the gateway as its client 2, the collector's credential in the vault. The offline export (D-048) stays. `audit` does not send (c).
2. **OTLP is produced outside Pharos** (d), by the collector or `cargo xtask`, with the GenAI semantic conventions pinned at v0.1.0. No OTLP encoder on Pharos (e).
3. **The anchor is a collector the operator runs off the host** (f), which accepts a head only if it verifies and does not go back. Rekor (g) and RFC 3161 (h) are not taken now; a collector can forward heads to them later.
4. **A head at most every second and at least every 60 s** (i); records never wait for the collector, and `trust` shows when it does not answer.
5. **Prompts and outputs as HMAC-SHA256 with a key derived from the device secret** (j), not plain SHA-256 (k).
6. **One Markdown report from `cargo xtask evidence report`** (l), from verified records only.
7. **No prompt or output text in any record** (m), test-checked.
The read operation, the stream's format, the collector's API, the route, the report's contents, and the test kernel are the design's (#347).

**Consequences.**
- The trusted base grows by the `evidence` service (unprivileged, network only through the gateway), one read operation on `audit`, the HMAC in `infer` records, and a second gateway client. No kernel code, no `unsafe`, no new dependency on Pharos.
- Closes the rollback limit for any record anchored before the rollback, if the collector is outside the host's control; records not yet anchored are still lost unseen. A host that controls the collector too stays trusted (until M8.2).
- The dashboard (M6.8) reads the collector's records, never Pharos.
- Next: the design (#347), the stream (#348), the collector and verifier (#349), HMAC in `infer` records (#350), OTLP and the report (#351), the `evidence` test kernel (#352), the gate (#353). A throwaway branch whose `evidence` skips a record must fail CI.

**Evidence.** GenAI conventions: Context7 on `open-telemetry/semantic-conventions` (the GenAI pages marked moved, attributes `development`) and the v0.1.0 release notes of `open-telemetry/semantic-conventions-genai` (`gh release view`, 2026-11-30). Pharos: D-047, D-048, release-integrity.md, gateway.md, inference.md, and the audit protocol (`pharos_proto::audit`).

### D-041: Model broker

- **Status:** Accepted (#364)
- **Needed by:** M6.9
- **Date accepted:** 2026-11-30

**Context.** D-033 moved cloud inference from a non-goal to brokered: never reached by an agent directly, its output untrusted input. Larger local models need GPUs, which Pharos has no driver for (D-011). What exists at M6.8 (checked 2026-11-30):
- **Local inference:** an unprivileged inference service runs `pharos-infer` (D-010) on models from a compiled manifest, by number (1: Qwen2.5-0.5B-Instruct q8_0; 2: the test model). Its interface, `inference` v1, is `GENERATE` (model, maximum tokens, a prompt of at most 64 KiB in an attached buffer), `NEXT` (up to 240 bytes of text a step), `CANCEL`, and `RESULT` (the model's SHA-256, settings, token counts, stop reason). Greedy decoding only, so a result replays exactly.
- **Agents and models:** an agent asks the runtime, which holds the service's capability; `Permission::Model(n)` grants model `n` (the manifest's and the policy's `models`); `budget.tokens` bounds a task, and `init`'s `LIMIT` bounds a client's tokens a minute (D-022). The runtime's `infer` record carries the model, token counts, and HMACs of the prompt and output (D-040), never their text.
- **The way out:** the gateway sends HTTPS requests on compiled routes, a route's secret injected from the vault, bodies and answers at most 60 KiB, no streaming; its clients are the runtime (1) and `evidence` (2) (M6.2, M6.7). A route can carry fixed headers.
- **Providers:** the two common request formats both answer in one JSON body that names the model that answered and the tokens used: Anthropic's Messages API (`POST /v1/messages`, `x-api-key` and a fixed `anthropic-version` header; `model`, `content`, `stop_reason`, `usage.input_tokens`, `usage.output_tokens`) and the OpenAI-style chat completions (`POST /v1/chat/completions`, a bearer token; `model`, `choices[].message.content`, `finish_reason`, `usage.prompt_tokens`, `usage.completion_tokens`), which servers for local models on a GPU host (llama.cpp's, vLLM, Ollama) also speak.
- **Tenants:** one tenant per runtime, named in the image (M6.5); several tenants are M6.10's (D-042). So "per tenant" is per runtime until then, and an agent's owner is the finest unit above the agent.

**Options.**
- **Where the broker runs.**
  - (a) **A new unprivileged `broker` service that speaks `inference` v1 to the runtime,** in place of the inference service. A model number in its compiled table is either local (passed on to the inference service unchanged) or remote (sent through the gateway as its client 3, the answer returned through `NEXT` and `RESULT`). The runtime's grants, budgets, and records stay where they are; it learns only a longer `RESULT`.
  - (b) In the runtime: no new service, but the reference monitor every agent depends on gains provider formats and their JSON.
  - (c) The agent's own route through the gateway: no broker, but an agent reaches a provider directly, which D-033 rules out.
- **The allow-list.**
  - (d) **A compiled table of remote models in the broker,** each a number (from 32, after the local manifest's), a gateway route, the provider's model name sent in every request, the request format, and a context and maximum tokens; a remote model is granted as any model is, by `models` in the manifest and the signed policy, so the person approving a policy sees it in the diff (M6.6).
  - (e) A table read from the store: changing a model would not be a reviewed change.
- **Data leaving: redaction and opt-in.**
  - (f) **Redaction in the broker before a prompt leaves,** with compiled, test-checked rules (credentials by their known shapes, private keys, card numbers that pass Luhn, email addresses), each match replaced by a fixed marker, and the count recorded; a prompt is never sent with a match left in it. A remote model is used only if the signed policy grants it, so each agent's data leaving is an opt-in approved on `trust`.
  - (g) Refuse a prompt with a match instead of redacting it: the model never sees a marker, but an agent fails where a redacted prompt would do.
  - (h) No redaction, opt-in only.
- **Off-Pharos local models.**
  - (i) **A GPU host the operator runs, reached as one more provider:** an OpenAI-style server behind a gateway route, its token in the vault, redacted as any provider is. No new channel, no driver on Pharos (D-011 stands).
  - (j) A guest-to-host channel to the VM's host: no TLS, but a new device path, and the host is trusted only until M8.2.
- **Fallback.**
  - (k) **Explicit per agent:** a remote model's table entry may name a local model to answer when the provider cannot be reached or refuses; the answer is recorded as the local model's, with `fallback` and the provider's status, never silently. Off by default.
  - (l) Always fall back: an agent may get a much weaker model unaware.
- **Costs.**
  - (m) **Tokens as the provider reports them,** counted against the task's `budget.tokens` and the client's tokens a minute as local tokens are, the prompt checked against the model's context before it leaves, and recorded per agent and owner; prices stay off Pharos: the dashboard (M6.8) or `evidence report` multiplies the recorded tokens by an operator's price table.
  - (n) A price table on Pharos: money in the trusted base, which changes with every provider's pricing.
- **What the evidence names.**
  - (o) **The `infer` record gains the route, the model name the provider reported, its token counts, the redaction count, and whether it fell back;** the HMACs of prompt and output (D-040) cover the redacted prompt sent and the text returned.

**Evaluation criteria.** No agent reaches a provider; model output stays untrusted input, parsed and checked by the runtime (D-023); evidence names the model and version that answered; data leaves only with a per-tenant (now per-policy) opt-in, redacted; least new trusted code, no new dependency on Pharos.

**Recommendation.** (a), (d), (f), (i), (k), (m), (o). A broker that speaks the inference interface keeps the runtime's grants, budgets, and records as they are and puts every provider format and its JSON in one unprivileged service that holds no key (the vault does) and no agent's capability. The compiled table and the signed policy make every remote model a reviewed, approved act. Redaction (f) rather than refusal (g), since a marker in place of a secret costs less than a failed task, and the count is recorded. A GPU host as a provider (i) needs nothing new. Rejected: (b), (c), (e), (h), (j), (l), (n).

**Decision.** Accepted by the maintainer on 2026-11-30, as proposed:
1. **An unprivileged `broker` service speaks `inference` v1 to the runtime** (a), in place of the inference service: local models passed on unchanged, remote ones sent through the gateway as its client 3. Not in the runtime (b); no agent route to a provider (c).
2. **Remote models are a compiled table in the broker** (d), numbered from 32, each a route, the provider's model name, a request format, a context, and maximum tokens, granted by `models` in the manifest and the signed policy. Not a table in the store (e).
3. **Every prompt is redacted before it leaves** (f), by compiled, test-checked rules, each match replaced by a fixed marker and counted; a remote model granted in the signed policy is the opt-in for an agent's data leaving. Not refusal (g), not opt-in alone (h).
4. **A GPU host is one more provider** (i), an OpenAI-style server behind a gateway route. No guest-to-host channel (j).
5. **Fallback is explicit per model and recorded** (k), off by default; never silent (l).
6. **Costs are the provider's reported tokens** (m), against `budget.tokens` and the tokens a minute, recorded per agent and owner; prices stay off Pharos (n).
7. **The `infer` record names the route, the model that answered, its tokens, the redactions, and any fallback** (o).
The broker's capabilities, the longer `RESULT`, the table's numbers, the adapters' parsing, the redaction rules, and the `broker` test kernel are the design's (#365).

**Consequences.**
- The trusted base grows by the `broker` service (unprivileged: the inference service's capability, gateway client 3, an audit client), a provider-answer parser (fuzzed), and redaction rules; the runtime talks to the broker where it talked to the inference service. No kernel code, no `unsafe`, no new dependency.
- Model output from a provider is the same untrusted text a local model's is: parsed and checked by the runtime (D-023), never acted on by the broker.
- Remote answers are not deterministic: a replay is exact only for local models; the record says which answered.
- D-011 stands for inference on Pharos.
- Next: the design (#365), the broker (#366), the adapters (#367), redaction (#368), costs, fallback, and the evidence fields (#369), the `broker` test kernel with a mock provider (#370), the gate (#371). A throwaway branch with redaction off must fail CI.

**Evidence.** Pharos: inference.md, gateway.md, resources.md, identity.md, evidence.md, D-010, D-011, D-022, D-023, D-033, D-040. Providers: Context7 on `anthropics/anthropic-sdk-python` (Messages: `POST /v1/messages`, the `anthropic-version` header, `usage.input_tokens` and `output_tokens`) and on the OpenAI API reference (chat completions: `model`, `choices[].message.content`, `finish_reason`, `usage.prompt_tokens` and `completion_tokens`), 2026-11-30.

### D-042: Multi-tenant runtime and scale

- **Status:** Accepted (#376)
- **Needed by:** M6.10
- **Date accepted:** 2026-12-01

**Context.** One runtime is every agent's reference monitor (D-031); a compromised runtime controls every agent and every tenant's data it holds. M6.10 asks for one runtime per tenant, more than 4 agents at once, channel messages that survive a runtime restart, a written latency and throughput budget met on the reference platform, the SMP decision, and M5.3's boot time, memory, and stability work. What exists at M6.9 (checked 2026-12-01; implemented unless marked):
- **One runtime, one tenant.** `init`'s tables start one `agents` process (`crates/pharos-services/src/tables.rs:299-320`) on one endpoint, `Ep::Agents` (`crates/pharos-services/src/lib.rs:83-111`: one variant per service, no tenant in it). Every service knows the runtime by one fixed badge: `trust` 2 (`tables.rs:25`; `trust` checks `badge == RUNTIME` on every runtime request, `user/programs/src/bin/trust.rs:2157-2338`), the store namespace 5 `agents` (`tables.rs:40`, `crates/pharos-proto/src/store.rs:85-108`), audit client 3 (`tables.rs:53`, `crates/pharos-proto/src/audit.rs:73`), gateway client 1 (`lib.rs:221`, of `GATEWAY_CLIENTS` 3, `lib.rs:537`), broker client 1 (`lib.rs:230`). The tenant is one name in the image, `system/identity/tenant`; "one tenant per runtime; several tenants are M6.10's" (`docs/architecture/identity.md:56`, `:116`). Owners are per agent (M6.5); roles are data only (`identity.md:115`).
- **The 4-agent limit** is `MAX_RUNNING = 4` (`crates/pharos-proto/src/agents.rs:256`), enforced in `start_pending` (`user/programs/src/bin/agents.rs:2346`); slots are `SLOTS = 16` (`agents.rs:254`), bounded by the runtime endpoint's 32-bit notification word (`kernel/src/ipc.rs:11`). No document records why 4 (`docs/architecture/agents.md:116` states it). Groups (D-022) already bound `agents` and `pages` per budget group (`docs/architecture/resources.md:62`). Other ceilings a second runtime meets: the knowledge service maps at most 4 clients' buffers (`tables.rs:31-33`), the broker keeps `LIMIT` for at most 8 client badges (`docs/architecture/broker.md:24`), the store 16 clients' buffers (`store.rs:77-79`), `init` 32 table entries (`lib.rs:45`, the boot table uses 9, `tables.rs:222`).
- **Channels (M3.7, D-024).** `MESSAGE_SEND` copies at most 1 KiB (`MAX_MESSAGE`, `crates/pharos-proto/src/agents.rs:221`) into an in-memory queue of at most 8 per receiving agent name (`user/programs/src/mailbox.rs:9`); a full queue is `BUSY` before anything is charged (`user/programs/src/bin/agents.rs:3266-3267`); the intent is recorded before the message is queued (`agents.rs:3287-3298`). `MESSAGE_RECEIVE` removes the message as it delivers it (`agents.rs:3388`, `mailbox.rs:46`): no acknowledgement. **A runtime restart loses every queued message** (`docs/architecture/coordination.md:32`, carried at `:77`), and a receiver that crashes after `MESSAGE_RECEIVE` loses that one too. What survives: tasks, their checkpoints, and their idempotency keys, one store file per task (`agents.md:160-170`); a running attempt becomes pending with one more attempt. Durable queues in the store were rejected in M3.7 because each message would be a store commit (`coordination.md:92`).
- **The store** has append-only streams, each record SHA-256 chained (`docs/architecture/storage.md:209`), `append` (record 1–200 bytes inline, `store.rs:74`; the format allows 4,032) and `records` from a record number (`storage.md:236`, `:243`). Every write is its own commit with two flushes (`storage.md:213-214`, `:249`).
- **Retries toward the gateway today.** The gateway never retries: it sets `sent` just before the first byte goes to the TLS service, and every later answer carries it (`user/programs/src/bin/gateway.rs:313-315`); past 30 s it answers `TIMEOUT` (`crates/pharos-proto/src/gateway.rs:81`). The runtime asks once and asks again only when the gateway answers `NO_BUFFER` (a restarted gateway that read nothing; `agents.rs:3859-3864`); with no answer within `WAIT_US` (35 s, `gateway.rs:89`) it records `status <INTERNAL>` with no `sent` mark (`agents.rs:3866-3875`, `user/programs/src/gateway.rs:294-302`), though the gateway may have sent it, so the trail does not say the outcome is unknown. The broker re-asks only on `NO_BUFFER` (`user/programs/src/bin/broker.rs:312`) and on `TLS`, `TIMEOUT`, 429, or 5xx goes to its local fallback, never to the provider again (`broker.md:22`). An approval is spent by one request (`bin/gateway.rs:288`), so a marked route's request is never resent without a new yes. **But nothing stops a resend one level up:** the agent may call `REQUEST` again after `INTERNAL` or `TIMEOUT`, and a task retried after a crash or a runtime restart runs its attempt again (`agents.md:115`, `:163`). Agents can protect themselves with `BEGIN`/`END` keys (`UNKNOWN` for a key begun and never ended; `agents.md:165-169`), only if they use them.
- **Backpressure today is a failure the agent retries:** the broker serves one session at a time and answers `BUSY` to any other (`broker.md:20`), `OVER_LIMIT` past a client's tokens a minute (`broker.md:24`); a full channel is `BUSY`. The runtime passes each back to the agent. One precedent for pausing: a request over the agent's `rate` is held with its reply capability and served later (`agents.rs:5104-5106`, `admit`).
- **One CPU (D-013).** The kernel relies on "interrupts off means exclusive" in 12 places in 7 files (`kernel/src/sched.rs`, `time.rs`, `mm/raw.rs`, `arch/x86_64/gdt.rs`, `syscall.rs`, `context.rs`, `pci.rs`), among them one TSS, one set of IST stacks, and one `syscall` scratch slot (`gdt.rs:117-126`, `arch/x86_64/syscall.rs:5`), revocation editing another process's page tables because "that task is not running" (`sched.rs:526-531`), and a plain CPU-time add, since the locked form cost the IPC round trip several times more (`sched.rs:581-584`).
- **Measured so far** (reference platform, D-044: QEMU with KVM on the development host, i9-10900K): IPC round trip median 1,888–1,890 ns against D-004's 2,000 ns (`bench-ipc`; M4.6 gate, D-044 evidence); S1 through the inference service: model load 6.82 s, first token 6.44 s (target 10 s), 13.9 tokens/s (target 5), service peak 686 MiB (`docs/development/reference-platform.md:65`). `bench-ipc` and `bench-infer` are local only; CI runs under TCG, "where timing means nothing" (`xtask/src/bench.rs:1-4`), except the weekly `kvm` cell on hosted runners (256 MiB, `docs/development/testing.md:189`, `:204`). **Not measured:** boot to `system ready`, memory per runtime or per agent, the broker's own overhead, a store commit, a message's latency.
- **The emergency stop's bound (#333).** The `exhaustion` kernel checks `stop all` is answered within 200 ms under load (`EXHAUSTION_BOUND`, `xtask/src/main.rs:3839`; measured 17–21 ms when set, `resources.md:137`). On CI it took 11–46 ms in 19 runs, then 283 and 266 ms in 2 of 6 runs at or after `bc5a7f5`; locally with every host CPU busy 58–148 ms, and the kernel's own 40 ms wake check failed there too. Not shown to be a regression rather than host load; left for M6.10. The reference host's TCG `cpu-max` cell also missed the 40 ms wake check once (`reference-platform.md:59`).

**Options.**
- **Tenancy.**
  - (a) **One runtime process per tenant,** the same `bin/agents` binary started once per tenant from `init`'s table, each with its own endpoint and its own badge at every shared service: a store namespace (its tasks, policy, and channels), an audit client number, a `trust` badge, a gateway and a broker client, a knowledge client whose scopes are its own. A compromised runtime holds no capability that names another tenant's anything. Kernel: none expected (endpoints and badges exist). Cost: one process and its page limit per tenant, more clients at shared services (the ceilings above), and `trust` learning several runtimes.
  - (b) One runtime with stronger internal separation (per-tenant tables, buffers, and namespaces inside it): no new process, but a compromised runtime still holds every tenant's capabilities; it cannot meet "reaches only its own cell".
  - (c) One runtime per agent: the finest isolation, but a process, a page limit, and a client at every shared service per agent, against `init`'s 32 entries and the 4 to 16 client ceilings above.
  - (d) One Pharos VM per tenant: isolation at the VMM, no change in Pharos, but no shared operator console, trail, or broker, and the host's cost per tenant. Remains the scale-out path beyond one VM; not the M6.10 answer.
- **Limits per tenant.**
  - (e) **The tenant's runtime is its budget:** its page limit and its slots in `init`'s table, its own budget groups (D-022) inside it, and a per-client `LIMIT` at the broker (exists) and the knowledge service; CPU stays three classes, round robin (D-022): a tenant gets CPU in proportion to its running agents, bounded by its `agents`.
  - (f) A kernel fair-share between tenants: CPU split by tenant whatever their agents, but a scheduler change in the kernel.
- **Durability of channels.**
  - (g) **An append-only log per channel in the store, with a per-reader offset:** one stream per (sender, receiver) in the tenant's namespace, written only by its runtime; a message is a record (needs `append` from the client's buffer: 1 KiB is over the 200 bytes inline); `MESSAGE_RECEIVE` delivers the oldest message after the reader's offset without removing it, a new `MESSAGE_ACK` advances the offset (stored); a restarted runtime or agent resumes after the last acknowledged message. At least once, never silently dropped; the reply carries the record number so a receiver discards a repeat. Order is per channel, and so per key (a conversation or task) within it; nothing is promised across channels. Cost: one store commit per send and per acknowledgement.
  - (h) An in-runtime journal: the runtime rewrites its mailboxes to one file in its namespace on every change, as task files are. No store change, but a whole-file write per message, no per-reader offset, and no history.
  - (i) None: messages stay in memory; the carried limit stays.
- **Correlation and loops.**
  - (j) **Runtime-assigned correlation and causation:** each message carries the root goal's task ID (correlation) and what caused it (the task, or the message the sender last received), and a causation depth: one more than the deepest message or task the sending attempt has received; a subtask inherits its supervisor's depth plus one. Recorded in each `message` and `submit` record. A new per-task budget field, `depth`, refuses a message or subtask past it (`OVER_LIMIT`, recorded `over depth`), so agents triggering each other cannot loop without bound. Agents never set these fields.
  - (k) Agent-supplied IDs: cheaper, but a hostile agent resets its own depth.
- **Side effects after an unknown outcome.**
  - (l) **An idempotency key per approved gateway action,** derived by the runtime from the tenant, the task, and the approved bytes' digest, stored as begun in the task file and named in the `https` intent before the request is sent (as `BEGIN` does); recorded done or failed when the outcome is known. A later request with a key still begun (sent, no answer) answers `UNKNOWN` and is not sent, unless a person approves it again knowing it is a retry. A route may also name a header (such as `Idempotency-Key`) through which the gateway passes the key to a server that deduplicates. The runtime's no-answer case is recorded as `unknown`, not as an unmarked `INTERNAL`.
  - (m) Leave it to agents' `BEGIN`/`END`: no change, but only agents that use it are safe, and an approved action can be repeated by a retried attempt (with a new yes).
  - (n) Retries in the gateway: it would resend what may have been acted on.
- **Backpressure.**
  - (o) **Pause:** the broker's `BUSY` (one session) and `OVER_LIMIT` for the tokens-a-minute window, and a full channel, make the runtime hold the agent's request with its reply capability, as over-`rate` requests are held today, and try again as room appears, up to a bound, then answer as today. The agent uses no CPU while held; `paused <reason>` and its end are recorded once each. Exhausted per-task totals (`tokens`, `messages`, `depth`) stay refusals: waiting cannot fix them.
  - (p) As today: the agent gets `BUSY` and polls, spending CPU and `rate`, and an agent that gives up fails a task a wait would have finished.
- **SMP.**
  - (q) Adopt now: application processors started through Limine, a GDT, TSS, IST stacks, and `syscall` scratch per CPU, per-CPU run queues, TLB shootdown by IPI for revocation and unmapping, interrupt (MSI-X) routing, and every "interrupts off on one CPU" section above turned into a lock or per-CPU state; all in the `unsafe` hardware layer and `mm/raw.rs`, in the trusted base every agent depends on, with the IPC budget at risk (D-044 measured 74 % on the round trip for KPTI's CR3 reloads alone).
  - (r) **Defer, with conditions to reopen:** the workload is bounded by one inference session at a time (`broker.md:20`), which a second CPU does not help without a parallel engine; scale beyond one VM through (d). Reopen when a measured budget fails on one CPU with host CPUs idle, a pilot needs parallel local inference, or bare metal (M8.1) needs it. The threat model's one-CPU row (`docs/security/threat-model.md:259`) then moves to M8.1, as it already provides.
- **The budget: what is measured and how numbers are set.**
  - (s) **Numbers in the design, from measurement on the reference host,** each a median of at least 15 runs under KVM where noise matters (`testing.md:181`), committed as the measured value plus a stated margin and never above a ceiling written here; CI's weekly `kvm` cell tracks regressions against a committed baseline file; TCG bounds stay functional checks.
  - (t) Numbers now without measurement: a budget that is either loose or fails at once.
  - (u) No numbers, regressions only: no "budget met" gate.

**Not Kafka.** These ideas come from event logs such as Kafka (a log with consumer offsets, keys, idempotent producers, backpressure); Kafka itself does not run in Pharos and is not a dependency. Its brokers and their runtime would be far larger than the trusted base they would join (the kernel is about 18,400 lines of Rust, `kernel/src`); its log is not tamper-evident (records are deleted by retention and compaction, and an administrator can rewrite a topic), where Pharos chains every store record and signs its audit trail (D-047, D-048); and its topic ACLs authorize principals by identity, which D-018 rules out (authority only from capabilities). A connector at the evidence collector's edge (off Pharos, D-040) that publishes the signed trail or evidence events to an organization's Kafka or other event bus is out of scope here; it belongs to a Phase 7 pilot that needs one.

**Evaluation criteria.**
- **Isolation:** the `tenants` test kernel, with a hostile stand-in under tenant A's exact runtime manifest (as `compromised` does, `tables.rs:637`), reaches nothing of tenant B: not B's runtime endpoint, agents, store namespace, tasks, channels, policy, knowledge scopes, gateway routes, broker budget, or audit actor, each try refused and recorded; and a throwaway branch that gives both tenants one runtime endpoint fails CI.
- **Kernel change size and `unsafe`:** none for (a), (e), (g), (j), (l), (o), (r); (f) and (q) are kernel changes.
- **Trusted-base growth:** what each option adds to the runtime, store, gateway, broker, `trust`, and `init`, and whether a new dependency enters (none should).
- **Durability:** a message sent before a runtime restart, or before its receiver crashes unacknowledged, is delivered after it, once acknowledged; a test that fails with the in-memory queue.
- **Safety under retry:** no approved action is sent twice without a second yes; a test that fails without the key.
- **Budget:** the numbers met on the reference host, regressions beyond thresholds failing benchmark tracking, and `stop all` within its bound with every tenant loaded.

**Recommendation.** (a), (e), (g), (j), (l), (o), (r), (s). Rejected: (b), it cannot meet the objective; (c), the cost per agent against the ceilings, for no threat (a) leaves open; (d) as M6.10's answer (it stays the path past one VM); (f) until measured; (h), (i), (k), (m), (n), (p), (q), (t), (u).
1. **One runtime per tenant** (a): tenants are compiled into the image's `init` table (a reviewed change, as every table is), each with its own `Ep::Agents` endpoint and its own badge at the store (namespace per tenant), audit, `trust`, gateway, broker, and knowledge service. One `trust` and one console serve all tenants: `stop all` stops every runtime's agents; `stop tenant <t>` is new. Each tenant has its own signed policy (M6.6) in its namespace. No channel, delegation, or knowledge scope crosses tenants in M6.10. A host test refuses a table in which two runtimes share an endpoint or any badge.
2. **Limits per tenant** (e): its runtime's page limit and slots, its groups, and its per-client limits at the broker and the knowledge service. `MAX_RUNNING` becomes a per-runtime value from the table, at most `SLOTS` (16), default 4. Shared services stay shared: a hostile tenant can still use up its own share of the broker, the store (the audit reserve stays, D-046), and the CPU, so availability across tenants is bounded by those limits, not isolated; the security design says so.
3. **Durable channels** (g): a stream per channel in the tenant's namespace, at most a bounded number unacknowledged per channel (full means paused, below), `MESSAGE_ACK`, at-least-once with the record number for deduplication, a segment deleted once every record in it is acknowledged. The store gains `append` from a client's buffer (records up to the format's 4,032 bytes). The `message` record keeps no content.
4. **Correlation, causation, and depth** (j), set by the runtime; `depth` a new per-task budget field (`manifest::Budget`), default 8, at most 32. A message never starts an agent in M6.10: an agent reads its channels while its task runs, so a loop needs running agents and is cut by `depth`, `messages`, and `rate`.
5. **Idempotency keys for approved gateway actions** (l): the gateway still never retries; the runtime records the key before sending and answers `UNKNOWN` to a repeat whose outcome is unknown; a route may pass the key in a header it names; the no-answer case is recorded as `unknown`.
6. **Backpressure as a pause** (o), extending `admit`'s hold, one held request per agent as today, bounded by the request's own wait, then answered as today.
7. **SMP deferred** (r), with the conditions above; D-013 stands.
8. **The budget** (s), measured first, with these ceilings and targets for the design to fill in:
   - IPC round trip median ≤ 2,000 ns (D-004; 1,888 ns measured).
   - S1 through the broker meets S1's targets (first token ≤ 10 s, ≥ 5 tokens/s), and the broker adds at most 5 % to first-token time against the inference service directly, both measured the same day.
   - A remote request's time in Pharos (broker, gateway, TLS; the server's own time excluded, against the test HTTPS server) at most the measured value plus 25 %, ceiling 100 ms.
   - At least 8 agents running at once across at least 2 tenants, each asking a local model, all finishing with none failed by `BUSY` (they pause), in `tenants` and under KVM.
   - A durable message, send to receive: measured value plus 25 %, ceiling 50 ms under KVM; sends per second per tenant measured and stated.
   - Boot to `system ready`, the memory each added tenant costs, and an 8-hour soak with 2 tenants (M5.3): measured and stated, each regression beyond its threshold failing benchmark tracking; `mem-min` still boots the boot table.
   - `stop all` (#333): the 200 ms bound stays in every CI cell, unchanged, and holds in `tenants` with every tenant loaded; under KVM it gets its own budget, the worst of 20 runs plus 50 %, ceiling 100 ms; `exhaustion` also prints the host's wall-clock time beside the guest's, so a run over the bound shows whether the host stalled the guest.

**Open questions, with the recommended answer.**
1. *How many tenants, and where are they named?* Compiled into the image's tables, at most 4 in M6.10 (the knowledge service's 4 client buffers is the first ceiling); the single `system/identity/tenant` becomes the list.
2. *Which people may act for a tenant?* A person belongs to one tenant (data in their record, still granting nothing by itself); an agent's owner and its approvers must be of its tenant (`trust` checks); anyone logged in may use `stop all` and `stop tenant`.
3. *Raise `MAX_RUNNING` within one runtime, or only add runtimes?* Both, per table, measured against memory: a tenant may run up to 16 if its page limit allows.
4. *Exactly once?* No: at least once with the record number, as tasks promise no exactly-once today.
5. *Correlation in the record's detail or in new record fields?* In the detail (64 bytes, `audit.rs:65`: `corr <id> depth <n>` fits beside `kind` and `len`); a record format change only if a later need shows.
6. *Keys for unmarked routes too?* Opt-in per route in the table; always for approved ones.
7. *How long may a pause last?* The request's own wait (the broker's client wait, 60 s; a channel send's 1 s today, `agents.md:143`, raised to the attempt's remaining time), then `BUSY` as today.
8. *Who is served first when several tenants wait for the broker's one session?* The runtimes try again on a short interval (50 ms); a queue in the broker only if the budget shows one tenant starving another.
9. *Does #333 close with D-042?* When the KVM budget holds and a run of at least 20 CI repeats shows the TCG rate, with the host-time evidence classifying each miss; the 200 ms bound is never raised to make it pass.

**Decision.** Accepted by the maintainer on 2026-12-01, as proposed, with each open question decided as recommended:

- **Tenancy:** one `agents` runtime per tenant, with its own endpoint and its own badge at the store, audit, `trust`, the gateway, the broker, and the knowledge service; tenants compiled into `init`'s table, at most 4; a host check refuses two runtimes sharing an endpoint or a badge; nothing crosses tenants.
- **Limits:** each tenant's runtime page limit, slots, D-022 groups, and per-client `LIMIT`; `MAX_RUNNING` a per-runtime table value up to 16; availability across tenants bounded by these limits, not isolated.
- **Durable channels:** a store stream per channel with acknowledged per-reader offsets (`MESSAGE_ACK`), at least once with the record number, ordered per channel.
- **Correlation:** runtime-set correlation, causation, and depth in the record's detail; a per-task `depth` budget (default 8, at most 32).
- **Idempotency:** a key per gateway action, from the tenant, the task, and the approved bytes' digest, stored as begun before sending; a repeat whose outcome is unknown is refused unless a person approves the retry; the gateway never retries.
- **Backpressure:** the broker's `BUSY`, the tokens-a-minute `OVER_LIMIT`, and a full channel pause the agent; exhausted per-task totals stay refusals.
- **SMP:** deferred, reopened on the three conditions above.
- **The budget:** measured on the reference host, recorded as the measured value plus a margin under the written ceilings above, tracked by the weekly `kvm` cell; `stop all`'s 200 ms bound in CI never raised (#333).
- **Not Kafka:** no event bus inside Pharos; a connector at the collector's edge is a Phase 7 pilot's, if one needs it.

**Consequences.**
- No kernel change and no new `unsafe` for the recommendation; no new dependency. The trusted base grows in user space: the runtime (channel log, acknowledgements, depth, keys, pauses, a per-runtime `MAX_RUNNING`), the store (`append` from a buffer), the gateway (an optional key header), `trust` (several runtimes, `stop tenant`, tenant checks on owners and approvers), `init`'s tables (one runtime entry and its badges per tenant), the audit resolver (tenant by client), and the broker and knowledge service (more clients).
- A compromised runtime reaches its own tenant's agents, tasks, channels, and policy, and the shared services only through its badges; a test proves it (`tenants`).
- Messages cost a store commit each; the M3.7 alternative rejected for that cost (`coordination.md:92`) is taken now, with its cost measured in the budget.
- An approved action whose outcome is unknown is never resent silently; agents see `UNKNOWN` and a person decides.
- One CPU stays: agents beyond the CPU's share wait, paused rather than failed, and scale beyond one VM is more VMs (option d), not SMP.
- M5.3's work (boot time, memory, stability) is measured here, against stated numbers, and benchmark tracking runs in the weekly `kvm` cell.
- Next, after acceptance: the design (security and tests first), then per-tenant runtimes and `tenants`, durable channels, depth, idempotency keys, pauses, the measurements and the budget, benchmark tracking, #333, and the gate. A throwaway branch that shares one runtime endpoint across tenants must fail CI.

**Evidence.** Pharos, checked 2026-12-01 at `16854c8`: the files and lines above; agents.md, coordination.md, storage.md, gateway.md, broker.md, identity.md, resources.md, reference-platform.md, testing.md; D-004, D-013, D-018, D-022, D-024, D-031, D-040, D-041, D-044, D-046, D-047; issue #333 and its comment. Kafka's model (consumer offsets, keyed partitions, idempotent producers, ACLs) is cited as general background, not checked against a release, since nothing of it is adopted.

### D-043: WASM runtime and WASI-to-capability mapping

- **Status:** Open
- **Needed by:** M7.5
- **Date accepted:**

**Context.** Third-party tools and MCP servers should run inside Pharos with only their grants (Tier 2).

**Options.** wasmi, or wasmtime's `no_std` support, for example; not checked locally.

**Evaluation criteria.** `no_std` fit; size in the trusted base; determinism; fuel or CPU limits mapped onto D-022; fuzzing; licence and MSRV.

**Decision.** (empty while Open)

**Consequences.** A `wasm` service; the MCP adapter (M7.6) on top.

**Evidence.** None yet.

### D-044: Reference platform and the limits required on a real host

- **Status:** Accepted
- **Needed by:** M5.2
- **Date accepted:** 2026-11-15 (the maintainer chose each recommendation)

**Context.** D-031 carried no KPTI and `rdtsc` in user mode to M5.2, required before real-hardware use; D-008 left the IOMMU open. A customer's KVM host is real hardware: a guest kernel on a Meltdown-vulnerable CPU is exposed to its own user space, and a compromised user-space driver can program its virtio device to write anywhere in guest memory.

**Evidence (2026-11-15):**
- **The kernel's direct map makes Meltdown matter.** Every process's address space maps the whole kernel half, and with it every frame in the direct map: on a vulnerable CPU an agent could read other processes' memory (another agent's data, the runtime's grants) without any capability. "The kernel holds no secret" (D-031) no longer covers it once user data shares the machine.
- **KPTI without PCID breaks D-004's budget.** A lower-bound prototype (a scratch clone, never committed): global pages off and a CR3 reload on every `syscall` entry and exit, as KPTI without PCID must do, interrupt entries left out. `cargo xtask bench-ipc --runs 15` under KVM on the development machine (i9-10900K): **median 3,288 ns** (min 3,246, max 3,769) against **1,890 ns** (min 1,839, max 2,143) without it, the same day. D-004's budget is 2,000 ns. Real KPTI also needs a second page-table root per process, an entry trampoline, and changes to the `syscall` stub, every IDT stub, and the context switch, all in `unsafe` modules. With PCID the flushes go away but the change grows (PCID allocation, `INVPCID`).
- **Current CPUs are not affected.** AMD reports no Meltdown; Intel CPUs since about 2019 set `RDCL_NO` (and `MDS_NO`) in `IA32_ARCH_CAPABILITIES` (MSR `0x10A`, present when CPUID.7.EDX bit 29 is set). The development host reports Meltdown, L1TF, MDS, and TAA as "Not affected" (`/sys/devices/system/cpu/vulnerabilities`). KVM passes the MSR to a guest with `-cpu host` and sets `RDCL_NO` when the host is not affected. QEMU's TCG runs no guest code natively, so it cannot leak by speculation; it identifies itself in CPUID leaf `0x40000000` (`TCGTCGTCGTCG`). The matrix's TCG cell `-cpu Skylake-Client` reports an Intel model without the MSR, so a check must recognize TCG or that cell would refuse to boot.
- **No user program uses `rdtsc`.** Only the kernel does (`time`, `sched`, APIC calibration). `CR4.TSD` makes `rdtsc` and `rdtscp` fault in ring 3; the kernel already kills a process on a general-protection fault. What remains for user code is `uptime` (microseconds, through a system call), and on one CPU a counting thread cannot run beside the code it times.
- **An IOMMU needs new privileged code either way.** The kernel parses no ACPI table today. QEMU 8.2 here offers `virtio-iommu-pci`, `intel-iommu` (needs `q35`, which every image already uses), and `amd-iommu`. `virtio-iommu` needs a virtqueue in the kernel (today every virtio driver is in user space); `intel-iommu` needs the DMAR table and a VT-d driver, which is also what bare metal needs (M8.1). Firecracker offers neither; Cloud Hypervisor offers `virtio-iommu`. Pharos boots through Limine on UEFI or BIOS, which Firecracker's direct kernel boot does not provide; QEMU with KVM is what `cargo xtask` and CI's `kvm` cell already run.
- **The exposed driver is the network service.** Agents never hold a device. The drivers that do (`virtio-blk`, `net`, the store, `trust`) are started only by `init`; of them, `net` parses input from untrusted peers, so a memory-safety bug there, though in safe Rust, would give DMA over all guest memory.

**Options.**
1. *Meltdown class:* (a) refuse to boot unless the CPU is not affected: AMD or Hygon, or Intel with `RDCL_NO` and `MDS_NO`, or QEMU's TCG; anything else stops with a message naming the missing bit; KPTI carried to M8.1 for older bare metal; (b) KPTI without PCID; (c) KPTI with PCID.
2. *`rdtsc`:* (a) `CR4.TSD` at boot, with a test kernel whose probe must be killed by `rdtsc`; (b) accepted, with the reasons.
3. *Driver DMA:* (a) `virtio-iommu` in M5.2: a kernel driver that attaches each device to its own domain before bus mastering is turned on and maps only that device's DMA pages; (b) the emulated `intel-iommu` in M5.2, the same VT-d driver bare metal needs in M8.1; (c) carried to M8.1: drivers stay in the trusted base, the limit stated in the threat model.
4. *Reference platform:* (a) QEMU with KVM, `q35`, virtio-pci devices only, UEFI (OVMF) or BIOS through Limine, on a host whose CPU passes option 1; other VMMs untested; (b) also Cloud Hypervisor.

**Evaluation criteria.** Closes or honestly carries each limit; kernel change size and `unsafe`; D-004's IPC budget; test kernels that fail when a mitigation is removed.

**Recommendation (as proposed):**
1. **(a) Refuse to boot on an affected CPU.** It closes the hole on every CPU a customer is likely to run, costs nothing per entry, and is a few lines in the hardware layer. KPTI costs 74 % on the IPC round trip even before interrupts, and reaches every entry path.
2. **(a) `CR4.TSD`.** One bit, nothing to break, and a test that fails when it is cleared.
3. **(b) `intel-iommu` now.** A compromised `net` service is the realistic path to kernel memory, and the VT-d driver is the one bare metal needs anyway, so the work is not thrown away in M8.1. If M5.2's schedule cannot take a new privileged driver, (c), stated, is the honest fallback; (a) is code no bare-metal machine will use.
4. **(a) QEMU with KVM only.** It is what the tests already run; another VMM is a later report, not a gate.

**Decision (the maintainer chose each recommendation, 2026-11-15):**
1. **(a) Refuse to boot on an affected CPU.** The kernel boots only on AMD or Hygon, on Intel with `RDCL_NO` and `MDS_NO`, or under QEMU's TCG, and otherwise stops with a message naming what is missing. KPTI is carried to M8.1, for older bare metal. Rejected: (b) and (c), for the IPC budget and the size of the change.
2. **(a) `CR4.TSD`.** Rejected: (b), since nothing needs `rdtsc` in user mode.
3. **(b) `intel-iommu` in M5.2,** designed and reviewed as its own change: a DMAR parser and a VT-d driver giving each device its own domain before bus mastering is on. Rejected: (a), code no bare-metal machine uses; (c), it leaves the network service one bug from kernel memory.
4. **(a) QEMU with KVM** is the reference platform. Rejected: (b) for M5.2; another VMM can be reported later.

**Consequences.** The threat model's rows close or move to M8.1 with reasons.

### D-045: Information-flow labels

- **Status:** Open
- **Needed by:** M7.8
- **Date accepted:**

**Context.** Capabilities limit what an agent may do, not where data came from. The knowledge service records provenance (D-025). Labels carried through agents and tools would let policy refuse a flow, such as untrusted content reaching an external send.

**Options.** Labels per message, entry, and tool result; propagation rules; declassification only by the user on the trusted path.

**Evaluation criteria.** Refuses the flows that matter without labelling everything untrusted; cost; test coverage.

**Decision.** (empty while Open)

**Consequences.** Policy rules on flows (M6.6).

**Evidence.** None yet.

### D-046: Store space, and a full audit trail

- **Status:** Accepted
- **Needed by:** M5.4
- **Date accepted:** 2026-11-14 (issue #212)

**Context.** The M5.4 review of the trusted base found that the store has no limit per namespace (#212). One writer can fill its 4096-object table or its blocks, and so deny storage to every service. That includes the audit trail, so every consequential action would then be refused. An agent with `data write` could do this with empty files, since its `data_kb` counts bytes only. The audit trail is never pruned, so in time it fills the store by itself.

**Options.**
1. *What happens when the audit trail is full:* (a) refuse, so the audit service answers `UNWRITABLE` and every consequential action is refused; (b) rotate automatically, dropping the oldest records.
2. *How the audit trail keeps its space:* (a) a reserve of the store's blocks and objects that only the audit namespace may use; (b) a fixed quota per namespace.

**Evaluation criteria.** No client, and so no agent, can starve the audit trail; no record is lost without the user's decision; least new trusted code.

**Decision (the maintainer chose the recommendation, 2026-11-14).**
1. **A full audit trail refuses; it is never rotated automatically (1a).** Rotation would let an agent flood harmless actions to push the records of what it did out of the trail, and regulated users must keep records. Refusing is already the rule whenever a record cannot be stored (D-018). Stopping agents still works, because `trust` records its own commands only on a best-effort basis.
2. **A reserve for the audit trail (2a):** an eighth of the store's blocks and of its object table. A write from any other namespace that would leave less than that free is refused as full. Fixed quotas per namespace were rejected: the models namespace holds weights of hundreds of megabytes on one disk and a few kilobytes on another, so no fixed split fits every store.
3. **Agents are bounded by file count as well as bytes:** at most 64 files per agent, in the runtime.
4. **Planned, M5.5:** a warning on the trusted console as the audit trail fills, and, on the user's command, export of the trail with its signed head, then a new stream that refers to the archived head (#217).

**Consequences.** Once the audit trail has used the whole store, agent work stops until the user exports it (M5.5). The other namespaces have seven eighths of the store between them, with no split among themselves: the knowledge service can still fill its share and deny the runtime's task records, which stays a limit for M6.10.

**Evidence.** The review findings (Claude reviewer S-4 and R4; gemini-3.8-flash SEC-M54-002), confirmed by reading the code (#212).

### D-047: Release integrity: the device secret, the audit anchor, Secure Boot, and signed artifacts

- **Status:** Accepted
- **Needed by:** M5.5
- **Date accepted:** 2026-11-18 (issue #253)

**Context.** M5.5 produces v0.5, the microVM release. Three limits wait on a secret that someone holding the disk cannot read:
- the secret-keyed audit anchor (threat model: "no secret-keyed anchor before M5.5");
- the authenticated slot record (D-028);
- the exportable, signed audit head (D-046 item 4, #217).

Secure Boot was evaluated in M4.3 (#166) and its enforcement moved here. Today:
- **Builds:** two image builds are byte-identical in CI.
- **Update slots:** Ed25519-signed (`pharos-image`, `ed25519-compact`).
- **Boot medium:** checked by CRC-32 only.
- **Audit chain:** unkeyed SHA-256; its head is shown on the trusted console for the user to compare.

On the reference platform (D-044) the host's VM configuration is already in the trusted base (D-036).

**Options.**
1. *Where the device secret comes from:*
   - (a) a virtual TPM: QEMU's `tpm-crb` with `swtpm` on the host, a TPM 2.0 driver in the kernel, and the secret sealed to measured-boot PCRs;
   - (b) a per-VM key the host passes through QEMU's `fw_cfg`, read once by the kernel at boot, outside the disk image;
   - (c) a passphrase typed on the trusted console at each boot.
2. *Measured boot:*
   - (a) PCR measurements by the firmware, Limine, and the kernel into the vTPM, needing 1a;
   - (b) the kernel hashes its modules and the signed head carries those hashes, so a verifier compares them with the release's published hashes; together with Secure Boot (item 3), only a signed boot chain can sign heads.
3. *Secure Boot enforcement:* Pharos's own keys (PK, KEK, db) enrolled in an OVMF variable store shipped with the release, Limine signed with `sbsign`, the config hash enrolled, and path hashes. This is the chain #166 showed holds; it is not an alternative but a choice of who holds the db key.
   - (a) the maintainer, offline;
   - (b) a CI secret.
4. *The audit anchor:*
   - (a) an Ed25519 key derived from the device secret, held by `audit`, signing the chain head at each export and on `audit` in `trust`; its public key is printed once at enrollment, for the verifier;
   - (b) an HMAC over the head, which only a holder of the secret can check.
5. *Release artifacts:*
   - (a) a `SHA256SUMS` manifest signed with an Ed25519 release key, reusing `pharos-image`'s signing (`cargo xtask release sign`), the key held by the maintainer;
   - (b) Sigstore or minisign, an outside tool and service.

**Evaluation criteria.**
- Closes the anchor, slot-record, and boot-medium limits on the reference platform, or carries them with a reason.
- Least new trusted code, with no new dependency where one already in the tree does the work (AGENTS.md section 6).
- A verifier outside Pharos can check a trail.
- Unattended boot still works.
- Each mitigation has a test kernel and a throwaway branch that fails CI without it.

**Decision (the maintainer chose the recommendation, 2026-11-18).**
1. **The device secret is a per-VM key the host passes through QEMU's `fw_cfg` (1b).** The host is already trusted on the reference platform, and the kernel needs only a few port reads, not a TPM 2.0 stack. Whoever holds only the disk image cannot read the key. A virtual TPM (1a) is evaluated in a design note and kept for M8.1, where bare metal has a real TPM. A passphrase (1c) would break unattended boot.
2. **Measured boot: the kernel hashes its modules, and the signed head carries those hashes (2b).** A verifier compares them with the release's published hashes. With Secure Boot enforced, only a signed boot chain can sign heads. PCR sealing needs a TPM (M8.1).
3. **Secure Boot is enforced with Pharos's own keys, the db key held by the maintainer offline (3a).** CI's secrets cannot sign a boot chain.
4. **The audit anchor is an Ed25519 key derived from the device secret, held by `audit` (4a).** It signs the chain head at each export and on `audit`; its public key is printed once at enrollment, for the verifier. The slot record gets an HMAC-SHA256 from a second key derived from the same secret, since only `init` checks it.
5. **Release artifacts: a `SHA256SUMS` manifest signed with an Ed25519 release key held by the maintainer offline (5a).** It reuses `pharos-image`'s signing; no new tool or service.

**Consequences.**
- **The kernel gets one more secret.** The Meltdown and MDS check (D-044) already guards it. Its leaving the kernel is a design question for the M5.5 design: a derived key handed to `audit` and `init` only, by their manifests.
- **What the host must keep:** each VM's key file, and its OVMF variable store with Pharos's db key.
- **Two limits stay open:** a host that is not trusted, and PCR-sealed secrets (M8.1).
- **#217's export** writes the signed head defined here.

**Evidence.**
- `ed25519-compact` 2.6.0 already signs and verifies in `pharos-image`.
- `sbsign` and OVMF's Secure Boot firmware are on the development host.
- `swtpm` is not installed there (a package install, the maintainer's action).
- CI's reproducibility check compares two image builds.

### D-048: Audit-trail warnings, export, and rotation

- **Status:** Accepted
- **Needed by:** M5.5
- **Date accepted:** 2026-11-19 (issue #217)

**Context.** D-046 item 4 plans two things for M5.5: a warning on the trusted console as the audit trail fills, and, on the user's command, export of the trail with its signed head, then a new stream. Two facts shape the design:
- There is no channel from the VM to the host other than the disks and the network. The host already reads the trail from `store.img` with `cargo xtask store audit`.
- The audit service starts before `trust`, so it cannot hold `trust`'s endpoint. It can report to `init`, which already tells `trust` about service events.

**Options.**
1. *How an export reaches the host, and how the service knows it happened:*
   - (a) the host reads the store image with the VM stopped. `cargo xtask store export` checks every stream against its signed head, writes them into a directory, and prints a code (SHA-256 over each archived stream's boot, record count, and chain head). The user types `audit rotate <code>` on the trusted console. The service computes the same code from the store and frees those streams only if it matches;
   - (b) `audit export` copies the trail into a new namespace for the host to collect. That doubles the trail's disk use at the moment the store is full;
   - (c) the trail is streamed over the network to a collector on the host. That needs a collector, a destination policy, and network trust.
2. *How the warning reaches the trusted console:*
   - (a) a store request, `SPACE`, answered only for the audit namespace. The service reports each level it crosses to `init`, which passes it to `trust` as a `SERVICE` event built from fixed words;
   - (b) only in `HEAD`, shown at start and on `audit`.

**Evaluation criteria.** No record is dropped without the user's decision. No new device or namespace, and least new trusted code. The user is warned while the system runs. A verifier outside Pharos checks the archive and its link to the new stream.

**Decision (the maintainer chose the recommendation, 2026-11-19).**
1. **The host exports, and the user confirms with its code (1a).**
   - Only finished boots are archived: every stream before the current one. The current stream is never freed.
   - A rotation with no code, or one that does not match, is refused. The service never shows the code it expects, so the only way to get it is to export.
   - After freeing the streams, the service stores a `rotate` record that carries the code in the current stream; a full trail has no room for it before. `cargo xtask store audit --archive <export>` checks that this record matches the export. (Corrected 2026-11-20: this item first said the record came before freeing, which the implementation, #217, does not do.)
2. **The warning goes through `init` (2a)** at 80% and 95% of the space the trail may use. That space is its own blocks and objects plus what is still free, less the blocks the next commit's index needs, so 100% means the next append does not fit. Each level is reported once per boot.
   - The service offers the report with `try_send`, never a blocking `send`, because `init` calls the audit service too. It offers it again every 100 ms until `init` takes it.
   - `trust` prints `audit: the trail is <n>% full; export it on the host (cargo xtask store export), then audit rotate <code>`.

**Consequences.**
- Exporting needs the VM stopped, since the host reads `store.img`, and a reboot before rotating, since the current stream is never archived.
- Other namespaces learn nothing about the store's use from `SPACE`; it is refused to them.
- The archive's integrity rests on the signed heads (D-047), which the export checks before it writes anything.

**Evidence.** The issue's options (#217). The store already keeps each stream's chain head (`Info::head`); `STAT` gains it on the wire. The kernel's endpoints are synchronous (`ipc::send` blocks until a receiver takes the message), which rules out a blocking report from the audit service to `init`.

### D-049: The system keeps running after the boot check

- **Status:** Accepted
- **Needed by:** M5.5
- **Date accepted:** 2026-11-20 (issue #263)

**Context.** Since M2.2 the main kernel ends every boot the same way: it prints `PHAROS: boot ok`, writes QEMU's debug-exit port (status 33, D-009), and stops the CPU with interrupts off. That made the boot a test, but it also stops a booted release with its services: the trusted console never answers, and `audit rotate` (D-048) cannot be typed outside a test kernel. Found while writing the user guide (#260).

**Options.**
1. The kernel exits only when the host asks for a boot check, with a `fw_cfg` file `opt/org.pharos/boot-check`; otherwise it keeps running. xtask passes the file to every headless boot.
2. The kernel never exits after `boot ok`; the boot check passes on the serial marker and kills QEMU.
3. No change: v0.5 only boots and checks itself, and running is planned for Phase 6.

**Evaluation criteria.** A released image is usable as a system. Boot checks keep D-009's pass rule (status 33 and the marker). The image, and so its boot measurement, stays the same for both uses.

**Decision (the maintainer chose option 1, 2026-11-20).**
- The kernel reads the file once, right after the device key and before `init` starts (the `fw_cfg` selector is shared state). Present: after `boot ok` it exits as before. Absent: it prints `running: until the VM is stopped` and its boot task blocks forever; the services and the idle task run.
- Failures are unchanged: a boot failure or a panic still writes status 35 and halts.
- `cargo xtask run` and a user's own QEMU command do not pass the file.

**Consequences.**
- The host chooses; the file is outside the measured image. The host is trusted on the reference platform (D-036, D-044), and the file only decides whether the VM exits after a successful boot.
- `cargo xtask run` no longer ends by itself; the user stops QEMU. The store is crash-consistent, so stopping the VM loses at most what was not yet committed.
- A sixth boot check, without the file, requires the trusted console to answer after `boot ok`.

**Evidence.** A boot of the release with the user guide's QEMU command (2026-11-20): `trust` printed its start lines, then answered nothing typed; `kmain` ends in `halt()` (`cli; hlt`) after `qemu_exit`.

### D-050: A capability holds its parent, and chains are at most 16 long

- **Status:** Accepted
- **Needed by:** Phase 6 gate
- **Date accepted:** 2026-12-03 (issue #400)

**Context.** A parent recorded its children weakly and a child held nothing, so a capability in the middle of a chain was freed when its handle was deleted or its process ended, and everything derived from it escaped a revoke from above. Found by #400: the attempt capabilities a runtime mints hang under its endpoint capability, which ends with the runtime, so `init` could not revoke them after `stop all`, and the guest waited out the bridge's 129.25 s call limit.

**Options.**
1. Each capability holds its parent (a strong link), with a depth limit so one handle cannot keep an unbounded chain alive.
2. The kernel revokes everything derived from a process's capabilities when it ends: broad (every capability a process passed on, memory shares included, would die with it).
3. No kernel change: the bridge probes the runtime while a call waits.

**Evaluation criteria.** Revocation reaches every descendant, as capabilities.md promises; bounded kernel memory and stack; no change in meaning for capabilities a live process passed on.

**Decision (the maintainer chose option 1, 2026-12-03).**
- A child holds its parent; the parent's list of children stays weak.
- At most 16 derivations from an original (`cap::MAX_DEPTH`); past it, deriving is refused with `TOO_LARGE`. The deepest chain in the test kernels is 4 (37 kernels run with a temporary panic past 4).
- `init` grants each runtime start its endpoint through a handle derived for that start, and revokes it when the runtime ends.

**Consequences.**
- A revoke reaches every descendant, whatever was deleted or ended between. A middle capability's memory is kept while a descendant lives: at most 16 per held handle.
- Dropping a chain recurses once per level, at most 16 small frames on the kernel stack.
- A call already blocked when its capability is revoked still waits out its timeout (#401).

**Evidence.** A host test in `cap.rs` (a revoke past a dropped middle capability) fails without the link; the `demo` kernel's check that the guest is told within 10 s of `stop all` fails without it and passes with it (about 0.4 s).
