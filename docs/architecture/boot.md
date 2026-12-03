# Boot design

## 1. Status

- **Design:** Accepted (2026-10-26), based on decisions [D-001, D-002, D-003](../project/decision-log.md#accepted-decisions-m21).
- **Recovery and updates (M4.3, D-028, #161):** design **approved** (2026-11-06); [part 8](#8-recovery-and-updates-m43-d-028) is **implemented** except updates (#165), which are **planned**: signed images (#162: `crates/pharos-image`, `cargo xtask image sign`), booting from a slot with fallback (#163), and safe mode and recovery (#164).
- **Implementation:** Implemented in [M2.2](../project/implementation-roadmap.md#m22--minimal-bootable-x86-64-kernel) and [M2.3](../project/implementation-roadmap.md#m23--early-serial-output-and-qemu-boot-validation); the kernel boots on UEFI and BIOS and CI checks it. A throwaway prototype validated this design first ([evidence](boot-evaluation.md#prototype-evidence-3)). Exceptions and interrupts: [interrupts.md](interrupts.md).

## 2. Context

The kernel needs a reproducible way to be built, packaged, and started on x86-64 machines, first in QEMU. Constraints from the [vision](../project/vision.md) and [AGENTS.md](../../AGENTS.md): stable Rust, minimal `unsafe`, a small trusted computing base, reproducible builds, and no root privileges to build or test. The options were compared in the [boot evaluation](boot-evaluation.md).

## 3. Design

### Boot flow

```text
firmware (UEFI: OVMF / BIOS: SeaBIOS)
  └─ Limine (pinned release; BOOTX64.EFI or limine-bios.sys)
       ├─ reads boot/limine/limine.conf
       ├─ loads boot/kernel (ELF) at 0xffffffff80000000
       ├─ loads each module in boot/modules/ (M2.8: the filesystem image `root`)
       ├─ answers the kernel's Limine requests (memory map, HHDM, ...)
       └─ jumps to the kernel entry point in 64-bit long mode
            └─ kernel: set up serial, read boot info, continue initialization
```

The same flow as `kmain` runs it (`kernel/src/main.rs`), from the firmware to `init`'s report. A failed check halts through `fail`, and so does a report with a failed service or none within 75 s:

```mermaid
---
config:
  theme: base
  themeVariables:
    fontFamily: "trebuchet ms, verdana, arial, sans-serif"
    fontSize: 15px
    lineColor: "#57606a"
    edgeLabelBackground: "#ffffff"
    clusterBkg: "#f6f8fa"
    clusterBorder: "#d0d7de"
  flowchart:
    curve: step
    nodeSpacing: 30
    rankSpacing: 55
    padding: 18
    wrappingWidth: 420
---
flowchart TB
    subgraph fwg["Firmware"]
        direction LR
        fw["<b>UEFI or BIOS</b><br/>OVMF · SeaBIOS"]
        limine["<b>Limine</b><br/>kernel · modules"]
        fw -->|load| limine
    end

    subgraph kern["Kernel init: kmain&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;"]
        direction TB
        k1["<b>CPU setup</b><br/>GDT · IDT · cpu::check"]
        k2["<b>memory</b><br/>frames · page tables"]
        k3["<b>reclaim</b><br/>measure · heap"]
        k4["<b>devices</b><br/>root · IOMMU · PCI"]
        k1 --> k2
        k2 --> k3
        k3 --> k4
    end

    subgraph user["User space&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;"]
        direction LR
        init["<b>init</b><br/>starts the services"]
        ok["<b>boot ok</b><br/>all ready"]
        init -->|REPORT| ok
    end

    failed["<b>boot failed</b><br/>fail() halts"]

    fwg -->|"jump to kmain"| kern
    kern -->|"spawn init"| user
    kern -->|"check fails"| failed
    user --> failed

    classDef kernel fill:#4a148c,color:#fff,stroke:#38006b,stroke-width:1px
    classDef service fill:#1f4e79,color:#fff,stroke:#163a5c,stroke-width:1px
    classDef trust fill:#2e7d32,color:#fff,stroke:#1f5a23,stroke-width:1px
    classDef untrusted fill:#ef6c00,color:#fff,stroke:#b53d00,stroke-width:1px
    classDef external fill:#757575,color:#fff,stroke:#4f4f4f,stroke-width:1px
    class k1,k2,k3,k4,ok,failed kernel
    class init service
    class fw,limine external
    linkStyle default stroke-width:1.5px
```

### Kernel entry contract (Limine protocol, base revision 6)

- **CPU state:** 64-bit long mode with paging, PAE, write protection, and NX (if available) enabled; interrupts disabled (`RFLAGS = 0x2`); no IDT, TSS, or LDT; legacy PIC IRQs masked; kernel segments mapped in the higher half. Limine's GDT and boot stack live in bootloader-reclaimable memory, so `kmain` first switches to the kernel's own stack, which has an unmapped guard page below it (implemented, issue #22), then loads its own GDT and TSS (issue #20; `arch::x86_64::gdt`) and its IDT for CPU exceptions (issue #21; `arch::x86_64::idt`). After building its frame allocator it switches to its own page tables (issue #27; [memory.md](memory.md)), so Limine's page tables are no longer used either.
- **Requests:** the kernel declares requests as statics in `.limine_requests` sections, between the start and end markers. Required in M2.2: base revision, memory map, HHDM. Bootloader info and firmware type are optional but useful for diagnostics. Since #241 the RSDP too (a direct-map address since base revision 4): `kmain` keeps its physical address before the reclaim and reads the ACPI tables after it ([iommu.md](iommu.md)).
- **CPU check (#237, D-044):** right after the stack switch, the GDT and IDT, and the banner, and before the revision check, the kernel reads CPUID (the vendor, the hypervisor signature) and, when CPUID.7.EDX bit 29 says it exists, `IA32_ARCH_CAPABILITIES`. It continues only under QEMU's TCG, on AMD or Hygon, or on Intel reporting `RDCL_NO` and `MDS_NO`; anything else fails the boot with `this CPU may leak kernel memory to processes (D-044): <what is missing>`, since every address space maps the kernel half and there is no KPTI. The rule is `pharos_kernel::cpu::check`, host-tested; the reading is `arch::x86_64::cpu_identity`.
- **IOMMU (#242, D-044):** after the filesystem mounts and before PCI enumeration, the kernel finds the DMAR table and turns translation on in every VT-d unit, from an empty root table: no device reaches memory until it is attached ([iommu.md](iommu.md)). No DMAR fails the boot with `no IOMMU (DMAR) found; drivers cannot be isolated (D-044)`; a malformed DMAR, reserved regions, or a unit that will not translate fail it too.
- **Device key (#255, D-047):** next, the kernel reads the 32-byte device secret from the `fw_cfg` file `opt/org.pharos/device-key`, which the host passes. Without it, or with a file of another size, the boot fails with `no device key (opt/org.pharos/device-key, D-047)` ([release-integrity.md](release-integrity.md)). `init` gets one `Key` capability per purpose after its other boot capabilities.
- **Revision check:** the kernel must verify that the base-revision tag's third value was set to 0. If not, it reports an error and halts, instead of running with a protocol it did not ask for.
- **Responses:** valid only until the kernel reclaims bootloader memory (issue #28; after that the kernel uses its own copy of the memory map and of the module list). `kmain` borrows them from a `BootMemory` token that the reclaim consumes, so using one afterwards does not compile (#223; [memory.md](memory.md#reclaiming-bootloader-memory)). Read with volatile loads, because the bootloader writes them outside the compiler's view. A missing response is an error the kernel reports, not undefined behaviour.

### Protocol structures

Written in the project from the 0BSD Limine specification (decision D-001), not taken from the `limine` crate. They live in one module, each structure documented with its specification section. Adopting a newer base revision is a deliberate change: update the structures, read the spec's revision changes, and run the boot tests.

### Target and linking

- Target `x86_64-unknown-none` on stable Rust: `kernel` code model, no red zone, soft-float by default.
- `-C relocation-model=static`, set under `[target.x86_64-unknown-none]` in `.cargo/config.toml` so host builds are unaffected.
- A project linker script: base `0xffffffff80000000`; separate page-aligned load segments for requests (RW), text (RX), rodata (R), and data/bss (RW); `KEEP` for the request sections; discard `.eh_frame` and notes.

### Image

A hybrid BIOS/UEFI ISO:

```text
boot/kernel                     kernel ELF
boot/limine/limine.conf         one entry: protocol limine, path boot():/boot/kernel,
                                plus module_path/module_string per module
boot/modules/root               filesystem image packed from kernel/root/ (storage.md)
boot/limine/limine-bios.sys     Limine BIOS stage
boot/limine/limine-bios-cd.bin  BIOS El Torito image
boot/limine/limine-uefi-cd.bin  UEFI El Torito image
EFI/BOOT/BOOTX64.EFI            Limine UEFI application
```

Test-kernel images (`cargo xtask runner`, and `image`/`run --kernel`) carry the test modules instead of `root`: `pattern` and `odd`, with contents the test kernels know. The kernel records the modules before bootloader memory is reclaimed, since Limine's module list lives there ([storage.md](storage.md)).

Built with `xorriso -as mkisofs` (BIOS and EFI El Torito entries, protective MBR), then `limine bios-install`. File timestamps are set to a fixed `SOURCE_DATE_EPOCH` before `xorriso` runs, so images are byte-identical across builds: the variable if set, else the source commit's time (since #276; before, a fixed 2025-10-26), which is also the kernel's clock floor ([tls.md](tls.md#time)).

### Build tool (`xtask`)

A host Rust crate (`xtask/`, standard library only) run as `cargo xtask <command>` through an alias in `.cargo/config.toml`.

| Command | Status | Does |
| --- | --- | --- |
| `build` | Implemented (#10) | Build `pharos-kernel` for `x86_64-unknown-none` (release) |
| `image [--kernel <ELF>]` | Implemented (#10) | Fetch and verify the pinned Limine release if needed, then assemble `target/xtask/image/pharos.iso`. Uses the built kernel unless `--kernel` is given |
| `run [--bios] [--gdb] [--kernel <ELF>]` | Implemented (#12; `--kernel` in #24) | Build, make the image, and boot it in QEMU (OVMF by default, SeaBIOS with `--bios`) with serial on the terminal and `isa-debug-exit` attached. Since M2.9 every run also attaches a read-only virtio-blk disk (`disk.img` next to the ISO: the `fs-good` test image) and, since #62, one network card: modern virtio-net on user-mode networking (`-nic none -netdev user,id=net0 -device virtio-net-pci,netdev=net0,disable-legacy=on`), with no other card. The system keeps running after `PHAROS: boot ok` until QEMU is stopped; fails if the kernel reports a failure (D-049, #263). `--gdb` waits for GDB on `localhost:1234`; `--kernel` boots the given ELF (for example a test kernel) instead of building the kernel |
| `test [--timeout <SECS>]` | Implemented (#14, #16) | Boot check under UEFI and BIOS headless (marker `PHAROS: boot ok`, printed only after `init` reports that every boot service succeeded, since #61), then every test kernel through `cargo test -p pharos-kernel --target x86_64-unknown-none --test '*'` (marker `PHAROS: tests ok`). Pass = QEMU status 33 and the marker, within 60 s per boot by default. Serial logs in `target/xtask/logs/`; the end of the log is printed on failure |
| `runner <ELF>` | Implemented (#16) | Cargo `runner` for `x86_64-unknown-none` (`.cargo/config.toml`): wrap one test kernel in its own image under `target/xtask/runner/<name>/` and boot it headless under UEFI. The time limit comes from `cargo xtask test --timeout` via `PHAROS_TEST_TIMEOUT` |

`image` downloads `limine-binary.tar.xz` with `curl` into `target/xtask/limine-<version>/`, checks it with `sha256sum` against the SHA-256 pinned in `xtask/src/main.rs`, unpacks it with `tar`, and compiles the `limine` host tool with `cc`. A cached archive with the wrong hash, or a fresh download with the wrong hash, stops the build with an error; a bad download is deleted. The ISO also contains Limine's `LICENSE` (`boot/limine/LICENSE`) to meet its BSD-2-Clause notice requirement.

`xtask` runs external tools (`cargo`, `curl`, `sha256sum`, `tar`, `cc`, `xorriso`, and later `qemu-system-x86_64`) and writes only under `target/`. It adds no third-party crates. The `pharos` CLI keeps its read-only scope.

#### Updating the Limine pin

Maintainers only, as a deliberate change:

1. Download `limine-binary.tar.xz` and `limine-binary.tar.xz.sig` for the new version from the official release page (<https://github.com/limine-bootloader/limine/releases>).
2. Verify the signature in a temporary keyring with the maintainer key registered on GitHub (`curl -s https://github.com/mintsuki.gpg | gpg --import`), and check that its fingerprint is `05D2 9860 D0A0 668A AEFB 9D69 1F3C 021B ECA2 3821`. If the key changed, find out why before continuing.
3. Check that the archive's SHA-256 matches the digest GitHub shows for the asset.
4. Update `LIMINE_VERSION` and `LIMINE_SHA256` in `xtask/src/main.rs`, read Limine's changelog for protocol changes, and run the boot tests on UEFI and BIOS.
5. Record the update in `CHANGELOG.md`.

### Workspace layout

The kernel stays the `pharos-kernel` workspace member. In place since issue #9:

- the root `Cargo.toml` sets `default-members` without the kernel;
- host checks in CI, `scripts/check.sh`, and the docs use `--workspace --exclude pharos-kernel` (and, since M2.9, `--exclude pharos-programs`, the bare-metal user programs);
- the kernel (library, binary, and test kernels) is linted with `cargo clippy -p pharos-kernel --target x86_64-unknown-none --lib --bins --test '*' -- -D warnings`, and its library logic is unit-tested on the host with `cargo test -p pharos-kernel --lib`;
- `rust-toolchain.toml` lists `targets = ["x86_64-unknown-none"]`, and `.cargo/config.toml` sets `relocation-model=static` for that target only.

Editors: rust-analyzer's on-save check runs `scripts/ra-check.sh` (set in `.vscode/settings.json`), which mirrors the CI split. Its default `cargo clippy --workspace` would build the kernel for the host and report false errors. The hardware layer (`arch`) compiles on any x86-64 build so rust-analyzer can resolve it on an x86-64 host (#9).

Since issue #11: `cargo xtask build` builds the kernel binary. The kernel crate has its own lint table instead of inheriting `unsafe_code = "forbid"` (P-001): `unsafe_code = "deny"`, allowed only in `arch::x86_64` (and its submodules) and `limine`, plus Clippy's `undocumented_unsafe_blocks = "deny"`. The crate has a library (host-testable logic and the hardware layer) and a binary (entry point and Limine requests); `build.rs` passes `linker.ld` to the binary only when building for `x86_64-unknown-none`.

## 4. Security

- **Trust:** the firmware and Limine are part of the boot trusted computing base, but neither is project code. Limine is pinned to an exact release. `xtask` checks it against a SHA-256 committed in the repository. Whoever updates the pin also verifies the GPG signature by Limine's maintainer (key `05D2 9860 D0A0 668A AEFB 9D69 1F3C 021B ECA2 3821`).
- **Untrusted input:** boot information comes from the bootloader. The kernel checks the base revision and the presence of each required response, and treats counts and pointers as bounded by the protocol's guarantees. Further validation (for example, overlapping memory-map entries) is part of M2.5.
- **`unsafe`:** needed for port I/O, reading bootloader-written memory, and dereferencing response pointers. Kept in small, documented functions.
- **Secure Boot (#258, implemented):** every image's `limine.conf` has a BLAKE2b hash on each path, and its own hash is enrolled into Limine; a release built with `cargo xtask release --secure-boot <KEYDIR>` has Limine signed with the `db` key and ships the variable store `OVMF_VARS_4M.pharos.fd` ([release-integrity.md](release-integrity.md#5-secure-boot-258)). Measured boot: the kernel hashes what it booted into every audit head (#256). Evaluated in M4.3 ([Secure Boot evaluation](boot-evaluation.md#secure-boot-evaluation-166-d-028), #166): with path hashes, an enrolled config hash, and a signed Limine, in that order, the image boots under OVMF with Secure Boot on and a changed kernel, module, or config is refused; a signed Limine without the config hash checks nothing.
- **Licensing:** boot images contain Limine binaries (BSD-2-Clause). Images that are distributed must include Limine's license notice.

## 5. Testing

- **M2.2 (done):** `cargo xtask run` and `cargo xtask run --bios` boot the kernel, which signals success through `isa-debug-exit` (QEMU exit status 33) or failure (35). The kernel writes to that port only when CPUID reports a hypervisor, so real hardware never sees it.
- **M2.3 (D-009 accepted):** `cargo xtask test` runs the boot check headless under UEFI and BIOS, then every test kernel in `kernel/tests/` under UEFI. A boot passes only with QEMU status 33 and its serial marker (`PHAROS: boot ok` or `PHAROS: tests ok`), within 60 seconds. OVMF writes its own output to serial first, so the marker is searched for, not matched against the whole log. Logs go to `target/xtask/logs/`, and their end is printed on failure.
- **CI:** the `qemu` job (Ubuntu 24.04 runner) installs QEMU, OVMF, and xorriso, runs `cargo xtask test`, then builds the ISO twice and compares SHA-256 hashes (D-009). It uploads no artifacts; failing serial logs are printed in the job output.
- **Host checks:** remain `cargo fmt`, Clippy, and tests with `--exclude pharos-kernel`.

## 6. Alternatives

See the [boot evaluation](boot-evaluation.md#d-001--bootloader-and-boot-protocol). In short: GRUB/Multiboot2 (needs a 32-bit trampoline; GPL-3.0; it remains the fallback protocol), the `bootloader` crate (needs nightly Rust for images), a custom UEFI loader (largest code and maintenance cost, UEFI only), FAT disk images (needs extra tools; no benefit for QEMU), and a separate kernel workspace (fallback if rust-analyzer handles the member poorly).

## 7. Open questions

- Exact QEMU automation and exit signalling for CI: decision D-009, needed by M2.3. The prototype's `isa-debug-exit` plus serial marker approach is the leading candidate.
- Framebuffer use for early output: not needed until a later milestone; serial is the primary channel.

## 8. Recovery and updates (M4.3, D-028)

**Partly implemented:** signed images (#162), `fs_mount` and booting from a slot with fallback (#163), recovery and safe mode (#164), and updates staged from the host or proposed by an agent, approved on the trusted console, applied, and rolled back (#165). Design approved (#161, 2026-11-06). It follows [D-028](../project/decision-log.md#d-028-boot-recovery-known-good-images-and-signed-updates): an update replaces only the root image; a factory image on the boot medium is always the fallback; `init` verifies and selects; signature and the user's yes before an update is applied.

### Images

| Image | Where | Written by | Holds |
| --- | --- | --- | --- |
| Factory | the boot medium: module `root`, and a second, identical copy as module `recovery` | the build only | every program and table (today's root image) |
| Slot A, slot B | store namespace `system`, files `a` and `b` | `init`, after the user approved | a signed root image |
| Incoming | store namespace `incoming`, files by name | the host tool, or the runtime for an agent's proposal | signed root images not yet approved |

- **The kernel** mounts `root`; if it fails its checks, it mounts `recovery` and tells `init` (mode `recovery`). Only if both fail does the boot stop (`no root filesystem`). The second copy guards against one damaged file, not a damaged medium. A mode from the command line (below) is passed to `init` as its `spawn` argument.
- **Always from the factory image:** `init`, the storage service, and `trust`. A slot cannot break the code that falls back or the trusted path. Every other service, and the policy tables and manifests they read (`Object::Root`), come from the selected image.

### Signed image format

A slot or incoming file is a 128-byte header followed by a `pharos-fs` image (at most 16 MiB):

| Offset | Size | Field |
| --- | --- | --- |
| 0 | 8 | magic `PHAROSIM` |
| 8 | 4 | header version, 1 |
| 12 | 4 | reserved, zero |
| 16 | 8 | image version (u64, from the build; strictly increasing per release) |
| 24 | 8 | image length in bytes |
| 32 | 32 | SHA-256 of the image |
| 64 | 64 | Ed25519 signature of bytes 0–63 |

- **Verification** (new crate `crates/pharos-image`, `no_std`, `unsafe` forbidden): every field checked, the length against the file, the SHA-256 recomputed (the `pharos-store` implementation), the signature checked with `ed25519-compact` (verify only, `default-features = false`) against one public key compiled into the factory `init`. Any failure is a typed error; it never panics; fuzzed on the host. The kernel then runs the existing `pharos-fs` checks on the mount.
- **Implemented (#162).** `pharos_image::verify(file, key, min_version)` checks in this order: length of the header, magic, header version, reserved, length over 16 MiB, length against the file, signature, SHA-256, version; each refusal is an `Error` with a short `reason()`.
- **Dependency review (#162, AGENTS.md section 6):** `ed25519-compact` 2.6.0, MIT (compatible with Apache-2.0), by Frank Denis, maintained (releases through 2026); with `default-features = false` it has no dependencies, so the transitive count is 0. It has one `unsafe` block, a volatile write that wipes key memory. Its signing code is compiled too, but only the host (`xtask`) calls `pharos_image::sign`. An RFC 8032 test vector pins its output.
- **Signing on the host:** `cargo xtask image sign <IMAGE> <OUT> --version <N> [--key <FILE>]` writes the header and the image to `OUT`, checks the result with `verify`, and prints the public key. `FILE` holds an Ed25519 seed as 64 hex digits; without `--key`, the test key. No private key is in the repository. Release keys stay with the maintainer, offline. Test images are signed with a key `xtask` generates under `target/xtask/keys/` (`test.key`, `test.pub`) on first use, from `/dev/urandom`; test kernels' `init` is built with that public key (an environment variable read at build time, `PHAROS_IMAGE_KEY`; the default build without it trusts no key, so every slot is refused and the factory image runs).
- **Versions:** an incoming image is accepted only if its version is higher than every slot's that is `good`. **Changed (#167, M4.3 review F2):** higher than every version a slot records (`bad`, `trying`, and `staged` too) and than the factory image's, `PHAROS_IMAGE_VERSION` when `init` is built (0 without it), so the floor holds with no slot `good`. Booting an existing slot needs no version check: it was checked when it was staged. So a rollback to the previous slot is allowed and an older image cannot be installed again.

### The slot record

One file, `system/state` (each write is one store commit, so it is always old or new, D-017): magic, format version, `active` (A, B, or none), a one-shot `next` mode (normal, safe, recovery), and per slot its state (`empty`, `staged`, `trying`, `good`, `bad`), its version, its SHA-256, and its attempts (u8). CRC-32 over the record. A missing or corrupt record is treated as no slots (factory), reported and audited, and rewritten empty.

### Boot flow in `init`

1. Start the storage service and `trust` from the factory image.
2. Read the mode: the kernel's (command line, or `recovery` after a bad `root`), else the record's `next`, which is cleared. `recovery` skips the slots.
3. Pick a candidate: the active slot if it is `good`, or `trying` with fewer than 3 attempts; else the other slot if `good`; else the factory image. A slot at 3 attempts becomes `bad`.
4. Write the attempt (`trying`, attempts + 1) **before** using the slot, so a crash, a hang, or a kernel fault during it counts on the next boot.
5. Read the slot into a buffer attached to the store, verify it (`pharos-image`), and mount it with `fs_mount` (below). A slot that fails becomes `bad` at once; go to 3.
6. Start the remaining services from the mounted image, as today (D-026 policies).
7. **Ready** (D-026) within 20 s of the first slot service starting: the slot becomes `good` with attempts 0 and `active`. Otherwise, or if a boot service failed after its restarts: stop every slot service (`process_stop`), count the attempt, and go to 3 **in place**, without a reboot. The factory image is the last candidate; if it is not ready either, `init` reports the failure as today.
8. Report to the kernel `[ready, failed, image]` (image: 0 factory, 1 A, 2 B, 3 recovery copy). The kernel waits up to 75 s (30 s before), enough for two slots and the factory image.

Every step is an audit record (`system` action: candidate, verified or refused with the reason, ready, fallback, mode) once the audit service runs, and a `trust` line from structured fields: `system: slot A version 7 failed (not ready in 20 s), trying factory`. Records before the audit service starts are kept and sent when it is ready, as today.

**Implemented (#163),** with the boot table (argument 0; the test tables run from the root as before). Where it differs from the steps above:

- **Code:** the record and the choice of candidate are `pharos_image::slots` (`Record`, `candidate`, `attempt`, `refuse`, `ready`), host-tested, so `xtask` writes test records with the same code; `init`'s store client is `user/programs/src/bin/init/system.rs`; the reasons it reports are `pharos_programs::system::Refusal`.
- **Record layout:** magic `PHAROSSR`, format version 2, active (0 none, 1 A, 2 B), next mode, 2 reserved bytes, then per slot 48 bytes (state, attempts, 6 reserved, version, SHA-256), and an HMAC-SHA256 of the first 112 bytes under the `SlotRecord` key, which the kernel derives from the device secret (#257, D-047, [release-integrity.md](release-integrity.md)): 144 bytes. Any wrong field or MAC is corrupt, and so is a version 1 record (a CRC-32 in place of the MAC). Without the key, `init` treats the record as unreadable. A missing record is reported and left missing; a corrupt one is reported and rewritten empty.
- **Namespace `system`** is reached on `init`'s own unbadged storage capability: the store maps badge 0, which the table rules give no service, to it (no new namespace number).
- **Step 1:** the storage service starts first, from the factory image; `trust`'s program comes from the factory image too, but it starts in table order, after the audit and knowledge services it needs, and keeps running across a fallback.
- **Step 2:** modes are #164 (below).
- **Step 3:** the other slot is a candidate if `good` or `trying` with attempts left (not only `good`), so a rollback target that once failed to start is not lost before it is bad. A slot that was tried in this boot is not tried again in it; attempts count across boots. A slot at 3 attempts becomes `bad` when it is passed over, and that is written.
- **Step 5:** `init` reads the slot through one 16 MiB + 4 KiB buffer, copies it to its heap, verifies it with the key it was built with (none: `no key to verify it with`), checks the SHA-256 against the record's (`not the image the record names`), and mounts from the buffer at offset 128. **Changed (#167, M4.3 review F3):** once the file is read, `init` revokes the store's capability on the buffer (the kernel ends the store's mapping before `revoke` returns) and attaches it again only at the next request that needs it, so between the check and the mount (or the slot write) only `init` can change the bytes.
- **Step 7:** the deadline covers starting every service; a service given up earlier ends the attempt at once. Stopped services are waited for (up to 1 s) so the next image's drivers find their devices free.
- **Reporting:** `init: system: <detail>` on the debug console, a `system` audit record (action 20, actor `init`), and `trust`'s event `IMAGE` (`pharos_proto::trust::image`: running, refused with a reason code, not ready), shown as `system: running slot B`, `system: slot A refused: bad signature`, `system: slot A not ready within 20 s; its services stopped`. `trust` sees only what happens while it runs. The kernel prints `services: 8 ready, 0 failed, from slot B`.
- **Tested** by the host tests of `pharos_image::slots` (every state to its candidate, attempts counted and used up, any changed byte of the record refused, 100,000 mutated records) and the `recovery` test kernel (below). Mutations caught: the attempt not written before the slot is used (`never-ready-2`), and a slot mounted without verification (`corrupt`).

`init`'s boot with the boot table, as `init` runs it (`boot_image`, `boot_slots`, `boot_factory`, and `main` in `user/programs/src/bin/init.rs`). The store and `trust` always come from the factory image, and recovery mode skips the slots:

```mermaid
---
config:
  theme: base
  themeVariables:
    fontFamily: "trebuchet ms, verdana, arial, sans-serif"
    fontSize: 15px
    primaryColor: "#1f4e79"
    primaryTextColor: "#24292f"
    actorBkg: "#1f4e79"
    actorBorder: "#163a5c"
    actorTextColor: "#ffffff"
    actorLineColor: "#57606a"
    primaryBorderColor: "#163a5c"
    lineColor: "#57606a"
    signalColor: "#24292f"
    signalTextColor: "#24292f"
    noteBkgColor: "#fff8c5"
    noteTextColor: "#24292f"
    noteBorderColor: "#d4a72c"
    labelBoxBkgColor: "#f6f8fa"
    labelBoxBorderColor: "#d0d7de"
    labelTextColor: "#24292f"
    loopTextColor: "#24292f"
    activationBkgColor: "#ddf4ff"
  sequence:
    mirrorActors: false
    actorMargin: 70
    boxMargin: 12
    messageMargin: 42
    noteMargin: 12
    wrap: true
    width: 170
---
sequenceDiagram
    autonumber
    box rgb(237,233,254) Kernel
        participant K as Kernel
    end
    box rgb(219,234,254) Services
        participant I as init
        participant S as store
        participant Svc as other services
    end
    box rgb(220,252,231) Trust
        participant T as trust
    end

    K->>I: spawn bin/init
    Note over K,I: argument: table · mode
    I->>S: spawn bin/store
    S-->>I: ready
    I->>S: read system/state
    Note over I: take_mode · candidate
    loop each candidate slot
        I->>S: write the attempt
        I->>K: fs_mount(slot)
        I->>Svc: spawn_with each
        I->>S: write slot good, if ready
        Note over I,Svc: not ready in 20 s: process_stop, next slot
    end
    Note over I: no slot ready
    I->>Svc: start factory image
    I->>T: SERVICE Ready
    Note over T: system ready: N services
    I->>K: send(REPORT)
    Note over K: PHAROS: boot ok
```

### The kernel call `fs_mount`

| No. | Call | Arguments | Result | Capability needed |
| --- | --- | --- | --- | --- |
| 27 | `fs_mount` | filesystem handle, `Memory` handle, offset, length (≤ 16 MiB) | new filesystem handle (`READ`, `GRANT`) | filesystem `MOUNT` (new right, `1 << 10`); memory `READ` |

- The kernel **copies** the range into frames it owns (charged to the caller's page limit), then mounts the copy with `pharos_fs::Image::mount`, so the caller cannot change the bytes after the checks. The copy is mapped nowhere in user space and freed when the last capability on it goes.
- **Only `init` holds `MOUNT`:** the kernel gives it on `init`'s root capability; every `Give(Root, …)` in `pharos-services` is `READ` only (an existing rule), so the capability audit (D-027) fails if any service gets `MOUNT`.
- At most two mounted images at once besides the boot modules (`NO_MEMORY` past that); `TOO_LARGE` over 16 MiB; a failed check is the new error `BAD_IMAGE` (13) with nothing kept. The fuzz test of `syscall::decode` covers it. No new `unsafe`: the copy uses the existing `mm::raw` frame slices.
- **Implemented (#163, the kernel part).** `fs::Disk` is a boot module or a `fs::Copy`; the copy's frames are mapped in an address space of its own that no process runs in, and every byte goes in and out through the existing safe `read_user` (the source frames are mapped there one page at a time while they are read), so no new `unsafe` (not `mm::raw`, as planned above: it has no slices of arbitrary frames). The copy's pages and tables are charged to the caller until the copy is freed (`process::Charge`, #167, M4.3 review F1; until #167 the charge lasted until the caller ended, so each in-place switch used up part of `init`'s limit); a failed mount gives them back at once. The offset may be any byte (a slot's image starts after its 128-byte header). The `fsmount` test kernel runs the cases in the table below; removing the `MOUNT` check fails it.

### Recovery and safe mode

| Mode | Runs | Entered |
| --- | --- | --- |
| Normal | the selected image, everything | default |
| Safe | the selected image, every boot service except the agent runtime | Limine entry `Pharos OS (safe mode)` (`cmdline: safe`); `trust` command `safe` for the next boot |
| Recovery | the factory image, safe mode, slots ignored | Limine entry `Pharos OS (recovery)` (`cmdline: recovery`); `trust` command `recovery` for the next boot; automatically when `root` fails and `recovery` mounts, or when no candidate reaches ready |

- **Release images** get `timeout: 3` with the three entries; test images keep `timeout: 0` and boot one entry with the mode they test. The kernel reads the command line through the Limine executable command line request (a new structure in `limine.rs`); anything other than empty, `safe`, or `recovery` is reported and treated as normal.
- **Ready in safe mode and recovery** means every service started; the agent platform is reported as not started.
- **`stop all`** and every `trust` command work in every mode; `trust` and `init` never come from a slot.

**Implemented (#164).** Where it differs from the above, or adds to it:

- **Kernel:** the mode is read before bootloader memory is reclaimed (`boot_info::boot_mode`, host-tested) and passed in `init`'s argument, bits 8 and up (bits 0–7 still select the table): 0 normal, 1 safe, 2 recovery, 3 recovery because `root` failed and the copy runs. `fs::mount_root` mounts `recovery` when `root` fails and says why. The kernel prints `mode: safe (from the command line)`, and the report is `[ready, failed, image, mode]` (image 3: the recovery copy), shown as `services: 7 ready, 0 failed, from the factory image, recovery mode`.
- **Choosing the mode** (`Record::take_mode`, host-tested): the kernel's mode if it is not normal; else the record's `next`, which is cleared and written at once, before any slot is tried. A record that cannot be read is never written in this boot, so `safe` and `recovery` then answer that it cannot be written.
- **Safe mode:** the agent runtime gets the new state `off` (`services: agents off (safe mode), …`, `init: agents not started: safe mode`), counted neither ready nor failed; ready means every other service is. Nothing depends on the runtime, so nothing else is skipped.
- **"No candidate reaches ready"** means the factory image is not ready in normal mode: its services are stopped (`init: system: factory image not ready; its services stopped; recovery mode`) and it starts again in recovery, in place. In safe mode or recovery that already happened, so the failure is reported as before.
- **`trust`:** a `MODE` image event after the boot (`system: safe mode: the agent runtime is not started`). `system` asks `init` with `SYSTEM` (`pharos_proto::service`) and shows `system: <mode> mode, running <image>, active slot <A, B, or none>`, then per slot `system: slot A good, version 7, attempts 0, sha256 <16 hex>` or `system: slot B empty`; no incoming count yet (#165). `safe` and `recovery` send `NEXT`; `init` writes `next` (a `system` audit record, `next boot: safe mode (asked on the trusted path)`) and `trust` shows `next boot: safe mode` and records the user's command (action `system`). The mode applies once; there is no command to clear it before the boot.
- **Images:** `cargo xtask image` and `run` write the three entries with `timeout: 3`; the test runner writes one entry with the tested command line.

### Updates

1. **Staging.** An image reaches `incoming` from the host (`cargo xtask store build` with an `incoming/` directory, as for models) or from an agent: a new runtime permission, `update propose`, lets an agent call a new runtime operation `PROPOSE` naming one of its data files; the runtime copies it to `incoming/<agent>-<n>` (the runtime gains `WRITE` on `incoming` only) and audits it. A proposal does nothing else.
2. **Review.** `trust` command `update`: `trust` asks `init` (on its report capability, as for `services`); `init` verifies each incoming image and answers from fields; `trust` shows `approve #<n>: update to version <v> (sha256 <first 16 hex>, from <agent or host>, now <v> on slot A)? (yes <n> / no <n>)`. An image that fails verification is shown as refused with the reason, never offered.
3. **Apply.** On `yes`, `init` copies the image into the slot that is not `active` (`staged`), deletes the incoming file, and tries it at once in place (steps 4–7 above, on the staged slot). Ready: it becomes `active` and `good`; the other slot keeps the previous image as the rollback target. Not ready: the slot becomes `bad`, the previous slot's services start again, and `trust` shows `update to version <v> failed, rolled back to <v'>`. `no`, no answer in 60 s, or `trust` unreachable mean no; the incoming file is deleted.
4. **Rollback by the user:** `trust` command `rollback` marks the active slot `bad` and makes the other `good` slot active, in place.
5. **Repair loops are bounded:** a slot `bad` is never tried again; an incoming image with a SHA-256 of a `bad` slot is refused; at most 4 incoming files, a fifth `PROPOSE` gets `NO_SPACE` (as implemented: agents may fill 3, #167).

**Implemented (#165).** Where it differs from the steps above:

- **Where incoming files are:** `system/incoming/<name>`, inside namespace `system`, which `init` already reaches on its unbadged capability; no capability is added to `init`. The host stages one by putting it at `system/incoming/<name>` in the directory given to `cargo xtask store build`. Names are 1 to 32 letters, digits, `-`, or `_` (`trust::valid_name`); `update` looks at the first 4.
- **Checks** (`pharos_image::slots::Record::min_version` and `was_bad`, host-tested): the signature with `init`'s key, an image (its SHA-256) that is not a `bad` slot's, and a version above every slot's and the factory image's (`pharos_programs::system::admit`, in that order, #167). A refused file is kept and shown with its reason each time.
- **Review without waiting:** `UPDATE` (`pharos_proto::service`) is answered at once with the number of files; `init` then checks each and sends `trust` an `OFFER` (`pharos_proto::trust`) from fields: `update #1: newer version 11 (sha256 98556dbb5ea9d893), now slot A version 6; apply? (apply 1 / discard 1)` or `update: old refused: version too old`. `trust` never waits on the checks, so `stop all` keeps working while `init` reads 16 MiB files.
- **The answer is `apply <n>` or `discard <n>`,** not `yes`/`no`: those already answer the runtime's numbered requests, and an update's number must never reach the runtime. `init` numbers the offers (`pharos_programs::system::Offers`, host-tested; never 0) and keeps each one's SHA-256; a new `update` forgets the earlier offers. `apply` within 60 s checks the file again and applies it only if it is still the image offered (`changed since it was offered`). Not answered in 60 s: the offer is gone (`not answered within 60 s; not applied`) and the file stays in `incoming`; it is not deleted, unlike the design. `discard` deletes it.
- **Apply:** before the file is checked again, `Record::replacing` marks the slot that is not active `bad` (if it holds an image; its version and SHA-256 kept) and that record is saved, so the record never names a slot `good` for an image it no longer holds (#236; before, a crash or a failed save after the write left the old SHA-256 named `good`, and the next rollback refused the slot then). If the check then refuses the file, the slot was not written and the record before is saved again. `Record::stage` puts the image in that slot as `staged` and makes it active; the file is written first, then the record, so a crash between leaves the slot `bad` and the active slot running, and a crash after it tries the staged slot at the next boot (up to 3 attempts, then the other slot). **Limit:** from that first save the previous rollback target is gone, as it is once the slot is written: a failed apply leaves no slot to roll back to, and `trust`'s `system` shows the slot `bad`. Then, in place: every service but the storage service and `trust` is stopped and the slots are tried as at boot (`init: system: staged version 7 in slot B; trying it`). Ready: `init: system: update applied: running slot B version 7`, and `trust`'s `system: update applied; running slot B`. Not ready: its services are stopped, the slot becomes `bad`, the previous slot runs (`init: system: update failed: slot B bad; rolled back: running slot A`; `trust`: `system: rolled back; running slot A`). Versions in the outcome lines are `init`'s; `trust`'s name the slot.
- **Rollback** (`ROLLBACK`, `Record::rollback`): refused (`no good slot to roll back to`) unless the other slot is `good`; else the active slot becomes `bad` and the other runs, in place.
- **Only in normal mode, and one at a time:** while `init` boots, applies, or rolls back, or in safe mode or recovery (where slots are not used), every update request gets `BUSY`. Each answer and the rollback is recorded as the user's (`system`, `apply #1`, `discard #1`, `rollback`); `init`'s steps are `system` records.
- **An agent's proposal:** `PROPOSE` (`pharos_proto::agents`) with `update propose` (manifest `update = propose`, policy entry `propose`; not askable) copies the agent's own data file to `system/incoming/<agent>-<n>`, the first free `n`, audited first (action `system`, `propose <file> as <name>`). The runtime reaches only that directory: namespace 9, `system/incoming`, on its handle 12. A fourth waiting file is `OVER_LIMIT` (not `NO_SPACE`, which no interface has): agents may fill 3 of the 4 places `update` looks at, so they cannot hide a file the host stages (`MAX_PROPOSED`, #167, M4.3 review F4; it was 4). **Limit:** a data file is at most 64 KiB, so an agent cannot propose a real system image (several MiB) yet; the maintainer chose to keep that limit (2026-11-06). The boot table's runtime has no entry that may propose, so it gets no handle 12 (M4.2 narrowing); test kernels give it.
- **`system`** now shows the incoming count (`system: normal mode, running slot A, active slot A, 4 incoming`).

### `trust` commands (new)

`system` (mode, image running, each slot's state, version, and SHA-256 prefix, incoming count), `update`, `rollback`, `safe`, `recovery`. Every answer comes from `init`'s fields; `trust` keeps no state.

### Security

- **Trust:** the factory image and the public key in it are the root of trust for updates; the boot medium is read-only. Limine checks the factory image's path hash, and with Secure Boot the firmware checks Limine (evaluated in [boot-evaluation.md](boot-evaluation.md#secure-boot-evaluation-166-d-028), #166; enforced in M5.5, #258).
- **An agent** can only add a file to `incoming` (with `update propose`); it holds nothing on `init`, `trust`, `system`, or the kernel's `MOUNT`. Approval is the user's, on the trusted path, from fields. A signed image an agent proposes is still the maintainer's image.
- **Limits (accepted):** whoever holds the disk can erase the slots (the factory image runs) or replay a slot file with a lower version over a slot (refused only if a higher version was `good` in the record they can also rewrite): the record is not authenticated without a device secret (M5.5, with the audit anchor). The kernel and Limine are not updated.

### Tests

| Test | Checks |
| --- | --- |
| Host, `pharos-image` | Round trip with a test key; a changed byte in the header, the image, or the signature, a wrong key, a truncated file, a bad length, and an older version refused, each with its error; 100,000 mutated files never panic |
| Host, `init`'s selection (in `pharos-services` or `pharos_programs::system`) | Every record state and mode to its candidate; attempts counted before use; a corrupt record means factory; staging rules (version, `bad` hashes, 4 incoming) |
| Host, `syscall` | The fuzz test covers `fs_mount` |
| QEMU, `fsmount` | `fs_mount` with and without `MOUNT`, a corrupt image (`BAD_IMAGE`), 17 MiB (`TOO_LARGE`), a third mount (`NO_MEMORY`); the caller changes its buffer after mounting and reads the old bytes |
| QEMU, `recovery` (boot image, several boots on one store disk, as `store_crash`; **implemented**: #163 the corrupted, unsigned, and never-ready slots and the killed boot; #164 safe mode from `next`, the `recovery` entry, a corrupt `root`, and a factory image that is not ready) | A corrupted slot, an unsigned slot, and a slot whose agent runtime never sends ready each end on the other slot or the factory image with `boot ok`; a slot killed mid-boot (QEMU killed) counts an attempt and is `bad` after 3; a corrupted `root` module boots `recovery`; `safe` and `recovery` entries start no agent runtime |
| QEMU, `update` (**implemented**, #165: host-staged updates in the rounds `apply`, `failing`, `rollback`, and `discard`, which also refuses an older image, a forged one, and a bad slot's) | A host-staged update approved with `yes` becomes active; one that is not ready is rolled back in place; `no` and no answer leave it unapplied; an agent's `PROPOSE` is not applied without `yes`; a malfunctioning agent (spinning, flooding `PROPOSE`, trying `MOUNT` and the `system` namespace) cannot stop `stop all`, `recovery`, or the fallback |
| Mutations (gate, #167) | Skipping the attempt write, or accepting an unsigned slot, fails CI |
