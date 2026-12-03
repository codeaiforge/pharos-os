# Pharos OS

Pharos OS by CodeAIForge is an experimental project to build a local-first AI agent platform, and eventually a standalone operating system, in Rust.

> [!WARNING]
> Pharos OS is **not** a usable or production-ready operating system. The kernel only boots in QEMU, prints what the bootloader handed over, and starts a few test services. Do not use it for anything security-critical, and do not boot it on real hardware.

## Status

**Phases 1–5 are done: Foundation (v0.1.0), Core System (v0.2.0), AI Agent Platform (v0.3.0), Full Operating System (v0.4.0), and Deployment and Release (v0.5.0, the microVM release). Phase 6 — Authority broker and demo engine is current.** Phase 2 gave Pharos a minimal kernel that boots in QEMU on UEFI and BIOS with one command (`cargo xtask run`), reports CPU exceptions (including stack overflows) over serial, receives local APIC timer interrupts, and manages memory (a frame allocator, its own page tables with write protection, no-execute, and guard pages, reclaimed bootloader memory, and a heap for `alloc`), schedules kernel tasks preemptively on a calibrated 100 Hz timer, and runs user processes in ring 3, each in its own address space, with a small system-call interface and synchronous IPC that passes capabilities, lets processes read files from a checked, read-only filesystem image on a boot RAM disk through capabilities, and runs drivers in user space: a Rust virtio-blk driver reaches its device only through capabilities (registers, DMA memory, MSI-X interrupts) and mounts the filesystem image on the disk; at boot `init` starts the services, among them a user-space network service with its own small stack (Ethernet, ARP, IPv4, ICMP, UDP) that processes reach only through badged capabilities; CI boots it and runs every test kernel inside QEMU on every push (75 at M4.6). Phase 3 (AI agent platform, v0.3.0) built on it: M3.1 chose our own `no_std` inference engine and the first model ([evaluation](docs/project/inference-evaluation.md)); M3.0 gave Pharos what running it needs (SIMD in user programs, user memory, timeouts, shared memory, and crash-consistent writable storage that serves a 676 MB model file into one process); M3.2 runs local inference as an unprivileged service on Pharos (S1 under KVM: first token in 6.35 s, 14.2 tokens/s); M3.3 runs agents under a runtime that restarts them after crashes and hangs, keeps their tasks durable across restarts, and can always be stopped from a trusted console that no agent can reach; M3.4 gives agents only the permissions their policy entry or the user grants, revocable at once, with default-deny networking and every grant and consequential action in an audit trail; M3.5 holds agents to budgets for CPU, memory, processes, handles, inference, network, storage, and requests, with the trusted path always scheduled first; M3.6 lets agents use tools only through validated calls and their grants (`read_file` on a file the user grants, and `send`, which the user confirms call by call on the trusted console), with prompt-injection tests on Pharos; M3.7 lets agents talk only on granted channels and work in supervised groups; and M3.8 adds a knowledge service with provenance. Phase 4 integrates these into one system (supervised services with audited manifests, verified boot slots with recovery, service management, configuration and health checks, and the AI services as unprivileged system services, tested as compromised and as failing services); M5.1 (QEMU regression and release testing) runs every test kernel in 8 matrix cells (firmware, memory sizes, CPU models, KVM), with repeat passes, a soak, and S1 end to end with the real model; M5.4 reviewed the trusted base independently of the agents that wrote it and fixed what it found; M5.2 made QEMU with KVM the reference platform, with the D-044 mitigations (a CPU check, `CR4.TSD`, and a VT-d driver giving each device its own DMA domain); and M5.5 released v0.5.0, the microVM release: a device key per VM, a signed and exportable audit trail checked outside Pharos, Secure Boot with Pharos's keys, and reproducible, signed release files with a [user guide](docs/user/microvm.md). M6.0, the first of Phase 6, rewrote the [vision](docs/project/vision.md) and [architecture](docs/project/architecture.md) for the agent cell and [compared Pharos with the alternatives](docs/project/comparison.md); M6.1 added TCP and a TLS 1.3 client as user-space services, fuzzed and [reviewed](docs/security/review-m6.1-tls.md) ([TLS design](docs/architecture/tls.md)); M6.2 added a credential vault and an egress gateway that injects secrets into allowed HTTPS requests, so agents never hold them, also [reviewed](docs/security/review-m6.2-vault-gateway.md) ([gateway design](docs/architecture/gateway.md)); M6.3 added the foreign-agent bridge, which runs an unmodified LangGraph agent in a Linux guest VM with no network device that reaches Pharos only as one agent slot, also [reviewed](docs/security/review-m6.3-bridge.md) ([bridge design](docs/architecture/bridge.md)); M6.5 gave every agent a named owner and the trusted console people who log in, with every audit record's actor resolved from the trail, also [reviewed](docs/security/review-m6.5-identity.md) ([identity design](docs/architecture/identity.md)); M6.4 shows every byte an action sends on the trusted console before a person approves it, checks the approved bytes' hash where they leave, and needs two people, neither the requester, for routes marked so, also [reviewed](docs/security/review-m6.4-approval.md) ([approval design](docs/architecture/approval.md)); M6.6 loads signed, versioned policy without a rebuild, never wider than the compiled ceilings, shown as a diff on the trusted console and applied only on a person's yes, also [reviewed](docs/security/review-m6.6-policy.md) ([policy design](docs/architecture/policy.md)); M6.7 streams the audit trail and its signed heads to a collector off the host while Pharos runs, so a dropped, rewritten, or rolled-back anchored record is detected outside the system, with prompts and outputs recorded only as keyed HMACs, an OTLP export, and a one-page evidence report, also [reviewed](docs/security/review-m6.7-evidence.md) ([evidence design](docs/architecture/evidence.md)); M6.8 added a read-only dashboard outside the trusted base, a static page from the collector's copy of the trail showing agents, grants, spend, refusals, and drift, with narrowing policy proposals approved only through `trust`, also [reviewed](docs/security/review-m6.8-dashboard.md) ([dashboard design](docs/architecture/dashboard.md)); M6.9 put an unprivileged model broker in front of the inference service, sending remote models' prompts through the gateway as its own client, redacted of known secret shapes first, with provider tokens charged against the agents' budgets, an explicit local fallback, and a record naming the route and model that answered, also [reviewed](docs/security/review-m6.9-broker.md) ([broker design](docs/architecture/broker.md)); M6.10 runs one agent runtime per tenant, so a compromised runtime reaches only its own tenant, with durable channels, idempotency keys for gateway actions, backpressure as a recorded pause, and a measured latency and throughput budget met on the reference host, also [reviewed](docs/security/review-m6.10-tenants.md) ([tenants design](docs/architecture/tenants.md)); what remains of Phase 6 is its gate: the recorded five-beat demo, the adaptive-attack evaluation, and v0.6.0. The [roadmap](docs/project/implementation-roadmap.md) now runs to Phase 8 (D-033, accepted): Pharos as an agent cell and authority broker, with Phases 6–8 planned, not implemented. See the [implementation roadmap](docs/project/implementation-roadmap.md), the [boot design](docs/architecture/boot.md), [exceptions and interrupts](docs/architecture/interrupts.md), [memory management](docs/architecture/memory.md), [scheduling](docs/architecture/scheduling.md), [system calls and IPC](docs/architecture/syscalls-ipc.md), [storage](docs/architecture/storage.md), and [drivers](docs/architecture/drivers.md), [services](docs/architecture/services.md), [networking](docs/architecture/networking.md), [local inference](docs/architecture/inference.md), and [agents](docs/architecture/agents.md), and [capabilities](docs/architecture/capabilities.md).

| Area | Status |
| --- | --- |
| Rust workspace, formatting, linting, tests, CI config | Implemented |
| `pharos` host-side CLI (`help`, `version`, `info`, `doctor`) | Implemented |
| `cargo xtask` (kernel build, reproducible boot image, QEMU run, filesystem images) | Implemented |
| Minimal x86-64 kernel: boots via Limine in QEMU (UEFI and BIOS), reports boot information over serial, starts `init` and its services | Implemented |
| Automated QEMU boot check in CI (UEFI and BIOS, reproducible image) | Implemented |
| Kernel tests inside QEMU (test kernels, run locally and in CI) | Implemented |
| Memory management, exceptions and timer interrupts, preemptive scheduling, user processes, system calls, IPC with capabilities | Implemented |
| Filesystem image format and host tool (`crates/pharos-fs`, `cargo xtask fs`) | Implemented |
| Read-only storage in the kernel (RAM disk, filesystem, file capabilities) | Implemented |
| Rust user programs loaded from the filesystem (ELF loader, system-call library) | Implemented |
| PCI discovery, device capabilities (MMIO, DMA, MSI-X interrupts), user-space virtio-blk driver | Implemented |
| Service manager (`init`: restart policies with growing delays, a ready state, every service failure audited and shown on the trusted console, `services`; each service's capability manifest written out and audited; `start`, `stop service`, and `restart` from the trusted console; configuration from `etc/system.conf` in the signed image, refused whole when bad; health checks, and `health` and `config` on the trusted console), PCIe hotplug of virtio-blk disks on QEMU root ports, user-space network service (UDP, ICMP) with badged network capabilities | Implemented |
| Crash-consistent writable storage service (`bin/store`) | Implemented |
| Boot recovery (`init`: Ed25519-signed A/B image slots that fall back to the factory image, safe mode and recovery from Limine or the trusted console, updates applied only with the user's yes, rollback) | Implemented |
| TCP, more drivers | Planned |
| Inference engine (`crates/pharos-infer`: GGUF Q8_0 Qwen2 models, Qwen2's tokenizer, batched prompts; `no_std`, safe Rust) | Implemented |
| Local inference service on Pharos (`bin/infer`: unprivileged, models pinned by SHA-256, read-only model storage; interface `inference` 1) | Implemented |
| Agent runtime (`bin/agents`: manifests, durable tasks, crash and hang restarts), trusted console with the emergency stop (`bin/trust`), service supervision in `init` | Implemented |
| Agent permissions (policy table, approval on the trusted console, revocation), default-deny agent networking, audit service (`bin/audit`) | Implemented |
| Resource accounting and limits: scheduling classes, CPU time per process, limits carved from the creator's, per-agent and per-group budgets, inference admission, `usage` on the trusted console | Implemented |
| Controlled tool integration: validated tool calls (a fuzzed parser and an injection corpus), `read_file` on granted files, `send` confirmed by the user per call, every byte of it shown since M6.4 (#324) | Implemented |
| Agent communication and coordination: granted channels carrying data only, supervised groups with subtasks, delegation that only narrows authority, a compiled-in verifier, `stop group` | Implemented |
| Knowledge service: versioned entries with provenance, scopes granted as permissions, reads that leave out what the caller's evidence cannot reach, verification only by the user on the trusted console | Implemented |

## Vision

Pharos OS is an agent cell: a small capability system, run as a microVM on an ordinary KVM host, that holds all the authority an AI agent can use (capabilities, credentials, approvals, and the audit trail) and gives the agent none of it directly, so organizations can put agents into operations where a mistake is costly without handing them the keys. Agents and model output are untrusted; every action goes through a granted capability, an approval on a path no agent can reach where policy asks for one, and a signed audit record a verifier outside Pharos can check. Native agents run on Pharos, and an unmodified agent from an existing framework (LangGraph) runs in a Linux guest VM beside it with no network device, reaching Pharos only through the [bridge](docs/architecture/bridge.md) as one agent slot (M6.3, D-036); WASM agents are planned (M7.5, D-033). The project favors correctness, security, reproducibility, and small verifiable milestones over feature count. Read more in [vision](docs/project/vision.md), [architecture](docs/project/architecture.md), and the [comparison with the alternatives](docs/project/comparison.md).

## Development environment

| | Initial target |
| --- | --- |
| Host | Linux Mint (other x86-64 Linux distributions should work) |
| Language | Rust, stable channel, edition 2024 (minimum Rust 1.91, D-034) |
| Architecture | x86-64 |
| Emulator | QEMU with OVMF (UEFI) and SeaBIOS (BIOS) |

## Prerequisites

- [rustup](https://rustup.rs/) with a stable Rust toolchain. `rust-toolchain.toml` selects `stable` with `rustfmt` and `clippy`, and rustup installs them on first use.
- A C linker (`cc`). On Linux Mint/Ubuntu: `sudo apt install build-essential`.

QEMU and cross-compilation tools are **not** required yet. See [setup](docs/development/setup.md).

## Build and run

```sh
cargo build
cargo run -p pharos-cli -- help
```

## Boot the kernel in QEMU

Needs `qemu-system-x86`, `ovmf`, and `xorriso` (see [setup](docs/development/setup.md)). One command builds the kernel and the image and boots it:

```sh
cargo xtask run          # UEFI (OVMF)
cargo xtask run --bios   # BIOS (SeaBIOS)
```

The serial output shows `init` starting the services, then `PHAROS: boot ok`; the system then keeps running until QEMU is stopped (D-049), and the command fails only if the kernel reports a failure. `cargo xtask test` runs the same boot headless under both firmwares, with a time limit, and reports pass or fail for each; CI runs it on every push to `main`.

## CLI usage

```console
$ cargo run -q -p pharos-cli -- version
pharos 0.5.0

$ cargo run -q -p pharos-cli -- info
Pharos OS 0.5.0
Project of: CodeAIForge
Stage:      Phase 6 - Authority broker and demo engine (Phase 6 gate, after v0.5.0)
...

$ cargo run -q -p pharos-cli -- doctor
pharos doctor (read-only checks)
  [PASS] host OS             linux (supported: linux)
  [PASS] host architecture   x86_64 (supported: x86_64)
  ...
```

Exit status: `0` success, `1` the command reported a problem (for example, `doctor` warnings), `2` invalid usage.

## Test, format, lint

```sh
scripts/check.sh
```

This runs the same checks as CI ([.github/workflows/ci.yml](.github/workflows/ci.yml)): formatting, Clippy with warnings as errors, build, tests, rustdoc, and Markdown links. The kernel is checked for its bare-metal target, separately from the host crates. CI also builds and tests the host crates on Rust 1.91, the minimum supported. The individual commands are in [testing.md](docs/development/testing.md#quality-gates).

## Repository layout

| Path | Purpose |
| --- | --- |
| `kernel/` | The minimal `no_std` kernel ([kernel/README.md](kernel/README.md)) |
| `crates/pharos-elf/` | Program format: a validating parser for static ELF64 user programs ([driver design](docs/architecture/drivers.md)) |
| `user/` | User space: `pharos-user` (system-call library) and `programs/` (Rust user programs, built for the bare-metal target and stored in the boot filesystem) |
| `crates/pharos-fs/` | Filesystem image format: builder, validating parser, block-device trait, shared by the kernel and `cargo xtask` ([storage design](docs/architecture/storage.md)) |
| `crates/pharos-store/` | Writable store format: copy-on-write commits with two superblock roots, crash recovery, SHA-256-chained streams, shared by the storage service and `cargo xtask` ([storage design](docs/architecture/storage.md#8-the-writable-store-m30)) |
| `tools/pharos-cli/` | The `pharos` host-side development CLI |
| `xtask/` | `cargo xtask`: builds the kernel and boot image ([boot design](docs/architecture/boot.md#build-tool-xtask)) |
| `docs/` | Project, development, architecture, and security docs ([index](docs/README.md)) |
| `tests/` | Future cross-crate and QEMU integration tests ([tests/README.md](tests/README.md)) |
| `scripts/` | Future helper scripts ([scripts/README.md](scripts/README.md)) |

## Documentation

- [Implementation roadmap](docs/project/implementation-roadmap.md)
- [Vision](docs/project/vision.md), [architecture](docs/project/architecture.md), and [comparison](docs/project/comparison.md)
- [Development setup](docs/development/setup.md) and [workflow](docs/development/workflow.md)
- [Contributing](CONTRIBUTING.md)
- [Security policy](SECURITY.md) and [threat model](docs/security/threat-model.md)
- [Changelog](CHANGELOG.md)
- [Agent and contributor rules](AGENTS.md)

## License

Licensed under the [Apache License, Version 2.0](LICENSE). See also [NOTICE](NOTICE).
