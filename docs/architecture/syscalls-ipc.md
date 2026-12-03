# System calls and IPC

## 1. Status

- **Design:** **Accepted**: reviewed and approved by the maintainer on 2026-10-27 (M2.7, #37). It follows [D-004](../project/decision-log.md#d-004-kernel-architecture-and-privilege-boundaries) (capability-based microkernel), the [D-012 direction](../project/decision-log.md#d-012-agent-sandboxing-tool-permissions-and-network-isolation) (kernel-enforced capabilities), and [D-014](../project/decision-log.md#d-014-ipc-model-and-system-call-mechanism) (IPC model and system-call mechanism).
- **Implementation:** per-process address spaces (#38) and ring 3 execution with user faults killing the process (#39) are **implemented** (`process::load`, `process::start`, `process::spawn`). So are the system-call entry and the calls `exit`, `yield`, `debug_write`, and `delete`, with capability tables (#40). So are IPC endpoints with `send` and `receive`, capability passing, and `revoke` (#41). Every M2.7 interface in this document is now implemented. M2.8 added file capabilities and the calls `open` and `read` (#48; design in [storage.md](storage.md#user-interface-capabilities-and-system-calls)).

## 2. Context

M2.7 must:
- run user processes in their own address spaces;
- give them a minimal system-call interface and IPC;
- prove that a process cannot reach kernel memory or another process's memory;
- reject invalid system-call arguments safely.

D-004 makes IPC and capabilities the kernel's main interface, with an IPC round trip of at most 2 µs under KVM. D-012 asks for no ambient authority: every access goes through a capability.

The kernel today:
- runs on one CPU, in ring 0 only;
- has its own page tables (D-005) and a preemptive scheduler for kernel tasks (D-013);
- has a calibrated 100 Hz tick (D-006).

The prototype for D-004 showed that QEMU's default CPU under TCG, which CI uses, has no SMEP or SMAP.

## 3. Design

### Processes and threads

- A **process** owns:
  - an address space (user half private, kernel half shared);
  - a capability table;
  - in M2.7, exactly **one thread**.
- The thread is a scheduler task (D-013) with a user context.
  - It has its own kernel stack (32 KiB since M2.10) (task stack window, guard area below), used for system calls and for interrupts and exceptions taken in user mode.
  - The scheduler loads that stack into the TSS (`rsp0`) and switches CR3 when it switches to a thread of another process. Kernel tasks run on the kernel root.
- **Creation:** only the kernel creates processes in M2.7. `process::spawn` takes an image (see "Programs"), creates the address space, copies the image, maps a user stack, gives the process its initial capabilities, and queues the thread. There is no spawn system call yet.
- **End:**
  - A process ends when its thread calls `exit` or causes a CPU exception.
  - An exception from user mode (CS bits 0–1 = 3) prints `PHAROS: process <id> killed: <exception report>`; the kernel and other tasks continue. Exceptions in ring 0 stay fatal (D-006).
  - The thread is reaped like an exited kernel task. The process's user pages, page tables, and capability table are freed when the last reference goes.

### Address space layout (per process)

| Range | Contents | Access |
| --- | --- | --- |
| `0x0` – `0x3fffff` | Unmapped (null-pointer guard) | — |
| `0x400000` … | Program image | User, read + execute |
| `0x7fffff000000` – `0x7fffff7fffff` | User stack (64 KiB, mapped at the top of this range; the rest stays unmapped as a guard) | User, read + write, no-execute |
| `0x7ffffffff000` | Never mapped (see "SYSRET hazard") | — |
| PML4 entries 256–511 | Kernel half, shared with the kernel address space | Kernel only |

- User mappings carry the user bit; kernel mappings never do.
- **W^X:** no user page is both writable and executable.
- New user pages are zeroed.

### System-call mechanism (D-014)

- **Instruction:** `syscall`/`sysret`. Setup:
  - `EFER.SCE` on;
  - `STAR`: kernel CS `0x08` / SS `0x10`, user base `0x23`, so `sysret` loads CS `0x33` and SS `0x2b` (the base carries RPL 3: AMD CPUs take SS's RPL from it, #195);
  - `LSTAR` → the entry stub;
  - `SFMASK` clears IF, TF, DF, AC, and NT.
- **New GDT entries:** user data `0x28` (DPL 3) and user code `0x30` (DPL 3), after the TSS.
- **Registers:**
  - Number in `rax`; arguments in `rdi`, `rsi`, `rdx`, `r10`, `r8`, `r9`.
  - Results: `rax` = status (0 = success, otherwise an error code below), `rdx` = value.
  - `rcx` and `r11` are destroyed (the CPU uses them); everything else is preserved.
- **Entry stub** (`global_asm!` in `arch::x86_64`), with interrupts disabled:
  1. saves the user RSP in a per-CPU scratch slot (a static, one CPU; SMP will need `swapgs` and per-CPU data);
  2. loads the thread's kernel stack top;
  3. pushes the user registers;
  4. calls one Rust dispatcher with them.
- **Return:**
  - `sysret`, after checking that the saved user RIP is canonical (`iretq` otherwise).
  - Threads that entered through an interrupt or exception always return through `iretq`.
- **Interrupts:** system calls run with interrupts disabled. They are short (a message is at most 256 bytes); a thread that blocks switches through the scheduler, and a pending tick is taken on the way back to user mode. Revisit when a system call can take long.

### User memory access

- The kernel **never dereferences a user virtual address**. A user buffer is validated and then copied through the direct map:
  1. Check `addr + len` without overflow, inside `[0x1000, 0x7ffffffff000)`, and `len` within the call's limit.
  2. Translate each page in the process's address space; the page must be present and user-accessible (and writable for writes into it), and not device registers mapped with `mmio_map` (uncached), which the direct map does not cover (#202: such a buffer faulted the kernel).
  3. Copy page by page between the frame's direct-map address and a kernel buffer.
- **Implementation:** `AddressSpace::read_user` and `write_user` in the hardware layer. They check the range (`user_range_ok`), then every page (present, user, and writable for writes), before copying anything through the direct map. Host tests cover the range checks, including a randomized test. Stateless argument checks are in `syscall::decode`, fuzzed on the host with 200,000 random calls.
- **Check order:** call number, length, address range (`decode`); then handle and rights (the capability table); then the pages (`read_user`).
- With one CPU and interrupts disabled during system calls, no other thread can change the mappings between the check and the copy. SMP must revisit this.
- **SMEP and SMAP** are enabled at boot when CPUID reports them, as defence in depth: the kernel then cannot execute or touch user pages by accident. The design does not rely on them, because CI's default QEMU CPU lacks them. A local check runs the test kernels with `-cpu max`.

### Capabilities (D-012 direction)

- **Capability:** a reference to a kernel object plus rights. Objects in M2.7:
  - **IPC endpoint**, with rights `SEND`, `RECEIVE`, and `GRANT`;
  - **debug console**, with right `WRITE`;
  - since M2.8, **filesystem** (`READ` opens files) and **file** (`READ` reads it), both also with `GRANT` ([storage.md](storage.md)). `open` derives the file capability from the filesystem capability, so revoking reaches files opened through it. Since M4.3 (#163), `MOUNT` on a filesystem allows `fs_mount`; only `init`'s root capability has it, and `open` never passes it on.
- **Capability table:** per process; handles are small integers indexing it. Handle 0 is never valid, and handles are meaningless in another process.
- **Delegation:** a message may carry one capability, if the sender holds `GRANT` on it. The receiver gets a new handle with the same or fewer rights (the sender chooses).
- **Revocation: derivation tree with lazy invalidation.**
  - Each capability is a node that records the capabilities derived from it (by granting).
  - *Since #400 (D-050):* each capability also holds the one it was derived from, so a capability in the middle of a chain lives while anything derived from it does: a revoke reaches every descendant even after the handles between were deleted or their process ended. A chain is at most 16 derivations long (`cap::MAX_DEPTH`); a `derive`, a send with a capability, a `call` (its reply capability is two derivations), a `spawn` grant, an `open`, or an `irq_create` past it is refused with `TOO_LARGE`.
  - `revoke(handle)` marks every descendant revoked; the caller keeps its own capability. Memory mapped through a revoked `Memory` or device capability, in any process, becomes fresh zeroed pages the process owns, with the same access, before `revoke` returns, and a revoked device is stopped first (no DMA or MSI; #104, [capabilities.md](capabilities.md)).
  - Every use checks the mark. A revoked handle returns `REVOKED` and can only be deleted.
  - Revocation needs no cooperation from the holders and costs time proportional to the subtree.
- `delete(handle)` removes a handle from the caller's table. It does not affect derived capabilities, which a revoke of an ancestor still reaches (D-050); use `revoke` for that.

### IPC (D-014): synchronous endpoints

Implemented in `ipc` (endpoint queues, host-tested) and `syscall` (#41). A blocked thread leaves the ready queue through `sched::block_current` and returns through `sched::wake`. A message handed to a waiting receiver goes into that process's inbox (`process::Process::inbox`). `receive` checks the buffer (writable user pages) and a free handle before it takes a message, so none is lost to a bad buffer.

- **Messages:** at most **256 bytes** of data plus at most one capability. Large data will use shared-memory capabilities (a later memory object), not messages.
- **`send(endpoint, buffer, len, cap, rights)`:**
  - copies the message into a kernel buffer owned by the sending thread;
  - blocks until a receiver takes it, or hands it over at once if a receiver is waiting.
- **`receive(endpoint, buffer, max_len, timeout)`:**
  - blocks until a message arrives, then copies it out; the timeout is in microseconds (`u64::MAX` forever, 0 do not block; M3.0), and nothing arriving by then returns `TIMED_OUT`;
  - returns its length and, if a capability came with it, its new handle (in `rdx` as `len | handle << 32`).
- **Badges and notifications (M2.10, #60; [services.md](services.md)):**
  - every message carries the 24-bit badge of the capability it was sent through, in bits 40–63 of `receive`'s value. `send` sets a badge on the capability it passes (bits 32–55 of its rights argument) if that capability has none;
  - each endpoint has a 32-bit notification word that the kernel sets when a spawned child ends. `receive` returns pending bits first, as bit 16 set and the bits in bits 32–63.
- **Fairness:** senders and receivers queue first in first out per endpoint. Blocking goes through the scheduler (the thread leaves the ready queue until the rendezvous).
- **Memory is bounded:** each thread can wait on one endpoint at a time and has one 256-byte buffer. No queue grows with untrusted input.
- **`call` (M2.10, #63):** send a request with a send-only capability on a reply endpoint attached, then wait for the first event on that endpoint. The caller is a receiver there before the request is delivered, so an immediate reply is never lost. An event on the reply endpoint before any server took the request ends the call with that event and withdraws the request (#204: it stayed queued until then). The reply endpoint must be idle (`IN_USE` otherwise). The reply capability is one-shot: the kernel revokes it when the call returns, so the server cannot keep it and answer a later call meant for another server (M2.10 review F1; later sends through it fail with `REVOKED`).
- **Non-blocking `send` (M2.10, #63):** bit 0 of the sixth argument; with no receiver waiting, nothing is queued and the call returns `WOULD_BLOCK`. Services reply this way.

A capability passed with `send`, then a `call` and its reply, through the kernel (`do_send`, `do_call`, and `deliver` in `kernel/src/syscall.rs`, `ipc::call_now`). Passing needs `GRANT`; the child's rights are narrowed to the mask, and a badge already set is kept. The kernel revokes the one-shot reply capability when the call returns:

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
    box rgb(219,234,254) Services
        participant C as Client
    end
    box rgb(237,233,254) Kernel
        participant K as Kernel
    end
    box rgb(219,234,254) Services
        participant S as Server
    end

    S->>K: receive(endpoint)
    C->>K: send(endpoint, cap)
    Note over K: GRANT · derive_badged
    K-->>S: new handle · badge
    S->>K: receive(endpoint)
    C->>K: call(endpoint, reply)
    Note over K: rights · reply idle · one-shot cap
    K-->>S: request · badge · reply cap
    S->>K: send(reply cap)
    Note over K: revoke the one-shot
    K-->>C: reply
    S->>K: delete(reply cap)
    Note over C,S: not taken before the timeout: withdrawn, TIMED_OUT
```

### System calls in M2.7

The entry stub is `arch::x86_64::syscall`; the handler is `syscall::handle`; per-process state (the capability table) is `process::Process`. Process address spaces refuse to map the last user page (`paging::LAST_USER_PAGE`).

| No. | Call | Arguments | Result (`rdx`) | Capability needed |
| --- | --- | --- | --- | --- |
| 0 | `exit` | code | does not return | none |
| 1 | `yield` | — | 0 | none |
| 2 | `debug_write` | handle, buffer, len (≤ 256) | bytes written | debug console, `WRITE` |
| 3 | `send` | handle, buffer, len (≤ 256), cap handle (0 = none), rights mask (bits 32–55: badge, M2.10) | 0 | endpoint, `SEND`; passed capability, `GRANT` |
| 4 | `receive` | handle, buffer, max len, a timeout in microseconds (`u64::MAX` forever, 0 do not block; M3.0) | `len \| new_handle << 32 \| badge << 40`, or `1 << 16 \| bits << 32` for notifications (M2.10) | endpoint, `RECEIVE` |
| 5 | `delete` | handle | 0 | none (own handle) |
| 6 | `revoke` | handle | revoked count | none (own handle) |
| 7 | `open` (M2.8) | filesystem handle, path buffer, path len (≤ 104) | new file handle | filesystem, `READ` |
| 8 | `read` (M2.8) | file handle, buffer, len (≤ 4096), file offset | bytes read (0 at end of file) | file, `READ` |
| 9 | `config_read` (M2.9) | device, offset (< 256, aligned), width (1, 2, 4) | the value | device, `CONFIG` |
| 10 | `mmio_map` (M2.9) | device, BAR, offset, length, user address (pages, outside the map region since #219) | 0 | device, `MAP` |
| 11 | `dma_alloc` (M2.9) | device, pages (1–16), user address (outside the map region since #219) | physical address | device, `MAP` |
| 12 | `irq_create` (M2.9) | device, MSI-X entry (< table size, and inside the table's BAR since #218) | new interrupt handle | device, `IRQ` |
| 13 | `irq_wait` (M2.9) | interrupt handle, a timeout in microseconds (`u64::MAX` forever, 0 do not block; M3.0) | interrupts since the last wait (≥ 1) | interrupt, `WAIT` |
| 14 | `endpoint_create` (M2.10) | — | new endpoint handle (`SEND`, `RECEIVE`, `GRANT`) | none |
| 15 | `spawn` (M2.10) | file, argument, capability array, count (bits 0–31, ≤ 8; bits 32–63: the child's `mem_map` limit in pages, at most the caller's, since M3.0), endpoint (0 = none), bit (bits 0–31; since M3.5 bits 32–33: the child's scheduling class plus one, 0 for the caller's own, a higher class than the caller's `TOO_LARGE`, [scheduling.md](scheduling.md#classes-d-022-114); bits 40–47 the child's live descendants, bits 48–59 its handles with its descendants', 0 for 64; pages, descendants, and handles carved from the caller's, `TOO_LARGE` beyond them, [resources.md](resources.md#carved-limits-115)) | new process handle (`WAIT`, `GRANT`; `STOP` since M3.3) | file, `READ`; each passed capability, `GRANT`; endpoint, `RECEIVE` |
| 16 | `process_status` (M2.10) | process handle | 0 while running; else bit 63, plus bit 62 if killed, and the code or vector; bits 63 and 62 with 256 if stopped (M3.3) | process, `WAIT` |
| 18 | `call` (M2.10) | endpoint, buffer, request length (≤ 256), reply endpoint, reply maximum (≤ 256), a timeout in microseconds (`u64::MAX` forever, 0 do not block; M3.0); a request not taken by then is withdrawn | as `receive` | endpoint, `SEND`; reply, `SEND` and `RECEIVE` |
| 17 | `irq_notify` (M2.10) | interrupt handle, endpoint, bit (0–31) | 0 (after this, `irq_wait` returns `IN_USE`) | interrupt, `WAIT`; endpoint, `RECEIVE` |
| 19 | `mem_map` (M3.0) | length in bytes (> 0, rounded up to pages) | start address in the map region | none (the caller's page limit; [user-environment.md](user-environment.md#user-memory)) |
| 20 | `mem_unmap` (M3.0) | start address, length (one whole earlier mapping) | 0 | none (the caller's own mapping) |
| 22 | `mem_share` (M3.0) | start address, length (one whole `mem_map` mapping) | a new `Memory` handle (`READ`, `WRITE`, and `GRANT`); a mapping from `mem_map_cap` is refused (`BAD_ADDRESS`) | none (the caller's own mapping) |
| 23 | `mem_map_cap` (M3.0) | `Memory` handle, writable (0 or 1), length (the object's size) | start address in the map region; `REVOKED` if the capability is revoked while it maps (since #122 it maps in batches) | memory, `READ`; `WRITE` when writable |
| 21 | `sleep` (M3.0) | microseconds (0 returns at once, `u64::MAX` sleeps forever) | 0 | none |
| 24 | `uptime` (M3.2, D-021) | — | microseconds since boot | none |
| 25 | `process_stop` (M3.3, D-018) | process handle | 0, at once (the process and every process it started end at their next return to user mode; `process_status` shows when; an ended process is not an error) | process, `STOP` (`1 << 9`) |
| 26 | `process_usage` (M3.5, D-022) | process handle, what: 0 CPU time, 1 pages mapped, 2 live descendants | CPU time in microseconds (so far, or all of it once ended); pages mapped with `mem_map` and `mem_map_cap` (0 once ended); processes it started, they started, and so on, still running; other `what` is `TOO_LARGE` | process, `WAIT` |
| 27 | `fs_mount` (M4.3, D-028, #163, [boot.md](boot.md#the-kernel-call-fsmount)) | filesystem handle, `Memory` handle, offset, length (1 byte to 16 MiB; past the memory's end is `TOO_LARGE`) | a new filesystem handle (`READ`, `GRANT`) over a kernel-owned copy; `BAD_IMAGE` if the copy fails a `pharos-fs` check; `NO_MEMORY` with two copies mounted | filesystem `MOUNT` (`1 << 10`, only on `init`'s root); memory `READ` |
| 31 | `key_read` (M5.5, D-047, #255, [release-integrity.md](release-integrity.md)) | `Key` handle, address of a 32-byte buffer | 0; the buffer holds the key derived from the device secret for the capability's purpose, never the secret; `NOT_FOUND` if the kernel has no secret | key, `READ` |
| 32 | `key_measurement` (M5.5, D-047, #256) | any `Key` handle, address of a 32-byte buffer | 0; the buffer holds the boot measurement (`pharos_crypto::measurement` over the kernel's file and each module); `NOT_FOUND` if the boot was not measured | key, `READ` |
| 33 | `clock_real` (M6.1, D-034, #271, [tls.md](tls.md#time)) | — | the wall-clock time in Unix seconds: the firmware's date at boot (Limine's date request) plus uptime; `NOT_FOUND` if the boot gave no date at or after the build's `SOURCE_DATE_EPOCH` | none |
| 34 | `secrets_read` (M6.2, D-035, #281, [gateway.md](gateway.md#the-secrets-file)) | `Secrets` handle, buffer address, length (0 to 4 KiB; 0 asks only the size, with no buffer) | the secrets file's size; as much of it as fits is copied to the buffer; 0 without a file. Only `init` gets the capability, for the vault | secrets, `READ` |
| 35 | `derive` (M6.3, D-036 amended, #298, [bridge.md](bridge.md#the-slot-bind)) | handle, rights mask, badge (24 bits; a larger one is `TOO_LARGE`, never cut to its low bits, #306) | a new handle in the caller's table for a child of the capability: its rights are the parent's limited to the mask, and its badge is the parent's, or the given one if the parent has none. Revoking the parent revokes it; revoking it revokes only what was derived or passed on from it. Past 16 derivations from the original, `TOO_LARGE` (D-050). The agent runtime uses it to mint each guest attempt's slot capability | any, `GRANT` |

Error codes (`rax`):

| Code | Name | Meaning |
| --- | --- | --- |
| 1 | `UNKNOWN_CALL` | No such system call |
| 2 | `INVALID_HANDLE` | Handle not in the caller's table |
| 3 | `REVOKED` | The capability was revoked |
| 4 | `MISSING_RIGHT` | The capability lacks a needed right |
| 5 | `BAD_ADDRESS` | A buffer is outside user space, unmapped, lacks access, or is device registers |
| 6 | `TOO_LARGE` | A length exceeds the call's limit, or a `spawn` page limit exceeds the caller's (M3.0) |
| 7 | `NO_MEMORY` | The kernel could not allocate, or a `mem_map` would pass the page limit or 1,024 mappings (M3.0) |
| 8 | `NOT_FOUND` | No file with this path (M2.8), no such BAR, or no such MSI-X entry (M2.9) |
| 9 | `IN_USE` | The user address is already mapped, the MSI-X entry already has an interrupt, or another thread is waiting on it (M2.9) |
| 10 | `BAD_PROGRAM` | `spawn`: the file is not a valid program (M2.10) |
| 11 | `WOULD_BLOCK` | Non-blocking `send`: no receiver was waiting; nothing was queued (M2.10) |
| 12 | `TIMED_OUT` | `receive`, `call`, or `irq_wait`: nothing arrived before the timeout, rounded up to the 10 ms tick plus one ([user-environment.md](user-environment.md#timeouts), M3.0) |
| 13 | `BAD_IMAGE` | `fs_mount`: the bytes are not a valid filesystem image (M4.3, #163) |

### Programs for tests

- M2.7 test programs are small flat binaries written with `global_asm!`: position-independent code with an entry offset, copied to `0x400000`. They need no new build steps, and every instruction is visible in review.
- They live in the hardware layer (`arch::x86_64::user_programs`), not in test kernels: the kernel lints treat `global_asm!` and `unsafe extern` blocks as `unsafe` code, which AGENTS.md allows only there. Test kernels load them as data (`TestProgram::bytes`).
- **Not in M2.7:** a Rust user crate with an ELF loader. It arrived in M2.9 (#52, [drivers.md](drivers.md#user-programs)): `user/pharos-user` wraps every call, and `process::spawn_elf` loads programs from the filesystem.

### Interrupts from user mode

- The timer preempts user threads like kernel threads: the interrupt arrives on the thread's kernel stack (TSS `rsp0`), and the tick may switch tasks.
- The CPU restores the user state with `iretq` when the thread runs again.

## 4. Security

- **Trust boundary:** everything a process passes in is untrusted:
  - registers;
  - buffer contents;
  - its own page tables' effect on validation, since the kernel decides those mappings.

  Every argument is checked before use; unknown numbers and malformed calls return errors and never panic.
- **SYSRET hazard:** on Intel CPUs, `sysret` to a non-canonical RIP faults in ring 0 with the user's stack pointer (CVE-2012-0217).
  - Two defences: the last user page (`0x7ffffffff000`) is never mapped, so no `syscall` instruction can sit where the return address would be non-canonical; and the stub checks RIP before `sysret` (falling back to `iretq`).
- **Kernel memory:**
  - user pages have the user bit and kernel pages never do;
  - the kernel never touches user virtual addresses, and copies through the direct map after validation;
  - SMEP and SMAP are on where the CPU has them.
- **Isolation between processes:** separate user halves. A process names objects only through its own capability table, and capabilities move only with `GRANT`. Revocation can cut off everything derived from a capability.
- **Resource limits:** bounded per-thread IPC memory. Since M2.10 processes can start processes (`spawn`), within a global limit of 32 live processes; since M3.5 (#115) each process's descendants and handles are budgets carved from its creator's ([resources.md](resources.md#carved-limits-115)).
- **Limits:**
  - **Meltdown-class leaks:** the kernel half is mapped (supervisor-only) in every address space, so speculative-execution attacks on affected CPUs could read it. KPTI is out of scope for M2.7 (not relevant under TCG; revisit for real hardware).
  - **`rdtsc` stays available in user mode**, so timing side channels are possible.
  - **One CPU only:** the scratch slot and time-of-check reasoning assume a single CPU.
- **`unsafe`:** the entry stub, MSR setup, CR3 and TSS writes, and copying through the direct map stay in `arch::x86_64` and `mm::raw`. Process, capability, IPC, and validation logic is safe Rust.

## 5. Testing

The [M2.7 security review](../security/review-m2.7-kernel-user-boundary.md) covers this interface; its findings are fixed and tested in the `hardening` test kernel.


Planned test kernels (QEMU under TCG, run in CI):

- **Address spaces (#38):** the same user address maps to different frames in two processes; destroying a process returns its frames.
- **Ring 3 (#39):** a user program runs and is preempted. A user program that reads or writes kernel memory, executes a privileged instruction (`cli`, `hlt`, `mov cr3`), jumps into kernel code, or touches another process's addresses is killed, and the kernel continues.
- **System calls (#40):**
  - each call with valid arguments;
  - each with invalid ones: kernel pointers, unmapped or read-only buffers, lengths over the limit, overflowing ranges, unknown numbers, invalid, deleted, or revoked handles, and missing rights;
  - a `syscall` placed just below the never-mapped last page.
  - Host tests cover the validation and the capability logic, including a randomized test.
- **IPC (#41):**
  - two processes exchange messages in a checked order;
  - a capability is passed and then revoked;
  - a process without `SEND` cannot send;
  - the round trip is measured under KVM against the D-004 budget with `cargo xtask bench-ipc` (a manual local run; CI only checks correctness).

## 6. Alternatives

- **`int 0x80` instead of `syscall`:** simpler entry (the CPU switches stacks through the TSS), but 6–7 times slower in the D-004 prototype (138 ns against 21 ns under KVM). See D-014.
- **Asynchronous message queues:** senders never block, but the kernel must buffer messages from untrusted senders, which needs quotas from the start and makes memory use depend on them. See D-014.
- **Accessing user memory directly with SMAP toggling (`stac`/`clac`):** fewer copies, but it relies on SMAP, which CI's CPU lacks, and on fault-tolerant copy routines.
- **Revocation by indirection objects:** a grantor wraps a capability in a revocable forwarder. It needs no tree, but the grantor must plan revocation in advance, and every use pays an extra lookup.
- **ELF loading and a Rust user crate now:** more realistic programs, but a second build target and a loader before anything needs them.

## 7. Open questions

- Multiple threads per process, and a spawn system call (with a process capability).
- Memory capabilities for shared memory (the inference data path; D-004's 100 µs grant budget).
- Interrupt capabilities for user-space drivers (M2.9, D-008).
- **The IPC round trip is within the D-004 budget, with a small margin (#81, 2026-10-31):** medians of 1.87–1.92 µs in three sets of 15 runs, every run at or under 2.00 µs (KVM, release build, i9-10900K, 100,000 round trips; `cargo xtask bench-ipc`, [testing.md](../development/testing.md#ipc-round-trip-kvm)).
  - **History:** 1.97–2.00 µs at M2.7 (#41), when the measurement was a manual source edit. By M3.0 it had risen to 2.29–2.32 µs (medians of 15). Measured again at each milestone gate on 2026-10-31, under the same conditions: M2.7 2.03, M2.8 1.95, M2.9 2.08, M2.10 2.16, M3.0 2.30 µs. So there was no single regression: each milestone added work to the path. The largest piece is M3.0's eager vector-state switch, about 175 ns per round trip (two switches). The rest is M2.9 and M2.10 code on the path, such as more lookups and locks per system call.
  - **The fix:** every `IrqMutex` lock and unlock also counted held locks with an atomic read-modify-write, a locked instruction on x86. Each `send` takes about nine locks, so a round trip paid about 70 locked instructions just for the count. The count changes only with interrupts disabled on one CPU, so the kernel now uses a plain load and store; host tests, which lock from several threads, keep the atomic. That alone took the median from 2.30 to 1.87 µs. It weakens no check: the scheduler still refuses to switch while a lock is held.
  - **Measured, not adopted:** PCIDs (process-context identifiers, so a switch keeps user TLB entries) saved about 80–115 ns, and `XSAVEOPT` about 45 ns (noise level). Both are headroom if later work pushes the round trip over again. PCID needs every unmap of a space that is not running to flush that space's PCID before its next run, which no path does today. Still candidates: a combined reply and receive, and fewer locks per system call (`send` takes the scheduler lock three times and the process table twice).
  - **Where the time goes** (`rdtsc` counters, 2026-10-31, before the fix): a `send` that wakes a waiting receiver took about 1,800 cycles (480 ns), with no single large part: the capability lookup about 100 cycles, zeroing the 256-byte message 150, the page-table walk to read 8 user bytes 310, finding the current thread and the receiver's process 80–250 each, and the endpoint hand-over 100–260.
- SMP: per-CPU scratch slots (`swapgs`), and locking for mappings during copies.
- KPTI or other mitigations for speculative-execution attacks on real hardware.
