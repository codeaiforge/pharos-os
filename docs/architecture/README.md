# Architecture documents

This directory holds the detailed design documents, one per subsystem. **Start with [how Pharos works](overview.md)**: diagrams of the layers, what each process holds, the boot, an agent task end to end, and the trust zones, with links into the documents below. The short overview stays in [docs/project/architecture.md](../project/architecture.md); decisions are recorded in [docs/project/decision-log.md](../project/decision-log.md).

Each document's own Status section says what is **implemented**, **placeholder**, or **planned**.

**Overview**

- [How Pharos works](overview.md) — how the components interact, in diagrams; the place to start.

**Kernel**

- [Boot design](boot.md) — boot flow, kernel entry contract, image layout, the build tool, and recovery and signed updates (M2.2, M2.3, M4.3; D-028).
- [Memory management](memory.md) — frame allocator, the kernel's own page tables, and the kernel address space (M2.5, D-005).
- [Exceptions and interrupts](interrupts.md) — IDT, exception handling, the interrupt stacks, and the local APIC timer (M2.4, D-006).
- [Scheduling](scheduling.md) — kernel tasks, their stacks, the context switch, scheduling classes, and locking rules (M2.6, D-013).
- [System calls and IPC](syscalls-ipc.md) — processes, the system-call interface, capabilities, and IPC (M2.7, D-004, D-012, D-014).
- [The user execution environment](user-environment.md) — vector state, user memory, timeouts, and shared memory for user programs (M3.0, D-016).
- [DMA isolation](iommu.md) — a VT-d driver for QEMU's `intel-iommu`: one domain per device, blocked by default (M5.2, D-044; implemented).
- [Release integrity](release-integrity.md) — the per-VM device secret, the signed audit head, the slot record's MAC, Secure Boot, and signed release artifacts (M5.5, D-047; design approved, implemented).

**System services**

- [Storage and the filesystem](storage.md) — block devices, the read-only image format, the writable copy-on-write store, and file capabilities (M2.8, M3.0; D-007, D-017).
- [Drivers and device access](drivers.md) — Rust user programs and the ELF loader, PCI discovery, device interrupts, MMIO and DMA capabilities, virtio drivers, and hotplug (M2.9, M4.4; D-008).
- [Processes and system services](services.md) — process creation from user space, badges, notifications, `init`, supervision, manifests, configuration, and health (M2.10, M4.1–M4.6; D-015, D-026 to D-031).
- [Networking](networking.md) — the virtio-net driver, the minimal network stack, network capabilities, and the host test endpoint (M2.10, D-015).
- [TCP and TLS](tls.md) — smoltcp in the network service, the TLS service, its interface, the pinned roots, time, randomness, and the new trust boundary (M6.1, D-034; accepted, implemented).
- [The credential vault and the egress gateway](gateway.md) — secrets from the host at each boot, the vault, routes, the gateway's HTTP/1.1, injection and stripping, and the new trust boundary (M6.2, D-035; accepted, implemented).
- [Identity, owners, and actor resolution](identity.md) — people in the store, changed only from the trusted path; `login` with a passphrase; an owner for every agent; roles as data only; actors resolved from the trail (M6.5, D-038; accepted, implemented).
- [Payload approval, four eyes, and timeouts](approval.md) — every byte of a payload paged on `trust`; its SHA-256 approved and checked where the bytes leave; routes marked `none`, `one`, or `two`; two distinct approvers, neither the requester; no answer denies (M6.4, D-037; accepted, implemented).
- [Runtime policy](policy.md) — signed, versioned bundles within the compiled ceilings; the diff on the trusted console; applied on a yes (M6.6, D-039; accepted, implemented).
- [Evidence](evidence.md) — the `evidence` service streams records and signed heads through a quiet gateway route to a collector off the host; OTLP, the report, and the verifier on the host (M6.7, D-040; accepted, implemented).
- [The read-only dashboard](dashboard.md) — a static page from the collector's copy, outside the trusted base: agents, grants, pending approvals, spend, refusals, drift, and narrowing proposals approved only through `trust` (M6.8, D-040; accepted, implemented).
- [The model broker](broker.md) — an unprivileged `broker` in front of the inference service: local models passed on, remote ones from a compiled table through the gateway, every prompt redacted before it leaves, the model that answered recorded (M6.9, D-041; accepted, implemented).
- [Tenants, durable channels, and the performance budget](tenants.md) — one `agents` runtime per tenant with its own endpoint and badges, durable channels with acknowledged offsets, runtime-set correlation and depth, idempotency keys for gateway actions, backpressure as a pause, the measured budget and its tracking, SMP deferred (M6.10, D-042; accepted, implemented (#378–#385) except the metrics that need new benchmark kernels, which are planned).
- [The foreign-agent bridge](bridge.md) — a Linux guest with no network, one virtio-serial port joined by a host socket, the bridge service and `BIND`, frames, the launch tool's checks, and the guest image (M6.3, D-036; accepted, implemented).

**AI and agents**

- [Local inference](inference.md) — the `no_std` engine, the inference service, its model manifest, and its interface (M3.2; D-010, D-011).
- [Agents](agents.md) — the runtime, manifests, the agent lifecycle, durable tasks, and the emergency stop on the trusted console (M3.3, D-018).
- [Capabilities](capabilities.md) — agent permissions, revocation, approval on the trusted path, agent networking, and the audit service (M3.4, D-012).
- [Resources](resources.md) — CPU accounting, limits, budgets, and reservations (M3.5, D-022).
- [Tools](tools.md) — validated tool calls, granted files, and per-call confirmation (M3.6).
- [Coordination](coordination.md) — channels, groups, delegation, and verification (M3.7, D-024).
- [Knowledge](knowledge.md) — shared entries with provenance (M3.8).

**Evaluations**

- [Boot evaluation](boot-evaluation.md) — options and prototype evidence behind D-001 to D-003.

## When to write one

Write a design document before implementing a subsystem that:

- crosses a privilege or trust boundary (system calls, IPC, agent sandboxing);
- defines an interface other components depend on (boot information, memory map, capability format);
- is hard to change later (on-disk format, ABI).

## Naming and layout

One file per subsystem, named after it, for example:

```text
docs/architecture/
├── README.md          this guide
├── boot.md            boot flow and boot protocol usage
├── memory.md          physical/virtual memory management
├── interrupts.md      exceptions, interrupts, timers
├── scheduling.md      tasks, context switching, scheduler
├── syscalls-ipc.md    system-call interface and IPC
├── capabilities.md    capability model and agent permissions
└── inference.md       inference service and its isolation
```

These names are suggestions; create files only when there is content for them.

## Template

Each document should contain:

1. **Status** — draft, accepted, or superseded; and implementation status (implemented / planned).
2. **Context** — the problem and constraints; links to the roadmap milestone and decision records.
3. **Design** — components, data structures, interfaces, and invariants.
4. **Security** — trust boundaries, privileges required, how untrusted input is handled.
5. **Testing** — how the design is validated (unit, QEMU, manual).
6. **Alternatives** — options considered and why they were not chosen.
7. **Open questions.**

Keep documents in sync with the code: update them in the same change that alters the design, and update the diagrams in [overview.md](overview.md) when a change alters what they show. Draw diagrams as the next section says.

## Diagrams

Diagrams are Mermaid, so they diff as text and render on GitHub. Every diagram in these documents follows this convention; this section holds its one canonical copy.

**Headers.** Paste the header for the diagram's type at the top of its block, unchanged.

Flowcharts:

```text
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
```

Sequence diagrams (followed by `sequenceDiagram` and `autonumber`):

```text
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
```

**Roles and colours.** Every node gets one class. Copy these lines verbatim, keeping only the ones a diagram uses, and end every flowchart with `linkStyle default stroke-width:1.5px`:

```text
classDef kernel fill:#4a148c,color:#fff,stroke:#2e0b5a,stroke-width:1px
classDef service fill:#1f4e79,color:#fff,stroke:#163a5c,stroke-width:1px
classDef trust fill:#2e7d32,color:#fff,stroke:#1f5a23,stroke-width:1px
classDef untrusted fill:#ef6c00,color:#fff,stroke:#b35200,stroke-width:1px
classDef external fill:#757575,color:#fff,stroke:#525252,stroke-width:1px
```

| Class | Colour | Means |
| --- | --- | --- |
| `kernel` | purple | privileged: memory, scheduling, interrupts, IPC, capabilities |
| `service` | blue | unprivileged system services: `init`, the store, `audit`, the gateway, the vault, the broker, `knowledge`, inference, TLS, the network, drivers, the agent runtime |
| `trust` | green | `trust`, the trusted console, and people's decisions on it |
| `untrusted` | orange | agents, model output, `rogue`, a foreign guest |
| `external` | grey | devices, remote servers, the host and its tools, QEMU, firmware |

In a sequence diagram, group participants by role with `box`: untrusted `rgb(255,237,213)`, services `rgb(219,234,254)`, trust `rgb(220,252,231)`, kernel `rgb(237,233,254)`, external `rgb(243,244,246)`. Use `participant` for people too (an `actor`'s name does not show on these colours).

**Labels.**

- A node reads `<b>name</b><br/>one short line`, at most 3 short lines, no long comma lists.
- An edge or message carries the real operation (`ASK`, `MESSAGE_ACK`, `STOP`) plus at most one key argument: about 4 words or 30 characters, joined with ` · `. No sentences, no parenthetical lists, no "else" in a label.
- Detail goes in one short `Note over X:` in a sequence diagram, or in the caption under the diagram. A check the receiver makes is a Note, not a self-call.

**Which type.**

- `flowchart LR` or `TB` for structure. `curve: step` draws right-angle lines. In an LR flowchart an edge label is at most 14 characters (one or two words), since every label widens its column; node text is at most about 22 characters a line. A chain longer than 4 steps goes TB, or in TB groups, not LR. Group related nodes in `subgraph`s; draw one edge to a group instead of repeating one label on many edges; avoid crossing edges by reordering nodes or switching LR and TB. A decision is a hexagon (`check{{"valid slots?"}}`), never a rhombus (`{...}`), which Mermaid draws several times larger than its text.
- `sequenceDiagram` for a request flow: `alt`, `opt`, or `loop` for refusals, retries, and pauses.
- A lifecycle is a `flowchart LR`, not `stateDiagram-v2`, which draws curved, crossing transitions and ignores the header's `curve`. States are stadium nodes (`(["<b>running</b>"])`), the final states sit in one `subgraph`, and the start is a small circle. Lifecycles use outcome colours instead of roles ([agents.md](agents.md#lifecycle-98) is the example):

  ```text
  classDef active fill:#1f4e79,color:#fff,stroke:#163a5c,stroke-width:1px
  classDef retry fill:#b45309,color:#fff,stroke:#7c3a06,stroke-width:1px
  classDef ok fill:#2e7d32,color:#fff,stroke:#1f5a23,stroke-width:1px
  classDef bad fill:#b91c1c,color:#fff,stroke:#7f1414,stroke-width:1px
  classDef ended fill:#757575,color:#fff,stroke:#525252,stroke-width:1px
  classDef start fill:#24292f,color:#fff,stroke:#24292f
  ```

**Planned parts.** A dashed edge `-.->` whose label says "planned", and the word planned in the node's label. A solid edge is implemented. An edge ending in a cross (`--x`) is a path that is blocked.

**Width.** A flowchart's rendered width is at most 940 px, since GitHub scales a diagram down to its content column (about 945 px) and a wider one shows its text at half size or less. Measure it by rendering the block to SVG with `mmdc` and reading the width from the SVG's `viewBox` (its third number); a wider diagram is split, turned TB, or given shorter labels, with the detail moved to the caption.

**Size.** At most about 12 nodes in a flowchart, and 6 participants and 12 messages in a sequence diagram. Split a diagram that cannot meet this in one picture; drop one that adds nothing over the prose.

**Checked against the code.** Each node, edge, operation, and order is checked against the source it names (`kernel/src`, `crates/`, `user/programs/src`), not only the prose.

**Visual review.** Before a change is reviewed, render every block it touches to PNG at its natural size doubled (`mmdc -i X.mmd -o X.png -b white -s 2`, the Mermaid CLI), which shows what GitHub shows, and look at each one. Fix and render again until every flowchart is within 940 px, no label touches or is crossed by a line (a subgraph's title included), no label wraps beyond 2 lines, no edges cross, and the spacing is even.
