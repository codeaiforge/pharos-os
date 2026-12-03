# How Pharos works

This page explains how the parts of Pharos fit together: what each process holds, how the system boots, how an agent's request is checked, and where the trust boundaries are. It is the place to start. The other documents in this directory hold the detailed designs, and this page links to them; where they and this page differ, they are right and this page needs fixing.

**Status:** every diagram shows what is **implemented** on `main`, on one CPU in QEMU, unless a part is labelled **planned**. Each one is drawn from the code it names (`pharos_services::tables::BOOT` for the capability map, `init`'s `boot_image` for the boot), so a change to that code updates the diagram in the same change (AGENTS.md section 8).

Reading order for a new contributor: this page, then [system calls and IPC](syscalls-ipc.md) (the kernel interface everything uses), [services](services.md) (`init` and the service table), [agents](agents.md) and [capabilities](capabilities.md) (the runtime and its permissions), and the [threat model](../security/threat-model.md).

## Contents

1. [Layers](#1-layers)
2. [Processes and the capabilities they hold](#2-processes-and-the-capabilities-they-hold)
3. [Boot](#3-boot)
4. [An agent task, end to end](#4-an-agent-task-end-to-end)
5. [A sensitive tool call](#5-a-sensitive-tool-call)
6. [Where authority comes from, and how it is taken away](#6-where-authority-comes-from-and-how-it-is-taken-away)
7. [Trust zones](#7-trust-zones)

Colours are the same in every diagram:

| Colour | Means |
| --- | --- |
| Purple | The kernel: the only privileged code |
| Blue | Unprivileged system services, the agent runtime among them |
| Green | `trust`, the trusted console, and the user's decisions on it |
| Orange | Untrusted: agents and everything a model writes |
| Grey | Outside Pharos: devices, firmware, remote servers, the host |
| Dashed arrow | Planned, as its label says; every solid arrow is implemented |

The convention, and how each diagram is checked against the code, is in [the architecture guide](README.md#diagrams). The trusted base reviewed in M5.4 ([review](../security/review-m5.4-trusted-base.md)) is drawn as its own zone in [section 7](#7-trust-zones).

## 1. Layers

Each layer reaches the one below only through IPC endpoints it holds as capabilities, and all of user space reaches the kernel only through system calls.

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
    subgraph ring3["User space · ring 3 · one address space per process"]
        direction TB
        agents["<b>agents</b><br/>one process per attempt"]
        trust["<b>trust</b><br/>stop · revoke · approve"]
        runtime["<b>agent runtime</b><br/>grants · budgets · audit"]
        infer["<b>inference</b><br/>CPU only · bounded memory"]
        services["<b>system services</b><br/>init · store · audit · net"]
        agents -->|"requests only"| runtime
        trust -->|"STOP"| runtime
        runtime -->|"prompts · tokens"| infer
        runtime -->|"records · tasks"| services
    end
    subgraph ring0["Kernel · ring 0"]
        kernel["<b>kernel</b><br/>memory · IPC · capabilities"]
    end
    boot["<b>Limine</b><br/>UEFI or BIOS firmware"]
    host["<b>host tooling</b><br/>pharos CLI · cargo xtask"]

    ring3 -->|"system calls"| ring0
    ring0 -->|"loaded by"| boot
    boot -->|"built · booted in QEMU by"| host
    classDef kernel fill:#4a148c,color:#fff,stroke:#2e0b5a,stroke-width:1px
    classDef service fill:#1f4e79,color:#fff,stroke:#163a5c,stroke-width:1px
    classDef trust fill:#2e7d32,color:#fff,stroke:#1f5a23,stroke-width:1px
    classDef untrusted fill:#ef6c00,color:#fff,stroke:#b35200,stroke-width:1px
    classDef external fill:#757575,color:#fff,stroke:#525252,stroke-width:1px

    class kernel kernel
    class runtime,infer,services service
    class trust trust
    class agents untrusted
    class boot,host external
    linkStyle default stroke-width:1.5px
```

Every arrow inside user space is IPC through an endpoint capability.

Details: [architecture overview](../project/architecture.md), decision [D-004](../project/decision-log.md#d-004-kernel-architecture-and-privilege-boundaries).

## 2. Processes and the capabilities they hold

This is the boot table (`pharos_services::tables::BOOT`). Every arrow is a kernel capability: `SEND` on another process's endpoint (labelled with its badge or store namespace), a device, or a process capability. A process can reach nothing it holds no arrow to. The capability audit (D-027) checks every running service against this table.

Not drawn, to keep the picture readable: every service except `virtio-blk` also holds the debug console and `SEND` on `init`'s report endpoint (ready, health, and events); the runtime also holds the root filesystem and the `EvidenceHash` key; `init` holds every boot capability and starts every process; the table's `disk` entry, a hotplugged virtio-blk driver, starts only when a disk arrives.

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
    user(["<b>user</b><br/>at virtio-console 0"])
    trust["<b>trust</b><br/>stop · approve"]
    init["<b>init</b><br/>slots · updates"]
    runtime["<b>agents</b><br/>agent runtime · 64 MiB"]
    agent["<b>agent</b><br/>at most 4 running"]

    user -->|"typed lines"| trust
    trust -->|"report"| init
    trust -->|"STOP · WAIT"| agent
    trust -->|"STOP · WAIT"| runtime
    runtime -->|"REGISTER"| trust
    agent -->|"SEND"| runtime
    runtime -->|"spawn"| agent
    classDef service fill:#1f4e79,color:#fff,stroke:#163a5c,stroke-width:1px
    classDef trust fill:#2e7d32,color:#fff,stroke:#1f5a23,stroke-width:1px
    classDef untrusted fill:#ef6c00,color:#fff,stroke:#b35200,stroke-width:1px

    class init,runtime service
    class user,trust trust
    class agent untrusted
    linkStyle default stroke-width:1.5px
```

Each service's clients, by badge:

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
flowchart LR
    subgraph clients["Clients"]
        direction TB
        runtime["<b>agents</b><br/>agent runtime"]
        init["<b>init</b><br/>service manager"]
        trust["<b>trust</b><br/>trusted console"]
    end
    subgraph servers["Services"]
        direction TB
        net["<b>net</b><br/>smoltcp"]
        infer["<b>infer</b><br/>local · 1 GiB"]
        audit["<b>audit</b><br/>the trail's writer"]
        knowledge["<b>knowledge</b><br/>provenance"]
    end
    nic[["<b>virtio-net</b>"]]

    runtime -->|"tests only"| net
    runtime -->|"client 1"| infer
    runtime -->|"client 3"| audit
    init -->|"client 1"| audit
    trust -->|"client 2"| audit
    trust -->|"client 2"| knowledge
    net -->|"device"| nic
    classDef service fill:#1f4e79,color:#fff,stroke:#163a5c,stroke-width:1px
    classDef trust fill:#2e7d32,color:#fff,stroke:#1f5a23,stroke-width:1px
    classDef external fill:#757575,color:#fff,stroke:#525252,stroke-width:1px

    class runtime,init,infer,audit,knowledge,net service
    class trust trust
    class nic external
    linkStyle default stroke-width:1.5px
```

The store's clients, one namespace each, and the devices:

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
flowchart LR
    subgraph holders["Store clients · namespace"]
        direction TB
        infer["<b>infer</b>"]
        knowledge["<b>knowledge</b>"]
        audit["<b>audit</b>"]
        runtime["<b>agents</b>"]
        trust["<b>trust</b>"]
        init["<b>init</b>"]
    end
    store["<b>store</b><br/>copy-on-write"]
    disk1[("<b>disk 1</b><br/>the store")]
    vblk["<b>virtio-blk</b><br/>one-shot driver"]
    disk0[("<b>disk 0</b>")]

    infer -->|"models · RO"| store
    knowledge -->|"knowledge"| store
    audit -->|"audit"| store
    runtime -->|"agents"| store
    trust -->|"identity"| store
    init -->|"system"| store
    store -->|"device"| disk1
    vblk -->|"device"| disk0
    classDef service fill:#1f4e79,color:#fff,stroke:#163a5c,stroke-width:1px
    classDef trust fill:#2e7d32,color:#fff,stroke:#1f5a23,stroke-width:1px
    classDef external fill:#757575,color:#fff,stroke:#525252,stroke-width:1px

    class infer,knowledge,audit,runtime,init,store,vblk service
    class trust trust
    class disk0,disk1 external
    linkStyle default stroke-width:1.5px
```

An arrow into the store names the client's namespace: its badge names that one namespace, and whether it may write it. Blue is a service, green the trusted path, orange untrusted, grey a device.

What the picture shows:

- **An agent holds one capability for its whole life**, `SEND` on the runtime, badged with its slot. Everything it does is a runtime request, which the runtime checks against that slot's grants ([agents](agents.md#processes-and-what-each-holds)).
- **`trust` can stop the runtime and every agent without the runtime's help.** `init` gives it `STOP` on the runtime, and the runtime registers each agent with `trust` before answering any of its requests (D-018).
- **Only `audit` writes the audit trail** and only `knowledge` writes namespace `knowledge`; every other writer goes through them.
- **`infer` reads models and nothing else.** It reaches no agent, no network, and no file but `models`, read-only.
- **At boot the runtime's policy table is empty,** so no agent runs and the runtime gets no network, files, knowledge, or update capability. Test tables give it those to test them (the arrow to `net`).

Details: [services](services.md), [agents](agents.md), [storage](storage.md), [networking](networking.md), [inference](inference.md), [knowledge](knowledge.md).

## 3. Boot

The kernel mounts the factory image and starts `init`. `init` then picks the root image the other services run from: a signed A/B slot, or the factory image. The storage service and `trust` always come from the factory image, so a bad slot can break neither the code that falls back nor the trusted path. Every fallback happens in place, without a reboot.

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
    fw["<b>firmware</b><br/>OVMF or SeaBIOS"]
    limine["<b>Limine</b><br/>kernel · modules"]
    kinit["<b>kernel</b><br/>memory · interrupts"]
    root{{"root image<br/>checks out?"}}
    copy{{"recovery copy<br/>checks out?"}}
    spawn["<b>kernel starts init</b><br/>table · boot mode"]
    halt["<b>boot stops</b><br/>no root filesystem"]

    fw -->|"boots"| limine
    limine -->|"entry"| kinit
    kinit --> root
    root -->|"yes"| spawn
    root -->|"no"| copy
    copy -->|"recovery"| spawn
    copy -->|"no"| halt
    classDef kernel fill:#4a148c,color:#fff,stroke:#2e0b5a,stroke-width:1px
    classDef external fill:#757575,color:#fff,stroke:#525252,stroke-width:1px

    class kinit,root,copy,spawn,halt kernel
    class fw,limine external
    linkStyle default stroke-width:1.5px
```

Then `init` picks the image the other services run from:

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
    pick{{"a candidate slot,<br/>not recovery mode?"}}
    verify{{"signature, hash,<br/>version good?"}}
    start["<b>mount and start</b><br/>the slot's services"]
    ready{{"all ready<br/>within 20 s?"}}
    good["<b>slot good</b><br/>and active"]
    factory["<b>factory image</b><br/>its services start"]
    report["<b>report to the kernel</b><br/>ready · image · mode"]

    pick -->|"yes · recorded"| verify
    pick -->|"no"| factory
    verify -->|"no · bad"| pick
    verify -->|"yes"| start
    start --> ready
    ready -->|"no · counted"| pick
    ready -->|"yes"| good
    good --> report
    factory -->|"ready"| report
    classDef service fill:#1f4e79,color:#fff,stroke:#163a5c,stroke-width:1px

    class pick,verify,start,ready,good,factory,report service
    linkStyle default stroke-width:1.5px
```

- **Safe mode** (Limine entry, or `trust`'s `safe` for the next boot) starts every service but the agent runtime; **recovery** is safe mode on the factory image with the slots ignored.
- **An update** goes through the same path: `trust`'s `apply` makes `init` write the image to the slot that is not active and try it in place; if it is not ready, that slot becomes bad and the previous one runs again.
- The kernel waits up to 75 s for `init`'s report, enough for two slots and the factory image.

Details: [boot](boot.md), and [recovery and updates](boot.md#8-recovery-and-updates-m43-d-028).

## 4. An agent task, end to end

A task comes from a control client (the test kernels' tables list one; the boot table lists none). The runtime starts one agent process per attempt. Every consequential step is recorded in the audit trail **before** it is done, and refused with `NO_AUDIT` if it cannot be recorded.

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
        participant C as Control client
        participant R as Agent runtime
        participant AU as audit
        participant S as store
    end
    box rgb(220,252,231) Trust
        participant T as trust
    end
    box rgb(237,233,254) Kernel
        participant K as Kernel
    end

    C->>R: SUBMIT name · input
    R->>AU: INTENT submit
    R->>S: task record
    R->>AU: OUTCOME submit
    R-->>C: task ID
    R->>T: OWNER name?
    R->>AU: start record · owner
    alt owner refused
        R->>S: task failed
    else a current person
        R->>K: spawn · one capability
        R->>T: REGISTER · STOP · WAIT
        R->>AU: GRANT · each permission
    end
    Note over R,T: answers the agent only once<br/>trust holds its STOP
```

Then the agent works through the runtime:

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
    box rgb(255,237,213) Untrusted
        participant A as Agent
    end
    box rgb(219,234,254) Services
        participant R as Agent runtime
        participant I as infer
        participant AU as audit
    end

    A->>R: TASK
    R-->>A: input · last checkpoint
    A->>R: INFER model n
    Note over R: grant · budget · copy the prompt
    R->>AU: INTENT infer · prompt HMAC
    R->>I: GENERATE
    loop until done
        A->>R: NEXT
        R->>I: NEXT
        I-->>R: tokens
        R-->>A: tokens, as data
    end
    R->>AU: OUTCOME · output HMAC
```

Then it checkpoints and completes:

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
    box rgb(255,237,213) Untrusted
        participant A as Agent
    end
    box rgb(219,234,254) Services
        participant R as Agent runtime
        participant S as store
    end
    box rgb(237,233,254) Kernel
        participant K as Kernel
    end

    A->>R: CHECKPOINT
    R->>S: commit
    R-->>A: OK, once committed
    A->>R: COMPLETE result
    R->>S: task done · result
    R->>K: process_stop
```

- **A crash or a hang** (no request for `progress_ms`) ends the attempt; the runtime starts a new one with the last checkpoint, up to the entry's attempts, then fails the task.
- **The runtime never interprets model output.** Tokens reach the agent as data; anything a model makes the agent ask for is one more request through the same checks.
- **Budgets** (CPU, pages, tokens, datagrams, requests, file bytes) are checked on each request, per attempt and per group ([resources](resources.md)).

Details: [agents](agents.md#lifecycle-98), [the runtime's interface](agents.md#the-runtimes-interface-agents-version-1), [durable tasks](agents.md#durable-tasks-99).

## 5. A sensitive tool call

`send` is the one sensitive tool: each call needs the user's yes on the trusted console. The runtime never waits; the agent polls with the same call. `trust` writes the prompt's own lines from structured fields, and shows the call's bytes escaped and paged, then their SHA-256 prefix, which the yes must name ([approval](approval.md)).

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
    box rgb(255,237,213) Untrusted
        participant A as Agent
    end
    box rgb(219,234,254) Services
        participant R as Agent runtime
        participant AU as audit
    end
    box rgb(220,252,231) Trust
        participant T as trust
        participant U as User
    end

    A->>R: TOOL send
    Note over R: parse · schema · tool · grant · budget
    alt refused
        R-->>A: BAD_REQUEST / NO_ACCESS
    else checks pass
        R->>AU: APPROVE ask n
        R->>T: BUFFER · ASK n
        R-->>A: PENDING
        T->>U: bytes paged · SHA-256 prefix
        U->>T: yes n · 8 hex digits
        T->>R: ANSWER n · digest
        R->>T: RESOLVED
    end
```

The agent then repeats the call:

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
    box rgb(255,237,213) Untrusted
        participant A as Agent
    end
    box rgb(219,234,254) Services
        participant R as Agent runtime
        participant AU as audit
        participant N as net
    end

    A->>R: TOOL send, again
    Note over R: answered yes · same bytes
    R->>AU: INTENT tool send
    alt not recorded
        R-->>A: NO_AUDIT
    else recorded
        R->>N: one UDP datagram
        R->>AU: OUTCOME
        R-->>A: OK
    end
```

The network leg exists only in test tables today: the boot table gives the runtime no network capability (section 2). A no, no answer in 60 s, or `trust` unreachable means `REFUSED`; a full queue `BUSY`; revoking the destination while the call waits, `NO_ACCESS`. `trust` records each person's `APPROVE`, and a yes runs that one call once.

Details: [tools](tools.md), [approval on the trusted path](capabilities.md#approval-on-the-trusted-path-106).

## 6. Where authority comes from, and how it is taken away

Pharos has two kinds of authority. **Kernel capabilities** are held by processes and checked by the kernel on every system call. **Permissions** are grants the runtime keeps for each task attempt and checks on every request; an agent never holds them as capabilities.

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
    k["<b>kernel</b><br/>checks every call"]
    i["<b>init</b><br/>every boot capability"]
    s["<b>each service</b><br/>exactly its manifest"]
    rt["<b>agent runtime</b><br/>GRANT on its endpoint"]
    ag["<b>agent</b><br/>one badged SEND"]

    k -->|"at boot"| i
    i -->|"spawn"| s
    i -->|"spawn"| rt
    rt -->|"spawn"| ag
    classDef kernel fill:#4a148c,color:#fff,stroke:#2e0b5a,stroke-width:1px
    classDef service fill:#1f4e79,color:#fff,stroke:#163a5c,stroke-width:1px
    classDef untrusted fill:#ef6c00,color:#fff,stroke:#b35200,stroke-width:1px

    class k kernel
    class i,s,rt service
    class ag untrusted
    linkStyle default stroke-width:1.5px
```

Permissions, kept by the runtime per task attempt:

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
    subgraph sources["Where a permission comes from"]
        entry["<b>policy entry</b><br/>the ceiling"]
        man["<b>agent manifest</b><br/>less, never more"]
        approve(["<b>user's yes</b><br/>on trust"])
        deleg["<b>delegation</b><br/>up to 4, from a supervisor"]
    end
    grants["<b>the attempt's grants</b><br/>model · data · net · file"]
    ag["<b>agent</b><br/>one badged SEND"]

    sources -->|"make up"| grants
    ag -->|"every request checked"| grants
    classDef service fill:#1f4e79,color:#fff,stroke:#163a5c,stroke-width:1px
    classDef trust fill:#2e7d32,color:#fff,stroke:#1f5a23,stroke-width:1px
    classDef untrusted fill:#ef6c00,color:#fff,stroke:#b35200,stroke-width:1px

    class entry,deleg,grants service
    class approve trust
    class man,ag untrusted
    linkStyle default stroke-width:1.5px
```

Authority is taken away in five ways, none of which needs the agent's help:

| How | Who | What it reaches |
| --- | --- | --- |
| `revoke <agent> <permission>` | the user, on `trust` | that permission, from every task of the agent that has not ended: a running attempt at once, a waiting one at its next start; inference sessions and network flows opened with it end, and a waiting confirmation ends with `NO_ACCESS` |
| Expiry | the runtime | a grant past its deadline, checked on every use, as if revoked |
| `stop <agent>`, `stop group <group>` | the user, on `trust` | `process_stop` on the agent's processes, done by `trust` itself, without the runtime |
| `stop all` | the user, on `trust` | every tenant's runtime, and with them every agent (#379); `init` restarts nothing that was stopped until the next boot |
| Kernel `revoke` of memory or a device | the holder of the original capability (for example `init`, taking a device from a driver) | every mapping made through it or a capability derived from it, in every process, before `revoke` returns; the pages become private zeroed memory |

- **Rights only narrow** as a capability is passed on, and a badge, once set, cannot be changed, so a service can tell its clients apart and no client can pose as another.
- **Nothing is remembered across tasks:** an attempt's grants are rebuilt from the policy entry, the manifest, and the task's own approvals.
- **Stopping a process stops every process it started,** depth first, so no work outlives its supervisor.

Details: [capabilities](capabilities.md), [coordination](coordination.md#delegation-135), [system calls and IPC](syscalls-ipc.md), decision [D-012](../project/decision-log.md#d-012-agent-sandboxing-tool-permissions-and-network-isolation).

## 7. Trust zones

Who must be correct for the system's guarantees to hold, and what is checked where untrusted data crosses into trusted code.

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
    subgraph U["Untrusted"]
        ua["<b>agents</b><br/>output · files"]
        um["<b>model files</b>"]
        un["<b>network peers</b>"]
        ui["<b>slot images</b><br/>until verified"]
    end
    subgraph C["Contained"]
        c1["<b>infer</b>"]
        c3["<b>knowledge</b><br/>virtio-blk"]
        c2["<b>net</b>"]
    end
    subgraph T["Trusted base · M5.4"]
        t1["<b>runtime</b><br/>enforces policy"]
        t2["<b>trust</b><br/>console"]
        t3["<b>init · store</b><br/>audit"]
        t4["<b>kernel</b><br/>boot chain"]
    end

    ua -->|"checked first"| t1
    um -->|"hash · shape"| c1
    un -->|"default deny"| c2
    ui -->|"Ed25519"| t3
    C -->|"capabilities"| T
    t1 -->|"fields"| t2
    t3 -->|"system calls"| t4
    classDef kernel fill:#4a148c,color:#fff,stroke:#2e0b5a,stroke-width:1px
    classDef service fill:#1f4e79,color:#fff,stroke:#163a5c,stroke-width:1px
    classDef trust fill:#2e7d32,color:#fff,stroke:#1f5a23,stroke-width:1px
    classDef untrusted fill:#ef6c00,color:#fff,stroke:#b35200,stroke-width:1px

    class t4 kernel
    class c1,c2,c3,t1,t3 service
    class t2 trust
    class ua,um,un,ui untrusted
    linkStyle default stroke-width:1.5px
```

- **The agent runtime is in the trusted base for agent policy,** since it holds and checks every agent's permissions, and it is also tested as compromised: the `compromised` test kernel runs a hostile program under the runtime's exact manifest and checks that it can do nothing beyond it (86 probes, all refused), and the same for `infer` (83).
- **A model's output is untrusted input everywhere.** A prompt injection can make an agent ask for anything, but only through requests the runtime checks against permissions the user or a policy granted.

Details: [threat model](../security/threat-model.md), [M5.4 review](../security/review-m5.4-trusted-base.md), [the hostile services](services.md#ai-services-m46-d-031).
