# Tenants, durable channels, and the performance budget

## 1. Status

- **Design:** **Accepted**: approved by the maintainer on 2026-12-02, with each open question decided as recommended (section 7) (#377). It follows [D-042](../project/decision-log.md#d-042-multi-tenant-runtime-and-scale) (accepted 2026-12-01): one `agents` runtime per tenant with its own endpoint and badges, `MAX_RUNNING` per runtime, durable channels with acknowledged offsets, runtime-set correlation and depth, idempotency keys for gateway actions, backpressure as a pause, SMP deferred, and a measured budget.
- **Implementation:** the tenant table, per-tenant runtime entries, their badges, and the `check` rules are **implemented** (#378); `trust` serving every tenant's runtime, people's tenants, and `stop tenant` are **implemented** (#379); the store's `APPEND_BUFFER` and durable channels with `MESSAGE_ACK` are **implemented** (#380); runtime-set correlation, causation, and depth with the `depth` budget are **implemented** (#381); idempotency keys for gateway actions and the approved retry of an unknown outcome are **implemented** (#382); backpressure as a recorded pause is **implemented** (#383); `cargo xtask bench`, the budget table, the per-CPU baselines, `bench --check` in the weekly `kvm` cell, and `exhaustion`'s guest times for #333 are **implemented** (#384); the broker, remote-request, durable-message, and boot metrics with their benchmark kernels and the reference host's baselines are **implemented** (#387); the TLS service's wait on `TCP_WAIT` in place of 10 ms polling is **implemented** (#389); the knowledge service's per-tenant scopes, the `tenants` test kernel, its three metrics in `cargo xtask bench tenants`, and the throwaway branch's change (a patch the maintainer pushes for #386) are **implemented** (#385); the [security review](../security/review-m6.10-tenants.md)'s findings are **implemented** (#386); see "As built" under each section below. The gate passed on 2026-12-03 (#386). Everything below is **planned** unless it names code that exists, which is marked **implemented**.

## 2. Context

What exists at M6.9 (checked at `d3e6b24`; all **implemented**):

- **One runtime, one endpoint.** `Ep::Agents` is one variant (`crates/pharos-services/src/lib.rs`), received by the entry named `agents` (`Ep::receiver`); `init` keeps one handle per variant (`user/programs/src/bin/init.rs`, `self.agents`) and finds "the" runtime with `Service::is_runtime`. The runtime's badges are constants: `trust` 2 (`TRUST_RUNTIME_BADGE`; `trust` checks `badge == RUNTIME` on every runtime request), store namespace 5 `agents` (`AGENTS_TASKS`), audit client 3 (`audit::client::RUNTIME`), gateway client 1 (`GATEWAY_RUNTIME`, of `GATEWAY_CLIENTS` 3; `trust` is 4, `GATEWAY_TRUST`), broker client 1 (`BROKER_RUNTIME`; a test client is 2). The runtime's `arg` selects its policy table (0 boot, 1 test).
- **`check`** (`pharos_services::check`) already refuses two entries receiving on one endpoint (`Broken::Receiver`) and two holding `SEND` on one endpoint with one badge (`Broken::SameBadge`).
- **Ceilings a second runtime meets:** `init` runs at most 32 entries (`MAX_SERVICES`); the kernel runs at most 32 processes in all (`MAX_PROCESSES`, `kernel/src/syscall.rs:78`), and `init` gives each runtime 16 processes and `RUNTIME_HANDLES` (64 + 16 × 16) handles; client buffers: knowledge 4, broker 4 (`pharos_programs::broker::MAX_CLIENTS`), inference 8, store 16; a runtime's page limit is `AGENTS_LIMIT` (64 MiB).
- **Agents:** `SLOTS` 16 and `MAX_RUNNING` 4 (`crates/pharos-proto/src/agents.rs`), enforced in `start_pending`. A request over `rate` is held with its reply capability (`admit`, `serve_held`; one per agent, `Slot::held`).
- **Channels** ([coordination.md](coordination.md)): `MESSAGE_SEND` (24) and `MESSAGE_RECEIVE` (25), at most 1 KiB (`MAX_MESSAGE`); `pharos_programs::mailbox` keeps at most 8 per receiving agent name (`MAX_WAITING`) in memory; a full queue is `BUSY`; receive removes the message. A runtime restart loses every queued message.
- **Tasks** survive a restart, one store file per task with up to 32 agent keys (`MAX_KEYS`; `BEGIN` answers `GO`, `DONE`, or `UNKNOWN`, [agents.md](agents.md)).
- **The store** ([storage.md](storage.md)): `append` takes a record of 1–200 bytes inline (`MAX_INLINE`); the format allows 4,032 (`pharos_store::MAX_RECORD`). `Store::records_from` reads from a record number through an in-memory record index with a checkpoint every 16 blocks (`CHECKPOINT_BLOCKS`, #355). A stream can be deleted whole (`DELETE`), never cut at the front.
- **The gateway** never retries; an answer carries `sent` once the first byte went out. Since #375 the runtime records a request with no answer within `WAIT_US` (35 s) as `INTERNAL` marked `sent` (`pharos_programs::gateway::unanswered`), but nothing stops the agent, or a retried attempt, sending it again.
- **Benchmarks:** `cargo xtask bench-ipc` (median of N, against D-004's 2,000 ns) and `bench-infer` (S1) in `xtask/src/bench.rs`, local under KVM only. CI's weekly `kvm` cell runs on hosted runners (AMD or Intel). The `exhaustion` kernel's runner bound for `stop all` is 200 ms (`EXHAUSTION_BOUND`); #333 tracks two CI misses.
- **The tenant** is one name in the image, `system/identity/tenant`, not built yet ([identity.md](identity.md)).

## 3. Design

### Overview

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
    trust["<b>trust</b><br/>one console"]

    subgraph runtimes["One runtime per tenant"]
        direction TB
        r0["<b>agents</b><br/>tenant 0"]
        r1["<b>agents-1</b><br/>tenant 1"]
        r2["<b>agents-2</b><br/>tenant 2"]
        r3["<b>agents-3</b><br/>tenant 3"]
    end

    subgraph shared["Shared services · one cell each"]
        direction TB
        c0["<b>tenant 0's cell</b><br/>ns agents · files<br/>+ system/incoming"]
        c1["<b>tenant 1's cell</b><br/>ns agents-1 · files-1"]
        c2["<b>tenant 2's cell</b><br/>ns agents-2 · files-2"]
        c3["<b>tenant 3's cell</b><br/>ns agents-3 · files-3"]
    end

    trust -->|"STOP"| runtimes
    r0 -->|"own badges"| c0
    r1 -->|"own badges"| c1
    r2 -->|"own badges"| c2
    r3 -->|"own badges"| c3
    classDef service fill:#1f4e79,color:#fff,stroke:#163a5c,stroke-width:1px
    classDef trust fill:#2e7d32,color:#fff,stroke:#1f5a23,stroke-width:1px

    class r0,r1,r2,r3,c0,c1,c2,c3 service
    class trust trust
    linkStyle default stroke-width:1.5px
```

Drawn from `pharos_services::tenants` (`TENANT_BADGES`, `RUNTIME_NAMES`, `INCOMING_STORE`) and `pharos_proto::knowledge::SCOPE_TENANTS`. Each cell's badge numbers (store, audit, gateway, broker, inference, knowledge) are in the table under "Badges and namespaces"; tenant 0's knowledge scopes are `notes`, `ops`, `hr`, `team`, and `test`, tenant 1's `notes-1`, tenant 2's `notes-2`, and tenant 3 has none. `check` refuses a runtime holding another tenant's endpoint or badge, and any other entry holding a tenant's badge; only tenant 0 may hold `system/incoming`. The gateway and broker clients exist only in tables that run them, and the inference badge only in a table without a broker. Every runtime may also hold the network service, which has no per-tenant badge. The `tenants` test kernel runs tenants 0 to 2 (`THREE_TENANTS`: `a`, whose runtime is `rogue`, then `b` and `c`).

`stop all` on `trust` (#379). Each stop waits up to `STOP_WAIT_US`; a tenant's guests are forgotten once its runtime is stopped; `trust` then says `stopped all` or how many still run:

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
    box rgb(220,252,231) Trust
        participant U as User
        participant T as trust
    end
    box rgb(219,234,254) Services
        participant I as init
        participant AU as audit
    end
    box rgb(237,233,254) Kernel
        participant K as Kernel
    end

    U->>T: stop all
    opt no runtime held
        T->>I: RUNTIME · tenants 0 to 3
        I-->>T: process capabilities
    end
    T->>K: process_stop · every runtime
    loop each tenant
        T->>K: process_stop · runtime again
        T->>K: process_stop · each agent
    end
    T-->>U: stopped all
    T->>AU: STOP all
```

- **A tenant is a runtime:** the same `bin/agents` binary, started once per tenant from `init`'s table, with its own endpoint and its own badge at every shared service. A runtime holds no capability naming another tenant's endpoint, namespace, client number, or route. One `trust`, one console, one audit trail, one broker, and one gateway serve every tenant.
- **Nothing crosses tenants** in M6.10: no channel, subtask, delegation, knowledge scope, or route.

### Tenants in the table

- **`pharos_services::tenants(arg)`**, beside `routes(arg)` and `remote_models(arg)`: a compiled list of at most 4 `Tenant { name, running, pages }`. `name` follows agent-name rules (at most 32 bytes); `running` is the most agents running at once, 1 to `SLOTS` (16), default 4; `pages` is the runtime's page limit, at most `AGENTS_LIMIT`. The boot table has one tenant, `default`. The list replaces the planned `system/identity/tenant` file, which is never built; `trust` shows the tenants in `whoami` and its ready record.
- **One entry per tenant,** made by a `const fn runtime(t)`: name `agents` for tenant 0 and `agents-1` to `agents-3` after, endpoint `Ep::Agents(t)` (the variant gains the tenant index 0–3; `init` keeps 4 handles and creates only those its table uses), and every badge from the table below. Tables stay reviewed code, as every table is.
- **The runtime's `arg`:** bits 0–7 the policy table (as today), bits 8–15 the tenant index, bits 16–23 `running`. `MAX_RUNNING` becomes the runtime's `running`; `start_pending` uses it. Each tenant's signed policy (M6.6) lives in its own namespace.
- **`init` carves** `running` processes and 64 + 16 × `running` handles for each runtime, in place of 16 and `RUNTIME_HANDLES`.
- *As built (#378), **implemented**:* `pharos_services::tenants(arg)` gives `default` (`running` 4, pages `AGENTS_LIMIT`) for every table with a runtime and none for the others; no table has a second tenant yet (the `tenants` kernel is #385). `runtime(t, tenant)` takes the tenant beside its index, since an entry needs its `running` and pages; it makes the boot table's runtime, whose capabilities are unchanged, and the test tables change only its policy table (`with_policy`), `after`, and its optional handles. `Ep::Agents(t)`'s receiver is `agents`, `agents-1`, … (`RUNTIME_NAMES`); `Service::runtime_tenant` finds an entry's tenant by the endpoint it receives on. The runtime reads its argument with `pharos_proto::agents::RuntimeArg` (0 `running` means 4, so test kernels that start it with a bare policy number are unchanged) and starts agents while fewer than `running` run; `MAX_RUNNING` became `DEFAULT_RUNNING`. `init` creates tenant 1–3's endpoints only for the tenants its table runs, carves each runtime's processes and handles from its argument, registers tenant 0's runtime with `trust` as before (`[1, 1]`) and any other with the tenant byte (`[1, 1, t]`). *Since #379,* `trust` takes each as its tenant's, and `init` answers `trust`'s `RUNTIME` for the tenant it names (`pharos_proto::service`, `[version, op]` for tenant 0 as before, `[version, op, t]` for 1–3).

### Badges and namespaces

| Service | Tenant 0 (today's) | Tenants 1–3 |
| --- | --- | --- |
| Store, read-write | namespace 5 `agents` | 11–13 `agents-1` … `agents-3` |
| Store, `files` (read-only) | 7 `files` | 14–16 `files-1` … `files-3` |
| Audit client | 3 | 8–10 |
| `trust` | 2 | 3–5 |
| Gateway client | 1 | 4–6; `GATEWAY_CLIENTS` becomes 6 and `trust` 7 (`GATEWAY_TRUST`, as now one above the clients) |
| Broker client | 1 | 3–5 (the test client keeps 2; broker `MAX_CLIENTS` 4 to 6) |
| Inference client (table without a broker) | 1 | 5–7 (`INFER_BROKER` keeps 4) |
| Knowledge | the runtime's badge where a table gives one | one per tenant; each compiled scope names its tenant, and the service refuses a scope of another tenant's badge |

- Tenant 0 keeps every number it has, so existing stores, trails, and test tables stay valid.
- *As built (#378), **implemented**:* the numbers are `pharos_services::TENANT_BADGES`; knowledge clients are 1 and 3–5 (2 is `trust`'s). The store has namespaces 11–16 (`pharos_proto::store::NAMESPACES`); `pharos_proto::audit::client::RUNTIMES` is 3 and 8–10, and the audit service's rate of appends (#354) left every tenant's runtime unlimited, as tenant 0's; *since the M6.10 review (R2)* only tenant 0's runtime is unlimited, and tenants 1–3's (8–10) are each held to their own rate (`pharos_programs::appends`, 128 at once, then 20 a second), so one tenant cannot fill the trail they share; `GATEWAY_CLIENTS` is 6 and `GATEWAY_TRUST` 7, the gateway's pages 176 (`GATEWAY_LIMIT`, three more 64 KiB client buffers); broker `MAX_CLIENTS` 6 and `BROKER_LIMIT` 416. *Since #379:* `trust` takes a runtime request from each tenant's badge (2–5, `pharos_proto::trust::RUNTIMES`, checked against `TENANT_BADGES` in a host test) and acts on that tenant's state only, and an approval of an HTTPS request is kept at the gateway for the asking tenant's gateway client (1, 4–6), so only that tenant's runtime can use it. *Since #385,* the knowledge service serves each tenant's runtime (clients 1 and 3–5, `pharos_proto::knowledge::client::RUNTIMES`) in its own tenant's scopes only: each compiled scope names its tenant (`SCOPE_TENANTS`; the five scopes before are tenant 0's, and `notes-1` and `notes-2` are tenants 1's and 2's), a read of another tenant's scope or a write naming one as its scope or evidence is `NO_ACCESS`, and the bits of other tenants' scopes are dropped from every readable mask ([knowledge.md](knowledge.md)). **Deviation:** a scope is added per tenant only where a table needs one (tenants 1 and 2 for the `tenants` kernel; tenant 3 has none), as the scope table is reviewed code, not per-tenant configuration.
- **`trust`** keeps per tenant what it keeps for the one runtime today: its `STOP`, its channel (`Gain::RuntimeChannel`), its open asks, and its policy. `init`'s registration (`TRUST_RUNTIME`, `[1, 1]`) gains the tenant byte. `trust::RUNTIME` becomes `trust::runtime_tenant(badge)`.
- **People:** a person belongs to one tenant (a field in the person file, still granting nothing by itself); an agent's owner and approvers must be of its tenant, which `trust` checks. Agent names are per tenant: a console command names `<tenant>/<agent>` when a name is in more than one tenant, and the trail tells them apart by the audit client.
- **Console:** `stop all` stops every runtime, then every registered agent; new `stop tenant <t>` stops one runtime and its agents. Both answer logged out, as the stops do today.
- **Gateway routes** stay per tenant through `Route::clients`: a route lists the gateway client of each tenant that may use it.
- *As built (#379), **implemented**:* `trust`'s per-tenant state is `pharos_programs::tenancy::Runtimes`: for each tenant its runtime's process capability, its channel, its open request numbers (4 and the policy load's slot each, so one tenant cannot fill another's), and its registered agents; asks carry their tenant, and each runtime gets its own ask buffer (tenant 0's mapped at start, another's at its first `BUFFER`). A request is routed by `pharos_proto::trust::runtime_tenant(badge)`: tenant 1's runtime cannot resolve, end, replace, or read anything of tenant 0's, nor write into its ask buffer. `RUNTIME` from `init` is `[1, 1]` for tenant 0 and `[1, 1, t]` for tenants 1–3; a restarted `trust` asks `init` for each tenant's runtime in turn, stopping at the first that `init` does not answer. The person file gains an optional `tenant = <1–3>` line (none is tenant 0, so every existing record is tenant 0's and is written unchanged); `OWNER` answers `NO_ACCESS` for a person of another tenant than the asking runtime's, and the runtime fails the attempt `owner of another tenant <name>`; `yes`, `no`, `yes <n> <hash>`, `revoke`, and `policy` act only for the logged-in person's tenant, and a refusal is said (`<what>: <person> is not of tenant <t>; refused`) and recorded (outcome `refused`, detail `... other tenant <t>`). The stops stay anyone's, logged in or not. Names and numbers: tenant 0's agents, groups, request numbers, and runtime are written as before (`worker`, `#3`, `runtime`), tenants 1–3's always as `<t>/<agent>`, `#<t>/<n>`, and `runtime <t>`, and are typed the same way (`stop 1/worker`, `yes 1/3 <hash>`); a bare name stops that name in every tenant, and `revoke` of a bare name in several tenants is refused until it names one. `stop tenant <t>` stops that runtime, then its agents (`stopped tenant <t>`, recorded `stop` with `tenant <t>`); `stop all` stops every runtime before it waits for any, then every agent, and keeps its last line. **Deviations:** names of tenants 1–3 are always prefixed, not only when a name is in two tenants, so the console never changes how an agent is written as other tenants' agents come and go, and tenant 0's output, which the kernels and the evidence reader parse, is unchanged. People: who sets a person's tenant was not designed; `person tenant <name> <t>` is tenant 0's people's only, people of tenants 1–3 change only people of their own tenant and add people to it, and the commands that act on the whole system (starting or restarting a service, the next boot, updates and rollback, `audit rotate`, `verify`) are tenant 0's people's only (`pharos_programs::tenancy::may_type`); reading (`list`, `usage`, `services`, `health`, asks' pages) stays open, as the console is one shared screen. Host tests in `tenancy`, `pharos_proto::trust`, `identity`, and `service`, each shown to fail without its rule; the end-to-end run with a second tenant is the `tenants` kernel's (#385).

### New `check` rules

- A runtime entry's capabilities are exactly `runtime(t)`'s for its tenant: no badge of another tenant, no endpoint of another tenant's.
- No other entry holds a tenant's store namespace, audit client, `trust` badge, or gateway, broker, or knowledge client.
- At most 4 tenants; the table's daemons, `init`, and every runtime's `running` fit the kernel's 32 processes, and their handles `init`'s 2,048.
- Two runtimes sharing an endpoint or any badge fail (the existing pair rules already catch both; a host test names each case).
- *As built (#378), **implemented**:* `check` gains `Broken::Tenant` (a runtime without `runtime(t)`'s endpoint, `trust`, store, and audit capabilities, or holding anything not its tenant's: another tenant's endpoint or badge, or another service's badge at a shared service; the network service and the keys stay allowed), `Broken::TenantBadge` (any other entry holding a tenant's store namespace, read-write or read-only, `system/incoming`, audit client, `trust` badge, or gateway, broker, inference, or knowledge client), and `Broken::Processes` (`init`, every entry, and each runtime's `running` over the kernel's 32). Since every process `init` starts gets at most a full table of 64 handles, a table within the processes is within `init`'s 2,048 handles; a compile-time assertion (`HANDLES_FOLLOW`) states it, in place of a rule that could never fail alone. "Exactly `runtime(t)`'s" is held as "all of its core and nothing but its tenant's", since the test tables give the runtime different optional handles (the gateway at 12, the broker at 5). `check_tenants(table, tenants)` refuses more than 4 tenants, a tenant with a bad name, `running`, or pages, a tenant without exactly one runtime, and a runtime whose name, page limit, or argument (for `bin/agents`) is not its tenant's (`BrokenTenant`). Every entry counts as a process, one-shots too, which is stricter than the daemons this section names. Each rule has a host test that fails without it.

### Limits per tenant

- **A tenant's runtime is its budget:** its pages, its `running`, its D-022 groups inside it, and its per-client `LIMIT` at the broker (exists) and the inference service.
- **Shared services stay shared.** A hostile tenant can still use its share of the broker's one session, the store (the audit reserve stays, D-046), and the CPU, which stays three classes, round robin (D-022): a tenant gets CPU in proportion to its running agents, bounded by `running`. Availability across tenants is bounded by these limits, not isolated.
- **Kernel ceiling:** with the kernel's 32 processes, 4 tenants of 16 agents cannot all run; `check` holds each table under it. Raising `MAX_PROCESSES` is a kernel change, left to open question 2.

### Durable channels

- **A stream per channel** (sender, receiver) in the tenant's namespace: `ch/<from>/<to>/<n>`, segments of at most 64 records, and `ch/<from>/<to>/ack`, the acknowledged record (segment and number), rewritten on each acknowledgement. Only the runtime writes them. Paths fit the store's 80 bytes (3 + 32 + 1 + 32 + 1 + up to 11 digits).
- **The store gains `APPEND_BUFFER`** (op 12): a record of 1 to 4,032 bytes from the client's attached buffer, as `append` otherwise. A message record: magic `PMSG`, format byte, the sender's name, kind, correlation, causation, depth, length, and up to 1 KiB of bytes.
- **`MESSAGE_SEND`** appends the record (one store commit) after the `message` intent and before its outcome; the record number is the message's identity. At most 8 unacknowledged per channel (today's `MAX_WAITING`); a full channel pauses the sender (below).
- **`MESSAGE_RECEIVE`** gives the oldest undelivered message after the acknowledged one, taking the receiver's channels in turn, without removing it; its reply gains the record number and the depth. The runtime keeps the delivered position in memory only.
- **`MESSAGE_ACK`** (op 38, new): the sender's name and a record number; acknowledges every message of that channel up to it (refused past the last delivered, `BAD_REQUEST`), writes `ack`, and deletes every segment now wholly acknowledged. Acknowledgements write no audit record; the `ack` file is the state.
- **At least once, never exactly once:** after a runtime restart, a receiver's crash, or a new attempt, delivery resumes after the acknowledged record, so an unacknowledged message comes again with the same record number, and the receiver discards a repeat. Order holds per channel; nothing is promised across channels.
- **What survives a runtime restart:** every message not yet acknowledged, the acknowledged offsets, and each message's correlation and depth; the runtime finds its channels by listing `ch/` at start. **What does not:** the in-memory delivered position (so delivered, unacknowledged messages come again) and held or paused requests (the agents end with the runtime, as today).
- **Cost:** one commit per send and one per acknowledgement (two flushes each, storage.md); the budget measures it.
- *As built (#380), **implemented**:* `pharos_proto::store` op 12 `APPEND_BUFFER` (path, length 1 to 4,032 bytes, buffer offset; the reply is `append`'s), served by `bin/store` with `append`'s rules, the record copied out of the buffer first ([storage.md](storage.md)). `pharos_programs::channels` (replacing `mailbox`): `Channels::load` (lists `ch/`), `has_room`, `send`, `receive`, `ack`, and `rewind`, over a `Streams` trait (`Files` plus `append` and `records`) that the runtime's store client implements with `APPEND_BUFFER` and `RECORDS`. `MESSAGE_RECEIVE`'s reply gains the record number (`agents::Message::number`); `MESSAGE_ACK` (38) is `[name, number u64]`, answered `OK` or `BAD_REQUEST`. Sends stay audited as before (intent, append, outcome); an acknowledgement writes no audit record. The `channels` kernel replaces the runtime while `outsider` holds a delivered, unacknowledged message, which comes again after it with the same number. **Deviations:** the record carries no correlation, causation, or depth yet (format 1: magic, format, sender, kind, length, bytes); #381 adds them in a new format. The `ack` file holds one number, how many of the channel's messages are acknowledged (`PACK`, format 1, u64), from which the segment follows (number / 64), rather than a segment and a number. A full channel stayed `BUSY` until #383 turned it into a pause (below). Delivery also starts over when an attempt of the receiving agent ends (a receiver's crash or a new attempt, as this section says), not only at a restart. A send whose store answer was lost answers `INTERNAL`, though the store may have kept the record; the runtime then reads the channel again before its next send, so such a message is delivered (at least once). Records that do not decode are skipped at load but keep their numbers; *since the M6.10 review (R14)* they are taken as acknowledged (at load when they lead the channel, else by the acknowledgement of the message before them), so they never count against the 8 unacknowledged.

### Correlation, causation, and depth

- **Set by the runtime, never by an agent.** A root task's correlation is its own ID; a subtask inherits its supervisor's. Causation is the task, or the audit sequence of the `message` intent the sender last received. Depth: a root task 0; a subtask its supervisor's current depth plus one; a message one more than the deepest message or task the sending attempt has received.
- **Recorded in the detail** (64 bytes, `audit::MAX_DETAIL`), compactly: a message `kind <k> len <n> c<corr> s<cause> d<depth>`, a subtask `<worker> <task> c<corr> d<depth>`. D-042's `corr <id> depth <n>` does not fit beside a 32-byte worker name and a task ID; the short form does (at most 59 bytes).
- **A per-task budget field `depth`** (`manifest::Budget`), default 8, at most 32: a message or subtask past it is `OVER_LIMIT`, recorded `over depth`. A message never starts an agent, so a loop needs running agents and is cut by `depth`, `messages`, and `rate`.
- *As built (#381), **implemented**:* `pharos_proto::trace` (`Trace`, `Cause`, `Trace::write` and `Trace::split`, shared by the runtime and the trail's readers) and `pharos_programs::chain` (`Chain`, one per running attempt, and `within`). An attempt starts at its task's correlation and depth; each message it receives raises its depth to the message's and makes that message's `message` intent its cause; a message or subtask it sends is one deeper than the attempt, checked against the sender's own `depth` before anything is charged or recorded (`depth` 8 with a chain at 7: sent at 8; at 8: refused). The task record is format 4 (`PTSK`; correlation u32 and depth u8; formats 1 to 3 still read, a root task as its own chain at 0 and a subtask as its parent's at 1); the message record is format 2 (`PMSG`; correlation, the cause, depth, and the intent's audit sequence, after the kind; format 1 still read, its messages counting as depth 1 with no cause). Records: a message's intent and outcome `kind <k> len <n> c<corr> s<cause> d<depth>` (at most 55 bytes), a subtask's intent `<worker> c<corr> d<depth>` and outcome `<worker> <task> c<corr> d<depth>` (at most 59 bytes with a 32-byte worker name), and the refusal `over depth c<corr> s<cause> d<depth>` naming the depth refused (at most 48 bytes), recorded once an attempt. `depth` is a key of `manifest::Budget` (`DEFAULT_DEPTH` 8, `MAX_DEPTH` 32) and of a policy bundle (`budget.depth`, 0 to 32; [policy.md](policy.md)); `budgets::Over::Depth`. `cargo xtask evidence otlp` adds `pharos.correlation`, `pharos.causation.task` or `pharos.causation.sequence`, and `pharos.depth` ([evidence.md](evidence.md)). **Deviations:** a task cause is written `s#<task>` and a message cause `s<sequence>`, so a reader cannot take one for the other (the design wrote both `s<cause>`). The refusal's detail carries the trace after `over depth`, so the trail names the chain that was cut. `Budget::UNLIMITED` (most test entries) has `depth` 32, its most; `DEFAULT_DEPTH` 8 is what a compiled budget written field by field uses (the boot table is empty; a bundle names every key). A message's correlation is its sender's task's, not the received message's: a receiver in another chain stays in its own, linked by the cause. `MESSAGE_RECEIVE`'s reply does not gain the depth (agents need not see it). The `channels` kernel gives `outsider` `depth` 1 and a channel to `spammer`: from its root task it sends at depth 1, then receives `spammer`'s `relay` and is refused the next (`over depth c9 s<relay's intent> d2`); `cargo xtask` checks every message intent carries its trace.

### Idempotency keys for gateway actions

- **The key:** the first 16 bytes of SHA-256 over the tenant's name, the task ID, and the SHA-256 of the request's approved bytes (`pharos_programs::gateway::approved_bytes`). Always for a marked route; for an unmarked route when its table entry opts in (a new `Route` field, `keyed`).
- **Before sending,** the runtime writes the key as begun in the task file, in a list of its own beside the agent's keys (at most 8; an agent's `BEGIN`, `END`, or `FORGET` never touches it), and names it in the `https` intent.
- **After:** an answer from the server (an HTTP status), or a refusal marked not `sent`, removes the key. No answer, or a failure marked `sent` with no HTTP status, leaves it begun and is recorded `unknown` in the outcome in place of #375's `INTERNAL sent`.
- **A repeat** with a begun key, from the same attempt or a retried one, answers a new status `UNKNOWN` and is not sent, unless a person approves it on `trust` as a retry: the approval page says the earlier request's outcome is unknown, and the retry needs at least one approver even on an unmarked route. The gateway still never retries.
- **A route may name a header** (such as `Idempotency-Key`) through which the gateway passes the key, hex, to a server that deduplicates. *As built:* `MARK`'s third byte has `KEYED` (bit 0) and `KEY_SENT` (bit 1); a retry on a route whose server gets no key is asked as `RetryNoKey` (ASK kind 5), whose page says `the server gets no key: it may act twice`.
- Identical requests in one task share a key; that is harmless, since only an unknown outcome blocks.
- *As built (#382), **implemented**:* `Route` gains `keyed` and `key_header` (`pharos_services`); `check_routes` refuses `BrokenRoute::Key` (a key header on a route neither keyed nor marked, one that is not a token, one only the gateway writes, the secret's or a fixed header's, or a key on a quiet or broker route) and holds a keyed route, as a marked one, to the 4 KiB a person can read (`Approvable`); a host test requires `trust`'s capability on the gateway in every table with a keyed route. The gateway's `MARK` answers `[OK, approvers, keyed]`, and `REQUEST` may end with the 16-byte key, which the gateway writes, in lowercase hex, in the route's key header after the secret's (`http::Head::key`; *since the M6.10 review, R5,* not the key itself but `gateway::server_key`, the first 16 bytes of SHA-256 over the gateway client and the key, so one client cannot present a key another sent and have its request taken as that one's repeat); the gateway keeps no keys. `pharos_programs::gateway::key` derives it; the runtime keeps up to 8 begun keys per task (`tasks::MAX_RUNTIME_KEYS`) in the task record's own list (`PTSK` format 5, `Task::runtime_keys`; formats 1–4 still read), which `BEGIN` and `END` never reach and `FORGET` takes only with an ended task. Before sending a keyed request (after any approval, before the charge), the runtime stores its key as begun; a full list is `OVER_LIMIT` and the request is not sent; a charge or intent refused after the key was begun ends it again. The intent's detail is `<route> key <16 hex>` (the key's first 8 bytes). After the gateway's answer, `gateway::keeps` decides: an HTTP status from the server ends the key, a failure marked `sent` with no HTTP status (`ANSWER`, `TIMEOUT`, `TLS` after the write) or no answer at all keeps it, and the outcome is recorded `status <s> sent unknown` (`gateway::unknown`; #375's no-answer record is now `status 9 sent unknown`). A repeat with a begun key is asked as a retry (`gateway::ask_first`: trust `ASK` kind 4 `Kind::Retry`, at least one approver, the route's or the manifest's mark if higher), shown as `ask #<n>: <agent> task <t> (owner <o>) wants to retry an HTTPS request whose outcome is unknown, on route <route>, <k> approver(s)`, and recorded `ask #<n> retry <length> bytes <8 hex> needs <k>`; while it is open each repeat answers the new status `UNKNOWN` (46, `pharos_proto::gateway::UNKNOWN`, `gateway::retry_answer`) and is not sent; once approved the next repeat is sent with the same key; a no or no answer is `REFUSED`, the key still begun. The `approval` kernel's `retry` task runs it end to end on the keyed route `once`, whose test server drops a key's first request and answers its next. **Deviations:** the key's tenant is the runtime's tenant number (`RuntimeArg::tenant`, one byte), not the tenant's name, which the runtime does not know (it does not know `init`'s table); a tenant's number names it uniquely in an image. A refusal marked not `sent` of an approved *retry* keeps the key begun, since what the retry did not send says nothing of the earlier request whose outcome is unknown; a first request's refusal ends it, as designed. `UNKNOWN` answers each repeat while the retry's ask is open, in place of `PENDING`, so the agent sees why it was not sent. `trust` sends the gateway `APPROVED` for a retry on an unmarked route as for any HTTPS ask; the gateway keeps it (an unmarked route takes approvals since the M6.4 review, F4), and it expires unused within 60 s, taking one of the gateway's 4 approvals until then (4 per gateway client since the M6.10 review, R3).

### Backpressure as a pause

- **Paused, not refused:** the broker's `BUSY` (its one session) and its tokens-a-minute `OVER_LIMIT`, the runtime's own one session (agents.md), and a full channel. The runtime keeps the agent's request and reply capability in the slot's `held`, as `admit` does for `rate`, and tries again every 50 ms, or when the receiver acknowledges. One held request per agent, as today.
- **Bounded by the request's own wait:** an inference 60 s (`GENERATE_US`), a channel send the attempt's remaining time; then `BUSY` as today. The agent uses no CPU while held.
- **Recorded once each:** a new audit action `pause` (34): an event `paused <reason>` and one at its end with the milliseconds waited.
- **Still refusals:** exhausted per-task totals (`tokens`, `messages`, `depth`): waiting cannot fix them.
- *As built (#383), **implemented**:* `pharos_programs::pause` (`Reason`, `Pause`, `infer_reply`, `End`; `RETRY_US` 50 ms, `INFER_US` = `GENERATE_US`) and the audit action `pause` (34, `pharos_proto::audit::action::PAUSE`). A request handler that meets what is taken marks the request; the runtime then keeps it, its reply capability, and its badge in the slot's `held` (`Held`, beside a request held past its `rate`) instead of answering, and `serve_held` tries it again by handling it once more when it is due: every 50 ms, and at once for a channel when any receiver acknowledges (`MESSAGE_ACK` wakes every paused send). The reasons, recorded as `paused <reason>`: `channel` (a full channel, before anything is charged), `session` (the runtime's one session held by another agent, before anything is charged), `busy` and `limit` (the service's or broker's `BUSY` or `OVER_LIMIT` to `GENERATE`). For `busy` and `limit` the request's charge and `infer` intent stay open (`OpenInfer`): each try sends the same recorded prompt under the same intent, so the trail holds one intent and one outcome however many tries; a pause that does not end in a session records the outcome failed and gives the charge back, as an immediate `BUSY` did. Bounds (`Pause::new`): an inference 60 s from the pause's start, a channel send the attempt's end (`started + task_ms`), neither past the attempt's end. At the bound the last try's answer is given, the status as before #383. The end is recorded once, outcome `ok` for `served <reason> <ms> ms` (tried again and answered, whatever the answer: a revocation meanwhile ends a pause with `NO_ACCESS`), `failed` for `timed out <reason> <ms> ms` and `ended <reason> <ms> ms` (the attempt ended: a `stop`, `stop tenant`, or `stop all`, which stop the agent's process; its deadline; a crash). Each record is also a console line, `agents: <agent> task <id> paused channel`. A paused attempt is not hung: its `progress_ms` does not run while it waits, only its `task_ms`; retries are not counted as requests (#119). The `channels` kernel: `talker`'s ninth message (`last`) pauses until `hearer` acknowledges and then goes through (failing with `BUSY` without #383), and its `stall` task, paused on a channel nobody acknowledges, is stopped by the kernel, the runtime ending the pause and the attempt within a second; `cargo xtask` checks each pause's start and end, once each. **Deviations:** an agent's `INFER` while its *own* session is open is still `BUSY` at once: the session cannot end while the agent waits (it would end only by its 10 s idle limit), so a pause could not help. The pause's records name the permission waited for (`model <n>` or `channel <agent>`) and keep the detail to the reason, how it ended, and the milliseconds; the start's outcome is 0 (nothing has happened yet). The `deputy` kernel's `aide` now sends 7 flood messages, filling `boss`'s channel, instead of 20 with 13 `BUSY`: an eighth would pause until `boss` acknowledges, and `boss` reads only after `aide` is done. A service's `BUSY` or `OVER_LIMIT` between runtimes is host-tested only until the `tenants` kernel (#385), as no test table yet shares the inference service between runtimes, and `init` still sends no `LIMIT`.

### The budget and the benchmark harness

- **`cargo xtask bench <name> [--runs <N>]`** (**implemented**, #384; as built below), generalizing `bench-ipc` and `bench-infer`, each a release test kernel under KVM printing one line per metric, `bench <metric> <value> <unit>`, and the median of N (at least 15 where noise matters, testing.md).
- **Budget** (ceilings from D-042; "measured" values are set from the first runs and committed with the margin):

| Metric | Budget | Regression threshold |
| --- | --- | --- |
| IPC round trip, median | ≤ 2,000 ns (D-004; 1,888 ns measured) | 10 % |
| S1 through the broker | first token ≤ 10 s, ≥ 5 tokens/s; the broker adds ≤ 5 % to first token against the inference service the same day | 10 % |
| Remote request's time in Pharos (broker, gateway, TLS, against the test HTTPS server, its own time excluded) | measured + 25 %, ceiling 100 ms | 25 % |
| Durable message, send to receive | measured + 25 %, ceiling 50 ms; sends a second per tenant stated | 25 % |
| 8 agents across 2 tenants, each a local model | none fails by `BUSY` | any failure |
| Boot to `system ready` | measured, stated | 25 % |
| Memory per added tenant (free frames before and after its runtime starts) | measured, stated; `mem-min` still boots the boot table | 10 % |
| `stop all` under KVM, with every tenant loaded | worst of 20 + 50 %, ceiling 100 ms | 50 % |
| `stop all`, every CI cell (TCG) | 200 ms, never raised (#333) | the bound |

- **"Budget met"** is the reference host's (D-044: QEMU with KVM, i9-10900K), run before the gate as `bench-ipc` is today; results go in [reference-platform.md](../development/reference-platform.md).
- **CI tracking:** the weekly `kvm` cell runs `cargo xtask bench --check` against `xtask/bench-baseline.txt`, which holds per metric the reference host's value and a CI value per runner CPU model, each committed by the maintainer from measured runs (CI never writes it). A metric over its CI value by more than its threshold fails the cell; a CPU model with no baseline prints its numbers and passes. Hosted runners are not the reference host, so CI tracks regressions, never the budget.
- **The 8-hour soak with 2 tenants** (M5.3) runs on the reference host, since a hosted job stops at 6 hours; CI keeps its 60-minute soak.
- **#333:** `exhaustion` prints the guest's uptime for each answer beside the runner's wall-clock time, so a miss shows whether the host stalled the guest. #333 closes when the KVM budget holds and at least 20 CI repeats show the TCG rate, each miss classified.
- *As built (#384), **implemented**:* `cargo xtask bench [<name>] [--runs <N>] [--check]` (`xtask/src/bench.rs`; `bench-ipc` and `bench-infer` stay as the old names of `bench ipc` and `bench infer`; no name runs every benchmark that needs only KVM: `ipc`, and since #387 `tenants`, `durable`, `boot`, and `remote`; `infer` and `broker` need the model file). `BUDGET` is the table above, compiled: per metric its unit, which way is worse, D-042's limit (a floor for S1's tokens/s), and the threshold. Each run prints `bench <metric> <value> <unit>`, its verdict, the line a maintainer would add to the baseline, and every planned metric with what it waits for. A value past its limit fails, with or without `--check`. `--check` reads `xtask/bench-baseline.txt` (`<metric> <value> <cpu model>` per line, the model as `/proc/cpuinfo`'s first `model name`; an unknown or planned metric, a value that is not a number (zero is allowed, and a negative value only for a metric in `%`, whose threshold is in percentage points since #387, as the broker's overhead sits near zero either side), or a second value for one metric and model is refused with its line), takes this CPU model's value, and fails past the threshold; a model with none prints and passes. CI never writes the file; it held one value at first, a 5-run `ipc_round_trip` of 1,846 ns; *since #387* it holds every measured metric for the reference host's CPU model (i9-10900K), each the median (or, for `stop_all_kvm` and `agents_busy`, the worst) of 15 boots on 2026-12-03: `ipc_round_trip` 1,849 ns, `agents_busy` 0, `tenant_memory` 188 pages, `stop_all_kvm` 20.3 ms, `durable_message` 5.3 ms, `boot_system_ready` 2,293.7 ms, `remote_request` 113.1 ms (over its ceiling; 62.2 ms since #389), and `broker_first_token_overhead` -0.1 %. The weekly `kvm` cell runs `cargo xtask bench --check --runs 15` on its first share's runner, even when that share's kernels failed. **Measured:** `ipc_round_trip` and, with `PHAROS_MODEL`, `s1_first_token` (ms) and `s1_tokens_per_s`. **Planned, not faked** at #384 (each printed as `planned:` with its reason, and `bench <name>` for it refuses): `broker_first_token_overhead`, `remote_request`, `durable_message`, and `boot_system_ready`; *since #387* all four are **measured** (as built below), and no metric is planned. *Since #385,* `agents_busy`, `tenant_memory`, and `stop_all_kvm` are **measured** by `cargo xtask bench tenants` (as built under "Testing"). `stop all` in every CI cell stays the `exhaustion` runner's `EXHAUSTION_BOUND`, 200 ms, never raised (a host test pins it).
- *As built (#387), **implemented**:* the four metrics #384 left planned, each the median of its runs, under KVM. Rather than a new benchmark kernel, each is a small addition to an existing kernel, built for release: **`bench broker`** (`PHAROS_MODEL` needed) builds the `inference` kernel with `PHAROS_INFER_BROKER`, which starts `bin/broker` with its manifest's handles (argument 0: no remote model; the gateway handle an endpoint nobody receives on) in front of the service and runs `inferclient` 7: model 1 loaded directly, then S1's first token five times, direct, broker, direct, broker, direct, each the client's time from sending `GENERATE` (one new token) to the `NEXT` answer holding it, and each token the start of the host's S1 text. `broker_first_token_overhead` is the broker's mean over the direct mean, less 100 %. It includes everything the broker adds (the client's call to it, its copy of the prompt into its own buffer, its forward of `GENERATE` and `NEXT`); it excludes model load. Host noise is larger than the broker: single first tokens vary by up to 17 % within a boot (6.27 s to 7.31 s in one run), so a run can be negative. **`bench remote`**, **`bench durable`**, and **`bench boot`** run the `broker`, `channels`, and `system` kernels for release through Cargo's runner in the `kvm` cell, so each boot has its runner's image, host servers, trusted console, and checks. `remote_request`: `remoter` logs the guest's time of models 32's and 33's requests (from its `INFER` to the whole text: the runtime, the broker, the gateway, the TLS service, the network service, and slirp), and the mock provider logs its own (from the request's headers read to its answer written); the value is the guest's less the server's, the slower request. The server's TLS handshake work is not taken off. `durable_message`: `spammer`'s `MESSAGE_SEND` call (the runtime's `PMSG` record, one store commit, and the `message` intent) plus `outsider`'s `MESSAGE_RECEIVE` call that gives the waiting message; the acknowledgement and the receiver's own polling are excluded (agents receive by asking). `boot_system_ready`: the kernel's clock when `init`'s summary arrives, the moment `trust` shows `system ready`; the clock starts at the kernel's timer calibration, so the firmware, Limine, and the kernel's setup before it are excluded. **Measured with this change** on the reference host (i9-10900K, KVM, 5 runs each): `boot_system_ready` 2,242.9 ms (2,231.5 to 2,334.7), `durable_message` 5.1 ms (4.9 to 5.8, within 50), `remote_request` 112.4 ms (110.8 to 120.1), **past the 100 ms ceiling**, so `bench remote` fails, and `broker_first_token_overhead` -0.2 % (runs -1.97 to 2.56: the broker's cost is below the host's noise; within 5). The remote request takes about 110 ms on both routes, against 263 ms and 150 ms under TCG, which suggests waiting rather than work (the TLS service polls the network service every 10 ms, `TICK_US`); no breakdown was measured, and no check was changed to meet the number. No baseline is committed; the maintainer records them (testing.md). `bench` with no name runs `ipc`, `tenants`, `durable`, `boot`, and `remote`, so the weekly `kvm` cell tracks them, 15 boots each; `broker` stays a maintainer's run, as CI has no model file. `remote` fails its ceiling there until #389. *Since #389:* measured with guest timestamps, about 50 ms of the request was the TLS service's 10 ms poll (rounded by the kernel's tick to 10–20 ms), waited three times per request; the network service now tells it of news (`TCP_WAIT`, [tls.md](tls.md)), and `remote_request` is 62.2 ms (15 boots, 58.3 to 88.5), within the ceiling. What remains is mostly work and other services: five audit appends of 3.5–4.7 ms each, two vault releases (3.5–6 ms), the TLS service's seed (11–19 ms: virtio-rng is polled with `sleep(1)`, which also waits for the tick), the handshake's crypto (3.4–4.3 ms), and about 14 ms in the agent runtime and the broker.
- *As built (#384), #333's evidence, **implemented**:* the trusted console's answer is `trust`'s, and `trust` holds no log handle, so the guest's side comes from the `exhaustion` kernel's own task, which polls every 20 ms: it prints `stop all in the guest: <a> ms from the last agent's start to every agent gone, the kernel's task at most <b> us late meanwhile` (the window starts at the third spinner's start, which the runner waits for before typing). The runner prints that beside its own wall time and classifies the answer (`classify_stop`): the trusted task more than 40 ms late (the kernel's `LATE_BOUND`) is a **host stall**, since the guest's uptime follows the host's clock under TCG and KVM alike and a guest that is not run shows as a late wake; a guest window more than one 20 ms poll shorter than the runner's time is **outside the guest** (the console's delivery or the host); otherwise **guest slowness**. A miss's error carries the same line. This is the smallest faithful form of "the guest's uptime for each answer": `usage` keeps the runner's time alone, and the guest's times are at 20 ms resolution.

### SMP: deferred

- **Deferred, D-013 stands.** The workload is bounded by one inference session at a time, which a second CPU does not help without a parallel engine; adopting SMP means per-CPU GDT, TSS, IST stacks, and `syscall` scratch, per-CPU run queues, TLB shootdown for revocation, MSI-X routing, and every "interrupts off means exclusive" section (12 places in 7 files) turned into locks, all in the `unsafe` hardware layer and `mm/raw.rs`, with the IPC budget at risk.
- **Reopened** when a measured budget fails on one CPU with host CPUs idle, a pilot needs parallel local inference, or bare metal (M8.1) needs it. The threat model's one-CPU row moves to M8.1.

## 4. Security

| Threat | Mitigation |
| --- | --- |
| A compromised runtime reaches another tenant | It holds only its own tenant's endpoint and badges; every shared service names the tenant by badge; `check` refuses a table that gives it more; the `tenants` kernel tries each |
| A table mistake shares a runtime or a badge | The `check` rules above, host-tested; the throwaway branch below |
| A person acts for the wrong tenant | Owners and approvers must be of the agent's tenant (`trust` checks); the stops stay open to anyone |
| Messages lost or forged across a restart | Only the runtime writes channel streams, each record SHA-256 chained; at least once with the record number for duplicates |
| Agents loop by triggering each other | Runtime-set depth, never the agent's, bounded per task; `messages` and `rate` |
| An approved action sent twice | The runtime's key, begun before sending; a repeat of an unknown outcome needs a person's yes |
| A pause holds the runtime | Held requests cost one slot entry each and no CPU; bounded waits; one per agent |
| A performance change weakens a check | Security review of performance changes (from M5.3); no check is removed to meet a number |
| **Limits** | Shared services bound availability across tenants but do not isolate it; a tenant's runtime still sees all its own agents' data; no tenant boundary in the kernel itself (one kernel, one CPU) |

*Since the M6.10 security review*, **implemented**, each with a host test that fails without it:

- **R2:** only tenant 0's runtime appends to the audit trail without a rate; tenants 1–3's runtimes (audit clients 8–10) each have their own (`pharos_programs::appends`).
- **R3:** the gateway counts its 4 held approvals per client, a repeated approval replaces only the same client's, and an approval for a client the route does not list is `NOT_FOUND` (`gateway::Approvals`).
- **R4:** `check` counts an entry's `SEND` on `Ep::Agents(t)` as tenant `t`'s: an entry other than a runtime may hold one tenant's runtime endpoints at most, each with a control client's badge (`CONTROL_BADGES`, 0x100 up to the guest badges) or the bridge's (`BRIDGE_BADGE`, 0x81), never an agent's slot or `trust`'s channel badge (`Broken::TenantBadge`).
- **R5:** the server sees an idempotency key as the first 16 bytes of SHA-256 over the gateway client and the runtime's key (`gateway::server_key`), so one tenant cannot present another's key.
- **R6:** `trust` limits the console lines each tenant's runtime makes with that tenant's own rate (`tenancy::Lines`).
- **R7:** `trust` keeps a name among the owners `person remove` refuses only when its `OWNER` answer was `OK` (`tenancy::owner_answer`).
- **R8:** `person remove` of a person whose record could not be read is refused (`tenancy::removal`).
- **R9:** `more` and `show` of an ask are its tenant's people's only (`tenancy::may_see`); the ask's first page is still written to the console when it arrives.
- **R14:** a channel record that does not decode is taken as acknowledged at load and by the acknowledgement of the message before it, so such records never fill a channel (`channels`).

**Accepted, not changed:** the stops (`stop`, `stop tenant`, `stop all`) are anyone's, across tenants, logged in or not (D-029); every runtime holds the one device-wide `EvidenceHash` key, so the HMACs of one tenant's prompts and outputs are made with the same key as another's; the `depth` budget and the keys cover only channels, subtasks, and the same task.

## 5. Testing

| Where | What |
| --- | --- |
| Host, `pharos-services` | `tenants`, `runtime(t)`, and each new `check` rule: two runtimes on one endpoint, a shared badge at each service, a fifth tenant, a table over 32 processes |
| Host, `pharos-store` | `APPEND_BUFFER` at 1 and 4,032 bytes; segment deletion; fault injection at every write |
| Host, `pharos-programs` | Channels (offsets, redelivery, the bound, segments), depth, the runtime's keys (begun, known, unknown, a retry), the pause's retry and bound; fuzzed `PMSG` and the new requests |
| QEMU, `tenants` (new) | Three tenants: `a` runs `bin/rogue` under its exact runtime manifest (as `compromised`), and tries `b`'s endpoint, agents, namespace, tasks, channels, policy, knowledge scopes, routes, broker limit, and audit client, each refused and recorded; `b` and `c` run 4 agents each on the test model, all finishing, none failed by `BUSY`; `stop all` within 200 ms with every tenant loaded |
| QEMU, `channels` (extended) | A message sent before a runtime restart, and one received but unacknowledged before the receiver crashes, each delivered after, once acknowledged; fails with today's queue |
| QEMU, `approval` (extended) | A request with no answer, then its retry: `UNKNOWN`, not sent, then sent on a yes; fails without the key |
| KVM, `cargo xtask bench` | The budget above, on the reference host and in the weekly `kvm` cell |
| CI, negative | A throwaway branch where `runtime(t)` gives every tenant `Ep::Agents(0)` must fail CI, in `check`'s host test and in `tenants` |

- *As built (#385), **implemented**:* the `tenants` test kernel (`kernel/tests/tenants.rs`) boots `init` with the `tenants` table (argument 16, `pharos_services::TENANTS`, tenants `a`, `b`, `c` in `THREE_TENANTS`): the boot table's services, tenant `a`'s runtime replaced by `bin/rogue` 4 under runtime(0)'s exact manifest plus its knowledge client (handle 11), tenants `b` and `c` as runtime(1) and runtime(2) on the runtime's policy table 8 (`bworker` owned by `bob`, `cworker` owned by `carol`, people of tenants 1 and 2 the runner seeds), and `agentclient` 25 and 26, each holding only its own tenant's runtime. **Tenant `a`** reports ready, tries every handle, kernel addresses, and `init` as `compromised`'s runtime does, then, in 20 rounds 3 s apart while `b`'s agents run, everything of `b`'s it can name: `b`'s endpoint (an agents `STATUS` on each handle it holds), its agents (`trust`'s `OWNER` of `bob` and `carol`, `NO_ACCESS`), its store namespace (`../agents-1/…`, `/agents-1/…`, `RELEASE` of client 11), its tasks and channels and policy by their names (`tasks/1`, `next-id`, `ch/…`, `policy`: not in `a`'s namespace), its knowledge scopes (`GET`, `HISTORY`, `QUERY` of `notes-1` and `notes-2`, each `NO_ACCESS`), a gateway route (`MARK` on the handles a table could give the gateway), its limit at the shared model service (`LIMIT` and `RELEASE` of client 5), and the trail's `ROTATE`. The kernel checks all 710 attempts refused, none allowed, and each kind said once (`rogue: as tenant a: <kind>: refused`). `a` also appends a record naming `bworker`; the runner checks the trail keeps it as client 3's, tenant `a`'s. **Tenants `b` and `c`** each run 4 `tenant` tasks at once (one 8-token generation of the test model each), all done and none failed by `BUSY`: they take turns at the one inference session, paused (#383; the runner requires at least one `pause` record by client 8 or 9 and 4 `infer` intents under each tenant's own audit client). Then each starts 4 spinning agents; the kernel says `tenants: every tenant loaded` on serial, the runner types `stop all`, holds the answer to 200 ms (`EXHAUSTION_BOUND`, as in every CI cell), and the kernel checks every runtime and agent gone. The capability audit (`manifests.rs`) passes for every service. The runner refuses `registered rogue` and any agent of `b` or `c` registered as another tenant's, and every record resolves (`resolve.rs` now knows tenants 1–3's runtime clients 8–10, an agent's owner kept per runtime). About 66 s under TCG. **Metrics** (`cargo xtask bench tenants`, release kernel under KVM, `--runs` default 3, a fresh store each boot): `agents_busy` (the kernel's `bench agents_busy <n> failures`, the most of any run), `tenant_memory` (`bench tenant_memory <n> pages`: the mean pages tenants `b`'s and `c`'s runtime processes hold once their 4 agents ran, the median run), and `stop_all_kvm` (the runner's wall time from typing `stop all` to `stopped all`, the worst run). Measured with this change on the reference host (i9-10900K, KVM, 3 runs): `agents_busy` 0, `tenant_memory` 188 pages, `stop_all_kvm` 14.7 ms (13.5, 14.4, 14.7). No baseline is committed; `agents_busy` 0 cannot be one, since the baseline file takes only positive values. **The throwaway branch:** its change (in `runtime_caps`, every tenant's endpoint `Ep::Agents(0)`) fails `check`'s host tests (`every_table_keeps_the_rules`: `tenants` `Err((8, Receiver))`, and 8 tests in `tenants.rs`) and the `tenants` kernel (no endpoint for tenants 1 and 2 is made, so `init` refuses both clients' capability, `system not ready: 2 failed: client-b, client-c`, and the kernel fails 3 checks); it is kept as a patch for the maintainer to push for #386, never committed here. **Deviations:** the tries are recorded as `rogue`'s lines, which the kernel checks one by one, and in the trail only where a shared service records (the forged record's client); the store, inference, and knowledge services do not audit refusals. The table has no gateway or broker: `routes` is tried as handles that hold no gateway, and the `broker limit` at the inference service, the shared model service of a table without a broker (each tenant's gateway and broker clients are host-tested, #378, #382). `tenant_memory` is the added runtimes' own pages (`init`'s summary waits for the one-shot clients, so they are read after the 4 agents ran), not free frames around the runtime's start, which `init` starts among other entries; the kernel's frames for page tables and stacks are not counted. `stop all` is typed with tenants `b` and `c` loaded (4 spinning agents each) and `a`'s rogue runtime running. The runner's `Script::took` now counts the caller's steps after the login prelude (since #310 it was offset by the prelude's 3 steps, so `exhaustion`'s check timed the wrong steps); `exhaustion`'s 200 ms bound now times `usage` and `stop all` as intended.

## 6. Alternatives

- **One runtime with internal separation:** a compromised runtime still holds every tenant's capabilities (D-042 (b)).
- **One runtime per agent:** a process and a client per agent at every service, against the ceilings above.
- **A kernel fair share between tenants:** a scheduler change, not needed until measured (D-042 (f)).
- **The runtime rewriting one mailbox file per change:** a whole-file write per message, and no offsets.
- **Agent-supplied correlation or keys:** a hostile agent resets its own depth or reuses a key.
- **One CI baseline for every runner:** hosted CPUs differ, so a single number either fails at random or hides regressions.
- **Kafka or another event bus inside Pharos:** rejected in D-042.

## 7. Open questions

Decided as recommended by the maintainer on 2026-12-02.

1. **`system/incoming` and update proposals.** Recommended: only tenant 0's runtime holds namespace 9 (`PROPOSE`); other tenants have none. Alternative: one incoming namespace per tenant, which `init`'s `apply` would have to choose between.
2. **The kernel's 32 processes.** Recommended: keep it in M6.10; `check` holds each table under it (4 tenants of 4 agents fit). Alternative: raise `MAX_PROCESSES` to 64, a kernel change with its own review.
3. **The 8-agent run against the 60 s pause.** Eight S1-sized generations through one session take about 2 minutes on the reference host, past an inference pause's 60 s. Recommended: the run uses short prompts and generations (the test model in QEMU; under KVM, sized so 8 sessions fit in 60 s, as S1's first token alone is 6.4 s), and reports each wait. Alternative: an inference pause bounded by the attempt's remaining time.
4. **CI baselines per runner CPU model.** Recommended: as above, an unknown model prints and passes. Alternative: normalize every metric by the same run's IPC round trip.
5. **Acknowledgements in the trail.** Recommended: none (the `ack` file is the state; sends are audited). Alternative: an event per acknowledgement, doubling the trail's message records.

## Implementation issues

#378 the tenant table, per-tenant runtimes, and `check`; #379 `trust` and the console for several runtimes (people's tenants, `stop tenant`); #380 store `APPEND_BUFFER` and durable channels with `MESSAGE_ACK`; #381 correlation, causation, and the `depth` budget; #382 idempotency keys for gateway actions and the approved retry; #383 backpressure as a pause; #384 the benchmark harness, the baseline file, and CI tracking (with #333's host time); #385 the `tenants` test kernel and the throwaway branch; #386 the gate.
