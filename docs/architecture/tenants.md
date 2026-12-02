# Tenants, durable channels, and the performance budget

## 1. Status

- **Design:** **Accepted**: approved by the maintainer on 2026-12-02, with each open question decided as recommended (section 7) (#377). It follows [D-042](../project/decision-log.md#d-042-multi-tenant-runtime-and-scale) (accepted 2026-12-01): one `agents` runtime per tenant with its own endpoint and badges, `MAX_RUNNING` per runtime, durable channels with acknowledged offsets, runtime-set correlation and depth, idempotency keys for gateway actions, backpressure as a pause, SMP deferred, and a measured budget.
- **Implementation:** the tenant table, per-tenant runtime entries, their badges, and the `check` rules are **implemented** (#378); `trust` serving every tenant's runtime, people's tenants, and `stop tenant` are **implemented** (#379); the store's `APPEND_BUFFER` and durable channels with `MESSAGE_ACK` are **implemented** (#380); runtime-set correlation, causation, and depth with the `depth` budget are **implemented** (#381); idempotency keys for gateway actions and the approved retry of an unknown outcome are **implemented** (#382); see "As built" under each section below. The knowledge service's per-tenant scopes, and the rest, are **planned** (#383–#385). Everything below is **planned** unless it names code that exists, which is marked **implemented**.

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
flowchart LR
    trust["trust (one)"]:::service -- "STOP each" --> ra["agents (tenant a)"]:::service
    trust -- "STOP each" --> rb["agents-1 (tenant b)"]:::service
    ra -- "badges of a" --> shared["store, audit, gateway, broker, knowledge"]:::service
    rb -- "badges of b" --> shared
    classDef service fill:#eef,stroke:#447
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
- *As built (#378), **implemented**:* the numbers are `pharos_services::TENANT_BADGES`; knowledge clients are 1 and 3–5 (2 is `trust`'s). The store has namespaces 11–16 (`pharos_proto::store::NAMESPACES`); `pharos_proto::audit::client::RUNTIMES` is 3 and 8–10, and the audit service's rate of appends (#354) leaves every tenant's runtime unlimited, as tenant 0's; `GATEWAY_CLIENTS` is 6 and `GATEWAY_TRUST` 7, the gateway's pages 176 (`GATEWAY_LIMIT`, three more 64 KiB client buffers); broker `MAX_CLIENTS` 6 and `BROKER_LIMIT` 416. *Since #379:* `trust` takes a runtime request from each tenant's badge (2–5, `pharos_proto::trust::RUNTIMES`, checked against `TENANT_BADGES` in a host test) and acts on that tenant's state only, and an approval of an HTTPS request is kept at the gateway for the asking tenant's gateway client (1, 4–6), so only that tenant's runtime can use it. Still **planned**: the knowledge service serves only client 1, so it refuses tenants 1–3's reads and writes; the compiled scopes do not name a tenant yet (every scope is tenant 0's), which per-tenant scopes need first.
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
- *As built (#380), **implemented**:* `pharos_proto::store` op 12 `APPEND_BUFFER` (path, length 1 to 4,032 bytes, buffer offset; the reply is `append`'s), served by `bin/store` with `append`'s rules, the record copied out of the buffer first ([storage.md](storage.md)). `pharos_programs::channels` (replacing `mailbox`): `Channels::load` (lists `ch/`), `has_room`, `send`, `receive`, `ack`, and `rewind`, over a `Streams` trait (`Files` plus `append` and `records`) that the runtime's store client implements with `APPEND_BUFFER` and `RECORDS`. `MESSAGE_RECEIVE`'s reply gains the record number (`agents::Message::number`); `MESSAGE_ACK` (38) is `[name, number u64]`, answered `OK` or `BAD_REQUEST`. Sends stay audited as before (intent, append, outcome); an acknowledgement writes no audit record. The `channels` kernel replaces the runtime while `outsider` holds a delivered, unacknowledged message, which comes again after it with the same number. **Deviations:** the record carries no correlation, causation, or depth yet (format 1: magic, format, sender, kind, length, bytes); #381 adds them in a new format. The `ack` file holds one number, how many of the channel's messages are acknowledged (`PACK`, format 1, u64), from which the segment follows (number / 64), rather than a segment and a number. A full channel stays `BUSY` until #383 turns it into a pause. Delivery also starts over when an attempt of the receiving agent ends (a receiver's crash or a new attempt, as this section says), not only at a restart. A send whose store answer was lost answers `INTERNAL`, though the store may have kept the record; the runtime then reads the channel again before its next send, so such a message is delivered (at least once). Records that do not decode are skipped at load but keep their numbers.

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
- **A route may name a header** (such as `Idempotency-Key`) through which the gateway passes the key, hex, to a server that deduplicates.
- Identical requests in one task share a key; that is harmless, since only an unknown outcome blocks.
- *As built (#382), **implemented**:* `Route` gains `keyed` and `key_header` (`pharos_services`); `check_routes` refuses `BrokenRoute::Key` (a key header on a route neither keyed nor marked, one that is not a token, one only the gateway writes, the secret's or a fixed header's, or a key on a quiet or broker route) and holds a keyed route, as a marked one, to the 4 KiB a person can read (`Approvable`); a host test requires `trust`'s capability on the gateway in every table with a keyed route. The gateway's `MARK` answers `[OK, approvers, keyed]`, and `REQUEST` may end with the 16-byte key, which the gateway writes, in lowercase hex, in the route's key header after the secret's (`http::Head::key`); the gateway keeps no keys. `pharos_programs::gateway::key` derives it; the runtime keeps up to 8 begun keys per task (`tasks::MAX_RUNTIME_KEYS`) in the task record's own list (`PTSK` format 5, `Task::runtime_keys`; formats 1–4 still read), which `BEGIN` and `END` never reach and `FORGET` takes only with an ended task. Before sending a keyed request (after any approval, before the charge), the runtime stores its key as begun; a full list is `OVER_LIMIT` and the request is not sent; a charge or intent refused after the key was begun ends it again. The intent's detail is `<route> key <16 hex>` (the key's first 8 bytes). After the gateway's answer, `gateway::keeps` decides: an HTTP status from the server ends the key, a failure marked `sent` with no HTTP status (`ANSWER`, `TIMEOUT`, `TLS` after the write) or no answer at all keeps it, and the outcome is recorded `status <s> sent unknown` (`gateway::unknown`; #375's no-answer record is now `status 9 sent unknown`). A repeat with a begun key is asked as a retry (`gateway::ask_first`: trust `ASK` kind 4 `Kind::Retry`, at least one approver, the route's or the manifest's mark if higher), shown as `ask #<n>: <agent> task <t> (owner <o>) wants to retry an HTTPS request whose outcome is unknown, on route <route>, <k> approver(s)`, and recorded `ask #<n> retry <length> bytes <8 hex> needs <k>`; while it is open each repeat answers the new status `UNKNOWN` (46, `pharos_proto::gateway::UNKNOWN`, `gateway::retry_answer`) and is not sent; once approved the next repeat is sent with the same key; a no or no answer is `REFUSED`, the key still begun. The `approval` kernel's `retry` task runs it end to end on the keyed route `once`, whose test server drops a key's first request and answers its next. **Deviations:** the key's tenant is the runtime's tenant number (`RuntimeArg::tenant`, one byte), not the tenant's name, which the runtime does not know (it does not know `init`'s table); a tenant's number names it uniquely in an image. A refusal marked not `sent` of an approved *retry* keeps the key begun, since what the retry did not send says nothing of the earlier request whose outcome is unknown; a first request's refusal ends it, as designed. `UNKNOWN` answers each repeat while the retry's ask is open, in place of `PENDING`, so the agent sees why it was not sent. `trust` sends the gateway `APPROVED` for a retry on an unmarked route as for any HTTPS ask; the gateway keeps it (an unmarked route takes approvals since the M6.4 review, F4), and it expires unused within 60 s, taking one of the gateway's 4 approvals until then.

### Backpressure as a pause

- **Paused, not refused:** the broker's `BUSY` (its one session) and its tokens-a-minute `OVER_LIMIT`, the runtime's own one session (agents.md), and a full channel. The runtime keeps the agent's request and reply capability in the slot's `held`, as `admit` does for `rate`, and tries again every 50 ms, or when the receiver acknowledges. One held request per agent, as today.
- **Bounded by the request's own wait:** an inference 60 s (`GENERATE_US`), a channel send the attempt's remaining time; then `BUSY` as today. The agent uses no CPU while held.
- **Recorded once each:** a new audit action `pause` (34): an event `paused <reason>` and one at its end with the milliseconds waited.
- **Still refusals:** exhausted per-task totals (`tokens`, `messages`, `depth`): waiting cannot fix them.

### The budget and the benchmark harness

- **`cargo xtask bench <name> [--runs <N>]`** (planned), generalizing `bench-ipc` and `bench-infer`, each a release test kernel under KVM printing one line per metric, `bench <metric> <value> <unit>`, and the median of N (at least 15 where noise matters, testing.md).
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
