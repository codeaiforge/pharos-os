# Capabilities: agent permissions, revocation, approval, and audit

## 1. Status

**Implemented** (M3.4, gate passed 2026-11-04). Design approved by the maintainer on 2026-11-03 (#103), with zeroed pages on revocation, the trusted console as the audit chain's anchor, and approvals limited to 60 s and 4 waiting. Built by: kernel revocation of mapped memory (#104), runtime permissions with `revoke` on the trusted console (#105), approval on the trusted path (#106), the audit service (#107), auditing every grant, revocation, and consequential action (#108), agent networking (#109), and adversarial tests (#110).

## 2. Context

M3.3 runs agents that hold one capability, `SEND` on the agent runtime, and are granted only what a compiled-in policy table allows ([agents.md](agents.md)). They can always be stopped from the trusted console, and stopping is the only revocation. D-012 (final, #102) decides M3.4:

- permissions from the policy table, and beyond it only with the user's approval on the trusted path, for one task (item 7);
- revocation per permission while the agent runs, and memory unmapped by the kernel at once (item 8);
- expiry on runtime grants only (item 9);
- default-deny networking per destination, checked by the runtime and by the network service (item 10);
- every consequential action audited, and refused while the trail cannot be written (item 11).

What M3.4 builds on:
- **Kernel revocation** marks every capability derived from the revoked one, and each fails its next lookup (M2.7). Memory already mapped through a revoked `Memory` or device capability stays mapped (carried from M2.9 and M3.0).
- **The store's streams** are append-only and chain each record with SHA-256, checked on mount (D-017). Nothing writes audit records yet, and the chain's head is not anchored.
- **The network service** gives each client one UDP port (its badge) and lets it send anywhere (carried from M2.10; per-client destinations since #109).

## 3. Design

### Permissions (#105)

- **A permission is a grant in the runtime**, never a kernel capability held by the agent. The agent keeps its one capability; the runtime checks the permission on every request that needs it. Kinds:
  - `model <n>`: inference with manifest model *n* (exists today as the manifest's model mask);
  - `data read` or `data write`: the agent's own files, kept by the runtime under `data/<agent>/` in its store namespace (new; agents have no files today);
  - `net <address>:<port>`: UDP datagrams to one IPv4 destination, and its replies (#109);
  - `file <name>`: reading one file the user gives agents, in the store's `files` namespace, through the `read_file` tool (#127, [tools.md](tools.md));
  - `channel <agent>`: sending messages to one named agent, through the runtime (#133, [coordination.md](coordination.md)); not askable;
  - `knowledge read <scope>` and `knowledge write <scope>` (#144): reading and adding versions in one scope of shared knowledge, through the runtime and the `knowledge` service; writing does not include reading; askable through the entry's `ask_knowledge` ([knowledge.md](knowledge.md#agent-access-144)).
  - `update propose` (#165, [boot.md](boot.md#8-recovery-and-updates-m43-d-028)): copying one of the agent's own files (at most 64 KiB) to `system/incoming` as a proposed system update, through the runtime (`PROPOSE`); the manifest asks with `update = propose` and the policy entry must allow it (`propose`); not askable. It applies nothing: only the user's `apply` on the trusted console does, after `init` checks the signature;
- **The policy entry** lists, per agent, what it *gets* (granted at task start, as today) and what it *may ask for* (granted only by approval). Anything in neither list is refused without asking, so an agent cannot flood the user with requests for things nobody planned. The manifest may ask for less than the entry's *gets*, never more; it still cannot widen the entry.
- **Grants are per task attempt**: rebuilt from the entry and the manifest when the attempt starts, plus the approvals given for this task. Nothing is remembered across tasks (D-012 item 7).
- **Expiry:** each grant may carry a deadline in `uptime` microseconds, checked on every request that uses it; past it, the grant is gone as if revoked (D-012 item 9).
- **Revocation** takes a grant away while the agent runs: the next request that needs it answers `NO_ACCESS`, and an inference session or network flow opened with it is ended at once. The agent keeps running and can finish without it.
- **Who revokes:** the user on the trusted console (`revoke <agent> <permission>`), and the runtime itself on expiry. Revocations are audited. An inference session opened under a `model <n>` grant ends when that grant is revoked or expires (#210).
- **Delegation (#135, D-024 item 3):** a group's supervisor may pass up to 4 of its permissions to a subtask it gives a worker: `model`, `net`, `file`, `channel`, or `knowledge` (never `data read`, `data write`, or `update propose`, which name the holder's own files; M3.7 review F2, #208). Each must be allowed by the supervisor's grants when it asks (`SUBTASK`), or nothing is submitted (`NO_ACCESS`, recorded as `no grant`). When each of the subtask's attempts starts, it gets each delegated permission the supervisor's running attempt still holds, with that grant's deadline, recorded as a `grant` with the detail `from <supervisor> task <id>`. Revoking a permission from the supervisor, while it runs or waits to start or restart (#230), revokes it from every running subtask it was delegated to, recorded with the same detail, and kept for their restarts. A worker cannot delegate: it cannot submit subtasks. [coordination.md](coordination.md#delegation-135)
- **The logic** (a task's grants, checks, expiry, revocation) is a host-tested `no_std` module, as the task logic is.
- *Implemented (#105):* `pharos_proto::permission` (the wire and typed forms), `pharos_programs::grants`, the manifest key `data` with the policy entry's `data` field, `DATA_PUT` and `DATA_GET`, and `revoke` on the trusted console. The *may ask for* list and approvals came with #106, network grants with #109. Revoking `data read` or `data write` takes all data access. A revocation reaches every task of the agent that has not ended: a running attempt at once, and a task waiting to start or restart for its next attempt, if that attempt would hold the permission (#230; `trust` then shows `revoked …`, and `… does not hold …` otherwise). A revocation also holds when the task's agent restarts, and, since #207, when the runtime restarts: the runtime keeps it by task, in the task's record (format 3, at most 16 revoked and 16 refused per task), as it does a refusal. A record the store does not take keeps it for that run only, and the runtime says so. In memory, the runtime keeps a task's approvals, revocations, and refusals until the task has ended (or was forgotten) and no attempt of it still runs, then drops them (#233). `trust` sends `REVOKE` with a non-blocking send for at most 2 s and says the runtime is not answering if it cannot; the runtime answers `REVOKED` the same way, for at most 1 s.

One permission of a task attempt in the runtime (`pharos_programs::grants`, `ask` and `resolve_as` in `user/programs/src/bin/agents.rs`). Each grant and approval is recorded before it is given. An `ASK` is refused at once when it is not askable, was refused or revoked before, the queue is full, or `trust` is unreachable. Approvals and revocations are kept for the task's later attempts:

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
    start(("attempt<br/>starts"))
    pending(["<b>pending</b>"])
    held(["<b>held</b>"])

    subgraph ends["Final states"]
        direction TB
        refused(["<b>refused</b>"])
        revoked(["<b>revoked</b>"])
        expired(["<b>expired</b>"])
        gone(["<b>attempt ended</b>"])
    end

    start -->|"policy gets"| held
    start -->|ASK| pending
    start -->|"ASK refused"| refused
    pending -->|"yes n"| held
    pending -->|"no · 60 s"| refused
    held -->|revoke| revoked
    held -->|deadline| expired
    held -->|"attempt ends"| gone

    classDef active fill:#1f4e79,color:#fff,stroke:#163a5c,stroke-width:1px
    classDef retry fill:#b45309,color:#fff,stroke:#7c3a06,stroke-width:1px
    classDef ok fill:#2e7d32,color:#fff,stroke:#1f5a23,stroke-width:1px
    classDef bad fill:#b91c1c,color:#fff,stroke:#7f1414,stroke-width:1px
    classDef ended fill:#757575,color:#fff,stroke:#525252,stroke-width:1px
    classDef start fill:#24292f,color:#fff,stroke:#24292f
    class held active
    class pending retry
    class refused,revoked bad
    class expired,gone ended
    class start start
    linkStyle default stroke-width:1.5px
```

### Kernel: revoking mapped memory (#104)

- *Implemented (#104):* `process::revoke`, which the `revoke` call uses; `shared_memory` and `device_caps` test it.
- **Revoking a `Memory` or device capability ends every mapping made through it or a capability derived from it, in every process, before `revoke` returns.** Each mapping records the capability it was mapped through, so the kernel finds them by walking the processes' mapping lists; the TLB entries of the current address space are flushed, and others are flushed when the processes are next switched to (no PCID).
- **A revoked mapping becomes private zeroed memory, not a hole.** Its pages are replaced by fresh zeroed frames, already counted against the mapper's page limit, so the mapper reads zeros and its writes go nowhere. Reason: the side that shares a buffer is often the untrusted one. An agent shares its buffer with the runtime, so with plain unmapping it could revoke the buffer while the runtime copies from it and crash the runtime, and with it every agent. If no frames are free, the pages are unmapped instead, and the next access faults; for a process outside the trusted class that is so once only the trusted reserve is left (#203, D-022 amended): the reserve keeps the trusted console's emergency stop working, which outweighs a revoked mapping faulting. The sweep keeps one entry per mapping, not per page, on the kernel heap (#203). It still replaces every page in one pass with interrupts off, so revoking a large mapping stalls the system while the pages are zeroed (a limit in the threat model).
- **Frames are freed** when the last mapping and capability are gone, as now; the original frames are never reachable again through a revoked capability.
- **Device registers and DMA buffers** are revoked the same way, so `init` can take a device from a driver without stopping it (the zeroed pages reach no device).

Kernel capabilities on the runtime's endpoint, each derived from the one before it, and what revoking one reaches (`cap::Capability::derive_badged`, `process::revoke`, `mint` in `agents.rs`). Memory or device mappings made through a revoked capability become zeroed pages:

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
    ep["<b>init's endpoint</b><br/>SEND · RECEIVE · GRANT"]
    start["<b>init's per-start handle</b><br/>revoked when the runtime ends"]
    svc["<b>runtime's SERVICE</b><br/>RECEIVE · SEND · GRANT"]
    trust["<b>trust</b><br/>SEND · badge TRUST"]
    agent["<b>agent</b><br/>SEND · badge slot + 1"]
    minted["<b>minted</b><br/>SEND · GRANT · guest"]
    bridge["<b>bridge</b><br/>SEND · same badge"]
    revoke["<b>revoke(minted)</b><br/>every descendant"]
    dead["<b>REVOKED</b><br/>bridge's next send"]

    ep -->|"derive, each start"| start
    start -->|"spawn grant"| svc
    svc -->|"send CHANNEL"| trust
    svc -->|"spawn_with"| agent
    svc -->|derive| minted
    minted -->|"BIND reply"| bridge
    minted -->|"attempt ends"| revoke
    revoke --> dead

    classDef kernel fill:#4a148c,color:#fff,stroke:#38006b,stroke-width:1px
    classDef service fill:#1f4e79,color:#fff,stroke:#163a5c,stroke-width:1px
    classDef trust fill:#2e7d32,color:#fff,stroke:#1f5a23,stroke-width:1px
    classDef untrusted fill:#ef6c00,color:#fff,stroke:#b53d00,stroke-width:1px
    classDef external fill:#757575,color:#fff,stroke:#4f4f4f,stroke-width:1px
    class ep,start,svc,minted,bridge service
    class trust trust
    class agent untrusted
    class revoke,dead kernel
    linkStyle default stroke-width:1.5px
```

### Kernel: the derivation tree keeps its links (#400, D-050)

- **A capability holds the one it was derived from.** The parent records its children weakly, as before, and each child now holds its parent, so a capability in the middle of a chain lives while anything derived from it does. A revoke therefore reaches every descendant even when the handles between were deleted or the process holding them ended. Before #400 such a descendant escaped: the runtime's endpoint capability ended with the runtime, so the attempt capabilities it had minted (above) could no longer be reached from `init`'s.
- **Chains are at most 16 derivations long** (`cap::MAX_DEPTH`), so a process cannot keep an unbounded chain alive through one handle. Deriving past it (a `derive`, a send with a capability, a `call`'s reply capability, a `spawn` grant, `open`, `irq_create`) is refused with `TOO_LARGE`. The deepest chain the test kernels reach is 4 (`init`'s endpoint, its per-start handle, the runtime's, an attempt's, the bridge's copy): 37 kernels, among them every one that runs the runtime or the bridge, passed with a temporary panic on any deeper derivation (#400). Dropping a chain recurses once per level: at most 16 levels, 48 bytes each in the release kernel, under 1 KiB of the 32 KiB kernel stack.
- **`init` revokes a runtime's capabilities when it ends** (#400). For each start of a runtime, `init` derives a handle from its own on the tenant's endpoint and grants the runtime its endpoint through it. When that runtime's process ends, for any reason (a crash, the user's stop, `stop all` or `stop tenant`, no `ready` in time, an unresponsive health check, an image switch, a failed registration with `trust`), `init` revokes and deletes the handle, so the runtime's capability and every attempt's under it fail at once (`REVOKED`). A restart gets a fresh handle. Every other client's capability on the endpoint (`trust`'s, the bridge's `BIND`, the agent clients', `init`'s health checks) derives from `init`'s own handle and is untouched, so a restarted runtime is reached as before.
- *Implemented (#400):* `Capability::parent`, `MAX_DEPTH`, `CapError::TooDeep` (`TOO_LARGE`), host tests in `cap.rs` (a revoke past a dropped middle capability, refused past the limit); `init`'s per-start handle (`Init::runtime_ep`, revoked in `release`); the `demo` kernel checks the guest is told within 10 s of `stop all`.
- **Limit: a call already waiting is not woken.** A caller blocked in `call` when its capability is revoked (queued on the endpoint, or its request taken by a server that then ended) waits out its own timeout; only the next use fails at once. A separate issue (#401).

### Approval on the trusted path (#106)

- **An agent asks** with a new runtime request, `ASK <permission>`, which answers `GRANTED`, `REFUSED`, or `PENDING`. While `PENDING`, the agent asks again with the same request (each ask counts as progress), so the runtime never waits.
- **The runtime asks `trust`** with a new `trust` operation, `APPROVE` (request number, agent slot, task ID, permission kind and value, optional deadline), all fields structured. `trust` builds the console text itself from them: `approve #3: worker task 12 wants net 10.0.2.2:47000 for this task? (yes 3 / no 3)`. An agent controls only which listed permission it asks for, never the text.
- **The user answers** `yes <n>` or `no <n>`. `trust` sends the answer to the runtime with a non-blocking send on a `SEND` capability badged for answers, which the runtime gives it at start; `trust` never waits on the runtime. **No answer within 60 s, `no`, a full queue, or `trust` unreachable mean no** (D-018 item 4). At most 4 requests wait at once, and since #117 one per agent; more are refused without asking.
- **Approvals hold for the task** (or until their deadline) and are audited with the user's answer.
- *Implemented (#106):* `ASK` (`GRANTED`, `REFUSED`, `PENDING`) and `ANSWER` in `agents`, `APPROVE` and `RESOLVED` in `trust`, and the policy entry's `ask_models` and `ask_data` (network destinations became askable with #109: `ask_net`). The runtime decides every outcome, including the timeout (60 s; 5 s with the test policy table, so the test fits the runner's limit), and tells `trust` with `RESOLVED`, which `trust` shows: `granted`, `refused`, `no answer; refused`, or `the task ended`. `trust` keeps the open request numbers only to answer `no request #<n>` for any other; a new runtime's `CHANNEL` ends every request the earlier one left open (`approve #<n>: the runtime ended`), since it can no longer answer them and its numbers start again at 1 (#206). A refusal or an unanswered request holds for the task: asking again is refused without a prompt. An approval also comes back when the task's agent restarts. Auditing comes with #108.

### Agent networking (#109)

- **Agents have no network unless granted** `net <address>:<port>`. Datagrams go through new runtime requests (`SEND_TO`, `RECEIVE_FROM`, payload through the agent's buffer); the runtime checks the grant and forwards to the network service on its own client port.
- **The network service checks destinations too.** `init`'s table gives each network client a list of allowed destinations as well as its port, sent with a new request accepted only under `init`'s badge, as `RELEASE` is. A client sending elsewhere gets `NO_ACCESS`. The runtime's list is the union of the destinations in the policy table, so a runtime bug cannot reach anything nobody listed.
- Replies are delivered only from the granted destination.
- *Implemented (#109):* the manifest key `net` (destinations, comma-separated, at most 4, each in the entry's `net`) and the policy entry's `net` and `ask_net`; `SEND_TO` (14) and `RECEIVE_FROM` (15) in `agents` with the `Datagram` reply; handle 9 of the runtime, `SEND` on the network service badged with its port 40100; `ALLOW` and `POLL` in `net` ([networking.md](networking.md)), with `init` sending every client's list each time the service reports ready (the runtime's boot list is empty, as its boot policy table is). A send needs the grant, at most 248 bytes, and its `INTENT` stored (else `NO_AUDIT`); the network service's own answer (`NO_ACCESS` for a destination it does not list, `BUSY` while one waits for ARP) is passed on. The runtime cannot wait on a deferred `recv` (it serves one message at a time, and the service drops a reply its caller is not waiting for), so `RECEIVE_FROM` polls the service (`POLL`), keeps each datagram for every running agent that sent to its source (at most 4 each, the oldest dropped), and gives one only if the agent still holds that grant, so a revoked or expired destination's replies are dropped. `RECEIVE_FROM` answers `NOT_FOUND` at once when nothing is waiting; the agent polls. Revoking `net` takes only that destination. Limit: two agents granted the same destination that both sent to it both get its replies, since they share the runtime's port.
- *Implemented (#282, [gateway.md](gateway.md)):* `https <route>`, HTTPS requests on one route of the egress gateway: the manifest key `https` (route names, comma-separated, each in the policy entry's `https`), not askable; `REQUEST` (34) in `agents`; the runtime's handle 12 (in place of the proposals' store namespace, told apart by `INFO`; #284), `SEND` on the gateway as client 1.

### The audit service (#107)

- **A new trusted service, `audit`,** started by `init` after the store and before `trust` and the runtime. It holds a new store namespace, `audit` (6, read-write, held only by it), and appends records to one stream per boot, `log/<boot>`. Clients (`init`, `trust`, the runtime) hold `SEND` badged with a client number; the service writes that number into each record, so a client cannot write as another.
- **A record** is binary and fixed in form: sequence number, `uptime`, client, actor (agent name, task, attempt, or the user for `trust`), action, permission or capability, the service used, outcome, and up to 64 bytes of detail. Text fields are checked as names are. The store chains each record's SHA-256 with the previous one and checks the chain on mount (D-017).
- **Write before acting.** A consequential action (D-012 item 11) is preceded by an `INTENT` record and followed by an `OUTCOME` record. The runtime acts only after the `INTENT` was stored; if the service cannot write (store full, failing, or unreachable within its timeout), the action is refused with a new status, `NO_AUDIT`. A missing `OUTCOME` (crash between) shows as an intent without an outcome.
- **The anchor is the trusted console.** At start and on the `audit` command, `trust` prints the newest chain head and record count, which the service reports to it, and since #262 how many records are under a signed head, the audit public key, and the boot measurement ([release-integrity.md](release-integrity.md#4-the-signed-audit-head-256-and-the-slot-record-257)); the user can compare them with what was shown before. A disk edited offline cannot recompute the chain to a head the user already saw, and a truncated stream shows a smaller count. A secret-keyed anchor would need a key outside the store and outside the reproducible boot image; it is left to signed updates and keys (M4.3).
- **Warnings as it fills (#217, D-048):** after each record the service asks the store how full the trail is (`SPACE`, answered only for the audit namespace). Once per boot for each of 80% and 95% it crosses, it reports `full <level>` to `init` with `try_send` (`init` also calls the service, so a blocking send could deadlock them), retrying every 100 ms, and `init` passes it to `trust` as a `SERVICE` event. `trust` prints `audit: the trail is <n>% full; export it on the host (cargo xtask store export), then audit rotate <code>`. *Implemented.*
- **Export and rotation on the user's command (#217, D-048):** with the VM stopped, `cargo xtask store export <store image> <dir> --key <device key>` checks every stream against its signed head, copies the streams and heads record by record into `<dir>/audit.img` (a store of its own, so `store audit` checks it), writes `<dir>/EXPORT`, and prints a 16-digit code: SHA-256 over each stream's boot, record count, and chain head (`pharos_image::head::export_code`). After the next boot, `audit rotate <code>` on the trusted console sends `ROTATE`, which only `trust`'s badge may send. The service frees the streams before the current boot's (`log/<n>` and `head/<n>`) only if they give that code. It frees them first and then stores a `rotate` record, `export <code> boots <a>-<b>`, because the full trail has no room for the record until then. A wrong code answers `NO_EXPORT`, and the service never shows the code it expects. `cargo xtask store audit <image> --archive <dir>` checks the export and that a `rotate` record after its last boot names it. The current stream is never freed, and no record is dropped without the command. **Limit:** a store failure part-way through leaves the remaining streams, whose code then differs, so the user exports again. *Implemented.*
- **Reading** the trail is a host tool: `cargo xtask store audit <store image>` verifies the chain and prints the records; one operation can be reconstructed from its `INTENT` and `OUTCOME` (#108). With `--resolve` (#312, [identity.md](identity.md#actor-resolution)) each record's actor is resolved to a person, an agent and its owner, or a service.
- *Implemented (#107):* `bin/audit` and `pharos_proto::audit` (`APPEND`, `HEAD`, the record format, client numbers 1 `init`, 2 `trust`, 3 the runtime, and since #271 4 the TLS service), namespace 6 `audit`, `init` starting it after the store and before `trust` (which gets client 2 and shows the anchor at start and on `audit`), and `cargo xtask store audit`, which also checks that sequence numbers run from 0 and record 0 is the service's `boot` event. The new status for refused actions is the service's `UNWRITABLE`; `NO_AUDIT` for agents comes with #108. With no store, the service still runs and answers `UNWRITABLE`; a restarted service starts a new stream, and opens it only once the store says which boot is next, never falling back to boot 1, so no record lands in an earlier boot's stream (#214). After an append the store did not answer `OK` (it may have committed it and lost the answer), the next record's sequence number comes from the stream's record count (`STAT`), so no two records share one (#216, `pharos_programs::sequence`). No client writes records yet except the tests (#108). Records stay well under the store's 200-byte inline limit (at most 172 bytes).

### What is audited (#108)

- **Grants and revocations:** `init`'s grants at service start, each task attempt's grants, approvals and refusals, revocations, expiries, and stops from the trusted console.
- **Consequential agent actions** (D-012 item 11): inference, store writes for the agent, network sends, and task submissions and cancellations.
- **Not audited:** reads of the agent's own task, checkpoints, `LOG` lines (on the console), and control requests that change nothing.
- *Implemented (#108):* the runtime (client 3, handle 8) records each grant at the start of an attempt and gives none whose record fails; an approval is given only once recorded (else it is refused); revocations, expiries, and refusals always take effect and are recorded when the trail can be; inference, `DATA_PUT`, `SUBMIT`, and `CANCEL` are each an `INTENT` stored before acting (else `NO_AUDIT`, the new status in `agents`) and an `OUTCOME` after. An audit record may take 2 s before the action is refused. `trust` (client 2) records the user's stops (after stopping), revocations, and answers as actor `user`; `init` (no badge, client 1) records a `start` for each service, also those started before the audit service was ready. Network sends are recorded the same way since #109 (`net send`, with the destination). While the trail is down, `SUBMIT` and `CANCEL` are refused too; stopping agents never depends on it (the trusted console's `stop` works regardless). *Since #361* an `ASK` is recorded before `trust` is told of it (`approve` with outcome none, `ask #<n> permission [for <ms> ms ]needs 1`), and refused without asking if it cannot be; its answer, expiry, or end is recorded with the same number (`ask #<n> user`, `ask #<n> no answer`, [approval.md](approval.md)).

### The sandbox

What an agent process can do on Pharos, each a check in the adversarial tests (#110):
- it holds exactly one capability, `SEND` on the runtime with its slot's badge, and cannot get another (no message carries one to it: the runtime's replies carry none);
- it cannot spawn, open files, or map devices, because each needs a capability it lacks; it can create endpoints and map memory of its own (within its limit), which reach nothing;
- its memory is limited by its manifest's page limit within the policy entry;
- every request is checked against its own slot's grants, so another slot's badge, task, session, or buffer is unreachable;
- it cannot reach the trusted console, the audit service, or the store, except through runtime requests that are checked and audited.

Its CPU time, inference tokens, datagrams, and stored files are limited by its policy entry's budget and its group's (#116, [resources.md](resources.md#runtime-budgets-116)). Tools (M3.6) reach only what its permissions already allow, with a new `file <name>` permission for files the user gives it ([tools.md](tools.md)). Channels to other agents (#133) and permissions delegated by a supervisor (#135) are runtime grants too ([coordination.md](coordination.md)).

- *Implemented (#110):* the `hostile` test kernel checks each of these with an agent that tries them (listed in [testing.md](../development/testing.md)), beside an agent that must be unaffected. The runtime records an agent's refused requests once per kind per attempt (malformed or out of bounds, no grant, not a request for agents, not askable), each with its first example, and the attempt's total when it ends, so a flood cannot fill the trail (the maintainer's choice, 2026-11-03). The approval queue (4) is shared, and since #117 an agent may have only one request waiting, so no agent can fill it.

## 4. Security

- **Trusted for permissions:** the runtime (checks, attribution) and `trust` (approvals, revocations). The kernel enforces that agents hold nothing else.
- **Trusted for the trail:** `audit` and the store. `init`, `trust`, and the runtime are trusted to report what happened; the badge on each record shows which of them did.
- **Untrusted:** agents, their requests, the text they log, and the permissions they ask for.
- **Approval fatigue:** only permissions listed as askable are asked for, at most 4 at once, each with a timeout that means no.

## 5. Testing

- **Host:** the permission logic (grant, narrow, expire, revoke), the `ASK` and `APPROVE` codecs, the audit record format and chain (a changed, removed, reordered, or appended record detected), the destination checks; fuzzed parsers.
- **QEMU:**
  - revocation: a revoked buffer reads zeros in its mapper at once, a revoked device too; an agent revoking its buffer during a copy does not crash the runtime (#104);
  - permissions: an agent loses a model mid-task and is refused, without a restart; an expired grant (#105);
  - approval: the runner answers yes, no, and nothing (#106);
  - audit: a task's operations reconstructed from the trail; an action refused while the store is full; a crash between `INTENT` and `OUTCOME` (#107, #108);
  - networking: a granted destination reaches the host echo endpoint, others are refused by the runtime and, for a direct client, by the network service (#109; `agents_net` and `network`);
  - adversarial: the hostile agent of #110.

## 6. Alternatives

- **Kernel capabilities for each permission, held by the agent:** revocation through the derivation tree, but the runtime could no longer cancel, time out, or (M3.5) budget requests, and the kernel would need a capability kind per service operation.
- **Plain unmapping on revocation:** simpler, but lets the untrusted side of a shared buffer crash the trusted side.
- **Permission text from the agent on the approval prompt:** clearer to read, but lets an agent write what the user sees on the trusted console.
- **Approvals remembered across tasks:** rejected in D-012 item 7.
- **An HMAC-keyed chain with a key in the boot image:** breaks the byte-identical image (D-003), and anyone with the disk has the image too.
- **Audit records written by each service directly to the store:** no single writer, so no one place to refuse when the trail is full.

## 7. Open questions

- What an agent should see when its `data` permission is revoked mid-write (the write is one commit, so it lands whole or not at all).
