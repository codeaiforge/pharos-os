# Coordination: channels, groups, delegation, and verification

## 1. Status

**Implemented** (M3.7, gate passed 2026-11-05). Design approved by the maintainer on 2026-11-05 (#132), with messages kept in memory (8 per receiver, `BUSY` when full), one verifier check (`text <max bytes>`, with every subtask done and verified), `stop group` done by `trust` alone, and no delegation by workers. Built by: channels (#133), groups and subtasks (#134), delegation (#135), failure and stop handling (#136), the verifier (#137), and the isolation and confused-deputy tests (#138). Since #380 (M6.10, D-042) messages are durable: kept in the store until the receiver acknowledges them, and delivered again after a runtime restart ([tenants.md](tenants.md#durable-channels); "Durable channels (#380)" below).

## 2. Context

M3.6 gives agents validated tool calls within their grants ([tools.md](tools.md)). M3.7 lets agents talk and work together without giving any of them more authority. D-024 (#131) decides it:

- channels go through the runtime, granted by policy, and carry data only (item 1);
- a group names a supervisor and its workers; the supervisor submits subtasks to them (item 2);
- a supervisor may pass a subset of its own grants to a subtask (item 3);
- a compiled-in verifier checks results before a goal counts as done (item 4);
- a failed worker is reported to its supervisor, and stopping a group ends everything it started (item 5).

What M3.7 builds on:
- **An agent holds one capability,** `SEND` on the runtime, badged with its slot; its buffer (up to 68 KiB) is shared with the runtime ([agents.md](agents.md)).
- **Permissions** are runtime grants per task attempt, from the policy entry and manifest or by approval, each with an optional deadline, revocable at once from the trusted console (`model`, `data`, `net`, `file`; [capabilities.md](capabilities.md)).
- **Tasks** are durable store files with up to 4 dependencies, retried within their attempts, recovered after a restart; only control clients submit them. At most 4 agents run at once (the tenant's `running`, default 4, since #378; [tenants.md](tenants.md)).
- **Budget groups** (D-022): entries naming the same group share its totals (`agents`, `pages`, tokens and network bytes per minute) ([resources.md](resources.md)).
- **The trusted path:** `trust` holds `STOP` on every agent it registered, by slot and name; a task whose agent it stops becomes cancelled.

## 3. Design

### Channels (#133)

- **A new permission, `channel <agent>`:** sending messages to one named agent. Wire kind 6, a length and the name (as `file`, at most 32 bytes, agent-name rules). Given at the attempt's start from the policy entry's new `channels` list (the manifest key `channels` may ask for fewer); not askable in M3.7. Revoked like any other: `revoke <agent> channel <to>`.
- **Two new requests:**
  - `MESSAGE_SEND` (24): the receiver's name, a kind byte (the agents' own, never read by the runtime), and up to 1 KiB from the sender's buffer. Needs `channel <receiver>`; else `NO_ACCESS`.
  - `MESSAGE_RECEIVE` (25): the oldest message waiting for the caller into its buffer, with the sender's name, kind, and length; `NOT_FOUND` at once if none (the agent polls, as with `RECEIVE_FROM`).
- **Queues:** the runtime keeps at most 8 messages per receiving agent name, in memory, whether or not it runs; a send to a full queue is `BUSY` (nothing is dropped). They are lost when the runtime restarts (accepted: messages are not durable state; a task's durable state is its checkpoint). *Superseded by #380:* at most 8 unacknowledged per channel (sender and receiver), in the store, kept across a restart (below).
- **A message is data:** the runtime copies its bytes out of the sender's buffer before use and never interprets them; the receiver treats them as untrusted input, as it treats a file or model output. No request carries a permission in a message.
- **Logged:** every message is audited as a consequential action, new action `message` (16): an `INTENT` naming the sender, `channel <receiver>`, and the kind and length (never the content), stored before the message is queued (else `NO_AUDIT`), then its `OUTCOME`.
- **Budgeted:** a new per-attempt budget field, `messages`, and every message counts against `rate`.
- *Implemented (#133):* `Permission::Channel` (wire kind 6, `channel <agent>` typed), the policy entry's `channels` and the optional manifest key `channels` (at most 4 agent names, each in the entry's), `MESSAGE_SEND` (24) and `MESSAGE_RECEIVE` (25) with the `Message` reply (`pharos_proto::agents`, `MAX_MESSAGE` 1 KiB), `pharos_programs::mailbox` (8 waiting per receiving agent name), the budget field `messages` (`OVER_LIMIT`, recorded as `over messages`), and the audit action `message` (16): `Intent message <sender> … channel <receiver> agents … kind <k> len <n>`, then its outcome. The service named in the record is `agents`. A full queue answers `BUSY` before anything is charged or recorded. `MESSAGE_RECEIVE` needs a buffer of at least 1 KiB (`NO_BUFFER`). A receiver gets messages by its agent name, so every running attempt of that agent shares its queue.
- *Durable channels (#380, M6.10, D-042; [tenants.md](tenants.md#durable-channels)), **implemented**:* `pharos_programs::mailbox` is replaced by `pharos_programs::channels`. Each channel (sender, receiver) is a stream in the runtime's own store namespace, so its tenant's: segments `ch/<from>/<to>/<n>` of at most 64 `PMSG` records (magic, format 1, the sender's name, kind, length, and the bytes) appended with the store's `append_buffer` (op 12, [storage.md](storage.md)), and `ch/<from>/<to>/ack`. A message's record number is its place in its channel (segment `n` holds numbers `64 n` to `64 n + 63`). `MESSAGE_SEND` appends one record (one store commit) after the `message` intent and before its outcome; a full channel, 8 not yet acknowledged, is `BUSY` before anything is charged, as before (a pause is #383). A store failure answers `INTERNAL` with the outcome recorded as failed; if the store kept a record whose answer was lost, the runtime reads the channel again before its next send, and the message is delivered (at least once). `MESSAGE_RECEIVE` gives the oldest message not yet delivered after the acknowledged ones, taking the receiver's channels in turn, without removing it; the reply gains the record number (`agents::Message::number`, after the length). New `MESSAGE_ACK` (38): the sender's name and a record number, acknowledging every message of that channel to the caller up to it; past the last delivered (or a channel with nothing delivered) is `BAD_REQUEST`, one already acknowledged is `OK` and changes nothing. It needs no permission (only the caller's own channels) and writes no audit record: the `ack` file is the state (open question 5). It writes `ack`, then deletes every segment now wholly acknowledged (one the store keeps is deleted by a later acknowledgement or at the next start). How far a channel is delivered is in memory only, and it starts over at the acknowledged one when the runtime starts or an attempt of the receiving agent ends, so a delivered, unacknowledged message comes again with the same number; the receiver discards a repeat by it. At start the runtime lists `ch/` and reads every channel (`agents: cannot read the channels` and exit 8 if the store does not answer, as for the tasks). The test agent acknowledges each message as it receives it. Messages carry their correlation, causation, and depth since #381 (below).

A message on a durable channel, from its send to its acknowledgement (`pharos_programs::channels`, `bin/agents.rs`):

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
        participant S as Sender agent
    end
    box rgb(219,234,254) Services
        participant R as agents runtime
        participant A as audit
        participant St as store
    end
    box rgb(255,237,213) Untrusted
        participant Rc as Receiver agent
    end

    S->>R: MESSAGE_SEND
    Note over R: grant · depth · budget · ≤ 8 unacked
    alt refused
        R-->>S: NO_ACCESS / OVER_LIMIT
    else accepted
        R->>A: INTENT message
        R->>St: APPEND_BUFFER ch/from/to/n
        St-->>R: record number
        R->>A: OUTCOME
        R-->>S: OK
    end
    Rc->>R: MESSAGE_RECEIVE
    R-->>Rc: message + number
    Rc->>R: MESSAGE_ACK
    R->>St: WRITE ack · DELETE old segments
    R-->>Rc: OK
```

After a runtime restart, a message delivered but not acknowledged comes again with the same number; the receiver drops the repeat:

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
        participant Rc as Receiver agent
    end
    box rgb(219,234,254) Services
        participant R as agents runtime
        participant St as store
    end

    Rc->>R: MESSAGE_RECEIVE
    R-->>Rc: message 2
    Note over Rc,R: runtime restarts before the ACK
    R->>St: LIST ch/
    R->>St: READ ack
    R->>St: RECORDS from acked
    Note over R,St: store silent: exit 8
    Rc->>R: MESSAGE_RECEIVE
    R-->>Rc: message 2 again
    Note over Rc: drops a seen number
    Rc->>R: MESSAGE_ACK 2
    R-->>Rc: OK
```

- *Correlation, causation, and depth (#381, M6.10, D-042 (j); [tenants.md](tenants.md#correlation-causation-and-depth)), **implemented**:* the runtime sets them, never the agent. A message records `kind <k> len <n> c<corr> s<cause> d<depth>`: its sender's task's correlation (the root task's ID), its cause (`s#<task>`, its sender's task, or `s<sequence>`, the `message` intent of the last message the sending attempt received), and one more than the deepest the sending attempt has received. The record (`PMSG` format 2) keeps them and its intent's sequence, so the receiver's depth and cause follow it; format 1 records are still read. A subtask records `<worker> <task> c<corr> d<depth>`, one deeper than its supervisor's attempt, and its task keeps both (`PTSK` format 4). Past the sender's budget `depth` (default 8, at most 32; [resources.md](resources.md)), a message or subtask is `OVER_LIMIT`, recorded once an attempt as `over depth` with the trace refused, before anything is charged.
- *Backpressure (#383, M6.10, D-042; [tenants.md](tenants.md#backpressure-as-a-pause)), **implemented**:* a send to a full channel (8 unacknowledged) is no longer `BUSY`: before anything is charged, the runtime holds the request and its reply capability and tries it again every 50 ms and as soon as any receiver acknowledges, for at most the sending attempt's remaining time; at that bound the answer is `BUSY`, as before. The pause is recorded once at each end, action `pause` (34) with the channel's permission: `paused channel`, then `served channel <ms> ms` (tried again and answered; a revocation meanwhile answers `NO_ACCESS`), `timed out channel <ms> ms` (at the bound, answered `BUSY`), or `ended channel <ms> ms` (the attempt was stopped, reached its deadline, or crashed). A paused sender uses no CPU and does not count as hung. `messages` and `depth` stay refusals.

A send to a full channel waits until a receiver acknowledges, the attempt's time runs out, or the attempt ends (`pharos_programs::pause`):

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
        participant S as Sender agent
    end
    box rgb(219,234,254) Services
        participant R as agents runtime
        participant A as audit
    end
    box rgb(255,237,213) Untrusted
        participant Rc as Receiver agent
    end

    S->>R: MESSAGE_SEND
    Note over R: channel full · 8 unacked
    R->>A: EVENT paused channel
    loop every 50 ms
        Note over R: try the send again
    end
    Rc->>R: MESSAGE_ACK
    Note over R: wake · try at once
    alt room
        R->>A: EVENT served channel
        R-->>S: OK
    else attempt time used
        R->>A: EVENT timed out channel
        R-->>S: BUSY
    else attempt ended
        R->>A: EVENT ended channel
    end
```

### Groups and subtasks (#134)

- **A group in the policy table** (the D-022 group, extended): its budget totals as before, plus a `supervisor` (an agent name, empty for a budget-only group), `workers` (agent names), and a `verifier` (below). Every member's entry must name the group; the runtime refuses a group whose members do not, at start.
- **A goal is the supervisor's task,** submitted by a control client as today.
- **New request `SUBTASK` (26)** from a supervisor: a worker name, the input (up to 4 KiB from its buffer), and up to 4 permissions to delegate (below). The runtime checks the caller is its group's supervisor, the worker is one of its workers, and its own task runs; it stores a new task for the worker with the supervisor's task as its **parent** (a new field in the task record) and returns its ID. At most 8 open subtasks per goal; more are `BUSY`.
- **New request `SUBTASK_STATUS` (27):** a subtask's state, attempts, and result (into the buffer), only for the caller's own subtasks; `NO_SESSION` otherwise.
- **Joining grants nothing:** a worker's subtask runs with its own entry's grants and what is delegated to it; being in a group adds no permission, and a worker cannot submit subtasks or reach its supervisor's task.
- **The group budget** covers every member's attempts (D-022): a subtask that would exceed the group's `agents` or `pages` waits to start, as attempts do.
- *Implemented (#134):* `Group`'s `supervisor`, `workers`, and `verifier` (`manifest::Verifier`, `None` or `Text`), `pharos_programs::groups` (`coordinated`: a supervisor, a verifier, and every member's entry naming the group; `assigning`), task records format 2 with `parent` and `delegated` (format 1 still read), `Tasks::submit_child` and `open_children`, and `SUBTASK` (26) and `SUBTASK_STATUS` (27) in `agents`, with `Delegated` (at most 4 permissions on the wire). At start the runtime says `group <name> cannot coordinate` for a group with a supervisor that does not, and it then gives no subtasks. A goal gets at most 32 subtasks in all (M3.7 review F1; `OVER_LIMIT`, recorded as `over subtasks`), so a supervisor cannot fill the task table. A `SUBTASK` is audited as a `submit` by the supervisor with the worker's name; a refusal is recorded as `not in group`. A subtask is the worker's own task: it runs, retries, and is recovered after a restart as any task. **Until #135** a subtask with delegated permissions is refused with `NO_ACCESS`.

### Delegation (#135)

- **A supervisor delegates only what it holds:** each permission named in `SUBTASK` must be allowed by the supervisor's grants at that moment; one it does not hold is refused (`NO_ACCESS`), and nothing is submitted.
- **Recorded and durable:** delegated permissions are stored in the subtask's record and recorded as `grant` events with the detail `from <supervisor> task <id>` when each attempt starts. A delegated grant never outlives the supervisor's: it takes the supervisor's deadline, if any.
- **Revoked with its source:** revoking a supervisor's permission (from the trusted console, or by expiry) revokes it from every subtask it delegated it to, at once, and recorded.
- **Ends with the subtask:** a delegated grant exists only in that subtask's attempts.
- **Not passed on:** a worker cannot delegate (it cannot submit subtasks).
- *Implemented (#135):* `data read` and `data write` are not delegable (M3.7 review F2), nor `update propose` (#208): they name the holder's own files, so a worker would get its own. `Grants::until` (the latest deadline of a grant that allows a permission), and `pharos_programs::groups::delegable` (at `SUBTASK`: all of them held, or none submitted) and `given` (at each attempt's start: those its supervisor's running attempt still holds, with their deadlines; one no longer held is left out, and none if the supervisor does not run). A wider delegation is recorded as `no grant` with the first permission not held. Revoking from a supervisor revokes from every running subtask whose record names an overlapping delegated permission, recorded as `revoke … from <supervisor> task <id>`. **Carried:** that revocation also takes an overlapping permission the worker's own entry gives it, for the rest of that task (fail-safe: it never widens); a delegated grant ends when its deadline or the supervisor's revocation does, and a supervisor's attempt ending without either is handled with #136 (its goal's end cancels its subtasks).

### Failure and stop (#136)

- **A failed, crashed, or hung worker** is retried within its entry's attempts (M3.3); then its subtask fails, and the supervisor sees it with `SUBTASK_STATUS` and decides.
- **A goal that ends** (done, failed, or cancelled) cancels its open subtasks, stopping their agents: no work outlives its goal.
- **`stop group <name>`** on the trusted console stops every agent `trust` registered in that group, without the runtime: `REGISTER` gains the agent's group name. The runtime marks each stopped task cancelled (as today), and the supervisor's end cancels any subtask not yet started.
- *Implemented (#136):* `Tasks::orphans` (the open subtasks of a goal that ended, however it ended, or is gone), which the runtime cancels on every pass of its loop before starting any task: a running subtask's agent is stopped and its grants dropped first, whatever the trail and the store do, as a revocation takes effect (#231); then each cancellation is audited as a `cancel` intent with the detail `goal ended`, then its outcome. One the store or the trail refuses is tried again on the next pass, and until it is recorded the subtask is neither started nor retried. `REGISTER` carries the agent's policy-entry group (empty for none), and `trust`'s `stop group <group>` stops every agent registered in it ([agents.md](agents.md)). A failed, crashed, or hung worker needed nothing new: its subtask is retried within its entry's attempts and then fails, as any task, and the supervisor reads `failed` with `SUBTASK_STATUS`. **Carried:** between a goal's attempts (a retry) its subtasks keep running; only its end cancels them.

### The verifier (#137)

- **A compiled-in check, named by the group:** `text <max bytes>` (the result is UTF-8 of at most that many bytes, with no control characters but newline and tab, and every subtask of the goal is done and passed the same check). The table of checks is reviewed code; a group with no verifier cannot have a supervisor.
- **Applied at `COMPLETE`:** a supervisor's or worker's `COMPLETE` is checked first; one that fails ends its task failed with `not verified` instead of done, so a refused result never counts. Each decision is recorded, new action `verify` (17), with the outcome.
- **Not an agent:** no model or agent text decides; the check reads the result only as bytes.
- *Implemented (#137):* `pharos_programs::groups::verify` and the audit action `verify` (17). At `COMPLETE` by an agent whose entry names a coordinated group, the runtime checks the result against the group's `Verifier::Text(max)`: UTF-8, at most `max` bytes, no control character but newline and tab (so no terminal escape reaches a supervisor or the console as a result), and every subtask of the task ended `done`. Since a member's result is done only if verified, "done" means "verified". The decision is recorded first (`Event verify … outcome 1 verified`, or `outcome 2 not verified: text` or `not verified: subtask`), else `NO_AUDIT` and nothing ends; a refused result ends the task `failed` with that reason as its result, never retried, and a goal's end then cancels its open subtasks (#136). The test group `crew` checks `text 4096`.

## 4. Security

- **No path for authority between agents** but delegation: messages carry data only, a group adds nothing, and a delegated permission is one the supervisor holds, recorded, bounded by its source's deadline, and revoked with it.
- **The confused deputy:** a supervisor acts for a worker only by starting a subtask with the supervisor's own authority, which it chose to pass; a worker cannot ask the runtime to act with the supervisor's grants, and a message cannot name a permission the runtime would use.
- **Messages are untrusted input** to their receiver, like files and model output: injected instructions in a message reach the receiver's model as text, and anything it then does goes through its own grants.
- **The runtime stays the only place agents meet,** so every message, subtask, and delegation is checked, budgeted, audited, and stoppable; `trust` stops a group without it.
- **Carried:** messages are lost on a runtime restart (fixed by #380: they are kept until acknowledged); a supervisor's plan is untrusted and can waste its group's budget on subtasks, within the budget.

## 5. Testing

| Where | What |
| --- | --- |
| Host, `pharos_proto` (#133, #134) | `channel` permissions, `MESSAGE_SEND`, `MESSAGE_RECEIVE`, `SUBTASK`, `SUBTASK_STATUS`, and the new `REGISTER` round-trip, truncated and trailing bytes refused, fuzzed |
| Host, `pharos_programs` | queues (limits, order, a full queue), group membership checks, delegation (a subset only, deadlines, revocation with the source), the parent field in task records and recovery, verifier checks |
| Pharos, `channels` kernel (#133) | two agents with a channel exchange messages; a third without one is refused; a revoked channel stops at once; a full queue is `BUSY`; every message audited, no content in the trail; mutation-checked |
| Pharos, `groups` kernel (#134–#137) | a supervisor and two workers complete a goal within the group budget; a delegated file is read by a worker and a wider delegation refused; revoking the supervisor's grant revokes the worker's; a crashing worker is retried, then reported failed; a bad result is not verified and the goal fails; `stop group` leaves nothing running; mutation-checked |
| Host, `pharos_programs::channels` and `pharos_proto` (#380) | message records round-trip, refused cut, changed, or over 1 KiB, fuzzed; delivery in order and kept until acknowledged, an acknowledgement past the last delivered refused, redelivery after the receiver starts over; 8 unacknowledged per channel, room only once acknowledged; a receiver's channels in turn; segments deleted once wholly acknowledged; a restart keeping every unacknowledged message with its number, and numbers going on after deleted segments; every write, append, and delete of a run failed in turn, losing nothing confirmed; a send whose answer was lost; a crash between `ack` and a delete cleaned up at load; `MESSAGE_ACK` and the record number on the wire. Each test fails under its mutation (eight mutations of `channels.rs`, four of the codecs) |
| Pharos, `channels` kernel, extended (#380) | `spammer` sends `kept`; `outsider` receives it as record 2 without acknowledging it, and the kernel replaces the runtime under it; after the restart `outsider` gets it again as record 2, acknowledges it, and nothing more comes; the trail holds its send once and nothing for the acknowledgement; the channel's `ack` file holds 3 (4 since #381). Fails with the in-memory queue |
| Host, `pharos_proto::trace`, `pharos_programs::chain`, `channels`, `tasks`, and `pharos_proto::policy` (#381) | the detail suffix written and read back, a task cause never taken for a message's, details from before #381 and fuzzed ones; the longest beside a message, a 32-byte worker's subtask (59 bytes), and `over depth` within 64; a message one deeper than the deepest received, the cause the last received intent; a subtask its supervisor's depth plus one in its chain; refused past `depth`, not at it; `PMSG` format 2 round-trips every cause and depth, and format 1 records are still read and delivered; `PTSK` format 4 keeps correlation and depth, older formats read with the fallback; `budget.depth` 0 to 32 and held to the compiled entry. Each test fails under its mutation |
| Pharos, `channels` kernel, extended (#381) | `outsider` (`depth` 1, a channel to `spammer`) sends `first` from its root task (`c9 s#9 d1`), receives `spammer`'s `relay`, and is refused the next message with `OVER_LIMIT`; the trail holds `over depth c9 s<relay's intent> d2` once, and every message intent ends in its trace. Fails without #381 |
| Host, `pharos_programs::pause` and `pharos_proto::audit` (#383) | only the service's `BUSY` and `OVER_LIMIT` pause; an inference's 60 s and a channel's attempt-long bound; a try every 50 ms up to the bound; an acknowledgement wakes it; the start and end details; action `pause` (34) round-trips. Each caught by its mutation |
| Pharos, `channels` kernel, extended (#383) | `talker`'s ninth message pauses on the full channel until `hearer` acknowledges, then is sent; its `stall` task, paused on a channel nobody acknowledges, is stopped and the runtime ends the pause and the attempt within 1 s; the trail holds each pause's start and end once. Fails without #383 (the ninth is `BUSY`) |
| Pharos, `deputy` kernel (#138; implemented, see [testing.md](../development/testing.md)) | agents without a channel try to reach each other; a worker tries to use its supervisor's grants, submit subtasks, read another goal's subtasks, and pass on a delegation; messages with injected instructions and a flood of messages; each refused and recorded once |

## 6. Alternatives

- **Messages that carry a grant,** or **kernel endpoints between agents:** rejected in D-024 item 1.
- **Durable message queues in the store:** survive a runtime restart, but each message would be a store commit; a task's checkpoint is its durable state. *Adopted in M6.10 (D-042, #380):* the commit per message is the measured cost of messages that survive a restart.
- **Fixed pipelines in policy:** rejected in D-024 item 2.
- **The user verifying results** or **a verifier service:** rejected in D-024 item 4.
- **Workers delegating further:** longer chains to record and revoke, for no current need.

## 7. Open questions

- None yet; the review (#139) may add some.
