# Runtime policy: signed bundles, ceilings, and the diff

## 1. Status

- **Design:** **Accepted**: approved by the maintainer on 2026-11-28 (#335), with each open question decided as recommended (section 7). It follows [D-039](../project/decision-log.md#d-039-runtime-policy-and-its-language) (accepted 2026-11-28) and builds on agent manifests ([agents.md](agents.md)), signed images ([boot.md](boot.md), D-028), and the approval pager ([approval.md](approval.md)).
- **Implementation:** the bundle and its checks are **implemented** (#336): `pharos_proto::policy`, `pharos-image`'s `verify_kind`, and `cargo xtask policy sign` and `store put`. `trust`'s dry run and load are **implemented** (#337): `trust`'s `policy`, agents v1 `POLICY`, the runtime's checks (`pharos_programs::policy::offer`, host-tested), the `Policy` ask, and `agents/policy` written on a yes. The runtime under loaded policy is **implemented** (#338): each agent's limits are its manifest within an entry made of its policy entry and its compiled program, owner, guest mark, and group (`policy_entry`), an agent with no section does not run, a route's mark is the larger of the manifest's and the policy's, each attempt keeps the limits it started with, and at its start the runtime checks `agents/policy` again (`pharos_programs::policy::stored`) or runs the compiled table, recording `compiled <reason>`; the `start` record names `policy <v>` or `policy compiled`. The `policy` test kernel is **implemented** (#339): every row of section 5's QEMU line, in one boot, on the runtime's table 6 built with the test policy key ([testing.md](../development/testing.md)). The M6.6 review's fixes are **implemented** ([review-m6.6-policy.md](../security/review-m6.6-policy.md)); the gate passed on 2026-11-30 (#340).

## 2. Context

What exists at M6.4 (checked at `62f52cd`):

- **Compiled policy.** The runtime's policy tables are `const` slices of `manifest::Entry` in `user/programs/src/bin/agents.rs` (`BOOT`, `TEST`, `BUDGETS`, `HTTPS_TABLE`, `GUEST_TABLE`); its argument picks one (0–5). Every entry is `'static`, and every one names an owner (a compile-time assert).
- **Manifests are read once.** At its own start the runtime reads `agents/<name>.manifest` from the read-only image for each entry, checks it with `manifest::parse` and `Manifest::within`, and keeps the result as `Limits`. An attempt's start looks its `Limits` up; nothing is read again.
- **What a manifest can say.** Manifest v1 has 18 keys. An `Entry` has more that no manifest can express: `ask_models`, `ask_data`, `ask_net`, `ask_files`, `ask_knowledge`, the whole `budget` (its group too), `guest`, and `owner`. `within` checks every v1 key against the entry, except `approve`, which `parse` only checks against the manifest's own `https`.
- **Signed images.** `pharos-image`: a 128-byte header (magic `PHAROSIM`, version, length, SHA-256 of the body, Ed25519 over the first 64 bytes), `verify(file, key, min_version)`, `sign` for the host. `init`'s key comes from `PHAROS_IMAGE_KEY` at build time; `xtask` makes a test key under `target/xtask/keys/`.
- **The store.** The runtime holds `agents` (5, its own) and `system/incoming` (9, read-write); only `init` reaches `system`. Nothing puts a file into an existing store image from the host except internal test helpers (`store_image::put`); `store build` builds an image from a directory.
- **`trust`.** The approval pager (16 bytes a line, 16 lines a page, `show`/`more`, a hash line with 8 hex digits) and `ASK` over a buffer the runtime writes (D-037). Input lines are at most 64 bytes, output 256.
- **Audit.** Actions 1–31; details at most 64 bytes. The attempt's `start` record's detail is `owner <name>`.

## 3. Design

### Overview

1. The host writes a policy as text, signs it (`cargo xtask policy sign`), and puts it in the store at `system/incoming/policy` (`cargo xtask store put`).
2. On `trust`'s `policy` command, the runtime reads it, checks its signature and version, parses every entry, and checks each against its compiled entry: the ceiling. Anything that fails refuses the whole bundle, and `trust` says why.
3. If it passes, the runtime writes the diff against the policy in force as text, and asks `trust` with `ASK` (kind `Policy`). `trust` pages it as it pages a payload; the person types `yes <n> <8 hex>`.
4. On the yes, the runtime stores the bundle at `agents/policy`, records it, and uses it from each agent's next attempt.
5. At its start the runtime reads `agents/policy`, checks it the same way, and falls back to the compiled table, recorded, if it fails.

Offering a policy load: the runtime's checks and its ask (`offer_policy` in `bin/agents.rs`):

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
    box rgb(220,252,231) Trusted path
        participant P as Person
        participant T as trust
    end
    box rgb(219,234,254) Services
        participant R as agents runtime
        participant St as store
        participant A as audit
    end

    P->>T: policy
    T->>R: POLICY
    R->>St: READ incoming/policy
    Note over R: signature · version · ceilings · diff
    alt a check fails
        R->>A: EVENT policy refused
        R->>T: POLICY line
    else passes
        R->>A: EVENT ask offered
        R->>T: ASK kind Policy
        T->>P: diff, paged
    end
```

Applying it on a yes whose digest matches the runtime's copy (`resolve_policy`):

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
    box rgb(220,252,231) Trusted path
        participant P as Person
        participant T as trust
    end
    box rgb(219,234,254) Services
        participant R as agents runtime
        participant St as store
        participant A as audit
    end

    P->>T: yes n hex
    T->>R: ANSWER + digest
    alt digest matches
        R->>A: INTENT policy applied
        R->>St: WRITE agents/policy
        R->>A: OUTCOME
    else no · no answer · mismatch
        R->>A: EVENT policy refused
    end
    R->>T: RESOLVED
    R->>T: POLICY line
    Note over R: applies from each next attempt
```

The runtime does the checks because it holds the compiled tables, the ceilings; `init` does not know them. It is already the component that checks every manifest against them.

### The bundle

- **Header:** the `pharos-image` header with magic `PHAROSPL` and its own key. `pharos-image` gains `verify_kind(file, magic, key, min_version)`; `verify` is it with `PHAROSIM`. The version is the policy's; the SHA-256 covers the body.
- **Body:** text, at most 64 KiB (16 slots of 4 KiB), the first line `policy = 1`. Then one section per agent, each starting `agent = <name>`, in the manifest's syntax (`key = value`, `#` comments, blank lines ignored).
- **Keys:** every manifest v1 key except `name` (the section's) and `program`, which must equal the compiled entry's, so it is not written; and the keys a manifest cannot have:
  - `ask_models`, `ask_data`, `ask_net`, `ask_files`, `ask_knowledge`, typed as the corresponding v1 keys;
  - `budget.cpu_ms`, `budget.tokens`, `budget.net_sends`, `budget.net_bytes`, `budget.data_kb`, `budget.file_kb`, `budget.messages`, `budget.knowledge`, `budget.rate`, and since #381 `budget.depth` (0 to 32, [resources.md](resources.md); a bundle from before #381 lacks it and is refused, `missing key`);
  - `approve`, as in v1, a mark per route.
  Every key is required in each section, so a section is a whole entry and the diff compares like with like. `owner`, `guest`, and `budget.group` are not keys: they stay the compiled entry's (an owner is D-038's record, and a group is code).
- **Agents:** the bundle lists exactly the agents that may run. Each must have a compiled entry; one with none is refused. An agent with a compiled entry but no section does not run under this policy (a narrowing, shown in the diff as `- <name>`).
- **Parsing:** `pharos_proto::policy::parse`, beside `manifest::parse`, with its rules: unknown, repeated, and missing keys refused, values range-checked, never panics; a repeated agent and more than 32 (`MAX_AGENTS`) refused too. Its entries (`policy::Entry`) borrow the body, as a manifest borrows its text, because `pharos-proto` does not allocate; the runtime keeps the bundle while it is in force (#336; the design said owned entries). A `budget.*` value is a number from 0 to 4294967295, `update` is `propose` or empty, and an empty list is shown as `(none)` in the diff.

### The ceiling check

- `policy::Entry::within(&manifest::Entry)`: every field no larger than the compiled one, by the rules `Manifest::within` uses for the v1 fields, and the same subset and `<=` rules for the `ask_*` fields and every budget field. A route's `approve` mark may be raised, never lowered below the compiled route's mark or the manifest's.
- Over a ceiling, the whole bundle is refused, never narrowed: `policy: refused version <v>: <agent> <key> over its ceiling`.
- An agent's manifest is then checked with `within` against its policy entry, not its compiled one, from the runtime's next start of that agent (when the bundle is applied, and at the runtime's start). A manifest over its policy entry refuses that agent's start, as today, recorded. It is not checked when the bundle is offered, so the diff shows such a change only as a narrowing of the field (the M6.6 review's F9).

### Versions

- The version must be above the one in force (`agents/policy`'s, or 0 with none). Equal or lower is refused: `policy: refused version <v>: not newer than <w>`.
- The newest version applied is the one in `agents/policy`; there is no separate counter. A stored bundle that fails its checks at the runtime's start still sets the floor: its header's version, unverified, so it only ever refuses more (`policy::floor`; the M6.6 review's F1). Nothing is newer than `u64::MAX` (F6).
- The host, which can write the store offline, can roll it back, and can write any bundle signed with the policy key at `agents/policy`, including one a person refused; the runtime applies it at its next start without a yes (F2). The host is trusted until M8.2; M6.7's anchored trail will show it.

### The key

- `PHAROS_POLICY_KEY` at build time, 64 hex digits, as `PHAROS_IMAGE_KEY`; with none, every bundle is refused (`no policy key`). The runtime compiles it in.
- `cargo xtask policy sign <TEXT> <OUT> --version <N> [--key <FILE>]`, with a test key at `target/xtask/keys/policy.key` made on first use, and the `policy` kernel's runtime built with its public half.
- A key apart from the release key and the image key, so whoever signs policy cannot sign code.

### Staging

- `cargo xtask store put <IMAGE> <STORE-PATH> <FILE>` puts one file into an existing store image (`store_image::put`, which the tests already use). D-039 called this `store import`; `put` says what it does.
- The bundle goes at `system/incoming/policy`, which the runtime reads through namespace 9. It is not an image: `init`'s `update` does not offer it, and an agent's `propose` does not count it (#343). A file over the runtime's 68 KiB buffer is refused as too large (#342). Every refusal fits one audit detail (64 bytes): a name in it is cut first, marked `~`, so the version and the reason are kept (#342). A compromised runtime could write there too; it gains nothing, as the signature is checked.

### The dry run and the diff

`policy` on the trusted console, logged in, asks the runtime (agents v1 `POLICY`, op 37, a plain send). The runtime answers with a line (trust v1 `POLICY`, op 16, at most 80 printable bytes, shown after `policy: `), or `ASK` kind `Policy` with the approved bytes in the ask buffer. The bundle is read through handle 12, so a table where handle 12 is the gateway cannot load one (`no incoming store`); the runtime's buffer there is 68 KiB, a whole signed bundle. `trust` shows:

```text
ask #4: load policy version 3 (sha256 1f0c9a2e), now version 2; 2 widen, 1 narrow, 1 approver
| 0000 version 3 (sha
...
| 0040 ! fetcher budget
| 0010 .tokens 4000 ->
| 0020 8000\x0a- fetcher
...
#4: 112 bytes, sha256 7a1b33c0; yes 4 7a1b33c0 / no 4
```

- The diff is the bytes the pager shows; it is text, one change a line: `! <agent> <key> <old> -> <new>` for a widening, `- ` for a narrowing, `+ <agent> <key> <value>` for every key of an agent the policy adds (one widening; #336 lists the keys so a yes never covers a grant not shown), `- <agent>` for one it drops. Lines sorted by agent and key, so two runs give the same bytes.
- A change widens if the new value is not `within` the old one. A mark on a route the old side did not list shows as a narrowing of `approve` beside the route's widening of `https` (the M6.6 review's F7 and G1). The header line counts widenings and narrowings.
- No change at all is refused (`policy: version <v> changes nothing`), so a yes always changes something.
- A diff over the ask buffer (`trust::MAX_PAYLOAD`, 4 KiB) is refused (`policy: refused version <v>: diff too long to show; change less at once`), as a payload too long to show is (D-037).
- The approved bytes are `header ‖ 0 ‖ diff` (trust `Kind::Policy`, 3), the header `version <v> (sha256 <8 hex>), now version <w>` (or `now compiled`) `; <a> widen, <b> narrow`; the digest covers both, so a yes names the version and the bundle too (#337; the design had the digest over the diff alone). `trust` shows the header as the ask's line. The runtime keeps the bundle it diffed and applies only that bundle on a yes with that diff's digest.
- One approver, any logged-in person (open question 2). No answer in 60 s, or `no`, leaves the policy in force; recorded as for asks.

### Applying

- On the yes, the runtime records an intent, action `policy` with detail `ask #<n> applied <v> <8 hex>` (#361), writes the bundle to `agents/policy` (one store commit), records the outcome with the same detail, and replaces its `Limits` from the new entries.
- **Running attempts keep their grants until they end** (open question 3). The new policy applies from each agent's next attempt. `stop <agent>` makes a narrowing immediate.

How the runtime decides an agent's request or `ASK`: the grants are the attempt's manifest within its policy entry at its start; an `ASK` is askable if the entry's `ask_*` lists it and it was not refused or revoked for the task; a refusal is recorded once a kind an attempt; a person's yes adds the grant for that task:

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
    agent["<b>agent</b><br/>untrusted"]

    subgraph rt["agents runtime"]
        direction TB
        check["<b>granted?</b><br/>the attempt's grants"]
        askable["<b>askable?</b><br/>ask_* lists"]
    end

    subgraph decided["Decision"]
        direction TB
        allow["<b>allowed</b><br/>INTENT · OUTCOME"]
        deny["<b>refused</b><br/>recorded"]
        approve["<b>trust</b><br/>APPROVE"]
    end

    agent -->|request| check
    agent -->|ASK| askable
    check -->|granted| allow
    check -->|no grant| deny
    askable -->|not askable| deny
    askable -->|askable| approve

    classDef service fill:#1f4e79,color:#fff,stroke:#163a5c,stroke-width:1px
    classDef trust fill:#2e7d32,color:#fff,stroke:#1f5a23,stroke-width:1px
    classDef untrusted fill:#ef6c00,color:#fff,stroke:#b35300,stroke-width:1px
    class check,askable,allow,deny service
    class approve trust
    class agent untrusted
    linkStyle default stroke-width:1.5px
```

- If the store write fails, nothing changes and `trust` says so.

### At the runtime's start

- With `agents/policy` present: verify, version (any), parse, `within` every compiled entry, then every manifest within its policy entry. A store that does not answer is asked again (5 tries, 1 s). If the bundle fails, the compiled table is used, `policy refused <reason>; compiled` is recorded, and the trusted console shows `policy: refused at start: <reason>; running compiled` (the M6.6 review's F1). It is not deleted: the next `policy` load replaces it, and must be newer than its header's version.
- With none: the compiled table, as today.

### Audit

- A new action `POLICY` (32). Actor the runtime's service name; details: `offered <v> <8 hex>`, `refused: <reason>` or `refused version <v>: <reason>` for a bundle that fails its checks, `refused <v> no`, `refused <v> no answer`, or `refused <v> the digest did not match` for an ask (a policy load has a slot of `trust`'s of its own, so agents' asks cannot fill them and refuse it: the M6.6 review's F5), `applied <v> <8 hex>`, `compiled <reason>`. *Since #361* the records of a load's ask start with the ask's number, the first written before `trust` is told of it (no record, no ask): `ask #<n> offered <v> <8 hex>`, then `ask #<n> refused <v> no` (or `no answer`, `the digest did not match`, `trust did not take the ask`) or `ask #<n> applied <v> <8 hex>`, so `trust`'s answer (`ask #<n> <8 hex> policy`) ties to them and the dashboard shows a load still waiting (dashboard.md).
- `trust`'s `approve`/`refuse`/`expire` records for the ask, as for every ask, with the person.
- The attempt's `start` detail becomes `owner <name> policy <v>`, or `owner <name> policy compiled` (cut at 64 bytes; `cargo xtask store audit --resolve` takes the owner as the word after `owner`). Policy records resolve as `the runtime, loading policy`.

## 4. Security

- **Never wider than the ceilings.** Every entry is checked against its compiled entry, and the whole bundle refused if any is over. A ceiling only changes with a reviewed build.
- **A stolen policy key** widens nothing without a person's yes, and nothing past the ceilings with it.
- **The person sees what changes**, from the runtime's diff, paged by `trust` as a payload is, and the yes names its digest.
- **Rollback:** an older signed bundle is refused online. Offline, the host can write the store; trusted until M8.2.
- **Limits:**
  - The runtime computes the diff and applies the bundle, so a compromised runtime can show one diff and apply another: the same limit as `send` (approval.md). It can also ignore policy altogether; it is in the trusted base.
  - A narrowing reaches a running attempt only at its next start, or by `stop`.
  - The owner, the group, and `guest` cannot change without a build. A group's verifier is found from the compiled table, so a policy that drops a member does not switch it off (the M6.6 review's F3).
  - An approval kept for a task reaches its next attempt only if the entry then in force still lets the agent ask for it (F4).

## 5. Testing

| Where | What |
| --- | --- |
| Host | `policy::parse` (every key, refusals, never panics; fuzzed like `manifest::parse`); `within` for every field, `approve` marks raised and not lowered; the diff (widen and narrow per field, sorted, identical across runs); `verify_kind` with each magic; `cargo xtask policy sign` and `store put` round trips |
| QEMU, `policy` (#339) | An unsigned bundle refused; one signed with another key refused; an older version refused; one over a ceiling refused, not narrowed; the dry run lists exactly the changed grants; a widening applied only after `yes`; a `no` and no answer leave it unchanged; the next attempt runs under it (its `start` record names the version) and a narrowed agent's manifest is refused; a restart keeps it; a corrupted stored bundle falls back to compiled, recorded. From the M6.6 review's F12 (#344): an attempt running across a load keeps the token budget it started with; the next attempt gets the policy's `budget.tokens` (1001 tokens of 1000 refused, 1000 not); a bundle staged over `system/incoming/policy` while the ask is open is not what a yes applies; a diff of three pages is not approved by a `yes` before its last page; and the next attempt after the fallback's `start` record says `policy compiled` |
| CI | **Implemented:** the throwaway branch `m6.6-gate-negative`, which skips the signature check, failed `policy` (run 46357754504) |

## 6. Alternatives

- **`init` checks the bundle**, as it does images: it holds `system` and a key already, but not the ceilings, which are the runtime's tables. Moving the tables to a shared crate would let it; the runtime would still have to trust `init`'s check.
- **Only the keys that change in the bundle**: shorter files, but a missing key would mean "the compiled value", and the diff would compare a partial entry.
- **Running attempts narrowed at once**: revoking a granted model or file mid-attempt; possible (revocation exists, M3.4), but a policy load would then stop work unseen in the diff.

## 7. Open questions

**Decided (2026-11-28, #335):** 1. agents absent from the bundle do not run; 2. one approver; 3. running attempts keep their grants until they end; 4. `cargo xtask store put`.

1. **Agents absent from the bundle** do not run (recommended), or run under their compiled entry.
2. **Who approves:** one person (recommended for M6.6), or two people when it widens, as a route marked `two`.
3. **Running attempts:** keep their grants until they end (recommended), or are stopped when a narrowing touches them.
4. **`store put`** as a new host command (recommended), or staging only by `store build`.
