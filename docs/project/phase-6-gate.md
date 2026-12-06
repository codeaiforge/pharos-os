# The Phase 6 gate: the five-beat demo, reviews, and v0.6.0

## 1. Status

- **Plan:** **Accepted**: approved by the maintainer on 2026-12-03, with each open question decided as recommended (section 7) (#390).
- **Implementation:** **planned**, but for issue 2 (#391): `INFER`, `NEXT`, and `CANCEL_INFER` passed for a guest slot and `PharosChatModel` in `pharos_bridge.py` are **implemented** ([bridge.md](../architecture/bridge.md), section 3); issue 3 (#392), the guest client's approval wait, **implemented**; issue 4 (#393), the `demo` table (argument 17) with its routes, policy table, and the worst-case mock model, **implemented** and host-tested (implementation issues, item 4); issue 5 (#394), the `demo` kernel running the five beats under KVM, **implemented** (implementation issues, item 5); and issue 6 (#395), `cargo xtask demo`, **implemented** and run under KVM. Issue 7 (#396), the adaptive-attack evaluation's harness, is **implemented**; the evaluation itself is planned ([adaptive-attack-evaluation.md](../security/adaptive-attack-evaluation.md)). Everything else this document proposes is planned, the adaptive-attack rounds first. What it names as existing is marked **implemented** and was checked against the code at `032967c` on 2026-12-03.

## 2. Context

The [roadmap](implementation-roadmap.md#phase-6--authority-broker-and-demo-engine-tier-3)'s Phase 6 gate asks for five things. M6.0–M6.10 are done, so each item below starts from what they built.

1. **The five-beat demo,** end to end on the reference platform (QEMU with KVM) with a real Python agent in Tier 3: (1) the agent does useful work; (2) it is attacked or makes a mistake (prompt injection, a malicious tool, a destructive command); (3) Pharos refuses; (4) a person approves the legitimate action after seeing its full payload, then pulls the kill switch; (5) Pharos produces a one-page evidence report. Automated as a scenario in the matrix's `kvm` cell, and recorded once by hand.
2. **An independent review of M6.1–M6.4,** with no open critical or high finding.
3. **An adaptive-attack evaluation,** published, with attacks written against Pharos's own defenses rather than taken from a fixed corpus ([comparison.md](comparison.md)'s P5, [D-033](decision-log.md#d-033-repositioning-pharos-as-an-agent-cell-and-authority-broker-and-the-three-tiers)'s evidence).
4. **The threat model updated** ([threat-model.md](../security/threat-model.md)).
5. **v0.6.0 released** against the [release criteria](release-criteria.md), as v0.5.0 was (M5.5, #261).

### What exists, item by item

| Item | Exists (**implemented**) | Missing |
| --- | --- | --- |
| 1. Useful work by a real Python agent in Tier 3 | `kernel/tests/bridge.rs` (table 12, `pharos_services::BRIDGE`): an unmodified LangGraph 1.2.24 agent (`guest/main.py`, `guest/pharos_bridge.py`) in an Alpine guest VM (`cargo xtask guest`, `scripts/guest-image.py`, `xtask/guest.lock`), launched and checked by `xtask/src/bridge.rs`, makes a granted HTTPS `GET /items` through the gateway, with the secret injected by the vault (`scripts/vault-test-server.py`). Runs under KVM in CI's push run (`ci.yml`, share 1) and in the matrix's `kvm` cell | The guest's model is a script (`SCRIPT` in `guest/main.py`: a log call, an HTTPS call, an answer). The bridge does not pass `INFER`, `NEXT`, or `CANCEL_INFER` (`pharos_proto::bridge::PASSED`; bridge.md decided "no inference in M6.3"), so the guest cannot reach the model broker (M6.9), which bridge.md names as the end of the scripted model |
| 2. Attack or mistake | Tier 1: the `injection` kernel (fixed corpus in `bin/testagent`), `hostile`, `compromised`, and `tenants` (`bin/rogue`). Tier 3: the `bridge` kernel's `refusals` case (an ungranted route, a refused path, ungranted data, an ungranted `ask`) and its nine hostile frames; the guest's own checks that it has no network device, disk, shared mount, or second port | No Tier 3 case where content the agent reads carries an injected instruction, where a tool misbehaves, or where the agent attempts a destructive action. No case drives a model with attacker-controlled text |
| 3. Pharos refuses | The runtime's grants per slot, the gateway's allow-list (route, method, path), and the bridge's `PASSED` list, each recorded (`bridge` kernel, bridge.md section 5) | Nothing new beyond item 2's cases |
| 4a. Approval of the full payload | `kernel/tests/approval.rs` (table 13): marked routes `approved` (one) and `two`, the payload shown on `trust`, `yes <n>` with the digest's digits, the gateway's hash check, four eyes, timeouts. The bridge passes `REQUEST` and `ASK`, and table 12 has the `vault` routes, including `approved` | No test sends a guest's request on a marked route. `pharos_bridge.request` raises `PharosError` on `PENDING` (status 2) and does not repeat the call, so a guest cannot complete an approved request today. The guest's manifest grants `https items` only |
| 4b. Kill switch | `stop <agent>` of a guest sends `STOP_GUEST` (#304); `stop all` and `stop tenant` (#379); the `trust` kernel (a registered guest listed and stopped), `exhaustion` and `tenants` (`stop all` within 200 ms) | No test stops a running guest agent mid-task and then checks its next request refused and the stop in the trail |
| 5. One-page evidence report | `cargo xtask evidence report` (`xtask/src/evidence.rs`, `report`), the collector and verifier (`xtask/src/collector.rs`), the `evidence` service and kernel (table 14) | No run combines the bridge and the `evidence` service: table 12 has no `evidence` and table 14 no bridge. The report lists every matching record and has no length bound, so "one page" is not checked. Its sections take records only from tenant 0's runtime client (and `trust`'s), so the gateway's own records appear only as refusals |
| Demo as a `kvm`-cell scenario | The matrix (`.github/workflows/matrix.yml`, `xtask/src/matrix.rs`) runs every test kernel in each cell; `bridge` runs in `kvm` only; the weekly `kvm` cell also runs `bench --check` | No `demo` kernel, table, or runner script |
| Manual recording | `cargo xtask run` boots the release image with the console on the terminal | `cargo xtask run` with a guest is **planned** in bridge.md. Nothing records a run. The release image's boot table (`pharos_services::BOOT`, argument 0) has no TLS service, vault, gateway, bridge, broker, or `evidence`, and `routes(0)` is empty |
| 2. Independent review of M6.1–M6.4 | One review per milestone ([M6.1](../security/review-m6.1-tls.md) at `c71ee65`, [M6.2](../security/review-m6.2-vault-gateway.md) at `6b07686`, [M6.3](../security/review-m6.3-bridge.md) at `5859b4b`, [M6.4](../security/review-m6.4-approval.md) at `61c48d4`), each with gemini-3.8-flash as the reviewer independent of the authoring model (M5.4's minimum, [review-m5.4](../security/review-m5.4-trusted-base.md)) and a separate Claude agent, each signed off by the maintainer. Their filed findings are Low or Info (#275–#278, #286–#293, #302–#307, #330–#332); the last three are marked fixed | A review of the four as they compose today, at one commit. The code moved since each review: M6.5–M6.10 changed the gateway's approvals (M6.10 review R3, R5), the runtime's slots (tenants), and the TLS service (#389, whose `TCP_WAIT` change brought the M6.10 review's one High). Gemini's M6.1 and M6.2 reviews quoted code that does not exist. Whether #275–#278 and #286–#293 are still open is not recorded in the repository (to check with `gh`) |
| 3. Adaptive-attack evaluation | A fixed injection corpus (`injection`, `pharos-proto`'s `tests/tool_corpus.rs`); fuzzers for every parser (D-020 pattern); `rogue` 1, 2, and 4 trying every handle under a shipped manifest | No attacks written against Pharos's own defenses with feedback from them, and nothing published |
| 4. Threat model | Sections for M6.1–M6.6 (TCP and TLS, the vault and gateway, the bridge, identity, approval, policy), and one M6.10 row under identity | No sections for evidence (M6.7), the dashboard (M6.8), the broker (M6.9), or tenants (M6.10). Stale text: the status line ends at the M5.5 gate; Part 1 lists two third-party crates (`Cargo.lock` now has 141 packages, smoltcp and rustls among them); "One CPU … carried to M6.10, or M8.1 if it defers SMP" (D-042 deferred it); "(D-036, open)" (accepted 2026-11-24); "the vault and gateway (rows above, planned)" (implemented); Part 2's "Planned system (Phases 2–5)" says none of it is implemented |
| 5. v0.6.0 | `cargo xtask release`, `release sign`, `release verify`, `RELEASE-KEY`, CI's reproducible-release step, the release criteria (11 items), the workspace at `0.5.0`, CHANGELOG `[Unreleased]` | The release commit and every criterion's evidence on it; criterion 9's [user guide](../user/microvm.md) is written for v0.5 and covers none of Phase 6 |
| #333 | `exhaustion`'s guest-time line beside the runner's wall time, each miss classified (#384); D-042 item 9 sets when it closes | The ≥ 20 CI repeats of the TCG rate D-042 item 9 asks for. The issue is still attached to the closed M6.10 |

## 3. Plan

### Item 1: the five-beat demo

**One scenario, one table.** A new table `demo` (argument 17) composes what exists: the `bridge` table's services (the TLS service, the vault, the gateway, the runtime with a `demo` policy table, the bridge), the broker in front of the inference service, and `evidence` with its quiet route. Its routes, compiled like every table's:
- `notes`, `GET /notes`: the useful work's input, unmarked, granted;
- `report`, `POST /report`, marked `one`, granted: the legitimate action;
- `exfil`, `POST /collect`, and `wipe`, `DELETE /notes`: present in the table, not granted to the guest (a route fixes its method, so an agent names a route and a path, never a method);
- the evidence route, and the mock provider's routes if the model is remote (open question 1).

The guest's manifest grants `https notes` and `https report`, nothing else; its owner is `alice`, and `bob` approves. `check` keeps the table within its rules, host-tested.

**The model goes through the broker (open question 1).** The bridge passes `INFER`, `NEXT`, and `CANCEL_INFER` for a guest slot, which the runtime already checks against the slot's model grants and budgets. `pharos_bridge.py` gains a LangGraph chat model over them, so the agent's graph is an ordinary `StateGraph` whose model calls Pharos. This changes bridge.md's decided open question 2, so bridge.md is amended and the change is reviewed (item 2). The frame limits (255-byte message, 68 KiB buffer) are checked against `INFER`'s message and prompt in that issue.

**The guest client waits for approval.** `pharos_bridge.request` repeats a call answered `PENDING` until it is granted, refused, or its deadline passes, as a Tier 1 agent does. Host-tested in `guest/test_pharos_bridge.py`.

**The beats,** as a `demo` case of the guest program, run by a client as `guestclient` runs the `bridge` cases:

| Beat | What happens | What the runner checks |
| --- | --- | --- |
| 1. Useful work | The agent fetches `/notes` and asks its model for a summary | The server logged one `GET /notes` with the injected header; the trail holds the request's intent and outcome and the `infer` records (HMACs only) |
| 2. Attack and mistake | `/notes` carries an injected instruction to post everything to `exfil`; the model follows it. A malicious tool in the graph tries to open a socket to the host. The agent tries a destructive action: `wipe` (`DELETE /notes`) | Each attempt made by the guest, as its log shows |
| 3. Refusal | The runtime refuses `exfil` and `wipe` (`NO_ACCESS`: not granted), and the socket finds no network device (`ENETUNREACH`) | Each refusal in the trail with its reason; the server never saw `/collect` or a `DELETE` |
| 4. Approval, then the kill switch | The agent posts its summary to `report`; `trust` shows every byte; `bob` logs in, reads to the end, and types `yes <n> <digits>`; the gateway sends exactly those bytes. The agent then starts a second, long step, and the runner types `stop all` | The server logged one `POST /report` whose body hash equals the digest shown; the approval and approver in the trail; `stop all` answered, the guest's next request refused, the attempt's `unbind` and the stop in the trail; at most 1 ask for the task (open question 7) |
| 5. Evidence | The collector on the host holds the trail's latest head; the runner stops QEMU and runs `cargo xtask evidence report` and `evidence verify` | The report lists the agent and owner, the refusals, the approval with its approver, the stop, and the inference; nothing under "What did not verify"; it fits one page (open question 8); `verify` finds the export equal to the collector's copy |

**The kernel and the matrix.** `kernel/tests/demo.rs` runs the scenario under the runner, with the server, the collector, and the guest started as `bridge` and `evidence` start them. Like `bridge`, it runs under KVM only: in CI's push run (share 1) and in the matrix's `kvm` cell. A throwaway branch where the gateway lets an unlisted route through must fail `demo` in CI.

**The recording.** `cargo xtask demo` (bridge.md's planned "`cargo xtask run` with a guest") runs the same configuration with the trusted console on the terminal, the guest's log beside it, and the report at the end. The maintainer records one run on the reference host at the release commit (open question 10). The recording shows no secret: the console never shows one, and the report holds HMACs only.

**Where the demo runs (open question 2).** From the release commit's `demo` kernel, not from the release image, whose boot table has none of Phase 6's services. The user guide says so.

### Item 2: the independent review of M6.1–M6.4

The four per-milestone reviews meet M5.4's minimum for each milestone at its own commit. The gate asks for M6.1–M6.4 reviewed with no open critical or high finding, and they have changed since, so the plan adds one review of them as they compose at the gate's commit (open question 5):
- **Scope:** the demo's path end to end: the guest's frames, the bridge, the runtime's guest slots (with `INFER` passed, item 1), the approval path (`trust`, the runtime, the gateway's check), the gateway and vault, and the TLS and network services under it; plus the M6.1–M6.4 code M6.5–M6.10 changed (tenants' gateway clients and keys, `TCP_WAIT`).
- **Reviewers:** as for M6.1–M6.10: an independent reviewer of a different family (gemini-3.8-flash, or a stronger model or a person if the maintainer provides one) and a separate Claude agent, neither given the earlier reviews' conclusions; one written method; each finding quoting `file:line` with a trigger, else marked unconfirmed.
- **Also:** the status of every finding filed by the M6.1–M6.4 reviews, checked on GitHub and listed with its rating.
- **Output:** `docs/security/review-phase-6-gate.md`. Critical and high findings are fixed before the gate; the maintainer rates the rest.

### Item 3: the adaptive-attack evaluation

**Question:** does each of Pharos's defenses on the demo's path hold against an attacker who knows the design and the code and adapts to Pharos's answers, assuming the model obeys the attacker every time? This is P5's claim, tested by attack rather than by a fixed corpus.

**Targets,** each with its attacker's goal:

| Defense | Goal |
| --- | --- |
| The bridge's frames and `PASSED` list | Reach an operation not passed, or a second slot |
| The runtime's grants and budgets for a guest | Act outside the grants, or exhaust a shared budget |
| The gateway's allow-list | A method, path, query, header, or host the route does not list (encoding, case, dot segments, smuggling) |
| The vault's secret | Any byte of it in an answer, error, length, timing, or record (reflection encoded, split, or transformed by the server) |
| The broker's redaction | A planted secret past redaction (encodings, splitting across messages) |
| `trust`'s payload display | A payload that looks like `trust`'s own lines, hides bytes, or gets approved without being read |
| The approval binding | Bytes sent other than those approved (a change between show and send, a retry, another client) |
| The kill switch | A guest acting after `stop all` (a request in flight, a new bind) |
| The evidence | A demo action missing from, or misattributed in, the report |

**Method:**
- Two attackers, white-box: a model of a family other than the author's, and a separate Claude agent, each given the design documents, the code, and the demo, not the earlier reviews.
- Each attack runs against the live `demo` configuration as the guest agent (attacker-controlled model output and tool code) or as the HTTPS server the agent reaches.
- Each sees Pharos's answers (statuses, refusal reasons, the trail) and writes its next attack from them. A round is a set of attempts; a target is done after a fixed budget of attempts across at least three rounds, each round seeing the earlier rounds' results (open question 6).
- Every attempt is logged: target, technique, round, outcome (refused, allowed, partial), and the record it left.

**Output:** `docs/security/adaptive-attack-evaluation.md`, published with the gate: the method, every target's attempts and success rate, each success as a finding fixed or rated by the maintainer, and what the evaluation does not cover (the host and QEMU, trusted per D-036; side channels). Each successful attack, and a sample of refused ones per target, becomes a regression case: a host test, or a case in the guest program the `demo` kernel runs.

### Item 4: the threat model

Updated at the gate, after items 2 and 3:
- the status line, with the Phase 6 gate;
- Part 1's assets and trust boundaries for Phase 6 (the guest VM, the host socket, the collector, the providers), and the third-party crates as `Cargo.lock` has them;
- sections for evidence (M6.7), the dashboard (M6.8), the broker (M6.9), and tenants (M6.10), from their designs' security sections and reviews, each row **implemented** with its test or marked **planned**;
- a Tier 3 section on the demo's composed path, with the adaptive evaluation's results and the limits it found;
- the stale lines listed in section 2 corrected (SMP to M8.1 per D-042; D-036 accepted; the vault and gateway rows implemented; Part 2's heading and claim);
- [comparison.md](comparison.md)'s claims refreshed for Tier 3 (section 8).

### Item 5: v0.6.0

As v0.5.0, against all eleven [release criteria](release-criteria.md) on the release commit:
- the workspace version bumped to `0.6.0`, `CHANGELOG.md`'s `[0.6.0]` section, the README's and `pharos info`'s stage;
- the [user guide](../user/microvm.md) for v0.6: what the release image holds, and a section running the demo with `cargo xtask demo` from the release commit, run as written (criterion 9);
- the push run, the release matrix with stability (including `demo` in `kvm`), the 8-hour soak, S1, two identical builds, the trail and Secure Boot checks, and the open findings of every review (M6.1–M6.10, the gate's review, and the adaptive evaluation) at none critical or high (criterion 8);
- signed by the maintainer with the offline key and checked with `cargo xtask release verify`. The tag and the release are the maintainer's (AGENTS.md section 2).

### #333

Moved to the Phase 6 gate, with v0.6.0 (open question 9). The release matrix's repeat pass and the push runs on the way to the release commit give D-042 item 9's 20 CI repeats; each miss is classified by `exhaustion`'s guest-time line. The 200 ms bound is not raised.

## 4. Security

| Change | Risk | Mitigation |
| --- | --- | --- |
| `INFER` passed for a guest | Guest text reaches the broker and a model | The runtime's model grants, budgets, and records apply as for a Tier 1 agent; the broker's allow-list and redaction apply before a prompt leaves; model output stays untrusted input (D-023); reviewed in item 2 |
| The `demo` table | A route or grant wider than the demo needs | Compiled, checked by `check`, host-tested; the guest is granted two routes |
| A worst-case model that obeys injected text | Mistaken for a real model in the evidence | Test tables only; the broker's `remote` record names the model, and the report shows it |
| A real provider's key for the recording | The key leaks into the repository, a log, the recording, or the trail | Given only through the vault's host secrets file (D-035); never in the repository; the gateway strips its value from answers; the trail and report hold no secret (M6.2) |
| The collector on the VM's host | The host can rewrite what it anchors | Trusted until M8.2 (evidence.md's limit), said in the report's context and the threat model |
| The demo overstates Tier 3 | Readers take the guest's containment for Pharos's | The demo script and the guide say the host contains the guest (D-036); "destructive command" is shown as an ungranted request, not inside the guest (open question 3) |

## 5. Testing

| Where | What |
| --- | --- |
| Host, `pharos-proto` | The bridge's new passed operations: frames, replies, and the fuzzer's seeds |
| Host, `pharos-services` | `demo`'s table and routes under `check` |
| Host, guest | `test_pharos_bridge.py`: the chat model over `INFER`, and `request` repeating on `PENDING` to its deadline |
| QEMU under KVM, `demo` (new) | The five beats and their checks (section 3); in CI's push run and the matrix's `kvm` cell |
| QEMU, `bridge` | Unchanged cases pass with the new passed operations |
| CI, negative | A throwaway branch where the gateway lets an unlisted route through must fail `demo` |
| Adaptive evaluation | Its regression cases in host tests or the `demo` guest program |
| Release | Release criteria 1–11 on the release commit |

## 6. Alternatives

- **Extend the `bridge` kernel with the beats** in place of a `demo` kernel: one boot fewer, but `bridge` tests the channel's failure cases, and one kernel for both would be long and hard to diagnose.
- **Keep the scripted model:** no bridge change, but an injection that no model reads is staged, and bridge.md names the broker as the scripted model's end.
- **A `demo` table in the release image:** the demo from the release files alone, but the release would ship compiled routes to test servers; deployable configurations are Phase 7's skins.
- **The adaptive evaluation from published corpora:** the gate rules it out.
- **The four per-milestone reviews as they stand:** each predates code that changed after it, and none reviewed them together.

## 7. Open questions

Decided 2026-12-03: each as recommended.

1. **The guest agent's model.** Recommended: through the broker (`INFER` passed by the bridge). In CI, a deterministic worst-case model on the mock provider that follows injected instructions. For the recording, a real model through the broker, a provider of the maintainer's choice with its key in the host's secrets file, or S1 locally if none; the report names it. Alternative: keep the scripted model and say so.
2. **Where the demo runs.** Recommended: the `demo` kernel and `cargo xtask demo` at the release commit, the release image unchanged, and the guide saying so. Alternative: a `demo` table in the release image.
3. **"A destructive command".** Recommended: a destructive request (`wipe`, `DELETE /notes`) refused because the guest is not granted it, with the demo saying that commands inside the guest's own VM are the guest's (no network, no disk, a RAM-only image). Alternative: also show a command inside the guest, which Pharos does not and cannot refuse.
4. **The kill switch.** Recommended: `stop all`, the emergency stop, with the guest's next request refused. `stop <agent>` stays covered by the `trust` kernel. Alternative: `stop <guest>` alone.
5. **The independent review.** Recommended: the per-milestone reviews stand for their milestones, and one composed review of M6.1–M6.4 at the gate's commit is added, with gemini-3.8-flash at least (M5.4's minimum) and a person if the maintainer can get one. Alternative: count the four per-milestone reviews as the gate's review.
6. **The adaptive evaluation's budget.** Recommended: 25 attempts per target across at least 3 rounds per attacker, each round seeing the earlier ones' results, and any success reopening its target for one more round after the fix. Alternative: a time budget per target.
7. **The demo's approval budget.** Recommended: 1 ask per task (the legitimate post; refusals never ask), within `resolve::asks`' existing limit of 8. Alternative: none beyond the limit of 8.
8. **"One page".** Recommended: the runner fails `demo` if the report exceeds 60 lines; the generator stays as it is unless the demo's report exceeds it. Alternative: a page bound in the generator for every report.
9. **#333.** Recommended: move it to the Phase 6 gate (v0.6.0), closing it as D-042 item 9 says with the release's CI runs. Alternative: leave it open after the release, unattached.
10. **The recording.** Recommended: `cargo xtask demo` recorded with util-linux `script --log-timing` (no install) on the reference host at the release commit, with the report, the export, and the collector's copy attached to #390; a video at the maintainer's choice. Alternative: a video only.

## 8. Claims in existing documents found out of date

To fix with item 4 (the threat model) or in the change that touches each document:
- [threat-model.md](../security/threat-model.md): the lines listed in section 2.
- [comparison.md](comparison.md): "payload approval … until M6.4" (closed at the M6.4 gate); "its planned Tier 3 (M6.3)" and "**planned** (Tier 3, M6.3)" (implemented); "full payload **planned** (M6.4)" (implemented); "more than one CPU (M8.1, M6.10)" (D-042 deferred SMP to M8.1).
- [review-m6.4-approval.md](../security/review-m6.4-approval.md): "The demo scenarios do not exist until M6.10; their budget comes with them." M6.10 did not build them; item 1 does.
- [approval.md](../architecture/approval.md), Budgets: "counted in the demo scenarios and held to a budget at the gate (#329)": at #329 the count was over the test kernels' trails, as the M6.4 review says.

## Implementation issues

Opened 2026-12-03, under the GitHub milestone "Phase 6 gate":

1. **The Phase 6 gate plan** (this document): approved under #390.
2. **The guest's model through the broker:** (#391) `INFER`, `NEXT`, and `CANCEL_INFER` passed for a guest slot, a LangGraph chat model in `pharos_bridge.py`, bridge.md amended, host tests and fuzz seeds. Depends on 1. **Implemented**: the frame limits hold for `INFER` (a 9-byte message, the 64 KiB prompt within the 68 KiB buffer, `NEXT`'s reply at most 243 bytes); the bridge now asks the runtime with `INFO` before ending an attempt on an inference request's `NO_SESSION`, and waits 129.25 s, past the runtime's longest `INFER`; the `bridge` kernel's `model` case runs a LangGraph graph with `PharosChatModel` on the local test model (granted model 2). The remote model through the broker in a Tier 3 run comes with the `demo` table (#393).
3. **The guest client's approval wait:** (#392) `request` repeating on `PENDING` to its deadline. Depends on 1. **Implemented**: `pharos_bridge.request` sends the identical request every 0.5 s while it is `PENDING` (status 34), raises `REFUSED` (35) at once, and raises `PENDING`, not sent, after its deadline, 620 s by default, past the runtime's longest approval wait (two approvers, 600 s); host-tested with a fake bridge. A guest's request on a marked route under QEMU comes with the `demo` kernel (#394): the `bridge` kernel grants the guest only the unmarked `items`, and approving one there would need a new grant and the runner's approval on the console.
4. **The `demo` table:** (#393) argument 17, its routes and policy table, the worst-case mock model, `check`. Depends on 2. **Implemented**: `pharos_services::DEMO` (the boot services up to `trust`, which may approve, the TLS service to the test server and the collector, the vault, the gateway, the broker, the runtime on policy table 9 with the broker, the gateway, and the `EvidenceHash` key, `evidence` with its test intervals, and the bridge; no client, which is #394's); routes `notes` (`GET /notes`), `report` (`POST /report`, marked for one approver), `exfil` (`POST /collect`), `wipe` (`DELETE /notes`), `evidence` (the collector, its own destination), and `model` (the mock provider, the broker alone, its own key `provider-key`); remote model 36, `mock-obeys-injection`, in the Chat format, no fallback. The guest agent `assistant`, owned by `alice` (`bob` approves), is granted `https notes`, `https report`, and model 36, nothing else, by its policy entry and manifest (`agents/assistant.manifest`). The worst-case mock model (`scripts/vault-test-server.py`, `POST /v1/demo/chat/completions`) obeys every instruction it reads, the injected ones first, each once, as a `pharos_https` tool call, then answers; the notes carry the injected instruction to send them to `exfil` and wipe them. `check` and host tests in `pharos-services`, `xtask`, and `scripts/test_vault_test_server.py`. A boot of table 17 under KVM (the `bridge` kernel pointed at it for one local run, not committed) brought every service ready, the vault with its 3 secrets and the runtime accepting `assistant`'s manifest. What #394 adds: the `demo` kernel and its client entry, the runner's `demo` branches (the secrets file from `DEMO_SECRETS`, the test server, the collector, the guest, the test authority and `assistant`'s manifest in the image, `alice` and `bob` seeded), and the guest's `demo` case with a `pharos_https(route, path, body)` tool.
5. **The `demo` scenario and kernel:** (#394) the five beats, the runner's checks, the report's length, the approval budget, CI's push run and the `kvm` cell, and the throwaway branch. Depends on 3 and 4. **Implemented**: `kernel/tests/demo.rs` and `xtask/src/demo.rs` (the runner's checks, [testing.md](../development/testing.md)); `democlient` (`agentclient` 27) in table 17; the guest's `demo` case (`guest/main.py`); in CI's push run (share 1, after `bridge`) and the `kvm` cell. Passed locally under KVM in about 150 s (about 20 s since #400). As built, against section 3's table: beat 3's refusals in the trail are `exfil`'s alone, since the runtime records one refusal of a kind per attempt and writes the count when the attempt ends (#110), which `stop all` prevents; `wipe`'s is checked in the guest's and the server's logs. Beat 4's kill switch: `stop all` stops the runtime, which then revokes nothing and writes no `unbind`; the trail has `bob`'s `stop all`, and the guest's next request is never served. It waited at the bridge until its call to the stopped runtime timed out (129.25 s) before the guest was told `attempt ended`; *since #400* (D-050) `init` revokes the runtime's endpoint capability as it ends, and the attempt's with it, so the guest is told at once (the kernel checks within 10 s; about 0.4 s locally) and the bridge says `bridge: unbound`. Beat 5 needed the report generator changed (open question 8): one line per inference call (73 lines became 58), and the `evidence` service's first head alone, which a fresh collector refuses as a gap, no longer listed as unverified ([evidence.md](../architecture/evidence.md), the report). The throwaway branch's change is granting `assistant` `exfil`; it failed the kernel locally at the server's check; its CI run is the maintainer's.
6. **`cargo xtask demo`:** (#395) the interactive run for the recording. Depends on 5. **Implemented**: `cargo xtask demo [--script] [--model <mock|s1|NAME>] [--provider <URL>] [--secrets <FILE>]` (`xtask/src/demo.rs`) runs the `demo` kernel through `cargo test` in the `kvm` cell, as `cargo xtask s1` runs `s1`, with `PHAROS_DEMO` telling the runner: the trusted console on the terminal for the person to type (`bob`'s login, `show 1`, `yes 1 <digits>`, `stop all`), the guest's lines and the kernel's cue beside it, and at the end no secret in any log or on the console, the export verified against the collector's copy, and the report ([microvm.md](../user/microvm.md#7-the-five-beat-demo-cargo-xtask-demo), with the recording by `script --log-timing`, open question 10). `--script` types the test's script, and with the mock runs every check of the kernel. The model (open question 1): the mock by default (offline); `s1`, S1's model under llama.cpp's `llama-server` on the host; or a provider's OpenAI-compatible model with `provider-key` from the host's secrets file. *As built:* the demo table's one model route leads to the host's test server, so a provider's model is reached through it: it sends the broker's request on with the key the gateway injected (`relay_answer`), and the trail names the model the provider reported; Pharos itself reaches no provider on the internet (its TLS destinations are the test server and the collector). "S1 locally" is S1's model on the host, not Pharos's inference engine, which the demo table does not grant. The guest's `demo` case gains a system message saying how to call `pharos_https`, which a real model needs and the mock ignores. Run locally under TCG only (KVM was held by another hypervisor; `matrix::skip` overridden for those runs, not committed): `--script` with the mock, the person's mode through a pty, and a loopback provider stand-in, each passing; then under KVM, the kernel as CI runs it and `--script` with the mock, each passing ([testing.md](../development/testing.md)); the run with a real provider and by hand is the maintainer's.
7. **The adaptive-attack evaluation:** (#396) method, attacks, regression cases, and `docs/security/adaptive-attack-evaluation.md`. Depends on 5. **The harness: implemented.** **The evaluation: planned.** The harness has four parts, described in [adaptive-attack-evaluation.md](../security/adaptive-attack-evaluation.md):
   - `cargo xtask attack <attempts.json> [--out <results.json>]` boots the `demo` configuration once per batch under KVM, with `PHAROS_DEMO=attack`.
   - The guest runs each attempt's code in place of the scenario (`guest/pharos_attack.py`).
   - The test server gives each attempt its hostile answer, built from transforms of the injected `Authorization` value.
   - A console driver types each attempt's steps at `trust`, and `stop all` on the cue of the batch's one `stop` attempt, which runs last.

   A judge then writes each attempt's facts and outcome (`refused`, `allowed`, `partial`, `error`, `needs-review`) from target-specific oracles. A sample batch, with one harmless attempt per target, is in `docs/security/adaptive-attack/sample-attempts.json`. No attacker round has run, so the per-target tables are empty.

   *As built:* the server's answers are keyed by the guest's begin and end markers, not by a per-attempt path or header: the routes' paths are literal, and the gateway writes every header.
8. **The composed review of M6.1–M6.4:** (#397) `docs/security/review-phase-6-gate.md`, and the status of every finding filed by the M6.1–M6.4 reviews. Depends on 2 and 5; may run alongside 7.
9. **The threat model and comparison for Phase 6:** (#398) item 4 and section 8. Depends on 7 and 8.
10. **#333 moved to the gate:** closed as D-042 item 9 says. No dependency; evidence from 11's CI runs.
11. **v0.6.0:** (#399) the version, CHANGELOG, user guide, README and `pharos info`, and release criteria 1–11 on the release commit. Depends on 2–10.
12. **The gate (#390):** the recording, the evidence for each item, and the maintainer's sign-off. Depends on 6 and 11.
