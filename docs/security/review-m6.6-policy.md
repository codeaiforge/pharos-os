# Security review: M6.6 runtime policy

- **Scope:** runtime policy ([policy.md](../architecture/policy.md), D-039):
  - the bundle's body, its ceiling check, and the diff (`pharos_proto::policy`), and the manifest value parsers it reuses;
  - the `PHAROSPL` header (`pharos-image`'s `verify_kind` and `sign_kind`);
  - the runtime's checks (`pharos_programs::policy`: `offer`, `stored`), agents v1 `POLICY`, the limits under a loaded policy, the start-time check, and the policy audit records (`user/programs/src/bin/agents.rs`);
  - `trust`'s `policy` and the `Policy` ask (`user/programs/src/bin/trust.rs`, `pharos_programs::approval`);
  - `cargo xtask policy sign` and `store put`, and how the policy key is built in;
  - the `policy` kernel and the runner's checks.
- **Design under review:** policy.md, D-039, and AGENTS.md sections 5 and 7.
- **Threat model:** five attackers, each alone:
  - anyone who can write `system/incoming/policy`, with any bytes, at any time;
  - a malicious agent sending any agents v1 message;
  - a person at the trusted console who wants a policy applied that was not shown, or a widening without a yes;
  - anyone who can write `agents/policy` between the runtime's starts;
  - anyone who reads the trail afterwards.

  An attacker wins in any of these cases:
  - an unsigned, wrongly signed, older, or equal policy is applied;
  - an agent gets more than its compiled ceiling;
  - a policy over a ceiling is narrowed and applied, not refused;
  - the diff omits or misstates a change;
  - a widening is applied without a yes on exactly the diff shown;
  - a running attempt gains limits;
  - a corrupted stored policy is used;
  - the runtime or `trust` hangs, or the stops stop working;
  - the trail misrecords what happened.
- **Dates:** 2026-11-29, milestone M6.6. Code under review: `main` at `4ee2e72` (#336–#339).
- **Status:** **signed off by the maintainer on 2026-11-30** (the M6.6 gate, #340), with the severities as proposed, F2 documented, and #342–#345 filed rather than fixed before the gate. The throwaway branch `m6.6-gate-negative` is kept, not merged.
  - CI: `policy` passed on `main` at `3eedcbb` (run 46294393968, 18.0 s) and at `eed3e68` (run 46353106418, 13.5 s). It had failed at `4ee2e72` (see "Found by the gate's own run"). The throwaway branch `m6.6-gate-negative` (`c9cbf8a`), where `verify_kind` skips the signature, failed CI (run 46357754504):
    - `policy` failed at `bundle 0: refused: bad signature` and `bundle 1`, then at the steps that follow, and timed out at 240 s;
    - `update` failed, as images go through the same check;
    - the host-test job failed.
  - Locally, the throwaway change fails `policy` at bundles 0 and 1 and at the ask that follows.
  - Fixed: F1, F3, F4, F5, F6, F7 / G1, F9, and F11.
  - Documented: F2.
  - Filed: #341 (F7, fixed before the gate), #342 (F8), #343 (F10), #344 (F12), and #345, found by the gate's CI run.

## Reviewers and their independence

| Reviewer | Family | Independence |
| --- | --- | --- |
| Claude (a separate agent, Claude Code). It could read the code and run host tests. It could not edit the repository or boot QEMU, and it was not given the CHANGELOG, the roadmap, or earlier reviews | Same family as the authoring model | **Not independent**: it saw only the code, the design, and the method. It reviewed `4ee2e72` |
| gemini-3.8-flash (GitHub Copilot CLI, read-only: shell, write, and URL tools denied; approved by the maintainer for M6.6) | Different family (Google) | **Independent of the authoring model**, as M5.4's minimum asks. It had the same scope, threat model, and method, was not given the CHANGELOG, the roadmap, or earlier reviews, and reviewed `eed3e68`, after the Claude reviewer's fixes |

The reviewer worked from one written method:

1. the attack surface: each message and file, and how its sender is checked;
2. every untrusted input traced to its use;
3. the binding of the bytes applied to those verified, diffed, shown, and approved;
4. the ask and answer state machine in `trust` and in the runtime;
5. the display of the diff;
6. limits, timeouts, and whether every failure denies;
7. the audit records.

Each finding had to quote code with `file:line` and give a trigger.

The main session (Claude Code, which wrote the code) checked each finding against the code before fixing or filing it. The reviewer found no High findings. It rated F1–F3 Medium, F4–F6 Low, and F7–F12 Info. Gemini found one, G1, which is F7, and rated it Medium: the diff did not list exactly the grants that change, an acceptance criterion, so it was fixed before the gate. Gemini found the rest of what it checked sound, the same properties as below.

## Findings fixed

| ID | Proposed severity | Finding | Fix and test |
| --- | --- | --- | --- |
| F1 | Medium | **A stored bundle that failed at start undid the approved policy unseen, and dropped the version floor.** Any failure of `agents/policy` ran the compiled table, recorded only in the trail and on serial. That table widens every agent the policy narrowed. The floor also fell to 0, so an older signed bundle was offered again, against D-039 (f). A store slow to answer at boot did the same | The compiled table still runs: it is the reviewed ceiling, and running no agents would let one flipped byte stop them all. Three changes. The trusted console now shows `policy: refused at start: <reason>; running compiled`. The failed bundle's header version, if the file is a policy bundle, stays the floor: it is unverified, so it only ever refuses more (`policy::floor`, host-tested). The store is asked 5 times over 1 s. The `policy` kernel now checks the console line, then stages version 3 and has it refused as `not newer than 4`, and the trail check covers it |
| F3 | Medium (latent: only test tables 1 and 2 have groups) | **A policy that dropped or narrowed away a group's member switched off the group's verifier.** Membership was looked up among the running agents, so a group missing one counted as not coordinated, and its results were stored unchecked. The diff showed only a narrowing. A refused manifest did the same | `groups::verifier` looks members up in the compiled table, which a policy cannot change. The runtime passes it its table. Host test |
| F4 | Low | **An approval kept for a task survived a narrowing into the task's next attempt** | `Kept::apply` takes only what `askable` still allows under the entry then in force. Host test |
| F5 | Low | **Agents could have a policy load refused in the person's name.** With `trust`'s 4 slots held by permission asks, `trust` refused the load at once, and the runtime recorded `no`. A yes whose digest did not match was also recorded as `no` | A policy load has a fifth slot of its own. `trust` frees it once the runtime has the answer, as `RESOLVED` can be lost while `trust` is busy: the first `policy` run on this fix lost it after `no 2`. A yes for other bytes is recorded as `refused <v> the digest did not match`. The `policy` kernel's three asks for version 4 run through the slot |
| F6 | Low | **The same version was accepted again at `u64::MAX`** (`saturating_add`) | Nothing is newer than `u64::MAX`. Host test |
| F7 / G1 | Info (Gemini: Medium) | **The diff omitted the approval mark on a route the bundle adds, and its count.** `wider` compares marks only on routes both sides list, so adding `https = r` with `approve = r:two` showed only `! <agent> https ... -> r`, and the header counted no narrowing | The diff also shows a mark on a route the old side did not list, as a narrowing (`marks_new_route`). Host test, seen failing before the fix: `- fetcher approve (none) -> issues:two` beside the `https` widening, 1 widen and 1 narrow. #341 |
| F9 | Info | **policy.md said manifests are checked when a bundle is offered; they are not.** `policy::Entry::admits` was used only by tests | policy.md now says that manifests are checked from the agent's next start, and that the diff shows such a change only as a narrowing. `admits` and its test are deleted |
| F11 | Info | **The threat model had no rows for runtime policy, and D-039 (f) named the `system` namespace** | The threat model has a "Runtime policy (M6.6)" section. D-039 (f) notes that the bundle is kept at `agents/policy` |

## Found by the gate's own run

- **CI failed `policy` on `4ee2e72`** (run 46286047478, share 1 of 4); it passed locally. After `no 2`, the runner typed `policy` again. `trust` answered `the runtime is not answering`, the runtime's `version 4 not applied; no` never reached the console, and the step for ask #3 timed out.
- Cause:
  - `try_send` between `trust` and the runtime is a rendezvous: it succeeds only while the receiver waits.
  - The runtime sent its console line, then `RESOLVED`, retrying each for up to 1 s. If `trust` sent the runtime `POLICY` in that time, each waited on the other, so both sends failed.
  - The script's step `>policy: version 4 not applied; no` also matched the runtime's serial copy of that line, which comes before the console one. So the runner typed during that window.
- A person typing `policy` at that moment hits the same thing. It fails closed and is visible, but the console line is lost.
- Fixes:
  - The runtime now sends `RESOLVED` first and the console line last. A person or script acting on the line then cannot collide with the runtime.
  - The two steps that type after a runtime line now start with a newline, so they match the console line only.
  - Locally, `policy` went from 14.5 s to 10.5 s: the lost seconds were the same collisions, there without failing.
- The general case remains, filed as #345:
  - `trust` and the runtime each busy-send to the other, so any two crossing messages can fail together;
  - M6.4's F3 is one case of it;
  - the fix is for each side to take messages while it waits to send.
  - *Fixed in #345:* between tries, `trust` and the runtime each receive on their own endpoint and keep what comes (up to 16 messages and any notification) for the main loop, which handles it before receiving again. The `policy` kernel types `policy` and `usage` in one write, so `trust` sends `usage` while the runtime answers `policy`; without the fix the answer never reached the console.

## Documented, not changed

- **F2 (Medium, proposed Low here):** a bundle written to `agents/policy` offline is applied at the next start, at any version and without a yes, if it is signed with the policy key. That includes a bundle a person refused.
  - This needs the host's write access to the store image. The host is trusted until M8.2.
  - Matching the bundle against the trail's last `applied` record would not stop the host, which can rewrite the trail too until M6.7 anchors it outside the system.
  - policy.md and the threat model now say so.

## Findings filed

| Issue | ID | Proposed severity | Finding |
| --- | --- | --- | --- |
| #342 (fixed) | F8 | Info | Some text is cut short. A `start` detail is cut at 64 bytes, so a long owner name can lose `policy <v>`. Policy event details are cut at 64 bytes and console lines at 80. An incoming file over 68 KiB is reported as `the store did not answer` |
| #343 (fixed) | F10 | Info | `init`'s `update` lists `system/incoming/policy` as a proposed image and refuses it, which adds console noise. The file also counts against the runtime's proposal limit |
| #344 (fixed) | F12 | Info | Test gaps: no kernel checks that a running attempt keeps its limits across a load, that a policy's token budget is applied, that the incoming file is replaced while an ask is open, or that a diff runs over several pages |

## Checked and found sound

- Only `trust` is served `POLICY` and `ANSWER` (badge `agents::TRUST`). In `trust`, only the runtime is served `ASK`, `POLICY`, `RESOLVED`, and `BUFFER`.
- The signature:
  - the magic sits inside the signed header;
  - the length must match exactly;
  - SHA-256 covers the body;
  - small-order keys are refused;
  - the policy key is not the image key;
  - with no key built in, every load is refused.
- The parser:
  - it takes printable ASCII only;
  - unknown, repeated, and missing keys are refused, and so are a repeated agent, more than 32 agents, and a body over 64 KiB;
  - it is fuzzed.
- The ceiling check:
  - all 29 keys are compared, before the diff;
  - the first key over a ceiling refuses the whole bundle;
  - `program`, `owner`, `guest`, and the group come from the build.
- The binding:
  - the runtime applies the bytes it verified and diffed;
  - one load is staged at a time;
  - the yes carries the full digest of the header, a 0 byte, and the diff, compared with the runtime's own copy.
- The display: the diff is printed from parsed values and sorted. Other bytes are escaped, and a diff over 4 KiB is refused.
- Bounds: every store call and every call to `trust` has a timeout, and `stop` does not depend on the runtime.

## Tests

- On the fixes, locally, 2026-11-29:
  - `scripts/check.sh` passed. Its Rust 1.91 minimum-version check was skipped because that toolchain is not installed.
  - These QEMU kernels passed: `policy` (36/36), `agents` (54/54), `approval` (11/11), `groups` (19/19), `permissions` (23/23), and `tools` (16/16).
  - The negative patch still applies.
- The reviewer ran these host tests on `4ee2e72`, and all passed: `pharos-proto`, `pharos-image` (23), `pharos-programs --lib` (115), and `xtask policy` (1).
