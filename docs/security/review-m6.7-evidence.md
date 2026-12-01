# Security review: M6.7 evidence export and anchoring

- **Scope:** the evidence stream ([evidence.md](../architecture/evidence.md), D-040):
  - the batch format and the collector's answer (`pharos_proto::evidence`);
  - the store's `records` operation;
  - the quiet route at the gateway, the vault, and the TLS service, and `init` setting it;
  - the `evidence` service (`bin/evidence`, `pharos_programs::evidence`), its audit client and action, and its `silent` report through `init` to `trust`;
  - the `EvidenceHash` key, its rules, and the runtime's HMACs of prompts and outputs;
  - `MAX_SPAWN_CAPS` raised from 12 to 16;
  - on the host: the collector, `evidence verify`, `otlp`, `report`, and `hash`;
  - the `evidence` table and test kernel.
- **Design under review:** evidence.md, D-040, and AGENTS.md sections 5 and 7.
- **Threat model:** seven attackers, each alone:
  - anyone holding the VM's disk image, offline;
  - the VM's host, trusted until M8.2, which holds the device key (the collector runs on another machine);
  - a network attacker between Pharos and the collector;
  - a malicious agent;
  - a compromised `evidence` service;
  - a malicious or buggy collector, or anyone who can reach its port;
  - anyone who reads the trail, the export, the OTLP, or the report.

  An attacker wins in any of these cases:
  - an anchored record is dropped, rewritten, or rolled back, and `verify` does not report it;
  - the collector keeps a forged, forking, backward, or skipping batch;
  - prompt or output text, or a hash someone without the key can check, reaches a record or an export;
  - the quiet route hides other traffic, or `evidence` reaches beyond its route;
  - the trail fills through a loop, or a service hangs;
  - the key reaches a process other than the runtime;
  - the report or OTLP misstates the trail;
  - the spawn limit breaks a kernel bound.
- **Dates:** 2026-11-30, milestone M6.7. Code under review: `main` at `9a0871d` (#346–#352).
- **Status:** **signed off by the maintainer on 2026-11-30** (the M6.7 gate, #353), with the severities as proposed (G1 as Medium), F7 and I4 documented, and #354–#356 filed rather than fixed before the gate. The throwaway branch `m6.7-gate-negative` is kept, not merged.
  - CI: `evidence` passed on `main` at `9a0871d` (run 46420221330, 36.6 s). The throwaway branch `m6.7-gate-negative` (`2428af9`), where `evidence` leaves a record out of each batch, failed CI (run 46432372444): `evidence` failed with "the collector holds 0 records of boot 1; 30 came before it stopped", and every other job passed.
  - Fixed: F1, F2, F3, F4 (in part), F5, F6, F8, I1, I2, and Gemini's G1–G3.
  - Documented: F7 and I4.
  - Filed: #354 (F4's rate limit), #355 (F9), and #356 (I3).

## Reviewers and their independence

| Reviewer | Family | Independence |
| --- | --- | --- |
| Claude (a separate agent, Claude Code). It could read the code and run host tests. It could not edit the repository or boot QEMU, and it was not given the CHANGELOG, the roadmap, or earlier reviews | Same family as the authoring model | **Not independent**: it saw only the code, the design, and the method. It reviewed `9a0871d` |
| gemini-3.8-flash (GitHub Copilot CLI, read-only: shell, write, and URL tools denied; approved by the maintainer for M6.7) | Different family (Google) | **Independent of the authoring model**, as M5.4's minimum asks. It had the same scope, threat model, and method, was not given the CHANGELOG, the roadmap, or earlier reviews, and reviewed `f27558e`, after the Claude reviewer's fixes |

The reviewer worked from one written method:

1. the attack surface: each message, file, and HTTP request, and how its sender is checked;
2. every untrusted input traced to its use;
3. the binding of the records sent to those the head signs, and of the collector's copy to the trail;
4. the `evidence` service's state machine;
5. what is recorded and what is quiet, and whether any path loops;
6. limits, timeouts, and whether every failure fails closed;
7. the privacy of the HMAC and of the exports.

Each finding had to quote code with `file:line` and give a trigger. The main session (Claude Code, which wrote the code) checked each finding against the code before fixing or filing it. The Claude reviewer rated F1 and F2 High, F3–F5 Medium, F6–F9 Low, and I1–I4 Info. Gemini found three more, G1 (High), G2 (Medium), and G3 (Low), all in the `evidence` service's code the Claude fixes had touched or kept, and found the rest of what it checked sound, the same properties as below.

## Findings fixed

| ID | Proposed severity | Finding | Fix and test |
| --- | --- | --- | --- |
| F1 | High | **A collector that failed every other try made `evidence` write records without end.** Each failure writes the TLS service's and the gateway's records; any success, even a head sent alone, reset the backoff and wrote `ok`, so failing every other connection (or a malicious collector answering 500 then 200, or a store read error on an earlier boot) wrote about 2 records a second until the trail was full | Every try waits out the backoff, failing or not. It doubles on each failure, up to 10 minutes, and shrinks by a quarter on each success, so alternation still drives it to the cap. Only a batch taken ends a failure, not an ask. `failing` and `ok` are recorded at most once per 10 minutes. Shown by the `evidence` kernel's outage; there is no test of alternation |
| F2 | High | **The report, OTLP, `verify`, and the collector's restart trusted `log-<b>` without checking it against the signed heads.** Someone who could write the collector's directory could change a record, keeping the count, and the report would print it as verified | `collector::checked_logs` checks each boot's copy against its last head (signature, boot, count, and the chain over the records) before every use. `verify` takes `--public`. Host test: a copy changed at the collector is refused by the check and by `Collector::open` |
| F3 | Medium | **A `409` for a batch was taken as success.** A collector refusing every batch, or one holding more of a boot than the device has (a trail rolled back under a reused boot number), raised no warning on Pharos; a head alone with nothing to send also counted as success | A batch is taken only on a `200` naming exactly its count; a collector ahead of the device is `failing collector ahead`; `alive` reports when it sent nothing. Shown by the `evidence` kernel's run; there is no test of a `409` |
| F4 | Medium | **A compromised `evidence` could append any record in another's name, flood `init` with `silent`, and the report did not say who wrote a record** | The audit service takes from client 7 only `evidence` events. `init` passes `silent` to `trust` at most once a minute. The report names each record's client, and a section takes records only from the client that writes them (the runtime, or `trust`); OTLP adds GenAI attributes only to the runtime's `infer` records. The rate of its own events is #354. The `audit` and `evidence` kernels pass; there is no test of a refused append from client 7 |
| F5 | Medium | **One connection that trickled bytes held the single-threaded collector**, before the token was checked | 20 s per connection, handshake to answer. Host test |
| F6 | Low | **A failed write at the collector left its files out of step with its memory**, so a retry kept records twice | Both files are cut back to their length before on any error. There is no test |
| F8 | Low | **The report's gap check could overflow on a clock step back; unauthenticated requests filled `collector.log` and the report** | `saturating_sub`; requests that do not authenticate are not logged. Host test |
| I1 | Info | **Boot names parsed loosely** (`07`, `+7`) | Digits only, no leading zero, in the collector, `verify`, the runner, and `evidence`. Host test |
| I2 | Info | **`PUBLIC` was rewritten on any read error** | Written only when absent; any other error refuses |
| G1 | High (proposed Medium here: it stalls until enough records accumulate, not for good) | **After a head the store had no room for, `evidence` read heads from the wrong index.** It read from index `held`, assuming head `i` names `i + 1` records; with heads missing, the head it needed sat below that, so a boot stalled while fewer new records than missing heads were waiting | `heads_in` searches for a window holding a head in range: from the highest index the head can have, a window at a time, at most 8, stopping at a gap (`pharos_programs::evidence::window`, host-tested). The `evidence` kernel passes |
| G2 | Medium | **`alive` made the same assumption,** so heartbeats stopped once heads were missing | `alive` uses `heads_in` too |
| G3 | Low | **A recovery before `ok` could be recorded cleared `failing` and never recorded `ok`,** leaving a `failing` with no end in the trail | The recovery is held and recorded as `ok` once one may be |

## Documented, not changed

- **F7 (Low):** one HMAC key per device, so the same prompt or output gives the same HMAC across agents and boots, and token counts give lengths. Someone who can read the trail and run an agent with a model grant can check a guess. evidence.md section 4 now says so; putting the actor and task into the HMAC would bind each hash to its record, a later choice.
- **I4 (Info):** a stopped or hung `evidence` gives no warning on Pharos; only the collector sees the gap. evidence.md section 4 now says so.

## Findings filed

| Issue | ID | Proposed severity | Finding |
| --- | --- | --- | --- |
| #354 (fixed) | F4 | Medium | Any audit client can append at any rate until the trail is full; a per-client limit in the audit service |
| #355 (fixed) | F9 | Low | The store's `records` reads a stream from its start, and `evidence` reads every head stream each second: load grows with the trail |
| #356 (fixed) | I3 | Info | A quiet route's client 2 is not tied to the `evidence` entry by `check` |

## Checked and found sound

- **The batch and the collector:** parsing is bounded, framing is checked, `push` uses checked addition, and the answers parse strictly. A bad signature, a head going back, a gap, a record left out or changed, and a fork are refused, and nothing is kept from a refused batch. The token is compared in constant time, an empty one is refused, `Content-Length` must match, and only TLS 1.3 is served.
- **The store's `records`:** read-only badges cannot write; the range is bounded; on an error the client does not use what was copied.
- **The quiet route:** it is compiled and must have client 2 alone, no mark, and a destination of its own. Refusals and failures are still recorded. The vault is quiet only on a release that succeeds. The TLS `quiet` byte comes only from `init`, which sets it only for the gateway's quiet destination.
- **`evidence`'s capabilities:** the console, the report endpoint, the audit namespace read-only, gateway client 2, and audit client 7; no key, no `trust`, no writable store.
- **The `EvidenceHash` key:** `init` gets it last, `check` gives it only to the runtime and only with `READ`, the labels differ, and the host's hash matches the device's.
- **No prompt or output text in records:** `p<hex>` and `o<hex> <n> <n>` only; the output buffer is taken at each session's end.
- **The spawn limit:** the kernel, `pharos_user`, and `pharos_services` agree, and the decode bound, the stack buffer, and the handle check follow the constant.
- **OTLP and the report:** JSON escaping is complete, and whitespace is collapsed in the report's lines.

## Tests

- On the fixes, locally, 2026-11-30:
  - `scripts/check.sh` passed. Its Rust 1.91 minimum-version check was skipped because that toolchain is not installed.
  - QEMU kernels: `evidence` (32.6 s) and `audit` passed; on G1–G3, `evidence` (32.9 s).
  - New host tests: a collector copy changed after it was taken, a connection past its deadline, strict boot numbers, and logging only authenticated requests.
- The reviewer ran these host tests on `9a0871d`, and all passed: `xtask` collector (6) and evidence (3), `pharos-proto` evidence (5), `pharos-programs` evidence (7), and `pharos-services` (20).
