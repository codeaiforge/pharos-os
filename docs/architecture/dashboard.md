# The read-only dashboard

## 1. Status

- **Design:** **Accepted**: approved by the maintainer on 2026-11-30, with each open question decided as recommended (section 7). It follows [D-040](../project/decision-log.md#d-040-evidence-export-observability-and-anchoring) (accepted 2026-11-30: "the dashboard reads only the export") and builds on the collector's copy of the trail ([evidence.md](evidence.md)).
- **Implementation:** the crate and the trail check are **implemented** (#357): `tools/pharos-dashboard`, its page so far the boots and the last batch's age, and `trail` (`checked_logs`, `read_logs`, `boot_number`), moved from `xtask`, which uses them from here. The views are **implemented** (#358): agents (owner, task and attempt, running or ended, the start cited), the grants of each agent's last attempt (given at its start or approved, less revoked or expired), pending approvals as a note, spend by agent and by owner, and refusals newest first with their client. Drift and proposals are **implemented** (#359): `--since <BOOT>`, and with `--policy <TEXT>` the proposal written as `<FILE>.proposal.txt` beside the page, its changed lines on the page. The boundary test is **implemented** (#360): `tools/pharos-dashboard/tests/boundary.rs`, mutation-checked (a socket to Pharos, a `pharos-store` dependency, and a file written elsewhere each fail it); CI runs it with the workspace's tests.

## 2. Context

What exists at M6.7 (checked at `7f393aa`):

- **The collector's copy.** One device per directory: `log-<b>` and `head-<b>` per boot, `PUBLIC`, and `collector.log`. Every use checks each boot against its last signed head first (`collector::checked_logs`). The copy lags Pharos by about a second while the collector answers.
- **On the host, today:** `cargo xtask evidence report` (one Markdown page) and `otlp`, both in `xtask`, which also writes store images, signs images and policy, and boots QEMU.
- **What the trail says about each agent:**
  - its start (`start`, `owner <name> policy <v>`);
  - every grant given at the start, each with its permission (`grant`);
  - approvals, refusals, revocations, and expiries, each with its permission;
  - the permission each consequential intent used (`infer` with its model, `https` with its route, `data write`, and so on);
  - its usage at each attempt's end (`usage`, `cpu <ms> tok <n> net <in>/<out> req <n>`), and refusals.
- **Asks:** no ask is recorded when it opens. A permission ask is recorded only when answered (`approve` or `refuse`, by the runtime), and a payload or policy ask only when approved or refused (`approve`, `ask #<n> <8 hex>`, by `trust`). *Corrected in #358: this line first said `trust` records a payload ask when it opens.*
- **Policy:** a bundle is text signed on the host (`cargo xtask policy sign`), staged (`cargo xtask store put`), and loaded only through `trust`'s `policy`, which shows the diff and needs a yes ([policy.md](policy.md)).

## 3. Design

### Overview

A host program, `pharos-dashboard`, reads the collector's directory and writes **one static HTML file**. It opens no socket, serves nothing, and runs no script in the page. Run it again, or with `--watch <seconds>`, to refresh; the page reloads itself with a `<meta http-equiv="refresh">`. It is a crate of its own, outside `xtask`, so the code that writes stores and signs bundles is not in it.

```
pharos-dashboard <DIR> --public <HEX> --out <FILE.html> [--policy <TEXT>] [--watch <SECONDS>]
```

### Inputs

- The collector's directory, every boot checked against its last signed head before anything is read (the check moves from `xtask` into this crate, and `xtask` uses it from here).
- `--public`: the device's audit key, as for `evidence report`.
- `--policy`: optional, the unsigned text of the policy in force, for proposals.

Nothing else: no Pharos endpoint, no store image, no key, no token.

### What it shows

Each view names the records it comes from (boot and sequence numbers), and the page's head says how old the newest anchored record is.

| View | From |
| --- | --- |
| Agents | each agent's last `start`: owner, policy version, attempt, state (running if its attempt has no `stop`, end, or `usage` yet) |
| Grants | per agent, the grants of its current attempt, less revocations and expiries, plus approvals |
| Pending approvals | none can be shown: no ask is recorded until it is answered, so the page says so and points to the trusted console (open question 3, #361) |
| Spend | per agent and per owner, the sums of `usage`: CPU, tokens, network bytes, requests |
| Refusals | every refused record, newest first, with its client |
| Drift | per agent, each permission granted at least once in the window and never named by another of its records: declared but unused. A permission used but never granted is listed in red; it should not exist. *As built (#359):* a use is any runtime record naming the permission other than a grant, approval, refusal, revocation, or expiry; reading its own files leaves no record, so `data read` is never listed unused, and `data write` covers it. A permission the policy permits but no attempt was granted is not drift |

### Proposals

- **What a proposal is:** with `--policy`, the dashboard writes, beside the page, a policy text that narrows each agent's unused grants (the drift above). It never signs or stages it.
- **Where it is approved:** every proposal, in the file and on the page, says: "Not applied. Review it, sign it on the host (`cargo xtask policy sign`), stage it (`cargo xtask store put`), and approve it on Pharos's trusted console (`policy`), which shows its diff." The dashboard has no approval path.
- **Narrowing only:** a proposal only removes values from the text given; it never adds one. `trust` shows any widening anyway. *As built (#359):* list keys lose the unused value (`models`, `net`, `files`, `channels`, `knowledge_read`, `knowledge_write`, `https`), `data = write` becomes `read`, and `update = propose` empty; the note follows `policy = 1` as comments; the text given and the result must both parse as policies, or nothing is written.

### The boundary, and its test

- `pharos-dashboard` depends only on `pharos-proto`, `pharos-image` (head verification), and `pharos-crypto`.
- A test in the crate reads its own `Cargo.toml` and sources and fails on:
  - a dependency outside that list;
  - any use of `std::net`, `std::process`, sockets, or `pharos_store`;
  - a file written anywhere but `--out` and the proposal beside it.
- A throwaway branch adding a write path (for example a `TcpStream` to Pharos's port) must fail CI.

## 4. Security

| Threat | Mitigation |
| --- | --- |
| The dashboard becomes a way into Pharos | It holds no capability or credential and opens no socket; the boundary test fails on one. It reads a host directory |
| Someone takes it for the approval path | It approves nothing; each proposal says where it is approved; `trust` shows the diff and needs a yes |
| The page shows records the collector's copy does not hold, or a changed copy | It renders only records that reach a signed head; a copy that does not is refused, not shown |
| A record's text injects into the page | Every value is HTML-escaped; the page has no script |
| A proposal widens a grant | It only removes values from the text given; `trust`'s diff marks any widening |
| **Limits** | It shows what is anchored, about a second behind; permission asks waiting for an answer are not in the trail (open question 3); a compromised `evidence` can add its own events, shown with their client (#354) |

## 5. Testing

| Where | What |
| --- | --- |
| Host, `pharos-dashboard` | Each view from a fixed trail; escaping; a changed copy refused; drift (granted and unused, used and not granted); a proposal only narrows and carries the approval text; the boundary test |
| CI | The crate's tests; a throwaway branch adding a write path must fail them |

No QEMU kernel: the dashboard runs only on the host, from the files the `evidence` kernel already checks.

## 6. Alternatives

- **A local web server:** live, but a listening socket on the operator's machine and more code; a static file refreshed every few seconds shows the same.
- **Inside `xtask`:** less code to move, but `xtask` can write stores and sign; the boundary test would be weaker.
- **An OTLP backend (Grafana and the like):** the operator can already send `evidence otlp` there; it is not the reviewed read-only path.

## 7. Open questions

Decided as recommended by the maintainer on 2026-11-30.

1. **Form.** Recommended: a static HTML file, regenerated. Alternative: a local server.
2. **Where.** Recommended: a crate of its own, `tools/pharos-dashboard`, with the trail check moved into it. Alternative: an `xtask` command.
3. **Permission asks waiting for an answer.** Recommended: say on the page that they are not shown, and file the runtime recording an ask when it opens as a later change (the trusted base would grow; #361). Alternative: record it now, in the runtime.
4. **Proposals.** Recommended: a narrowed policy text from `--policy`, never signed or staged. Alternative: a drift report only, with no file to load.
5. **Drift window.** Recommended: the whole copy by default, `--since <boot>` to narrow.

## Implementation issues

#357 the crate and the trail check moved into it, #358 the views, #359 drift and proposals, #360 the boundary test, #362 the gate. #361, recording a permission ask when it opens, is a later change.
