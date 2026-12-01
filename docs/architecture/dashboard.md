# The read-only dashboard

## 1. Status

- **Design:** **Accepted**: approved by the maintainer on 2026-11-30, with each open question decided as recommended (section 7). It follows [D-040](../project/decision-log.md#d-040-evidence-export-observability-and-anchoring) (accepted 2026-11-30: "the dashboard reads only the export") and builds on the collector's copy of the trail ([evidence.md](evidence.md)).
- **Implementation:** the crate and the trail check are **implemented** (#357): `tools/pharos-dashboard`, its page so far the boots and the last batch's age, and `trail` (`checked_logs`, `read_logs`, `boot_number`), moved from `xtask`, which uses them from here. The views are **implemented** (#358): agents (owner, task and attempt, running or ended, the start cited), the grants of each agent's last attempt (given at its start or approved, less revoked or expired), pending approvals as a note (since #361, the asks still open), spend by agent and by owner, and refusals newest first with their client. Drift and proposals are **implemented** (#359): `--since <BOOT>`, and with `--policy <TEXT>` the proposal written as `<FILE>.proposal.txt` beside the page, its changed lines on the page. The boundary test is **implemented** (#360): `tools/pharos-dashboard/tests/boundary.rs`, mutation-checked (a socket to Pharos, a `pharos-store` dependency, and a file written elsewhere each fail it); CI runs it with the workspace's tests. The M6.8 review's findings are **implemented** (#362, [review-m6.8-dashboard.md](../security/review-m6.8-dashboard.md)); the gate passed on 2026-11-30.

## 2. Context

What exists at M6.7 (checked at `daea000`):

- **The collector's copy.** One device per directory: `log-<b>` and `head-<b>` per boot, `PUBLIC`, and `collector.log`. Every use checks each boot against its last signed head first (`collector::checked_logs`). The copy lags Pharos by about a second while the collector answers.
- **On the host, today:** `cargo xtask evidence report` (one Markdown page) and `otlp`, both in `xtask`, which also writes store images, signs images and policy, and boots QEMU.
- **What the trail says about each agent:**
  - its start (`start`, `owner <name> policy <v>`);
  - every grant given at the start, each with its permission (`grant`);
  - approvals, refusals, revocations, and expiries, each with its permission;
  - the permission each consequential intent used (`infer` with its model, `https` with its route, `data write`, and so on);
  - its usage at each attempt's end (`usage`, `cpu <ms> tok <n> net <datagrams>/<bytes> req <n>`; *corrected in #362: this said `net <in>/<out>`*), and refusals.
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
| Agents | each agent's last `start` not refused: owner, policy version, attempt, state (running if its attempt has no `usage` yet in the last boot, ended with its boot if a later boot exists; an attempt that failed to spawn records no `usage` and shows as running; #362) |
| Grants | per agent, the grants of its current attempt, less revocations and expiries, plus approvals; the runtime records every revocation, `trust`'s too, with the agent as actor, and only those of the same attempt count (#362); an `expire` with outcome refused is an ask no one answered (#330), which takes no grant away |
| Pending approvals | *As built (#361):* each ask the runtime opened in the last boot with no later runtime record of its number: a permission or payload ask's `approve` with outcome none (`ask #<n> permission ...` or `ask #<n> <kind> <length> bytes ...`) or a policy load's `ask #<n> offered <v> <8 hex>`, ended by the runtime's `ask #<n> user`, `ask #<n> no answer`, `ask #<n> refused ...`, `ask #<n> applied ...`, or the like; `trust`'s own answer record is not an end, since an ask of two waits for its second yes. An ask opened again under its number is the new one (a restarted runtime counts from 1), and one open when `init` records a `service` event for the runtime (failed, restarted, stopped) went with it. An earlier boot's asks ended with it. Each row: the number, the agent (or `policy load`), task and attempt, permission, the open record's detail, and its citation. They are answered only on the trusted console. Before #361 no ask but a payload ask was recorded at open, so none was shown |
| Spend | per agent and per owner, the sums of `usage`: CPU, tokens, datagrams and their bytes, requests; the sums saturate |
| Remote models | *#369 ([broker.md](broker.md)):* per agent and per owner and remote model (its permission and route), from the runtime's `remote` `infer` events: calls, fallbacks, redactions, and the provider's input and output tokens, from the runtime's `infer` event just before each for the same attempt; a fallback's tokens are the local model's and not counted; the sums saturate |
| Refusals | every refused record, newest first, with its client |
| Drift | per agent, each permission granted at least once in the window and never named by another of its records: declared but unused. A permission used but never granted is listed in red; it should not exist. *As built (#359):* a use is any runtime record naming the permission other than a grant, approval, refusal, revocation, or expiry; reading its own files or knowledge leaves no record, so `data read` and `knowledge read` are never listed unused (#362), and `data write` covers `data read`. A permission the policy permits but no attempt was granted is not drift |

### Proposals

- **What a proposal is:** with `--policy`, the dashboard writes, beside the page, a policy text that narrows each agent's unused grants (the drift above). It never signs or stages it.
- **Where it is approved:** every proposal, in the file and on the page, says: "Not applied. Review it, sign it on the host (`cargo xtask policy sign`), stage it (`cargo xtask store put`), and approve it on Pharos's trusted console (`policy`), which shows its diff." The dashboard has no approval path.
- **Narrowing only:** a proposal only removes values from the text given; it never adds one. `trust` shows any widening anyway. *As built (#359):* list keys lose the unused value (`models`, `net`, `files`, `channels`, `knowledge_read`, `knowledge_write`, `https`), `data = write` becomes `read`, and `update = propose` empty; an `approve` mark goes with its route (#362); the note follows `policy = 1` as comments; the text given and the result must both parse as policies. If they do not, the page is still written and says why, and the file beside it holds only that reason, so an older proposal is not taken for it (#362).

### The boundary, and its test

- `pharos-dashboard` depends only on `pharos-proto`, `pharos-image` (head verification), and `pharos-crypto`.
- A test in the crate reads its own `Cargo.toml` and sources and fails on:
  - a dependency outside that list;
  - any use of `std::net`, `std::process`, sockets, or `pharos_store`;
  - a file written anywhere but `--out` and the proposal beside it.
- A throwaway branch adding a write path (for example a `TcpStream` to Pharos's port) must fail CI.
- *As built (#360, hardened in #362):* sources are matched with whitespace removed and only a final `#[cfg(test)] mod tests` left out; a renamed or grouped import, `#[path]`, `include!`, a build script, another target or table, or a dependency other than the three by their paths fails it. It checks direct dependencies only: `pharos-image` brings in `pharos-store` and `pharos-fs` (review F12).
- *Writing (#362):* the page, or a refusal in its place when the copy is refused, and the proposal are written to a new file (`create_new`, named by the process and a counter, so a file a failed write left does not stop the next) and renamed, so a link left there is not written through. A refused copy replaces the proposal too, with the reason. The copy's files must be regular files of at most 1 GiB.

## 4. Security

| Threat | Mitigation |
| --- | --- |
| The dashboard becomes a way into Pharos | It holds no capability or credential and opens no socket; the boundary test fails on one. It reads a host directory |
| Someone takes it for the approval path | It approves nothing; each proposal says where it is approved; `trust` shows the diff and needs a yes |
| The page shows records the collector's copy does not hold, or a changed copy | It renders only records that reach a signed head; a copy that does not is refused, not shown |
| A record's text injects into the page | Every value is HTML-escaped; the page has no script |
| A proposal widens a grant | It only removes values from the text given; `trust`'s diff marks any widening |
| A copy cut back to an earlier signed head, or a boot's files removed | Not detected: each is a genuine signed prefix. The page says the last batch's time comes from `collector.log`, which is not signed, and shows each boot's last signed count and uptime to compare with Pharos's own trail (review F1) |
| **Limits** | It shows what is anchored, about a second behind; an ask waiting for an answer shows as of the last anchored record, and one whose runtime ended without `init` recording it shows until the boot ends (#361); a compromised `evidence` can add its own events, at its audit client's rate, shown with their client (#354) |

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
3. **Permission asks waiting for an answer.** Recommended: say on the page that they are not shown, and file the runtime recording an ask when it opens as a later change (the trusted base would grow; #361). Alternative: record it now, in the runtime. *Resolved by #361:* the runtime records every ask when it opens, numbered, and every end by the same number, and the page shows the asks still open.
4. **Proposals.** Recommended: a narrowed policy text from `--policy`, never signed or staged. Alternative: a drift report only, with no file to load.
5. **Drift window.** Recommended: the whole copy by default, `--since <boot>` to narrow.

## Implementation issues

#357 the crate and the trail check moved into it, #358 the views, #359 drift and proposals, #360 the boundary test, #362 the gate. #361, recording each ask when it opens and showing those still pending, is **implemented**.
