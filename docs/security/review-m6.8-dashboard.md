# Security review: M6.8 the read-only dashboard

- **Scope:** the read-only dashboard ([dashboard.md](../architecture/dashboard.md), D-040):
  - `tools/pharos-dashboard`: the trail check (`trail`), the page, the views, drift and proposals, `main`, and the boundary test;
  - the trail check's use from `xtask` (`collector`, `evidence`);
  - the policy parser the proposal relies on (`pharos_proto::policy`).
- **Design under review:** dashboard.md, D-040, evidence.md (the collector's copy), and AGENTS.md sections 5 and 7.
- **Threat model:** four attackers, each alone:
  - anyone who can write the collector's directory, but not the device key;
  - a malicious agent or a compromised `evidence` service, whose record text reaches the page;
  - an operator who mistakes the dashboard for an approval path;
  - a future contributor adding a write path into Pharos.

  An attacker wins in any of these cases:
  - the page shows a record that does not reach a signed head, or a changed copy, without refusing;
  - record text injects markup or script into the page or the proposal, or makes the proposal widen a grant;
  - the dashboard opens a socket, runs a process, writes another file, or depends on another crate, and the boundary test does not catch it;
  - a view misstates the trail;
  - the proposal is presented as applied, or applies itself;
  - a malformed copy crashes or hangs it.
- **Dates:** 2026-11-30, milestone M6.8. Code under review: `main` at `910caf4` (#357–#360).
- **Status:** **signed off by the maintainer on 2026-11-30** (the M6.8 gate, #362), with the severities as proposed, F1 fixed on the page and in the design (a copy cut back is not detectable from the copy alone), and F12 and F13 documented. The throwaway branch `m6.8-gate-negative` is kept, not merged.
  - CI: passed on `main` at `910caf4` (run 46455129078), the boundary test's 3 checks with it. The throwaway branch `m6.8-gate-negative` (`83d0fbc`), where the dashboard opens a socket to Pharos (`10.0.2.15:443`) and writes `apply`, failed CI (run 46458203364): the boundary test's `no_network_process_or_store` failed with "main.rs names std::net", in the host test job and the Rust 1.91 job; the four QEMU jobs passed.
  - Fixed: F1 (on the page and in the design), F2–F11, and Gemini's G1 and G2.
  - Documented: F12 and F13.

## Reviewers and their independence

| Reviewer | Family | Independence |
| --- | --- | --- |
| Claude (a separate agent, Claude Code). It could read the code and run host tests. It could not edit the repository or boot QEMU, and it was not given the CHANGELOG, the roadmap, or earlier reviews | Same family as the authoring model | **Not independent**: it saw only the code, the design, and the method. It reviewed `910caf4` |
| gemini-3.8-flash (GitHub Copilot CLI, read-only: shell, write, and URL tools denied; approved by the maintainer for M6.8) | Different family (Google) | **Independent of the authoring model**, as M5.4's minimum asks. It had the same scope, threat model, and method, was not given the CHANGELOG, the roadmap, or earlier reviews, and reviewed `5ff4e80`, after the Claude reviewer's fixes |

The reviewer worked from one written method:

1. the attack surface: every file read and every argument, and how each is checked;
2. every untrusted input traced to its use (the page, the proposal, arithmetic);
3. the binding of the rendered records to the signed heads;
4. each view against the record formats the runtime and `trust` write;
5. drift and the proposal: narrowing only, both texts parse, the note;
6. the boundary test: what it catches and what it misses;
7. limits and failure: panics, overflow, large files, links, `--watch`.

Each finding had to quote code with `file:line` and give a trigger. The main session (Claude Code, which wrote the code) checked each finding against the code before fixing it. The Claude reviewer rated F1–F6 Medium, F7–F10 Low, and F11–F13 Info. Gemini found two more, G1 and G2 (both Low), both in `main.rs`'s writing that the fixes for F2 and F10 added, and found the rest of what it checked sound, the same properties as below.

## Findings fixed

| ID | Proposed severity | Finding | Fix and test |
| --- | --- | --- | --- |
| F1 | Medium | **A copy cut back to an earlier signed head renders as current, and the freshness line can be forged.** The check takes each boot's last head, and a prefix with its own head is genuine; the "last batch" time came from the unsigned `collector.log`, a future time shown as 0 s ago | Not detectable from the copy alone. The page now says the time is from `collector.log` and not signed, that a copy cut back is shown as it is, and to compare each boot's last signed count and uptime with Pharos's own trail; a time later than the clock says so. dashboard.md section 4 lists it. Host test |
| F2 | Medium | **With `--watch`, a refused copy left the last good page reloading as if live** | A refused copy replaces the page with a refusal (the reason, escaped, no views). Host test |
| F3 | Medium | **An agent holding an `approve` mark on a route it never used stopped the page.** The proposal removed the route from `https` but not the mark, so it did not parse, and the error stopped the whole page | The mark goes with its route. A proposal that cannot be made no longer stops the page: it says why, and the file beside it holds only the reason. Host test |
| F4 | Medium | **The boundary test was easy to get around:** a dependency renamed with `package`, a comment holding `#[cfg(test)]` hiding everything after it, a build script, an aliased `fs::write`, `fs::copy`, `File::options`, spaced paths, `UnixDatagram` | Sources are matched with whitespace removed; only a final `#[cfg(test)] mod tests` is left out, and nothing may follow it; renamed and grouped imports, `#[path]`, `include!`, and file copy, removal, or creation other than the page's are refused; each dependency must be one of the three by its path; a build script, another target, or another table fails it. Mutation-checked: each of the reviewer's ways around it, a third rename, a `#[path]` module, a fake tests module, and a `[[bin]]` fail it on its own assertions |
| F5 | Medium | **The Agents view got states wrong:** a refused start was taken as the agent's attempt and shown running; an attempt in a boot that ended showed running for good | Only starts not refused count (a refused one is in Refusals); an attempt with no `usage` in an earlier boot ended with it. An attempt that failed to spawn records nothing more, so it still shows as running; the page and dashboard.md say so. Host test |
| F6 | Medium | **`knowledge read` was always listed unused, and the proposal took it away,** as reads of knowledge are not audited | Never listed unused, as `data read`. Host test |
| F7 | Low | **The network columns were labelled bytes in and out;** the runtime writes `net <datagrams>/<bytes>` | "Datagrams" and "Datagram bytes"; dashboard.md corrected. Host test |
| F8 | Low | **`trust`'s revocation was matched by actor,** which is the person, not the agent; an expiry of one task removed another's grant from the view | Only the runtime's revocations and expiries of the same attempt count (the runtime records `trust`'s too, with the agent as actor). Host test, with the fixture now as the runtime writes it |
| F9 | Low | **The copy's files were read with no type or size limit:** a link to `/dev/zero` or a FIFO hung it | Each must be a regular file (not a link) of at most 1 GiB. Host test |
| F10 | Low | **The temporary file had a fixed name and was written through any link there** | Created new (`create_new`) under a per-process name, then renamed. Host test |
| F11 | Info | **Spend sums could overflow** (a panic in debug builds) | They saturate. Host test |
| G1 | Low | **A refused copy left an older proposal beside the refusal page,** which an operator might sign | With `--policy`, the proposal is replaced by the reason too. Host test |
| G2 | Low | **A write that failed left its temporary file, and every later try under `--watch` failed on it,** as the name was the same | Each try takes a new name (the process and a counter). Host test |

## Documented, not changed

- **F12 (Info):** the boundary test checks direct dependencies only; `pharos-image` brings in `pharos-store` and `pharos-fs`. The reviewer found no re-export or store-writing path in `pharos-image`, and its signing needs a seed the dashboard does not hold. dashboard.md section 3 now says so.
- **F13 (Info):** the boot table reads each `head-<b>` again after the check, for the uptime shown; a head changed in between changes only that number.

## Checked and found sound

- **Escaping:** every value from a record or a policy is escaped and lands only in element text; there is no script and no attribute holding a record's value.
- **Binding:** the views, drift, and the proposal use exactly the records the check returned; a boot's log without a head, a head that does not verify, and a truncated record are refused.
- **The proposal:** removed values come from typed permissions, never from record text; it only removes values; both texts must parse; the note is in the file and on the page; nothing signs, stages, or applies it.
- **Attribution:** grants, approvals, starts, usage, and drift take only the runtime's records; a compromised `evidence` cannot forge them, and its refusals are shown with its client.
- **Arguments:** `--public` is 64 hex digits, `--since` a boot number, `--watch` above 0; unknown or repeated flags are refused; `--policy` is only read.
- **`xtask`:** every reader of the copy uses the check; the one unchecked read is the QEMU runner comparing with the store's own trail.

## Tests

- On the fixes, locally, 2026-11-30:
  - `scripts/check.sh` passed. Its Rust 1.91 minimum-version check was skipped because that toolchain is not installed.
  - On G1 and G2, `scripts/check.sh` passed again, as above.
  - New host tests: states, revocations, and sums; `knowledge read`; an `approve` mark with its route; a refused copy replacing the page and the proposal; a link not written through, and the next try going on; a link in the copy refused; a future collector time.
  - The boundary test mutation-checked as in F4.
  - No QEMU kernel: the dashboard runs only on the host.
- The reviewer ran `cargo test -p pharos-dashboard` (10 passed) and `cargo test -p xtask` (108 passed) on `910caf4`, and reproduced F1, F3, F5, F6, F7, and F11 in a scratch copy.
