# Security review: M6.9 the model broker

- **Scope:** the model broker ([broker.md](../architecture/broker.md), D-041):
  - the broker (`bin/broker`, `pharos_programs::broker`);
  - the JSON reader (`pharos_proto::json`) and the provider adapters (`pharos_programs::provider`);
  - redaction (`pharos_programs::redact`);
  - the inference interface's `ORIGIN` (`pharos_proto::infer`);
  - the runtime's remote path, charging, and records (`bin/agents`, `pharos_programs::budgets`, `pharos_programs::evidence`);
  - grants for models 32–63 (`pharos_proto::permission`, `manifest`, `policy`; `pharos_programs::grants`);
  - the tables and their checks (`pharos_services`: table 15, `remote_models`, `check_remote`);
  - the gateway attach (`pharos_programs::gateway`);
  - the test (the `broker` kernel, its runner checks in `xtask`, the mock provider in `scripts/vault-test-server.py`);
  - the readers of the remote event (the dashboard's views, the evidence report).
- **Design under review:** broker.md, D-041, inference.md, gateway.md, and AGENTS.md sections 5 and 7.
- **Threat model:** four attackers, each alone:
  - a hostile or broken provider, or GPU host, that controls every byte of each answer;
  - a malicious agent that controls its prompts and wants a secret or personal data in its context to leave unredacted, a model it was not granted, more tokens than its budget, or the provider key;
  - a compromised broker: what it can and cannot do, and what the gateway's own records still show;
  - a table author whose table `check` accepts.

  An attacker wins in any of these cases:
  - a prompt leaves with a match of a documented redaction kind in it, including at a cut, at the context bound, or through the buffer written back;
  - an agent reaches a provider route other than through the broker, a remote model it was not granted, or one in no table;
  - the provider key reaches an agent, the trail, or the console;
  - an answer crashes, hangs, or overruns the broker or the runtime, or makes them act on its text;
  - tokens are charged less than the design says, or a refund exceeds its charge;
  - a fallback happens where the table names none, or is not recorded;
  - the remote record misstates the route, the model, the tokens, the redactions, the fallback, or the hash of what was sent;
  - the JSON reader accepts what it should refuse, or panics.

  Known and accepted (broker.md section 4): redaction catches only the shapes it knows; a provider sees every redacted prompt; a compromised broker can misreport the model name or the token counts.
- **Dates:** 2026-12-01, milestone M6.9. Code under review: `main` at `ab02110` (#366–#370, #373, #374).
- **Status:** **signed off by the maintainer on 2026-12-01** (the M6.9 gate, #371), with the severities as proposed, F1–F6, G1, and G2 fixed, and I1 and F3's remaining case documented. The throwaway branch `m6.9-gate-negative` is kept, not merged.
  - CI: passed on `main` at `ab02110` (run 46694610760). The throwaway branch `m6.9-gate-negative` (`80c277e`), where `redact` finds nothing, failed CI (run 46703704119): the `broker` kernel failed with "the Messages prompt has no [redacted key]", the mock provider's log holding every planted fake secret, and 9 of `redact`'s host tests failed, in the host test job and the Rust 1.91 job. Every other kernel passed.
  - Fixed, in `526a154`: F1–F6, and Gemini's G1 and G2.
  - Documented: F3's remaining case and I1, in broker.md section 4.

## Reviewers and their independence

| Reviewer | Family | Independence |
| --- | --- | --- |
| Claude (a separate agent, Claude Code). It could read the code and run host tests, in a scratch crate outside the repository. It could not edit the repository or boot QEMU, and it was not given the CHANGELOG, the roadmap, or earlier reviews | Same family as the authoring model | **Not independent**: it saw only the code, the design, and the method. It reviewed `ab02110` |
| gemini-3.8-flash (GitHub Copilot CLI, read-only: shell, write, and URL tools denied; approved by the maintainer for M6.9) | Different family (Google) | **Independent of the authoring model**, as M5.4's minimum asks. It had the same scope, threat model, and method, was not given the CHANGELOG, the roadmap, or earlier reviews, and reviewed `ab02110` alongside the Claude reviewer |

Both reviewers worked from one written method:

1. the attack surface: every message the broker accepts and every byte it reads from the gateway, and how each is checked;
2. redaction: each kind's matcher against its documented shape, near-misses, the cut, linear time;
3. the remote `GENERATE` end to end: context, redaction, write-back, the request body, `max_body`, the answer's parse, `NEXT`'s pieces, the stop;
4. grants and `check`: whether any table or manifest routes an agent to a provider, or to a model outside its grant;
5. tokens and `LIMIT`: charge, settlement, refund, overflow;
6. fallback: its conditions and its records;
7. `ORIGIN` and the remote event: encoding, parsing, the 64-byte cut, what the readers show;
8. limits and failure: panics, overflow, sessions, timeouts, restarts of the gateway, the inference service, or the broker.

Each finding had to quote code with `file:line` and give a trigger. The main session (Claude Code, which wrote the code) checked each finding against the code before fixing it. The Claude reviewer rated F1 and F2 Medium, F3–F6 Low, and I1 and I2 Info, and reproduced F1–F5 in a scratch crate. Gemini found G1 and G2, both Info; G2 is the Claude reviewer's I2. Gemini found the rest of what it checked sound.

## Findings fixed

| ID | Proposed severity | Finding | Fix and test |
| --- | --- | --- | --- |
| F1 | Medium | **A private key left unredacted when another match ran into its header.** Token bodies, JWT parts, and email domains take `-`, so `sk-` and 20 characters, an email address, or a JWT right before `-----BEGIN … PRIVATE KEY-----` swallowed the header, and the key's body was sent as text | Those runs stop before `-----BEGIN `, still in linear time. Host test with the reviewer's three inputs, and a fuzz of joined prompts whose output is redacted again and must hold no match |
| F2 | Medium | **A failed remote request cost the agent nothing.** The runtime refunded the whole charge for any reply but `Started`, so an answer the broker refused (too long, unparseable) gave back tokens the provider had spent; `init` sends no `LIMIT`, so the agent's budget was the only control | The charge is kept unless the broker refused before sending: given back for `BAD_REQUEST`, `VERSION`, `NO_ACCESS`, `BUSY`, `TOO_LARGE`, `NO_BUFFER`, `NO_MODEL`, `CONTEXT`, and `OVER_LIMIT`; kept for `ANSWER`, `TLS`, `TIMEOUT`, and any status that does not say whether the request left (`budgets::remote_failure_keeps`). Host test |
| F3 | Low | **The provider key could reach an agent or the trail past the gateway's strip.** The gateway strips the key's literal bytes; the broker then unescaped JSON strings and joined text blocks, so an escaped echo (`S…`, `\/`) came back whole, also as the model name in the record | The broker refuses an answer the gateway stripped anything from, and reads answers with a strict reader that refuses `\u` escapes of printable ASCII (except `<`, `>`, and `&`, which Go's encoder escapes) and `\/` in the fields it reads. Host tests. A key split across text blocks unescaped, or holding `<`, `>`, or `&`, is documented in section 4: only a provider that already holds the key can do it |
| F4 | Low | **`check` accepted a table where something other than the broker held gateway client 3,** which would give that entry the provider routes, with the key injected and no redaction | `Broken::Broker` refuses it in any table; `BrokenRemote::Secret` refuses a route of other clients injecting a provider route's secret. Host tests |
| F5 | Low | **A cut, or a match right after it, could turn a near-miss into a card in what was sent:** `pay 41111111111111110` cut one byte short, or a card number followed by a redacted token | A number ending at a match is checked again as ending there; a cut ending in a digit leaves out that whole number. Host tests, and the cut property test now redacts every output again and finds nothing |
| F6 | Low | **A token refund could land in a later minute's window,** cancelling another agent's charge there (from #118; remote calls widen the gap) | A refund goes only into the minute of its charge, at the runtime and at the broker. Host tests |
| G1 | Info | **The tail of the original prompt stayed in the runtime's buffer** after the shorter redacted prompt was written back. Nothing left Pharos: only the bytes written back are hashed | The broker zeroes the rest of the prompt. Host test |
| G2 (I2) | Info | **A provider's input token count was bounded only by `u32`,** and the runtime charges an excess past the budget, so a hostile provider could drain an agent's and its group's tokens | An input count over the bytes sent plus 64 refuses the answer, as broker.md's bounds say. Host test |

## Documented, not changed

- **I1 (Info):** a compromised broker can send the unredacted prompt and write back a redacted copy, and the `s` hash in the remote record then vouches for the copy; the gateway's own record holds only a short hash of what it sent, which nothing recomputes. broker.md section 4 lists it with how it could be closed: the runtime rebuilding the body with `provider::request` and comparing it with the gateway's intent hash.
- **F3's remaining case:** as above.

## Checked and found sound

- **The broker's surface:** every operation parsed and refused when bad; `RELEASE` and `LIMIT` only from `init`, client operations never from it; `ATTACH` only with a capability; a stale reply cannot land in a later call; the write-back checked for length on both sides.
- **The JSON reader:** repeated keys where keys are read (escaped equal keys included), depth 8, 60 KiB, UTF-8, lone or reversed surrogates, raw control characters, leading zeros, overflow, signs and fractions in numbers read, trailing bytes, the 64-key bound; 2 million mutated answers in both formats with no panic.
- **The adapters and `NEXT`:** only the documented fields read; output over `max_new` refused; the stop reasons mapped as documented; pieces cut on UTF-8 boundaries.
- **Redaction**, apart from F1 and F5: each rule against its shape, near-misses kept, linear time; 3 million fuzzed prompts.
- **Grants and routing:** models 32–63 need a grant; a model in no table is `NO_MODEL`; provider routes list the broker alone, `POST`, a literal path, unmarked.
- **Fallback:** only on a TLS failure, a timeout, or HTTP 429 or 5xx, only where the table names one, recorded with the failure; the original prompt stays on Pharos.
- **`ORIGIN` and the remote event:** strict encoding and parsing; the 64-byte cut keeps the route, the count, and the fallback whole; the dashboard and the report count fallbacks from `f<n>` and take tokens from the same attempt's `o` event.
- **Arithmetic and restarts:** saturating throughout; re-attach after `NO_BUFFER` at the gateway and the inference service; a broker restart leaves a FAILED record and no refund.

## Tests

- On the fixes, locally, 2026-12-01:
  - `scripts/check.sh` passed. Its Rust 1.91 minimum-version check was skipped because that toolchain is not installed.
  - Each fix's host test was seen to fail with the fix reverted.
  - QEMU: `broker` (3 runs), `vault`, `inference`, `agents`, `budgets`, `evidence`, `approval`, `services`, and `policy` passed; after the change keeping `TLS` and `TIMEOUT` charges, `broker` and `budgets` again.
- The Claude reviewer ran the host tests of `pharos-proto`, `pharos-services`, `pharos-dashboard`, `xtask`, and `pharos-programs` on `ab02110` (all passed), and reproduced F1–F5 in a scratch crate.
