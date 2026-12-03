# Security review: M6.10 tenants, durable channels, and the budget

- **Scope:** scale, isolation, and performance ([tenants.md](../architecture/tenants.md), D-042):
  - the tenant table and its checks (`pharos_services`: `tenants`, `tables`, `check`);
  - several runtimes and people's tenants in `trust`, and `stop tenant` (`bin/trust`, `pharos_programs::tenancy`);
  - durable channels and `MESSAGE_ACK` (`pharos_programs::channels`, `bin/agents`);
  - correlation, causation, and the depth budget (`pharos_programs::chain`);
  - the gateway's idempotency keys and the approved retry of an unknown outcome (`pharos_programs::gateway`, `tasks`, `bin/gateway`);
  - backpressure as a recorded pause (`pharos_programs::pause`);
  - per-tenant knowledge scopes (`pharos_programs::knowledge`);
  - `TCP_WAIT` (`net` v2 operation 14) and the TLS service's use of it (`bin/net`, `bin/tls`, `bin/proxy`, `pharos_programs::net::wait`; #389);
  - the benchmark harness (`xtask` `bench`) and the `tenants` and `channels` kernels.
- **Design under review:** tenants.md, D-042, agents.md, coordination.md, gateway.md, approval.md, tls.md, networking.md, and AGENTS.md sections 5 and 7.
- **Threat model:** five attackers, each alone:
  - a malicious agent in one tenant that wants anything of another tenant: its endpoints, badges, store paths, knowledge scopes, channels, tasks, budgets, idempotency keys, approvals, or the shared audit trail;
  - a compromised tenant runtime, and what it reaches beyond its tenant;
  - a person at the trusted console with rights over one tenant only;
  - a table author whose table `check` accepts;
  - a hostile peer, or a compromised network service, on the `TCP_WAIT` path into the TLS service.

  An attacker wins in any of these cases:
  - any access to, or exhaustion of, another tenant's resources;
  - `check` accepts a table that shares an endpoint, badge, path, or scope across tenants;
  - a durable message is lost, duplicated past its ack, or delivered to the wrong agent, or one agent acks another's;
  - correlation, causation, or depth is forged, or the depth budget is bypassed;
  - an action runs twice through an idempotency key, one client uses another's key or outcome, or an unknown outcome is retried without approval;
  - a pause stalls another tenant or never ends;
  - `TCP_WAIT` leaks another client's news, or lets the network service act on the TLS service with any authority beyond answering;
  - hostile input causes a panic, an overflow, or a leaked handle.

  Known and accepted (tenants.md section 4): stops are anyone's, across tenants (D-029); every runtime holds the device-wide `EvidenceHash` key; the depth budget and the keys cover only channels, subtasks, and the same task.
- **Dates:** 2026-12-03, milestone M6.10. Code under review: `main` at `738dd31` (#378–#385, #387, #389).
- **Status:** **signed off by the maintainer on 2026-12-03** (the M6.10 gate, #386), with the severities as proposed, R1–R9, R13, R14, and G1 fixed in `1e991c7`, and R10–R12 documented. The throwaway branch `negative/385-shared-agents-endpoint` is kept, not merged.
  - CI: passed on `main` at `738dd31` (run 47098897440). The throwaway branch `negative/385-shared-agents-endpoint` (`c4ccf51`), which gives every tenant's runtime tenant 0's agents endpoint, failed CI (run 47105180314): 9 of `pharos-services`' `tenants` host tests and `every_table_keeps_the_rules` failed, in the host test job and the Rust 1.91 job, and the `tenants` kernel timed out after 300 s with `agents-1` and `agents-2` holding `Endpoint(Agents(0))` in its boot audit. Every other kernel passed.
  - Fixed: R1–R9, R13, R14, and Gemini's G1 (R1).
  - Documented: R10–R12, in tenants.md section 4.

## Reviewers and their independence

| Reviewer | Family | Independence |
| --- | --- | --- |
| Claude (a separate agent, Claude Code). It could read the code and run host tests, in a scratch crate outside the repository. It could not edit the repository or boot QEMU, and it was not given the CHANGELOG, the roadmap, or earlier reviews | Same family as the authoring model | **Not independent**: it saw only the code, the design, and the method. It reviewed `738dd31` |
| gemini-3.8-flash (GitHub Copilot CLI, read-only: shell, write, and URL tools denied; approved by the maintainer for M6.10) | Different family (Google) | **Independent of the authoring model**, as M5.4's minimum asks. It had the same scope, threat model, and method, was not given the CHANGELOG, the roadmap, earlier reviews, or the Claude reviewer's findings, and reviewed `738dd31` after the Claude reviewer had finished. Its method's step 8 named "what badge the TLS service sees on the answer to its own call", written after the Claude reviewer's R1 was known, so its G1 confirms R1 and is not an unprompted finding |

Both reviewers worked from one written method:

1. the attack surface: every new or changed request each service accepts, and its checks;
2. tenant isolation in the tables and `check`;
3. `trust` and `stop tenant`;
4. durable channels and `MESSAGE_ACK`;
5. correlation, causation, and depth;
6. idempotency keys and approved retries;
7. the backpressure pause;
8. `TCP_WAIT` in the network, TLS, and proxy services;
9. limits and failure.

Each finding had to quote code with `file:line` and give a trigger. The main session (Claude Code, which wrote the code) checked R1, R2, R3, R7, and R8 against the code before fixing. The Claude reviewer rated R1 High, R2 Medium, R3–R8 Low, and R9–R14 Info, and reproduced R2–R4 and part of R1 in a scratch crate. Gemini found G1 (R1), High, and found the rest of what it checked sound.

## Findings fixed

| ID | Proposed severity | Finding | Fix and test |
| --- | --- | --- | --- |
| R1 (G1) | High | **The network service could act as `init` at the TLS service.** Since #389 the TLS service waits with a `TCP_WAIT` call whose reply endpoint is its own, and the one-shot reply derived from its unbadged `SEND` carried badge 0, `init`'s. A reply carrying any capability was not taken for the network service's answer and reached the request handler, which accepts `ALLOW` with badge 0: a compromised network service could set any client's destination, including the gateway's, with the route's secret header sent there | The TLS service's own `SEND` has `tls::OWN_BADGE` (0x100, no client's and not `init`'s); every message with it is the network service's answer, a capability it carries is deleted, and the handler drops it. `check` refuses a table where that `SEND` lacks the badge or another entry holds it (`Broken::TlsBadge`). Host tests `the_tls_service_s_own_send_carries_its_own_badge` and `net::wait::tests::only_the_network_service_s_answer_carries_the_own_badge` |
| R2 | Medium | **A tenant 1–3 runtime could fill the audit trail every tenant shares**: every runtime was exempt from the audit service's rate limit, so one tenant could make every tenant's intents fail closed until a rotation | Only tenant 0's runtime stays exempt with the trusted base; tenants 1–3's runtimes have a rate slot each. Host test `the_trusted_base_is_not_limited` |
| R3 | Low | **The gateway's approvals were shared across tenants**: four slots in all, an approval of the same bytes by another client replaced the first, and a client the route does not list could be approved | Slots are counted per client, replaced only for the same client, and `NOT_FOUND` for a client the route does not list. Host test `an_approval_lets_one_request_with_its_bytes_go_once`, each part reverted alone seen to fail |
| R4 | Low | **`check` accepted an entry holding `SEND` on several tenants' runtime endpoints, with any badge**, bridging tenants or impersonating an agent slot | An entry other than a runtime may hold `SEND` on one tenant's agents endpoint at most, with a control client's badge or the bridge's. Host tests `another_entry_is_a_control_client_of_one_runtime_at_most` and `the_table_s_runtime_badges_are_the_runtime_s` |
| R5 | Low | **The gateway passed the runtime's idempotency key to the server unchanged**, so a client sharing a route could present another's key | The server gets the first 16 bytes of SHA-256 over the gateway client and the key (`gateway::server_key`). Host test `the_request_carries_the_secret_and_the_body`; the `approval` kernel's runner check reads the bound key |
| R6 | Low | **`trust` had one console-line limit for every runtime**, so one tenant's lines could push another's prompts off the console | One limit per tenant (`tenancy::Lines`). Host test `each_tenant_s_runtime_lines_have_their_own_rate` |
| R7 | Low | **`OWNER` kept a name as an owner whatever the answer**, so a runtime could pin another tenant's people or fill the owner list | Kept only on a yes (`tenancy::owner_answer`). Host test `only_an_owner_of_the_runtime_s_tenant_is_kept` |
| R8 | Low | **`person remove` skipped the tenant check when the store could not be read** | Refused unless the person was read (`tenancy::removal`). Host test `a_person_not_read_is_not_removed` |
| R9 | Info | **Anyone logged in could page any tenant's asks** with `more` and `show` | Only the ask's tenant's people (`tenancy::may_see`); an ask's first page is still written when it arrives. Host test `an_ask_is_shown_only_to_its_tenant_s_people` |
| R13 | Info | **A `TCP_WAIT` wake-up could be lost** when the client's own read or write and new data or room fell in one pass of the network service's loop (from #389) | The state after the client's own read or write is the base for news (`wait::acted`). Host test `what_comes_after_the_client_s_own_doing_is_news` |
| R14 | Info | **Records that do not decode counted against `MAX_UNACKED` and were never delivered**, so eight could wedge a channel | They are taken as acknowledged when they lead the channel or follow the acknowledged message, never on a stale channel (`Channel::skip_undecoded`). Host test `records_that_do_not_decode_never_wedge_a_channel` |

## Documented, not changed

- **R10 (Info):** stops are anyone's, across tenants: a person of one tenant, or no one logged in, can stop another tenant (D-029, an availability choice).
- **R11 (Info):** every runtime holds the device-wide `EvidenceHash` key, so a runtime with trail access could confirm guesses of another tenant's prompts.
- **R12 (Info):** the depth budget and the idempotency keys cover channels, subtasks, and the same task; depth resets through knowledge, files, or a new task, and differing bytes get a new key.

## Checked and found sound

- **The attack surface:** `MESSAGE_ACK`, `APPEND_BUFFER`, a request's key, and `TCP_WAIT` parsed and bounded; `trust`'s runtime requests range-checked; knowledge reads masked by tenant and `PUT` checked; store namespaces cannot alias.
- **Tables and `check`**, apart from R4: a runtime holds only its tenant's; store badges matched; `INCOMING` tenant 0's only; process and handle counts consistent with `init`.
- **`trust`**, apart from R6–R9: each runtime request uses only its badge's tenant; answers, approvals, and `revoke` go through the tenant; `stop all` stops every runtime first.
- **Durable channels**, apart from R14: sender and receiver set by the runtime; acks bounded by what was delivered; the ack written before segments are deleted; a lost append answer reloads the channel.
- **Correlation and depth:** set by the runtime only, bounded, persisted, and checked for subtasks.
- **Idempotency keys**, apart from R5: begun before sending, ended only on an answer; a repeat of a begun key asks for a retry approval; keys include the tenant.
- **The pause:** bounded by `INFER_US` or the attempt's end; recorded; within one tenant's runtime.
- **`TCP_WAIT`**, apart from R1 and R13: news only to the connection's owner; one kept reply per client, a replaced one deleted; the proxy's refusal falls back to polling; the TLS service's `SEND` has no `GRANT`.
- **Limits:** saturating arithmetic; the new codecs refuse truncated input.

## Tests

- On the fixes, locally, 2026-12-03:
  - `scripts/check.sh` passed. Its Rust 1.91 minimum-version check was skipped because that toolchain is not installed.
  - Each fix's host test was seen to fail with the fix reverted.
  - QEMU: `tls`, `tls_norandom`, `network`, `vault`, `approval`, `tenants`, `trust`, `agents`, `channels`, `audit`, `broker`, and `system` passed.
  - Not tested on their own: the calls in `bin/trust`, `bin/tls`, and `bin/net` to the tested functions; no kernel reaches those cases.
- The Claude reviewer ran the host tests of `pharos-services`, `pharos-proto`, `pharos-store`, and `pharos-programs` on `738dd31` (all passed), and reproduced R2–R4 and part of R1 in a scratch crate.
