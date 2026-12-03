# The model broker

## 1. Status

- **Design:** **Accepted**: approved by the maintainer on 2026-11-30, with each open question decided as recommended (section 7) (#365). It follows [D-041](../project/decision-log.md#d-041-model-broker) (accepted 2026-11-30): an unprivileged `broker` speaks `inference` v1 to the runtime in place of the inference service, passing local models on and sending remote ones, from a compiled table, through the gateway.
- **Implementation:** the broker for local models is **implemented** (#366): the endpoint `Ep::Broker` (receiver `broker`), the program `user/programs/src/bin/broker.rs` with its host-tested part `pharos_programs::broker`, the `broker` table (argument 15, routes empty) and test kernel, `init` sending the broker `RELEASE` and checking its health, and the `check` rules below that apply without remote models. The JSON reader `pharos_proto::json` and the provider adapters `pharos_programs::provider` are **implemented** (#367), host-tested, and not yet used by the broker (#369 wires them in). Redaction, `pharos_programs::redact`, is **implemented** (#368). The remote model table, `check`'s rules for it, a remote `GENERATE` (redaction, the request through the gateway, the answer parsed and held), fallback, `ORIGIN`, remote tokens and `LIMIT`, the `remote` record, and the dashboard's and the evidence report's reading of it are **implemented** (#369), host-tested. The mock provider and the `broker` kernel's remote cases are **implemented** (#370): table 15's remote models and routes, the only ones in any table until #393, against `scripts/vault-test-server.py` (*As built (#370)*); *since #393*, the `demo` table (argument 17, [phase-6-gate.md](../project/phase-6-gate.md) item 1) has one more, model 36 (`mock-obeys-injection`, Chat format, no fallback) on its route `model` (`POST /v1/demo/chat/completions` on the same mock provider, with its own key, `provider-key`, since a provider's key is its routes' alone), a worst-case stand-in that obeys injected instructions, **implemented** and host-tested; the kernel that runs it is #394's; the M6.9 review's findings are **implemented** ([review-m6.9-broker.md](../security/review-m6.9-broker.md)); the gate passed on 2026-12-01 (#371). Grants name models 1 to 63 since #373 (`permission::MAX_MODEL` 63, the manifests' and policies' `models` and `ask_models` a 64-bit mask), so a manifest or policy can grant a remote model and a record naming one parses; #369 found the gap (*As built (#369)*).
- *As built (#366):*
  - **Badges:** the broker is gateway client 3 (`GATEWAY_BROKER`; `GATEWAY_CLIENTS` is now 3) and inference client 4 (`INFER_BROKER`); the runtime is the broker's client 1 (`BROKER_RUNTIME`), at its handle 5, where it held the inference service, so the runtime's code is unchanged. `trust`'s approvals badge at the gateway moved from 3 to 4 (`GATEWAY_TRUST = GATEWAY_CLIENTS + 1`), as the design gave client 3 to the broker while `trust` held badge 3 ([approval.md](approval.md)). *Since #378 ([tenants.md](tenants.md)):* `GATEWAY_CLIENTS` is 6 (tenants 1–3's runtimes are clients 4–6) and `GATEWAY_TRUST` 7; tenants 1–3's runtimes are broker clients 3–5, and `MAX_CLIENTS` is 6.
  - **`check`:** `Broken::Broker` refuses a table with a broker where the runtime holds `SEND` on the inference service, or none on the broker, or where any entry but the broker holds `SEND` on the inference service; `BrokenRoute::Broker` refuses any route listing client 3, since no remote model exists yet (the design's rule, with an empty remote table). The remote table's own rules come with #369.
  - **Sessions:** the broker numbers its own sessions and maps each to the service's; at most one runs (as at the service). When one ends (a `NEXT` that ends or is refused, a `CANCEL`), the broker asks the service for its `RESULT` and keeps it per client, as the service does: at the service every session is the broker's, so its one record would otherwise be replaced by another client's session (M3.2 review F1).
  - **Bounds and timeouts:** a `GENERATE` is checked in the service's order (model, sizes, the client's buffer) before the prompt is copied into the broker's own 64 KiB buffer, attached read-only at the service. Each forwarded call waits a second less than the client (`GENERATE` 59 s, `NEXT`, `CANCEL`, and `RESULT` 9 s, `INFO` 1 s); a service that does not answer is `BUSY`, any other failure `INTERNAL`. A restarted service answers `NO_BUFFER`: the broker attaches its buffer again and asks once more. Replies are non-blocking. `init`'s health window for the broker is the runtime's (180 s).
  - **`RELEASE` and `LIMIT`:** `init` sends the broker `RELEASE` for an ended client's badge, as it does the store and the inference service; the broker frees its buffer, forgets its records, and cancels a running session at the service. `init` sends no `LIMIT` in any table today (inference.md), so nothing is routed: a `LIMIT` from `init` to the broker is `BAD_REQUEST` until #369 keeps remote models' limits there, and a local model's limit, if a table sets one, goes to the inference service for the broker's badge, as the design says. From a client, both are `NO_ACCESS`.
  - **`INFO`:** the service's own answer (its local models), or the broker's with no models if the service does not answer within 1 s.
- *As built (#367):*
  - **`pharos_proto::json`:** `Reader::new` (at most `MAX_INPUT`, 60 KiB, and UTF-8), then `object`, `key`, `array`, `item`, `string`, `number`, `peek`, `skip`, and `end`; nesting at most `MAX_DEPTH` (8). Strings take JSON's escapes, `\uXXXX` with surrogates only as pairs; a raw control character is refused, an escaped one is not (`\n` is text). A number read is a `u64`; a skipped one may have a sign, a fraction, or an exponent, by JSON's grammar, since providers' extra fields have them (a GPU host's `timings`). One bound beyond the design: an object whose keys are read holds at most `MAX_KEYS` (64), so finding a repeated key costs at most 64 passes over the answer (without it, a 60 KiB object of distinct keys took 10 s in a debug build); a skipped object's keys are neither counted nor checked for repeats. `write_string` escapes a string for a request.
  - **`pharos_programs::provider`:** `request(model, prompt, max_new, out)` builds the body, the same for both formats (`{"model":…,"max_tokens":…,"messages":[{"role":"user","content":…}]}`; streaming is off by default in both APIs, so it is not named), into `out` cut to the route's `max_body`: `TooLarge` if it does not fit, `MaxNew` for 0 or over 2,048, `Prompt` for a prompt that is not UTF-8 (a JSON string cannot hold it), `Model` for a bad name. `parse(format, body, max_new)` answers an `Answer` (the model, the text, the stop, the token counts) or `Refused`. The model name is 1 to 64 bytes of printable ASCII without a space, as it goes into a space-separated record. Chat's `content: null` is empty text. Each count must be a `u32`.
- *As built (#369):*
  - **The table:** `pharos_services::remote_models(arg)` beside `routes(arg)`, entries `RemoteModel { number, route, model, format, context, max_new, fallback }` with `Format::{Messages, Chat}`; table 15 had none until #370 added the mock provider's. The broker now runs with the table's argument (15) and reads both by it.
  - **`check`:** `check_routes` refuses a route listing client 3 unless it lists it alone, is `POST` on a literal path (no `*`, no query: the broker sends the route's path itself) and is unmarked (`BrokenRoute::Broker`, replacing #366's blanket refusal). `check_remote(models, routes)` refuses a number outside 32–63 or given twice, a route the table lacks or one not listing client 3, a provider model name that is not 1 to 64 visible ASCII bytes, a `max_new` of 0 or over 2,048 or a context with no room beside it, a fallback outside 1–31, and a route listing client 3 that no model names (`BrokenRemote`); a host test checks every table. Beyond the design: the name, size, and literal-path rules, and `Broken::Broker` now also refuses a broker whose argument is not the table's routes'.
  - **A remote `GENERATE`:** admitted in the service's order (model, sizes, the client's buffer), then `CONTEXT` if `max_new` is over the entry's or the prompt's bytes and `max_new` exceed its context. One session at a time in the broker: any `GENERATE` while a remote session runs, or a remote one while any runs, is `BUSY`; a session with no `NEXT` for 10 s is ended first, as the service drops it. The prompt is redacted into a private copy bounded by the context less `max_new` (at most 64 KiB), the body built into the route's `max_body` (`TOO_LARGE` over it; `BAD_REQUEST` for a prompt that is not UTF-8), and the redacted prompt written back into the client's buffer before sending. The path and body go in the broker's 64 KiB gateway buffer, attached at start when the table has remote models and again on `NO_BUFFER`; the request waits the gateway's `WAIT_US` (35 s), within the client's 60 s. The text is held and given by `NEXT` 240 bytes at a time, cut back to a UTF-8 character's start, with the stop on the last piece (an empty text is one `NEXT` with the stop).
  - **Failures:** the inference interface gains `NOT_FOUND` (7) and the gateway's own codes `NO_SECRET` (40), `TLS` (41), `ANSWER` (42), `NO_AUDIT` (43), and `TIMEOUT` (44). A request that fails with no fallback answers the gateway's bare status; an HTTP status other than 200 (and not a fallback's) or a body the adapter refuses is `ANSWER`; a gateway call that times out counts as `TIMEOUT`, any other failure to reach it `INTERNAL`.
  - **Fallback:** on `TLS`, `TIMEOUT`, or HTTP 429 or 5xx, with a `fallback`, the original prompt goes to the local model through the broker's buffer at the service, waiting only what is left of the 59 s (`BUSY` under 1 s). Its `ORIGIN` has no model, token counts of 0 (the provider reported none; the local model's are in `RESULT`), and `Fallback { model, status, http }`.
  - **`RESULT` and `ORIGIN`:** a remote session's record has a zero SHA-256 and engine version, the provider's counts and stop, and the request's time as `generate_us`; one cancelled before its text was all taken stops `cancelled`. `ORIGIN` (7) is `[OK, route, model, input, output, key, token, card, email, sent, fallback model, gateway status, http]` (`pharos_proto::infer::Origin`), `sent` the redacted prompt's bytes written back (0 if the client's buffer is not writable); `BUSY` while running, `NOT_FOUND` for a local model's session, `NO_SESSION` otherwise, `NO_ACCESS` from `init`.
  - **`LIMIT`:** from `init`, kept per client badge (at most 8, `TOO_LARGE` beyond; from a client `NO_ACCESS`): the prompt's bytes plus 64 within the longest prompt, and with `max_new` within the minute's tokens, else `OVER_LIMIT`; settled by the provider's input and output counts. A fallback, a request refused before it was sent, or a provider failure gives the charge back; an unparseable answer, or a failure after the request may have reached the provider, keeps it. `init` still sends no `LIMIT` in any table. *Since #383 ([tenants.md](tenants.md#backpressure-as-a-pause)):* the runtime pauses an agent's `INFER` that the broker answers `BUSY` or `OVER_LIMIT`, under its one `infer` intent and charge, and asks again every 50 ms for at most 60 s; the broker's answers are unchanged.
  - **The runtime:** attaches its prompt buffer `READ | WRITE` (the inference service maps it read-only as before). For a model from 32 it charges the prompt's bytes plus 64 plus `max_new` (`budgets::prompt_charge`) and settles by the reported input count (`budgets::settle`): the rest refunded, or a count over the charge charged past the budget (`Usage::spent_tokens`); the count itself is the `o` record's input count, which is how the overrun is recorded (the 64-byte detail has no room for more).
  - **The record:** after the `o` event, the runtime asks `ORIGIN` and writes one more `infer` event with the model's permission: `remote <route> <model> r<count>[ f<n>] s<hex>` (`pharos_programs::evidence::remote_detail`), `-` for the model on a fallback, `s` the HMAC (tag `s`) of the `sent` bytes it reads back from its buffer. It is written without `s` when the runtime has no `EvidenceHash` key, and as `no origin`, failed, when `ORIGIN` does not answer. Cut to 64 bytes by `policy::fit`, the model first, to `~` at least, then the end: with a route of 32 bytes the hash is cut short; the route, the count, and the fallback stay whole. `pharos_proto::infer::RemoteEvent` reads it.
  - **Dashboard and report:** the dashboard's "Remote models" tables and the report's "Remote models" table give calls, fallbacks, redactions, and the provider's tokens by agent, owner, and model, each `remote` event taking the tokens of the runtime's `infer` event just before it for the same attempt; a fallback's are the local model's and not counted. The OTLP export adds `pharos.remote.route`, `pharos.remote.model`, `pharos.remote.redactions`, and `pharos.remote.fallback` (not `gen_ai.response.model`: the export uses only GenAI names checked against v0.1.0).
  - **The gap found:** `Permission::Model` is valid for 1 to 31, and manifests and policies keep `models` as a 32-bit mask (`manifest::MAX_MODEL` 31), against "Grants are unchanged" above: no agent can be granted 32–63, and the audit service and the tools refuse a record naming one. The runtime's remote path is built and host-tested but unreachable until a change widens them (wire, text, and masks), which #370's remote cases need. **Fixed by #373:** `permission::MAX_MODEL` (and `manifest::MAX_MODEL`, now the same constant) is 63, and `models` and `ask_models` are `u64` masks in manifests, compiled entries, policies, the runtime's limits, and `Grants::new`; the runtime's `askable` takes 1 to 63. No wire format changed: a permission carries its model in one byte, and manifests and policies are text, so a manifest, a signed bundle, or a trail that names only models 1 to 31 reads and encodes byte for byte as before. `trust`'s policy diff shows a model from 32 granted as a widening, like any model.
  - **Pages:** `BROKER_LIMIT` 256 to 384 for the gateway buffer and a remote request's copies; 416 since #378, for two more clients' buffers.
- *As built (#370):*
  - **The mock provider:** `scripts/vault-test-server.py` serves `POST /v1/messages` (the key in `x-api-key`, as Anthropic's API takes it) and `POST /v1/chat/completions` (`Authorization: Bearer`), each answering `200` with a fixed text, model, and token counts in its format (`pharos_services::MOCK_MESSAGES`, `mock-1`, 42 and 7; `MOCK_CHAT`, `mock-2`, 40 and 6; the script holds the same values), and `POST /v1/down`, `503`; a wrong header is `401`. Each request is logged as `POST <path> auth=<ok|wrong> body <body>`, the body whole with non-ASCII and control bytes escaped so one line holds one request, never a header. The reported model names are short so the runtime's `remote` record keeps them whole beside the 33-byte HMAC.
  - **Table 15:** routes `messages`, `chat`, and `down` (`POST`, literal paths, client 3 alone, unmarked, the test secret from the vault as other test routes take it, `max_body` and `max_answer` 4 KiB, the `vault` kernel's destination); remote models 32 (`messages`, Messages), 33 (`chat`, Chat), 34 (`down`, Chat, fallback 2), and 35 (`messages` again, granted to no agent), each with a context of 2,048 and `max_new` 64. `check` holds them (a host test also counts them).
  - **Grants:** the runtime in table 15 runs a new policy table 7: `worker` as in table 1, and `remoter` (`bin/testagent`, one attempt, 60 s progress, 180 s task), whose manifest and entry grant models 2, 32, 33, 34, and 40, not 35. A second agent and table, so `worker`'s manifest, which other kernels share, keeps `models = 2`.
  - **The kernel's cases:** `testagent`'s `remote`: 35 is the runtime's `NO_ACCESS`, recorded `no grant`; 40, granted but in neither table, reaches the broker and is its `NO_MODEL` (model 35 is not the "neither table" case, as the runtime refuses it first); 32's prompt holds seven obviously fake secrets of the four kinds (`pharos_services::BROKER_PLANTED`: a PEM private key, an `sk-ant-` key, an `AKIA` key, a `ghp_` token, an unsigned JWT, the `4111…` test card, an `example.com` address) and gets the mock's text, and 33 too; 34 gives exactly model 2's text for the same prompt (`hello hello`, 20 tokens, within the test model's context of 64). `inferclient` 6 now asks 40 and 63 for `NO_MODEL`, as 32 is a remote model. The provider's key is checked absent from the agent's texts (by the agent), the console (by the kernel and the runner), the trail, and the mock's log (by the runner).
  - **The runner's checks** (`broker_audit`): one request on each route with the right header; the Messages body holds each kind's marker and no planted secret, nor any part of one of four bytes or more split at spaces, dots, `@`, and newlines; the trail holds `remoter`'s start with owner `admin`, and, for each remote call, the `o` event with the provider's tokens immediately before its `remote` event (`r7` for 32, `r0` and `f2` for 34), and the gateway's request on each route as client 3. "Per agent and owner" is checked in the trail the dashboard and the report read (the start record's owner and the events' agent and attempt); their tables are host-tested (#369).
  - **Redaction off:** with `redact` made a no-op, the kernel itself passes (the agent cannot see what left) and the runner fails it: "the Messages prompt has no [redacted key]", the body with every planted secret in it. CI's throwaway branch (the design's "Testing" row) is the gate's (#371).
  - **CI:** the kernel is in the suite already; the runner now starts the test server for it, as for `vault`, `approval`, and `bridge` (Python 3's standard library, on every runner). No new dependency.
- *As built (#368):*
  - **`pharos_programs::redact`:** `redact(prompt, out) -> Redacted` writes the redacted prompt into `out`, whose length is the bound (the context), and answers the bytes written, the `Counts` of each kind in the whole prompt (`key`, `token`, `card`, `email`; `total()` for the record's `r<count>`), and whether it was cut. `Kind::marker()` is the fixed text, `[redacted <kind>]`.
  - **The cut:** the whole prompt is redacted first and only then cut, so the output is always a prefix of the uncut redacted prompt: a marker that does not fit is left out whole, and plain text is cut on a UTF-8 character's boundary (every rule matches ASCII alone, so a UTF-8 prompt stays UTF-8). No part of a match is left, as every match is already a marker.
  - **Decisions the design left open:** a private-key header with no matching `-----END <label>-----`, or a malformed header (no closing dashes on its line within 64 bytes), is redacted to the end of the prompt; a label *holding* `PRIVATE KEY` counts, not only one ending with it, so PGP's `PRIVATE KEY BLOCK` is a key. `ghp_`, `gho_`, `ghs_`, `ghu_`, and `github_pat_` need at least 20 more of `A-Za-z0-9_-` (as `sk-`; GitHub's own are 36 and 82), `xox[abprs]-` at least 10; every token body is greedy, so two tokens back to back are one match. Tokens may start inside a word (`xsk-…`): a false match costs a word, a missed one a secret, so a kebab-case word with 20 characters after an `sk-` is redacted too. A JWT's first part is at least 10 characters (the shortest JSON header), its second at least 1, its third may be empty (an unsigned token). A card starts at a digit that follows no letter or digit; a candidate ends at a separator or where no letter or digit follows, so 20 joined digits are no card; once one passes Luhn, the rest of its spaced or dashed number is redacted with it, so a card behind a shorter number (`12345 4111 …`) or before an expiry is not left in part, and two cards one space apart count once. An email's local part is RFC 5321's atom characters and dots (no quoted forms), its domain letters, digits, hyphens, and dots, holding a dot after its first character; trailing dots and hyphens end a sentence, not the domain; address literals are not matched.
  - **Linear time:** a failed attempt reads a bounded number of bytes (a token less than its least body, a card at most 20 digits, a PEM header at most 64), a JWT that failed is not tried again from inside the same first part, an email is tried only at an `@` and reads back no further than the last match, and a match consumes what it read. 64 KiB of `@`, of `-----BEGIN` and a space, of `eyJ`, of `1` and a space, or of `sk-` each finish in milliseconds in a debug build; with the JWT rule's memory removed, `eyJ` repeated took 4.5 s.
- *As built (M6.9 review):*
  - **F1, a key behind another match:** a token's body, a JWT's parts, and an email's domain all take `-`, so `sk-…-----BEGIN RSA PRIVATE KEY-----…`, `user@example.com-----BEGIN …`, or an unsigned JWT's empty third part ran on into the header, the key rule never saw it, and the key's body was sent. Every run now stops before `-----BEGIN` and a space (one look ahead at a `-`, still linear), so a private key is redacted whatever precedes it; the token or address before it is still one if long enough.
  - **F5, a card made by the cut or a marker:** a card candidate ends where no letter or digit follows, so `41111111111111110` (no card) cut one byte short was sent as `4111111111111111`, and `4111111111111111sk-…` was sent as `4111111111111111[redacted token]`. A number that a match ends is now checked again as if it ended there, and redacted as a card if one passes Luhn (at most 19 starts, each at most 20 digits); a cut that ends in a digit leaves that whole spaced or dashed number out. What is sent holds no match of its own: the cut property test and a new fuzz test of joined secrets redact each output again and find nothing.
  - **F2, the runtime's charge for a failed remote request:** it refunded the whole charge for any failed `GENERATE`, so a provider that did the work and answered something refused cost the agent nothing. For a model from 32 the runtime now keeps the whole charge unless the status says nothing was sent (`budgets::remote_failure_keeps`): given back for `BAD_REQUEST`, `VERSION`, `NO_ACCESS`, `BUSY`, `TOO_LARGE`, `NO_BUFFER`, `NO_MODEL`, `CONTEXT`, and `OVER_LIMIT`; kept for `ANSWER`, `TLS`, `TIMEOUT`, `NO_SECRET`, `NO_AUDIT`, `INTERNAL`, any other status, and no reply. The status alone does not say whether `TLS`, `TIMEOUT`, `NO_SECRET`, `NO_AUDIT`, or `INTERNAL` came before or after sending, so the runtime keeps those (the conservative side); likewise an HTTP 429 or 5xx with no fallback is `ANSWER` to the runtime and kept, where the broker gives its own per-minute charge back.
  - **F6, a refund into the wrong minute** (predates M6.9, #118): `Window::refund` took from whatever minute was current, so a session ending after the minute rolled took its refund from the new minute's charges. It now takes the charge's time and gives back only within the minute that charge counted in; the runtime keeps each session's charge time, and the broker's `Limits::settle` passes the request's start.
  - **F3, the key in an answer:** the gateway strips only the key as it appears in the raw body, and the broker then unescapes the strings it reads. The broker now refuses, as `ANSWER` with the charge kept, an answer the gateway reported anything stripped from (`broker::answered`: HTTP 200 and `stripped` 0), and reads answers with a strict reader (`json::Reader::strict`, `Fault::Disguised`): a string read (the text, the model, the block types, the stop reason, the keys) may not use `\/`, nor a `\u` escape for a character from U+0020 to U+007E other than `<`, `>`, and `&`, which Go's JSON encoder writes so (a GPU host's server may be written in Go); skipped fields are not checked. The reader's default is unchanged for other users. The rest is an accepted limit (section 4).
  - **F4, gateway client 3:** `check` let an entry other than the broker hold `SEND` on the gateway as client 3, which sends on the providers' routes with the key and no redaction. `Broken::Broker` now refuses that in any table, and `check_remote` refuses a route not listing client 3 that injects a provider route's secret (`BrokenRemote::Secret`).
  - **G2, input tokens:** a provider's input count was bounded only by `u32`, so a hostile provider could exhaust an agent's budget through the runtime's overrun charge. `provider::parse` now takes the request's own bound, the redacted prompt's bytes sent plus 64 (`broker::max_input`), and refuses a count over it (`Refused::Tokens`, so `ANSWER`), as "Bounds" below says.
  - **G1, the write-back:** the redacted prompt was written over the start of the client's buffer, leaving the tail of a longer original after it. The broker now writes zeros over the rest of the original (`broker::write_back`). Nothing leaked before (the runtime hashes only `sent` bytes); this is hygiene.

## 2. Context

What exists at M6.8 (checked at `2b64ebb`):

- **The inference service** ([inference.md](inference.md)): `inference` v1, `GENERATE` (model, maximum new tokens, a prompt of at most 64 KiB in an attached buffer; it answers a session and the prompt's token count), `NEXT` (at most 240 bytes of text a step, and whether it ended), `CANCEL`, `RESULT` (the model's SHA-256, engine version, settings, token counts, stop reason, times), and `LIMIT` from `init` (tokens a minute per client badge). `GENERATE_US` is 60 s.
- **The runtime's side** (`agents.rs`, `Request::Infer`): it checks `Permission::Model(n)`, copies the prompt out of the agent's buffer into its own buffer attached to the service, charges the prompt's bytes plus the maximum new tokens to `budget.tokens`, records the `infer` intent with the prompt's HMAC (D-040), and refunds what the service's token count leaves unused. At the session's end it records the outcome with the output's HMAC and the token counts.
- **The gateway** ([gateway.md](gateway.md)): HTTPS on compiled routes, the secret injected from the vault, request bodies and answers at most 60 KiB (`MAX_ROUTE_BYTES`), a request at most 30 s (`TIMEOUT_US`), clients the runtime (1) and `evidence` (2) (`GATEWAY_CLIENTS`). A route carries fixed headers.
- **JSON on Pharos:** only the tool-call parser (`pharos_proto::tool`), one flat object of at most 1 KiB. A provider's answer is nested and larger.
- **Providers** (D-041's evidence): Anthropic's Messages API and the OpenAI-style chat completions. Each answers once, in one JSON body naming the model that answered and the tokens used.

## 3. Design

### Overview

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
flowchart TB
    agent["<b>agent</b>"]
    runtime["<b>agent runtime</b><br/>grants · budgets"]
    broker["<b>broker</b><br/>redacts remote prompts"]
    infer["<b>infer</b><br/>local models"]
    gateway["<b>gateway · vault</b><br/>compiled routes"]
    provider["<b>provider</b><br/>or GPU host"]

    agent -->|"INFER"| runtime
    runtime -->|"client 1"| broker
    broker -->|"local · 4"| infer
    broker -->|"remote · 3"| gateway
    gateway -->|"HTTPS"| provider
    classDef service fill:#1f4e79,color:#fff,stroke:#163a5c,stroke-width:1px
    classDef untrusted fill:#ef6c00,color:#fff,stroke:#b35200,stroke-width:1px
    classDef external fill:#757575,color:#fff,stroke:#525252,stroke-width:1px

    class runtime,broker,infer,gateway service
    class agent untrusted
    class provider external
    linkStyle default stroke-width:1.5px
```

- **The broker** is an unprivileged daemon. It holds: the console, `init`'s report endpoint, `RECEIVE` on a new endpoint `Broker`, `SEND` on the inference service (its only client there), and `SEND` on the gateway as client 3. No store, no key, no audit client, no capability of any agent.
- **The runtime** holds `SEND` on `Broker` in place of `SEND` on the inference service, in every table that has a broker; in a table without one, nothing changes. The runtime's requests, grants, budgets, and records are as today, plus one operation (below).
- **Tables:** the broker runs in a new `broker` table (argument 15) and its routes. Whether the release's boot table runs a broker with no remote models is open question 1.

### Models

- **Local models** keep their numbers (1 and 2, below 32). The broker passes `GENERATE`, `NEXT`, `CANCEL`, and `RESULT` for them to the inference service unchanged, mapping its own session numbers to the service's.
- **Remote models** are a compiled table, `pharos_services::remote_models(arg)`, beside the routes:

  | Field | Meaning |
  | --- | --- |
  | `number` | 32–63; refused at build if it collides or is out of range |
  | `route` | a gateway route of the same table, `POST`, listing client 3 alone, unmarked |
  | `model` | the provider's model name, sent in every request |
  | `format` | `Messages` (Anthropic) or `Chat` (OpenAI-style, also a GPU host's server) |
  | `context` | prompt plus new tokens allowed |
  | `max_new` | at most this many new tokens a request |
  | `fallback` | a local model number, or none |

- **Grants** are unchanged: `models = 32` in a manifest or a signed policy grants model 32, and `trust`'s policy diff shows it (M6.6). The broker refuses a model in neither table with `NO_MODEL`.
- **`check`** gains three rules: a remote model's route exists in the same table and lists only client 3; no route lists client 3 that is not a remote model's; and a fallback names a local model.

### A remote `GENERATE`

1. **Size:** the prompt (at most 64 KiB) and `max_new` (at most the entry's) must fit the entry's context, counted as bytes, which bound tokens; else `CONTEXT`.
2. **Redaction** (below) of the prompt, in the broker's private copy.
3. **The request body:** the entry's format, the prompt as one user message, JSON-escaped, `max_tokens` = `max_new`, no streaming, no tools, no system prompt. A body over the route's `max_body` is `TOO_LARGE` before anything is sent.
4. **The gateway** sends it on the entry's route as client 3 and records it as any request (intent, release, outcome).
5. **The answer**, at most the route's `max_answer`, is parsed (below). Anything it cannot parse is `ANSWER`, and the generation ends with nothing returned.
6. **The reply to the runtime** is `GENERATE`'s usual one: a session, and the provider's input token count. The text is held in the broker and returned through `NEXT`, 240 bytes a step, then the stop reason: `end` for the provider's normal stop, `limit` for its length stop, `cancelled` for anything else.
7. **The redacted prompt** is written back into the runtime's attached buffer (attached to the broker read-write), so the runtime can keep its HMAC (below).

### Parsing answers

- **`pharos_proto::json`:** a new pull reader over at most 60 KiB, nesting at most 8, strings unescaped into a caller's buffer, numbers as `u64` or refused, duplicate keys refused at the levels read, and every byte checked; it never panics, and it is fuzzed as the tool parser is.
- **Each format reads only:**
  - `Messages`: `model`; `content`, every block of type `text`, joined; `stop_reason`; `usage.input_tokens` and `usage.output_tokens`.
  - `Chat`: `model`; `choices[0].message.content`; `choices[0].finish_reason`; `usage.prompt_tokens` and `usage.completion_tokens`.
- **Bounds:** the text at most 16 KiB (`max_new` tokens at most 2,048); the model name at most 64 printable bytes; a token count over the request's own bounds (more output than `max_new`, or, since the M6.9 review, more input than the redacted prompt's bytes sent plus 64) refuses the answer.
- **No disguised strings** (M6.9 review): the strings read may not escape printable ASCII (`\/`, or a `\u` escape for U+0020 to U+007E other than `<`, `>`, and `&`), and an answer the gateway stripped anything from is refused, so the provider's key does not come out of the unescaping whole.
- **The text stays untrusted:** the runtime gives it to the agent as it does a local model's, and parses and checks any tool call in it (D-023). The broker acts on nothing in it.

### Redaction

`pharos_programs::redact`, compiled, host-tested, applied to every remote prompt before it leaves:

| Kind | Matches |
| --- | --- |
| `key` | a PEM block from `-----BEGIN` to the matching `-----END`, any label ending `PRIVATE KEY` |
| `token` | known credential shapes: `sk-` and `sk-ant-` followed by at least 20 of `A-Za-z0-9_-`; `ghp_`, `gho_`, `ghs_`, `ghu_`, `github_pat_`; `AKIA` and 16 of `A-Z0-9`; `xox[abprs]-`; `AIza` and 35 more; three base64url parts starting `eyJ` joined by dots (a JWT) |
| `card` | 13 to 19 digits, single spaces or dashes allowed between them, that pass the Luhn check |
| `email` | a local part and a domain with at least one dot, by RFC 5321's characters |

- Each match becomes `[redacted <kind>]`. A redacted prompt that no longer fits is cut at the context, never sent with a match left in it. Since the M6.9 review, no match runs on into a private key's header, and neither a marker nor the cut makes a card of digits that were none: what is sent, redacted again, has no match.
- The count of each kind goes to the runtime with the session's origin (below).
- Local models are not redacted: their prompts do not leave.

### Origin, tokens, and fallback

- **New operation `ORIGIN` (7):** after a session ends, as `RESULT`. For a remote model it answers the route name, the model name the provider reported, the input and output tokens, the redaction counts, and whether it fell back. For a local model it answers `NOT_FOUND`; the inference service answers `BAD_REQUEST` (it does not know the operation), so the runtime calls it only for models from 32.
- **Tokens:** the runtime charges a remote prompt's bytes, plus `max_new`, plus 64 for the provider's message framing, and refunds what the provider's input count leaves. A count over what was charged is charged anyway and recorded. A request that fails keeps its whole charge if it may have reached the provider (M6.9 review: `ANSWER`, and statuses that do not say, section 1); one refused before sending is given back; a TLS failure or a timeout is kept, as either may come after the request left. A refund goes to the group's minute only if it is still the minute of the charge. The tokens a minute (`LIMIT`) for remote models are kept by the broker for the runtime's badge, from `init` as today; for local models the inference service keeps them for the broker's badge.
- **Fallback:** if the gateway answers a TLS failure, a timeout, or an HTTP 429 or 5xx, and the entry names a local fallback, the broker generates on that model with the original prompt (it does not leave). The answer's origin says `fallback <n>` and why the provider failed. A fallback needs no grant of its own: the local model is weaker and keeps the data on Pharos. No fallback, and the generation fails with the gateway's status.

### The records

- **The intent** is as today: `infer` with the model's permission and the HMAC of the prompt the agent gave (`p<hex>`).
- **The outcome** is as today: the output's HMAC and token counts (`o<hex> <in> <out>`).
- **One more `infer` event for a remote model,** after `ORIGIN`, by the runtime, with the agent, task, and model: `remote <route> <reported model> r<count>[ f<n>] s<hex>`, where `s` is the HMAC of the redacted prompt sent (from the buffer the broker wrote back), cut to 64 bytes with the model name cut first (`policy::fit`). Equal `p` and `s` say nothing was redacted.
- The gateway's own records name the route and the request's size and status; they do not depend on the broker's honesty.
- The dashboard's spend and the evidence report read the new event: tokens by remote model, per agent and owner.

### The mock provider

`scripts/vault-test-server.py` gains `POST /v1/messages` and `POST /v1/chat/completions`: each checks the route's secret header, appends the body to its log, and answers a fixed text in that format naming a fixed model and token counts. A third path answers 503, for the fallback.

## 4. Security

| Threat | Mitigation |
| --- | --- |
| An agent reaches a provider directly | Provider routes list client 3 alone, the broker; `check` refuses any other client on them. An agent holds no gateway capability for them |
| A secret or personal data leaves in a prompt | Redaction of known shapes before every remote request; the count recorded; a remote model only where the signed policy grants it, approved on `trust` |
| The provider's key reaches an agent | The vault injects it at the gateway, which strips it from answers; the broker never holds it. Since the M6.9 review the broker refuses an answer the gateway stripped anything from, and one whose strings read escape printable ASCII, so an escaped echo is not unescaped into the key; `check` keeps gateway client 3, and any route with a provider's secret, the broker's alone |
| A hostile or broken answer | Bounded, strict parsing; the text is untrusted, handed to the agent as text and checked by the runtime (D-023); the broker acts on none of it |
| The broker lies about the origin | The gateway records each request independently; a compromised broker could still misreport the model name or tokens, which the evidence shows as the broker's claim beside the gateway's record |
| A quiet substitution of a weaker model | Fallback only where the table names one, recorded with the provider's failure |
| Spend beyond the budget | Tokens charged before the request and corrected after; the tokens a minute per client |
| **Limits** | Redaction catches only the shapes it knows: an unknown secret format, or a secret in prose, leaves (open question 2). A provider sees every redacted prompt it is sent. Remote answers do not replay exactly. **The key split or transformed in an answer** (M6.9 review F3, accepted): a Messages answer's text blocks are joined, so a key echoed in two blocks without escaping comes out whole, and a key holding `<`, `>`, or `&` could still be escaped past the strip (providers' keys hold none); the gateway would have to check each answer again after decoding it. Accepted because only a hostile provider does this, and it already holds the key and can hand it out in any form no strip catches (reversed, spaced); an honest echo of the request is stripped. **A compromised broker's `s`** (M6.9 review I1): the broker could send the unredacted prompt and write back a redacted copy, so the runtime's `s` vouches for what was not sent; the gateway records only an 8-byte SHA-256 of `target ‖ 0 ‖ body`, which no one compares. It could be closed later by the runtime rebuilding the body from the written-back prompt with `provider::request` and comparing its hash with the gateway's intent record |

## 5. Testing

| Where | What |
| --- | --- |
| Host, `pharos-proto` (*implemented, #367:* `json`; *#369:* `ORIGIN` and its reply round-trip, truncations and bad fields refused, fuzzed; the `remote` event read whole and cut; *M6.9 review:* the strict reader refuses disguised ASCII in strings and keys read, not in skipped ones) | `json`: every bound, every refusal, never a panic, fuzzed |
| Host, `pharos-programs` (*implemented, #367:* each format's request built and answer parsed, bad answers refused, fuzzed; *#368:* redaction, each kind found and replaced and counted, near-misses kept, nothing left at any cut, fuzzed, adversarial prompts in linear time; *#369:* the broker's admission, context, fallback conditions, held text in pieces, sessions and `ORIGIN`, remote `LIMIT`, the runtime's charge and settlement, the record and its cut; the dashboard and the report read the record; *M6.9 review:* a key after a token, an email, or a JWT redacted (F1); a card made by the cut or a marker redacted, and every cut output and fuzzed joined prompt redacted again with no match (F5); a failed remote request's charge kept or given back by status (F2); a refund after the minute rolled leaves the new one alone, in the runtime's window and the broker's limits (F6); an answer stripped by the gateway or with an escaped key or model refused (F3); an input count over the redacted prompt's bytes plus 64 refused (G2); the write-back clears the original's tail (G1)) | Redaction: each kind found and replaced, near-misses kept (a failed Luhn, a short token), nothing left in a cut prompt; each format's request built and answer parsed, bad answers refused |
| Host, `pharos-services` (*implemented, #369; M6.9 review:* gateway client 3 held by the runtime refused, a non-broker route with a provider's secret refused) | The remote table's rules in `check` |
| QEMU, `broker` (*implemented for local models, #366:* `init` on table 15; a `worker` inference through the broker; `inferclient` 6 as the broker's second client gets the host's text, the service's record, and `NO_MODEL` for 32 and 63; `RELEASE` from `init`; the capability audit; *#369:* `ORIGIN` of a local model's session `NOT_FOUND`, and the inference service's `BAD_REQUEST` in the `inference` kernel. *Implemented, #370:* a remote model not granted refused by the runtime and one in neither table by the broker; the mock provider's log with every marker and no planted secret; the key in no answer, console line, record, or log; each remote call's tokens after its agent's and owner's start; 34 falling back to model 2 with model 2's text, recorded `f2`; with redaction a no-op the runner fails it) | A model in neither table refused; a remote request through the mock provider, whose log shows the markers and none of the planted secrets; no provider key in the agent's answer or the trail; the remote event recorded with its tokens, per agent and owner; a model whose route answers 503 falls back to the local test model, recorded |
| CI (*`broker` in the suite with the mock provider, #370; the throwaway branch, **planned**, #371*) | `broker` in the suite; a throwaway branch with redaction off must fail it |

## 6. Alternatives

- **Redaction on the runtime's side:** the runtime would see what leaves, but it would gain the rules and the formats D-041 keeps out of it.
- **Streaming answers:** the gateway has no streaming, and a 2,048-token answer fits one body.
- **The broker as an audit client:** its records would be its own claim; the runtime's record ties the origin to the agent and task, and the gateway's records stand apart from both.
- **Sampling settings (temperature) for remote models:** left to a later operation, as for local models (inference.md).

## 7. Open questions

Decided as recommended by the maintainer on 2026-11-30.

1. **The release's boot table.** Recommended: no broker until a release ships remote models; the operator's table then adds one. Alternative: a broker with no remote models in every table, so the path is always the same.
2. **Secrets the system holds.** Recommended: the shapes above only, now. Alternative: the vault also checks a prompt for any secret value it holds, so the system's own credentials never leave whatever their shape; the vault would then see prompts.
3. **The framing allowance.** Recommended: 64 tokens charged per remote request beyond the prompt's bytes, corrected after. Alternative: charge only after the answer, which lets one request overrun the budget.

## Implementation issues

#366 the broker, #367 the adapters and the JSON reader, #368 redaction, #369 origin, tokens, fallback, and the records, #370 the `broker` test kernel, #371 the gate.
