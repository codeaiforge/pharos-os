# The model broker

## 1. Status

- **Design:** **Accepted**: approved by the maintainer on 2026-11-30, with each open question decided as recommended (section 7) (#365). It follows [D-041](../project/decision-log.md#d-041-model-broker) (accepted 2026-11-30): an unprivileged `broker` speaks `inference` v1 to the runtime in place of the inference service, passing local models on and sending remote ones, from a compiled table, through the gateway.
- **Implementation:** the broker for local models is **implemented** (#366): the endpoint `Ep::Broker` (receiver `broker`), the program `user/programs/src/bin/broker.rs` with its host-tested part `pharos_programs::broker`, the `broker` table (argument 15, routes empty) and test kernel, `init` sending the broker `RELEASE` and checking its health, and the `check` rules below that apply without remote models. The JSON reader `pharos_proto::json` and the provider adapters `pharos_programs::provider` are **implemented** (#367), host-tested, and not yet used by the broker (#369 wires them in). Redaction, `pharos_programs::redact`, is **implemented** (#368), host-tested, and not yet applied by the broker (#369 applies it to remote prompts). `ORIGIN`, remote tokens, fallback, and the records (#369), and the mock provider (#370) are **planned**; until #369 a model from 32 is `NO_MODEL`.
- *As built (#366):*
  - **Badges:** the broker is gateway client 3 (`GATEWAY_BROKER`; `GATEWAY_CLIENTS` is now 3) and inference client 4 (`INFER_BROKER`); the runtime is the broker's client 1 (`BROKER_RUNTIME`), at its handle 5, where it held the inference service, so the runtime's code is unchanged. `trust`'s approvals badge at the gateway moved from 3 to 4 (`GATEWAY_TRUST = GATEWAY_CLIENTS + 1`), as the design gave client 3 to the broker while `trust` held badge 3 ([approval.md](approval.md)).
  - **`check`:** `Broken::Broker` refuses a table with a broker where the runtime holds `SEND` on the inference service, or none on the broker, or where any entry but the broker holds `SEND` on the inference service; `BrokenRoute::Broker` refuses any route listing client 3, since no remote model exists yet (the design's rule, with an empty remote table). The remote table's own rules come with #369.
  - **Sessions:** the broker numbers its own sessions and maps each to the service's; at most one runs (as at the service). When one ends (a `NEXT` that ends or is refused, a `CANCEL`), the broker asks the service for its `RESULT` and keeps it per client, as the service does: at the service every session is the broker's, so its one record would otherwise be replaced by another client's session (M3.2 review F1).
  - **Bounds and timeouts:** a `GENERATE` is checked in the service's order (model, sizes, the client's buffer) before the prompt is copied into the broker's own 64 KiB buffer, attached read-only at the service. Each forwarded call waits a second less than the client (`GENERATE` 59 s, `NEXT`, `CANCEL`, and `RESULT` 9 s, `INFO` 1 s); a service that does not answer is `BUSY`, any other failure `INTERNAL`. A restarted service answers `NO_BUFFER`: the broker attaches its buffer again and asks once more. Replies are non-blocking. `init`'s health window for the broker is the runtime's (180 s).
  - **`RELEASE` and `LIMIT`:** `init` sends the broker `RELEASE` for an ended client's badge, as it does the store and the inference service; the broker frees its buffer, forgets its records, and cancels a running session at the service. `init` sends no `LIMIT` in any table today (inference.md), so nothing is routed: a `LIMIT` from `init` to the broker is `BAD_REQUEST` until #369 keeps remote models' limits there, and a local model's limit, if a table sets one, goes to the inference service for the broker's badge, as the design says. From a client, both are `NO_ACCESS`.
  - **`INFO`:** the service's own answer (its local models), or the broker's with no models if the service does not answer within 1 s.
- *As built (#367):*
  - **`pharos_proto::json`:** `Reader::new` (at most `MAX_INPUT`, 60 KiB, and UTF-8), then `object`, `key`, `array`, `item`, `string`, `number`, `peek`, `skip`, and `end`; nesting at most `MAX_DEPTH` (8). Strings take JSON's escapes, `\uXXXX` with surrogates only as pairs; a raw control character is refused, an escaped one is not (`\n` is text). A number read is a `u64`; a skipped one may have a sign, a fraction, or an exponent, by JSON's grammar, since providers' extra fields have them (a GPU host's `timings`). One bound beyond the design: an object whose keys are read holds at most `MAX_KEYS` (64), so finding a repeated key costs at most 64 passes over the answer (without it, a 60 KiB object of distinct keys took 10 s in a debug build); a skipped object's keys are neither counted nor checked for repeats. `write_string` escapes a string for a request.
  - **`pharos_programs::provider`:** `request(model, prompt, max_new, out)` builds the body, the same for both formats (`{"model":…,"max_tokens":…,"messages":[{"role":"user","content":…}]}`; streaming is off by default in both APIs, so it is not named), into `out` cut to the route's `max_body`: `TooLarge` if it does not fit, `MaxNew` for 0 or over 2,048, `Prompt` for a prompt that is not UTF-8 (a JSON string cannot hold it), `Model` for a bad name. `parse(format, body, max_new)` answers an `Answer` (the model, the text, the stop, the token counts) or `Refused`. The model name is 1 to 64 bytes of printable ASCII without a space, as it goes into a space-separated record. Chat's `content: null` is empty text. Each count must be a `u32`.
- *As built (#368):*
  - **`pharos_programs::redact`:** `redact(prompt, out) -> Redacted` writes the redacted prompt into `out`, whose length is the bound (the context), and answers the bytes written, the `Counts` of each kind in the whole prompt (`key`, `token`, `card`, `email`; `total()` for the record's `r<count>`), and whether it was cut. `Kind::marker()` is the fixed text, `[redacted <kind>]`.
  - **The cut:** the whole prompt is redacted first and only then cut, so the output is always a prefix of the uncut redacted prompt: a marker that does not fit is left out whole, and plain text is cut on a UTF-8 character's boundary (every rule matches ASCII alone, so a UTF-8 prompt stays UTF-8). No part of a match is left, as every match is already a marker.
  - **Decisions the design left open:** a private-key header with no matching `-----END <label>-----`, or a malformed header (no closing dashes on its line within 64 bytes), is redacted to the end of the prompt; a label *holding* `PRIVATE KEY` counts, not only one ending with it, so PGP's `PRIVATE KEY BLOCK` is a key. `ghp_`, `gho_`, `ghs_`, `ghu_`, and `github_pat_` need at least 20 more of `A-Za-z0-9_-` (as `sk-`; GitHub's own are 36 and 82), `xox[abprs]-` at least 10; every token body is greedy, so two tokens back to back are one match. Tokens may start inside a word (`xsk-…`): a false match costs a word, a missed one a secret, so a kebab-case word with 20 characters after an `sk-` is redacted too. A JWT's first part is at least 10 characters (the shortest JSON header), its second at least 1, its third may be empty (an unsigned token). A card starts at a digit that follows no letter or digit; a candidate ends at a separator or where no letter or digit follows, so 20 joined digits are no card; once one passes Luhn, the rest of its spaced or dashed number is redacted with it, so a card behind a shorter number (`12345 4111 …`) or before an expiry is not left in part, and two cards one space apart count once. An email's local part is RFC 5321's atom characters and dots (no quoted forms), its domain letters, digits, hyphens, and dots, holding a dot after its first character; trailing dots and hyphens end a sentence, not the domain; address literals are not matched.
  - **Linear time:** a failed attempt reads a bounded number of bytes (a token less than its least body, a card at most 20 digits, a PEM header at most 64), a JWT that failed is not tried again from inside the same first part, an email is tried only at an `@` and reads back no further than the last match, and a match consumes what it read. 64 KiB of `@`, of `-----BEGIN` and a space, of `eyJ`, of `1` and a space, or of `sk-` each finish in milliseconds in a debug build; with the JWT rule's memory removed, `eyJ` repeated took 4.5 s.

## 2. Context

What exists at M6.8 (checked at `c690f6c`):

- **The inference service** ([inference.md](inference.md)): `inference` v1, `GENERATE` (model, maximum new tokens, a prompt of at most 64 KiB in an attached buffer; it answers a session and the prompt's token count), `NEXT` (at most 240 bytes of text a step, and whether it ended), `CANCEL`, `RESULT` (the model's SHA-256, engine version, settings, token counts, stop reason, times), and `LIMIT` from `init` (tokens a minute per client badge). `GENERATE_US` is 60 s.
- **The runtime's side** (`agents.rs`, `Request::Infer`): it checks `Permission::Model(n)`, copies the prompt out of the agent's buffer into its own buffer attached to the service, charges the prompt's bytes plus the maximum new tokens to `budget.tokens`, records the `infer` intent with the prompt's HMAC (D-040), and refunds what the service's token count leaves unused. At the session's end it records the outcome with the output's HMAC and the token counts.
- **The gateway** ([gateway.md](gateway.md)): HTTPS on compiled routes, the secret injected from the vault, request bodies and answers at most 60 KiB (`MAX_ROUTE_BYTES`), a request at most 30 s (`TIMEOUT_US`), clients the runtime (1) and `evidence` (2) (`GATEWAY_CLIENTS`). A route carries fixed headers.
- **JSON on Pharos:** only the tool-call parser (`pharos_proto::tool`), one flat object of at most 1 KiB. A provider's answer is nested and larger.
- **Providers** (D-041's evidence): Anthropic's Messages API and the OpenAI-style chat completions. Each answers once, in one JSON body naming the model that answered and the tokens used.

## 3. Design

### Overview

```mermaid
flowchart LR
    agent["agent"] -- "INFER (model n)" --> runtime["runtime"]:::service
    runtime -- "inference v1" --> broker["broker (new)"]:::service
    broker -- "local: inference v1" --> infer["inference service"]:::service
    broker -- "remote: client 3" --> gateway["gateway"]:::service
    gateway -- "secret" --- vault["vault"]:::service
    gateway -- "HTTPS" --> provider["provider or GPU host"]
    classDef service fill:#eef,stroke:#447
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
- **Bounds:** the text at most 16 KiB (`max_new` tokens at most 2,048); the model name at most 64 printable bytes; a token count over the request's own bounds (more output than `max_new`) refuses the answer.
- **The text stays untrusted:** the runtime gives it to the agent as it does a local model's, and parses and checks any tool call in it (D-023). The broker acts on nothing in it.

### Redaction

`pharos_programs::redact`, compiled, host-tested, applied to every remote prompt before it leaves:

| Kind | Matches |
| --- | --- |
| `key` | a PEM block from `-----BEGIN` to the matching `-----END`, any label ending `PRIVATE KEY` |
| `token` | known credential shapes: `sk-` and `sk-ant-` followed by at least 20 of `A-Za-z0-9_-`; `ghp_`, `gho_`, `ghs_`, `ghu_`, `github_pat_`; `AKIA` and 16 of `A-Z0-9`; `xox[abprs]-`; `AIza` and 35 more; three base64url parts starting `eyJ` joined by dots (a JWT) |
| `card` | 13 to 19 digits, single spaces or dashes allowed between them, that pass the Luhn check |
| `email` | a local part and a domain with at least one dot, by RFC 5321's characters |

- Each match becomes `[redacted <kind>]`. A redacted prompt that no longer fits is cut at the context, never sent with a match left in it.
- The count of each kind goes to the runtime with the session's origin (below).
- Local models are not redacted: their prompts do not leave.

### Origin, tokens, and fallback

- **New operation `ORIGIN` (7):** after a session ends, as `RESULT`. For a remote model it answers the route name, the model name the provider reported, the input and output tokens, the redaction counts, and whether it fell back. For a local model it answers `NOT_FOUND`; the inference service answers `BAD_REQUEST` (it does not know the operation), so the runtime calls it only for models from 32.
- **Tokens:** the runtime charges a remote prompt's bytes, plus `max_new`, plus 64 for the provider's message framing, and refunds what the provider's input count leaves. A count over what was charged is charged anyway and recorded. The tokens a minute (`LIMIT`) for remote models are kept by the broker for the runtime's badge, from `init` as today; for local models the inference service keeps them for the broker's badge.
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
| The provider's key reaches an agent | The vault injects it at the gateway, which strips it from answers; the broker never holds it |
| A hostile or broken answer | Bounded, strict parsing; the text is untrusted, handed to the agent as text and checked by the runtime (D-023); the broker acts on none of it |
| The broker lies about the origin | The gateway records each request independently; a compromised broker could still misreport the model name or tokens, which the evidence shows as the broker's claim beside the gateway's record |
| A quiet substitution of a weaker model | Fallback only where the table names one, recorded with the provider's failure |
| Spend beyond the budget | Tokens charged before the request and corrected after; the tokens a minute per client |
| **Limits** | Redaction catches only the shapes it knows: an unknown secret format, or a secret in prose, leaves (open question 2). A provider sees every redacted prompt it is sent. Remote answers do not replay exactly |

## 5. Testing

| Where | What |
| --- | --- |
| Host, `pharos-proto` (*implemented, #367*) | `json`: every bound, every refusal, never a panic, fuzzed |
| Host, `pharos-programs` (*implemented, #367:* each format's request built and answer parsed, bad answers refused, fuzzed; *#368:* redaction, each kind found and replaced and counted, near-misses kept, nothing left at any cut, fuzzed, adversarial prompts in linear time) | Redaction: each kind found and replaced, near-misses kept (a failed Luhn, a short token), nothing left in a cut prompt; each format's request built and answer parsed, bad answers refused |
| Host, `pharos-services` | The remote table's rules in `check` |
| QEMU, `broker` (*implemented for local models, #366:* `init` on table 15; a `worker` inference through the broker; `inferclient` 6 as the broker's second client gets the host's text, the service's record, and `NO_MODEL` for 32 and 63; `RELEASE` from `init`; the capability audit. **Planned**, #370:) | A model in neither table refused; a remote request through the mock provider, whose log shows the markers and none of the planted secrets; no provider key in the agent's answer or the trail; the remote event recorded with its tokens, per agent and owner; a model whose route answers 503 falls back to the local test model, recorded |
| CI | `broker` in the suite; a throwaway branch with redaction off must fail it |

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
