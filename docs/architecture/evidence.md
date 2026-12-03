# Evidence: the stream, the collector, and the report

## 1. Status

- **Design:** **Accepted**: approved by the maintainer on 2026-11-30 (#347), with each open question decided as recommended (section 7). It follows [D-040](../project/decision-log.md#d-040-evidence-export-observability-and-anchoring) (accepted 2026-11-30) and builds on the signed audit head ([release-integrity.md](release-integrity.md), D-047), the offline export (D-048), and the gateway and vault ([gateway.md](gateway.md), D-035).
- **Implementation:** the batch format (`pharos_proto::evidence`), the collector (`cargo xtask collector serve`), `cargo xtask evidence public`, and the verifier (`cargo xtask evidence verify`) are **implemented** (#349), host-tested. The store's `records` operation is **implemented** (#348), tested in the `store` kernel. The quiet route is **implemented** (#348) at the gateway, the vault, and the TLS service (`Route::quiet`, its rules host-tested; no table has one yet, so it first runs in QEMU in #352). The `evidence` service is **implemented** (#348): `bin/evidence`, its choice of batch host-tested (`pharos_programs::evidence`); no table starts it yet, so it first runs in QEMU in #352. The HMAC of prompts and outputs is **implemented** (#350): host-tested against RFC 4231; the boot table's runtime has the key, so it first hashes an inference in QEMU in #352. OTLP and the report are **implemented** (#351), host-tested on a fixed trail. The `evidence` test kernel is **implemented** (#352): every row of section 5's QEMU line, in one boot ([testing.md](../development/testing.md)). The gate passed on 2026-11-30 (#353, [review-m6.7-evidence.md](../security/review-m6.7-evidence.md)).

## 2. Context

What exists at M6.6 (checked at `8228149`):

- **The trail.** `audit` is the only writer of the `audit` namespace: one stream `log/<boot>` per boot, each record chained with SHA-256 by the store (D-017). After each record it appends a 160-byte signed head to `head/<boot>`: magic `PHAROSAH`, boot, record count, chain head, boot measurement, uptime, and an Ed25519 signature with the `AuditAnchor` key (`pharos_image::head`). Its protocol is `APPEND`, `HEAD`, and `ROTATE`; nothing on Pharos reads records back.
- **The store.** A client's capability is badged with a namespace number and, in bit 16, read-only. `read` copies a byte range of a **file** into the client's attached buffer; a stream's records are read only on the host (`Store::records`, which checks each record's CRC and chain value). *Corrected during #349: this line first said `read` serves streams too.*
- **The export.** Only offline: `cargo xtask store export` checks each stream against its signed head, with the VM stopped. `cargo xtask store audit --key` checks a trail.
- **The gateway.** It sends HTTPS requests on compiled routes, each naming the clients that may use it (`clients`), with the route's secret injected from the vault. It serves 2 clients; the runtime is client 1. **Each request writes six or seven records** (gateway.md, "Audit"): the gateway's intent and outcome, two vault releases, and the TLS service's connection intent and outcome.
- **Inference.** The runtime records an `infer` intent before it passes a prompt to the inference service, and the outcome when generation starts; both details are empty. No record holds a prompt or an output.
- **Keys.** The kernel derives keys from the per-VM device secret by purpose (`kernel/src/key.rs`: `AuditAnchor`, the slot record's key), and hands a `Key(<purpose>)` capability to one service. The host derives the same keys from its key file.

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
    subgraph vm["Pharos VM"]
        audit["<b>audit</b><br/>the only writer"]
        store[("<b>store</b><br/>namespace audit")]
        evidence["<b>evidence</b><br/>read-only reader"]
        gateway["<b>gateway · tls</b><br/>quiet route"]
    end
    collector["<b>collector</b><br/>another machine"]
    files[("<b>records · heads</b><br/>append-only")]
    xtask["<b>cargo xtask evidence</b><br/>verify · report"]

    audit -->|"records"| store
    store -->|"RECORDS"| evidence
    evidence -->|"client 2"| gateway
    gateway -->|"HTTPS"| collector
    collector -->|"append"| files
    files -->|"read"| xtask
    classDef service fill:#1f4e79,color:#fff,stroke:#163a5c,stroke-width:1px
    classDef external fill:#757575,color:#fff,stroke:#525252,stroke-width:1px

    class audit,store,evidence,gateway service
    class collector,files,xtask external
    linkStyle default stroke-width:1.5px
```

The `evidence` service reads records and signed heads from the store, read-only, and sends them through the gateway to a collector the operator runs on another machine. The collector checks each batch against its signed head and keeps it, append-only. On the host, `cargo xtask evidence` verifies an export against the collector, maps records to OTLP, and writes the report.

### The `evidence` service

- **Started by `init`** after the gateway, unprivileged, with: the console; `init`'s report endpoint; the store, badged for namespace `audit`, **read-only**; the gateway as client 2; and `audit` as client 7 (its own records, action `evidence`, 33). Memory: two 64 KiB buffers, one attached to the store and one to the gateway. *As built (#348):* it has no endpoint of its own, as nothing calls it, so `init` does not health-check it; a hung `evidence` shows as a gap at the collector and as `trust`'s silence warning not stopping.
- **It holds no other capability:** no `trust`, no runtime, no writable store, no key. A compromised `evidence` can read the trail and send it to the collector, append its own `evidence` events (the audit service refuses any other action or kind from client 7, since the M6.7 review's F4), and report `silent` to `init` (passed to `trust` at most once a minute). Since #354 it can append them at 20 a second after a burst of 128, as each audit client outside `init`, `trust`, and the runtime can; appends over the rate answer `OVER_LIMIT`, and their count is recorded.
- **Reading.** It reads `log/<n>` and `head/<n>` through a new store operation, `records` (#348, **implemented**; [storage.md](storage.md) part 8): a stream's records from number `n` into the attached buffer, each as its length and payload, the batch's own format, checked as `Store::records` checks them, on any badge that may read the namespace. `audit` does not change. As built (#348), it read the stream from its start on each call, so its cost grew with the trail (M6.7 review F9). *Since #355:* it reads from the store's record index ([storage.md](storage.md) part 8, "Record index"): at most 16 blocks before the record asked for, however long the stream. D-040 item 1 first said "a read-only operation on `audit`"; a read-only store capability does the same with no new code in `audit`, and D-040 was corrected to say so (open question 2).
- **What it sends.** For each boot, from the oldest `log/<n>` in the store, it sends the records the collector lacks, up to the count of the latest signed head, then that head. Records after the last signed head wait for the next one.
- **When.** A batch at most once a second, while there are records to send. The latest head, alone, at least every 60 s, so the collector can tell a silent Pharos from an idle one. Records never wait for the collector: the trail is the record, the collector a copy.
- **While the collector fails** (found by the `evidence` kernel, #352; corrected by the M6.7 review, F1): each failed try writes two records, the TLS service's and the gateway's, which would make the next try. So every try waits out a backoff that doubles on each failure, up to 10 minutes, and shrinks by a quarter on each success, down to a second: a collector that fails every other try still drives it to the cap. Only a batch the collector takes (a `200` for exactly the records sent) ends a failure, not a head sent alone. `evidence`'s own `failing` and `ok` records are written at most once per 10 minutes. The silence report keeps its own minute.
- **What counts as taken** (M6.7 review F3): a `409` for a batch with records is a refusal, and a collector that holds more of a boot than the device has is a failure (`failing collector ahead`): a trail rolled back under a reused boot number is reported on Pharos, not only by `verify`.
- **Restarts.** It keeps nothing on disk. At start it asks the collector what it holds for each boot (the reply to a head-only batch) and resumes from there. After any failure it asks again, for every boot.
- **Between ticks** (#355, `pharos_programs::evidence::Boot`): it keeps, in memory, per boot, what the collector holds, the latest signed head, and the head stream's count when it read that head. Each tick it `stat`s `head/<n>` and reads the latest head again only if that count changed; it reads `log/<n>` only from what the collector holds. A boot that has ended (a later `log/<n>` exists, and `audit` writes only to the latest) and whose latest head the collector holds is done: it is not read again until a failure makes `evidence` ask again. Boots rotated away are forgotten. With the store's record index, a tick reads what it sends and a bounded number of blocks more, not the trail (before #355 it read every boot's head stream whole each second, and the log from its start for each batch).
- **Choosing a batch** (`pharos_programs::evidence::plan`): a batch must end at its head's count, so from the records read (at most 60 KiB) and the heads that may cover them, it takes the last head within them. A head missing because the store was full is skipped for the one before it.
- **Warnings.** While no batch is taken it reports `silent <seconds>` to `init` once a minute; `init` passes it to `trust` as `SERVICE` event 17 (`EvidenceSilent`), shown as `evidence: the collector has not answered for <n> s`.

### The route, and why it is quiet

Six or seven records per request would feed themselves: every batch writes records that need the next batch, so an idle system would send one batch a second forever and fill the trail with records of its own sending.

- **The route `evidence`** is a compiled route with `clients = [2]`, `POST /v1/batch`, `max_body` 60 KiB, `max_answer` 256 bytes, `approve = none`, its secret a bearer token in the secrets file, and a new field **`quiet = true`**.
- **On a quiet route** the gateway, the vault, and the TLS service write no record for a request that succeeds. A refusal or a failure is still recorded. `cargo xtask` refuses a quiet route that names a client other than 2, or that has an approval mark.
- **What `evidence` records itself:** `evidence started`, `evidence failing <status>` at the first failure, and `evidence ok <boot> <count>` at the first success after one. A steady state writes nothing.
- **What that gives up:** no record on Pharos of each successful batch. The collector has them, and a missing batch shows there as a gap in time.

### Batches and the collector's API

`POST /v1/batch`, body:

| Bytes | Field |
| --- | --- |
| 0..160 | The signed head for boot `b` (`pharos_image::head`) |
| 160..168 | `from`: the number of the first record that follows |
| 168.. | Records `from` to the head's count, each as its length (u32) and payload; the collector recomputes each chain value, `SHA-256(prev ‖ payload)`, as the store does |

- The collector refuses with `400` a batch that does not parse, and with `409` a head whose signature does not verify under the device's public key, whose chain value differs from the one the records reach, whose count is below the one it holds for `b`, or whose chain at a count it already holds differs. It keeps nothing from a refused batch.
- On `200`, it appends the records to `log-<b>` and the head to `head-<b>` in its directory, syncs them, and answers `<b> <count>`, the count it now holds. A `409` answers the same, what it holds, so `evidence` asks with a head alone and resends from there. A directory keeps one device: its `PUBLIC` file holds the key, and the collector refuses to open it with another. *As built (#349): one device per directory, not a subdirectory per key.*
- It checks the bearer token, and keeps a line per request in `collector.log` (the time, then `ok <b> <count>` or `refused <why>`) for the gap report. It serves one connection at a time, TLS 1.3 only, each read and write bounded by 10 s.
- It is a host program, `cargo xtask collector serve --dir <DIR> --public <HEX> --listen <ADDR> --cert <PEM> --key <PEM> --token-file <FILE>` (open question 3), on std and the `rustls` already in the tree (with its `ring` provider, as `pharos-tls`'s host tests use it). `--public` is what `cargo xtask evidence public --key <device.key>` prints, on the VM's host, at enrollment (D-047); the device key never goes to the collector's machine.

### Content addressing

- **A new key purpose, `EvidenceHash`** (`pharos evidence v1`), handed to the runtime. *As built (#350):* the kernel gives `init` the key last, after the secrets file; `init` passes it to the runtime's entry only (`Object::EvidenceHash`, `check` refuses it elsewhere) as handle 13. `spawn` passed at most 12 capabilities, all of them the runtime's, so `MAX_SPAWN_CAPS` is now 16 (kernel, `pharos_user`, `pharos_services::MAX_CAPS`), as #144 raised it from 8. The boot table gives the key; test tables that run the runtime do not, and their `infer` records carry no HMAC.
- **The `infer` intent's detail** becomes `p<32 hex>`, the first 16 bytes of HMAC-SHA256 of the prompt's bytes. **A new `infer` event at the session's end** carries `o<32 hex> <prompt tokens> <generated tokens>`, the HMAC of the output's bytes, which the runtime already relays. 16 bytes leave room in the 64-byte detail; without the key, no one can search for a collision.
- **`cargo xtask evidence hash --key <device.key> <FILE>`** prints the value for a disclosed prompt or output, to compare with the record. *As built (#350):* the outcome's `infer` event is `o<32 hex> <prompt tokens> <generated tokens>`, outcome `ok` (or `failed`, without the counts, if the inference service gave no result); the text hashed is what the runtime relayed from `NEXT`.
- **No text:** no record holds a prompt or an output. The `evidence` test checks it.
- **Unchanged:** the gateway's intent keeps its 8-byte plain SHA-256 prefix over the request (M6.4 binds approvals to it). It confirms a guess of the whole request, path and body, not of a prompt inside it.

### OTLP

- **`cargo xtask evidence otlp <DIR>`** writes OTLP/JSON (`ExportLogsServiceRequest`) from records the collector verified: one log record per audit record, its sequence, time, client, action, kind, outcome, and detail as attributes.
- `infer` records also carry the GenAI attributes, pinned at **semantic-conventions-genai v0.1.0** (`schema_url` set to it): the operation, the model, the agent's name, and the token counts. Each name is checked against v0.1.0's registry when it is built (#351).
- It runs on the host only. A change in the conventions changes `xtask`, not Pharos. Sending the JSON to an OpenTelemetry Collector is the operator's.
- *As built (#351):* `cargo xtask evidence otlp <DIR> --public <HEX>`. One resource per boot (`service.name` `pharos`, `pharos.boot`, `pharos.audit_key`, `pharos.boot_measurement`), scope `pharos.audit` version 1 with `schemaUrl` `https://opentelemetry.io/schemas/semconv-genai-dev/0.1.0-dev`, the URL v0.1.0's `model/manifest.yaml` gives. Each record's fields are `pharos.*` attributes; `infer` records add `gen_ai.operation.name` `text_completion`, `gen_ai.agent.name`, `gen_ai.request.model` (the model's number), and, on the end event, `gen_ai.usage.input_tokens` and `gen_ai.usage.output_tokens`. Records carry Pharos's uptime, not wall time (`pharos.uptime_us`): Pharos's records have no wall clock, so `timeUnixNano` is left out. Severity `WARN` for a refusal or failure, else `INFO`. Each head is verified again first. *Since #369 ([broker.md](broker.md)):* a remote model's `remote` event adds `pharos.remote.route`, `pharos.remote.model` (the model the provider reported, the broker's claim; not on a fallback), `pharos.remote.redactions`, and `pharos.remote.fallback`; they are `pharos.*` names, as `gen_ai.response.model` was not checked against v0.1.0's registry. *Since #381 ([tenants.md](tenants.md#correlation-causation-and-depth)):* the runtime's `message`, `submit`, and `refuse` records whose detail ends in a trace add `pharos.correlation`, `pharos.causation.task` or `pharos.causation.sequence`, and `pharos.depth` (records from before #381 add none). *Since #383:* the runtime's `pause` records (action 34, [tenants.md](tenants.md#backpressure-as-a-pause)) are exported as any record, `pharos.action` `pause`. The report gains a "Remote models" table: calls, fallbacks, redactions, and the provider's input and output tokens by agent, owner, and model, each `remote` event taking the tokens of the runtime's `infer` event just before it for the same attempt (a fallback's are the local model's and not counted).

### The report

`cargo xtask evidence report <DIR> --public <HEX> --sums <SHA256SUMS>` writes one Markdown page, from records that verified:

- the boots, each with its record count, its last anchored head and its time, and its measurement against `SHA256SUMS`;
- agents and their owners; grants and revocations; approvals with their digests and approvers; refusals; policy versions applied or refused; stops;
- inference: calls, models, and token counts, with the HMACs;
- **what did not verify, listed, never summarised:** gaps in time over 120 s in `collector.log`, unsigned records, and any mismatch with an export.

*As built (#351):* `cargo xtask evidence report <DIR> --public <HEX> [--sums <FILE>] [--export <DIR>]`. The collector holds no unsigned records (it keeps only batches that reach a signed head), so that line has nothing to list; refused batches are listed instead, from `collector.log`, with gaps between batches taken. Approvers are listed as each record names them. *Since #394 (the Phase 6 gate's one page, open question 8):* each inference call is one line, its intent with its outcome (when not OK) and its events (the output's HMAC and tokens, a remote model's record) after it, where each was a line before; and the collector log's first line, when it is a `Gap` refusal followed at once by a batch taken, is not listed: it is the `evidence` service's first question to a fresh collector (a head alone), not a batch lost; a gap refused later is always listed. The `demo` kernel's report is 58 lines.

### The verifier

`cargo xtask evidence verify <EXPORT> <DIR>` compares an offline export (D-048) with what the collector holds, per boot:

- **dropped or rolled back:** the export has fewer records than the collector's latest head;
- **rewritten:** a chain value differs at a count both hold;
- **not anchored:** records after the collector's latest head, listed as not yet anchored.

## 4. Security

| Threat | Mitigation |
| --- | --- |
| The trail is rolled back to an older genuine copy, or rewritten by the host | Records anchored at the collector before the change are compared there (`evidence verify`); the collector is off the host. **Limit:** records written since the last batch are not anchored; a host that also runs the collector stays trusted (until M8.2) |
| `evidence` is compromised | It holds the audit namespace read-only, one quiet route, and its own audit client, which may append only `evidence` events (F4); it cannot change the trail or reach another destination. It can stop sending, which the collector sees as a gap. **Limit:** it can append its own events at its audit client's rate, 20 a second after a burst of 128 (#354), which slows a flood but does not end it; a stopped or hung `evidence` gives no warning on Pharos, only a gap at the collector (I4) |
| The collector's copy is changed after it took it | Every use (the report, OTLP, `verify`, the collector's own restart) first checks each boot's copy against its last signed head: signature, count, and chain (F2). A copy that does not reach it is refused, not trusted |
| A slow or flooding client at the collector | Each connection has 20 s, handshake to answer (F5); requests that do not authenticate are not logged (F8). It serves one connection at a time: a client that opens a connection every 20 s still delays batches, which `evidence` retries |
| A false batch reaches the collector | The head must verify under the device's key, and the records must reach its chain value; a head may not go back or fork |
| The quiet route hides traffic | It is compiled, only client 2 may use it, it carries no approval mark, and `xtask` refuses any other quiet route. `check` refuses a table with a quiet route whose gateway client 2 is held by any entry but `evidence` (`Broken::Quiet`, #356). Failures are recorded |
| A prompt is guessed from the trail | Only keyed HMACs; the key is derived from the device secret. **Limit** (F7): one key per device, so the same prompt or output gives the same HMAC across agents and boots, and the token counts give lengths. Whoever can read the trail and also run an agent with a model grant can check a guess by submitting it. Both are disclosed, not hidden |
| OTLP conventions change | Mapping on the host only; pinned at v0.1.0 |

## 5. Testing

| Where | What |
| --- | --- |
| Host | The batch codec; the collector's refusals (a bad signature, a chain that does not reach, a count that goes back, a fork); `verify` on a dropped, a rewritten, and a rolled-back copy; the HMAC against a fixed vector; the OTLP mapping and the report against a fixed trail |
| QEMU, `evidence` (#352) | The runner runs the collector with a test certificate and token. Agents run an inference with a known prompt and a granted request. The runner waits until the collector holds the trail's latest head, then stops QEMU. On the host: the collector's records equal the export; the report regenerated from them matches; `verify` reports a dropped, a rewritten, and a rolled-back copy; the known prompt's text appears nowhere, its HMAC in the `infer` record; with the collector stopped, `trust` shows the warning; a steady state writes no records |
| CI | A throwaway branch whose `evidence` skips a record must fail `evidence` |

## 6. Alternatives

- **Record every batch:** the feedback loop above. Rejected.
- **Trigger only on records not caused by `evidence`:** the TLS service's records do not name the gateway's client, so the trigger would parse details. Rejected for open question 1.
- **Sigstore Rekor, RFC 3161 (D-040 g, h):** not now. A collector can forward heads later, with no change on Pharos.

## 7. Open questions

Decided as recommended by the maintainer on 2026-11-30.


1. **Quiet route.** Recommended: as above. Alternative: record every batch and send only when records not caused by `evidence` arrive, which needs details parsed.
2. **How `evidence` reads.** Recommended: a read-only store capability on `audit`, with no change to `audit`; D-040 item 1 is then corrected to say so. Alternative: a `READ` operation in `audit`, as D-040 worded it.
3. **The collector's packaging.** Recommended: `cargo xtask collector serve` for M6.7. A separate binary for operators is a later change.
4. **HMAC length.** Recommended: 16 bytes, which fits the 64-byte detail.
5. **OTLP signal.** Recommended: logs, one per record. Alternative: spans, which records with an intent and outcome could form; that is left for the dashboard (M6.8).

## Implementation issues

#348 the stream, #349 the collector and verifier, #350 HMAC in `infer` records, #351 OTLP and the report, #352 the `evidence` test kernel, #353 the gate.
