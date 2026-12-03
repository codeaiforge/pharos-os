//! The evidence a person reads, made on the host from the collector's
//! copy (evidence.md, D-040, #351): OTLP/JSON logs, with the GenAI
//! semantic conventions pinned at v0.1.0, and a one-page Markdown report.
//! Every record the collector holds verified against a signed head when
//! it took it; the heads are checked again here.

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::fs;
use std::path::Path;

use pharos_image::head::{Head, LEN};
use pharos_proto::audit::{Kind, Record, action, client, outcome};
use pharos_proto::infer::RemoteEvent;
use pharos_proto::permission::{Permission, TEXT};
use pharos_proto::trace::{Cause, Trace};

use crate::Result;

/// The GenAI conventions' schema, as `model/manifest.yaml` at the v0.1.0
/// tag of `open-telemetry/semantic-conventions-genai` names it.
pub const GENAI_SCHEMA: &str = "https://opentelemetry.io/schemas/semconv-genai-dev/0.1.0-dev";

/// A boot's records and its last head, read from the collector's `dir`.
pub struct Boot {
    pub number: u32,
    pub records: Vec<Vec<u8>>,
    pub head: Head,
}

/// Every boot the collector holds, its last head verified under `public`.
pub fn boots(dir: &Path, public: &[u8; 32]) -> Result<Vec<Boot>> {
    let mut out = Vec::new();
    // Each boot's copy reaches its last signed head (M6.7 review F2).
    for (number, records) in crate::collector::checked_logs(dir, public)? {
        let path = dir.join(format!("head-{number}"));
        let heads = fs::read(&path).map_err(|e| format!("cannot read {}: {e}", path.display()))?;
        let last = heads
            .len()
            .checked_sub(LEN)
            .map(|at| &heads[at..])
            .ok_or(format!("{}: no head", path.display()))?;
        let head = Head::verify(last, public)
            .map_err(|e| format!("{}: its last head does not verify: {e:?}", path.display()))?;
        if head.records != records.len() as u64 || head.boot != number {
            return Err(format!(
                "{}: its last head names boot {} and {} records, the log holds {}",
                path.display(),
                head.boot,
                head.records,
                records.len()
            ));
        }
        out.push(Boot {
            number,
            records,
            head,
        });
    }
    Ok(out)
}

fn json_str(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            c if (c as u32) < 0x20 => {
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

fn attr_str(key: &str, value: &str) -> String {
    format!(
        "{{\"key\":{},\"value\":{{\"stringValue\":{}}}}}",
        json_str(key),
        json_str(value)
    )
}

fn attr_int(key: &str, value: u64) -> String {
    format!(
        "{{\"key\":{},\"value\":{{\"intValue\":\"{value}\"}}}}",
        json_str(key)
    )
}

fn kind(k: Kind) -> &'static str {
    match k {
        Kind::Event => "event",
        Kind::Intent => "intent",
        Kind::Outcome => "outcome",
    }
}

fn outcome_name(o: u8) -> &'static str {
    match o {
        outcome::OK => "ok",
        outcome::REFUSED => "refused",
        outcome::FAILED => "failed",
        _ => "none",
    }
}

fn permission(p: Option<Permission>) -> String {
    let mut t = [0u8; TEXT];
    p.map(|p| String::from_utf8_lossy(p.text(&mut t)).into_owned())
        .unwrap_or_default()
}

/// The token counts an `infer` end event carries: `o<hex> <in> <out>`.
fn tokens(detail: &str) -> Option<(u64, u64)> {
    let mut parts = detail.strip_prefix('o')?.split(' ').skip(1);
    Some((parts.next()?.parse().ok()?, parts.next()?.parse().ok()?))
}

/// One record as an OTLP log record; `None` if it is not an audit record.
fn log_record(bytes: &[u8]) -> Option<String> {
    let r = Record::parse(bytes)?;
    let e = r.entry;
    let (actor, detail) = (
        String::from_utf8_lossy(e.actor),
        String::from_utf8_lossy(e.detail),
    );
    let mut attrs = vec![
        attr_int("pharos.sequence", r.sequence),
        attr_int("pharos.uptime_us", r.time),
        attr_int("pharos.client", r.client.into()),
        attr_str("pharos.kind", kind(e.kind)),
        attr_int("pharos.refers", e.refers),
        attr_str("pharos.actor", &actor),
        attr_int("pharos.task", e.task.into()),
        attr_int("pharos.attempt", e.attempt.into()),
        attr_str("pharos.action", action::name(e.action)),
        attr_str("pharos.permission", &permission(e.permission)),
        attr_str("pharos.service", &String::from_utf8_lossy(e.service)),
        attr_str("pharos.outcome", outcome_name(e.outcome)),
        attr_str("pharos.detail", &detail),
    ];
    if e.action == action::INFER && r.client == client::RUNTIME {
        attrs.push(attr_str("gen_ai.operation.name", "text_completion"));
        if !actor.is_empty() {
            attrs.push(attr_str("gen_ai.agent.name", &actor));
        }
        if let Some(Permission::Model(m)) = e.permission {
            attrs.push(attr_str("gen_ai.request.model", &m.to_string()));
        }
        if let Some((input, output)) = tokens(&detail) {
            attrs.push(attr_int("gen_ai.usage.input_tokens", input));
            attrs.push(attr_int("gen_ai.usage.output_tokens", output));
        }
        // A remote model's origin (#369): the route, the model the
        // provider reported (the broker's claim), redactions, fallback.
        // `pharos.*`, not GenAI names: only v0.1.0's checked names are
        // `gen_ai.*` here.
        if let Some(r) = RemoteEvent::parse(e.detail) {
            attrs.push(attr_str(
                "pharos.remote.route",
                &String::from_utf8_lossy(r.route),
            ));
            if r.fallback.is_none() {
                attrs.push(attr_str(
                    "pharos.remote.model",
                    &String::from_utf8_lossy(r.model),
                ));
            }
            if let Some(n) = r.redactions {
                attrs.push(attr_int("pharos.remote.redactions", n.into()));
            }
            if let Some(f) = r.fallback {
                attrs.push(attr_int("pharos.remote.fallback", f.into()));
            }
        }
    }
    // A message's or subtask's chain (#381), and the refusal that cut one:
    // the runtime's own trace at the end of the detail.
    let traced = matches!(e.action, action::MESSAGE | action::SUBMIT | action::REFUSE);
    if let Some((_, t)) = Trace::split(e.detail).filter(|_| traced && r.client == client::RUNTIME) {
        attrs.push(attr_int("pharos.correlation", t.correlation.into()));
        match t.cause {
            Some(Cause::Task(task)) => attrs.push(attr_int("pharos.causation.task", task.into())),
            Some(Cause::Message(seq)) => attrs.push(attr_int("pharos.causation.sequence", seq)),
            None => {}
        }
        attrs.push(attr_int("pharos.depth", t.depth.into()));
    }
    let body = format!(
        "{} {} {} {}",
        action::name(e.action),
        kind(e.kind),
        outcome_name(e.outcome),
        detail
    );
    Some(format!(
        "{{\"severityText\":{},\"body\":{{\"stringValue\":{}}},\"attributes\":[{}]}}",
        json_str(if e.outcome == outcome::OK || e.outcome == outcome::NONE {
            "INFO"
        } else {
            "WARN"
        }),
        json_str(body.trim_end()),
        attrs.join(",")
    ))
}

/// OTLP/JSON (`ExportLogsServiceRequest`): one resource per boot, one log
/// record per audit record.
pub fn otlp(dir: &Path, public: &[u8; 32]) -> Result<String> {
    let mut resources = Vec::new();
    for b in boots(dir, public)? {
        let records: Vec<String> = b
            .records
            .iter()
            .enumerate()
            .map(|(i, r)| {
                log_record(r).ok_or(format!("boot {}: record {i} does not parse", b.number))
            })
            .collect::<Result<_>>()?;
        let resource = [
            attr_str("service.name", "pharos"),
            attr_int("pharos.boot", b.number.into()),
            attr_str("pharos.audit_key", &crate::sign::hex(public)),
            attr_str(
                "pharos.boot_measurement",
                &crate::sign::hex(&b.head.measurement),
            ),
        ];
        resources.push(format!(
            "{{\"resource\":{{\"attributes\":[{}]}},\"scopeLogs\":[{{\"scope\":{{\"name\":\"pharos.audit\",\"version\":\"1\"}},\"schemaUrl\":{},\"logRecords\":[{}]}}]}}",
            resource.join(","),
            json_str(GENAI_SCHEMA),
            records.join(",")
        ));
    }
    Ok(format!("{{\"resourceLogs\":[{}]}}\n", resources.join(",")))
}

/// `YYYY-MM-DD HH:MM:SS UTC` for Unix seconds (Howard Hinnant's
/// `civil_from_days`).
fn utc(secs: u64) -> String {
    let (days, rest) = ((secs / 86_400) as i64, secs % 86_400);
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + i64::from(m <= 2);
    format!(
        "{y:04}-{m:02}-{d:02} {:02}:{:02}:{:02} UTC",
        rest / 3600,
        rest / 60 % 60,
        rest % 60
    )
}

/// Gaps over `limit` seconds between batches the collector took, and
/// every batch it refused, from `collector.log`, but the log's first line
/// when it is a `Gap` with a batch taken at once after (#394): the
/// `evidence` service's first question to a fresh collector, a head alone,
/// which the collector refuses as a gap, telling it where to start. A gap
/// refused later is always listed.
fn log_findings(dir: &Path, limit: u64) -> Vec<String> {
    let text = fs::read_to_string(dir.join("collector.log")).unwrap_or_default();
    let mut out = Vec::new();
    let mut last_ok: Option<u64> = None;
    let lines: Vec<&str> = text.lines().collect();
    for (i, line) in lines.iter().enumerate() {
        let Some((t, what)) = line.split_once(' ') else {
            continue;
        };
        let Ok(t) = t.parse::<u64>() else { continue };
        let taken_next = (lines.get(i + 1))
            .and_then(|l| l.split_once(' '))
            .is_some_and(|(_, w)| w.starts_with("ok "));
        if i == 0 && what == "refused Gap" && taken_next {
            continue;
        }
        if what.starts_with("ok ") {
            if let Some(prev) = last_ok
                && t.saturating_sub(prev) > limit
            {
                out.push(format!(
                    "no batch taken from {} to {} ({} s)",
                    utc(prev),
                    utc(t),
                    t - prev
                ));
            }
            last_ok = Some(t);
        } else {
            out.push(format!("{}: {what}", utc(t)));
        }
    }
    out
}

/// The one-page report (evidence.md, "The report"), from the collector's
/// copy in `dir`, the release's `SHA256SUMS` if given, and the
/// differences with an export if given.
pub fn report(
    dir: &Path,
    public: &[u8; 32],
    sums: Option<&Path>,
    export: Option<&Path>,
) -> Result<String> {
    let boots = boots(dir, public)?;
    let published = match sums {
        Some(p) => Some(
            fs::read_to_string(p)
                .map_err(|e| format!("cannot read {}: {e}", p.display()))?
                .lines()
                .find_map(|l| l.strip_prefix("boot-measurement ").map(str::to_owned))
                .ok_or(format!("{}: no boot-measurement line", p.display()))?,
        ),
        None => None,
    };
    let mut md = String::new();
    let _ = writeln!(md, "# Pharos evidence report\n");
    let _ = writeln!(md, "- **Device audit key:** `{}`", crate::sign::hex(public));
    let _ = writeln!(
        md,
        "- **Source:** the collector's copy, every record verified against a head signed by that key"
    );
    let _ = writeln!(
        md,
        "- **Conventions:** OTLP export with GenAI semantic conventions v0.1.0\n"
    );
    let _ = writeln!(md, "## Boots\n");
    let _ = writeln!(
        md,
        "| Boot | Records anchored | Last head at | Measurement |"
    );
    let _ = writeln!(md, "| --- | --- | --- | --- |");
    for b in &boots {
        let m = crate::sign::hex(&b.head.measurement);
        let matches = match &published {
            Some(p) if *p == m => "matches `SHA256SUMS`".to_owned(),
            Some(_) => "**differs from `SHA256SUMS`**".to_owned(),
            None => format!("`{}…`", &m[..16]),
        };
        let _ = writeln!(
            md,
            "| {} | {} | {:.1} s after boot | {matches} |",
            b.number,
            b.records.len(),
            b.head.uptime_us as f64 / 1e6
        );
    }
    let mut sections: BTreeMap<&str, Vec<String>> = BTreeMap::new();
    let mut infer = (0u64, 0u64, 0u64);
    // Remote models (#369) by agent, owner, and model: calls, fallbacks,
    // redactions, and the provider's input and output tokens.
    let mut remote: BTreeMap<(String, String, String), [u64; 5]> = BTreeMap::new();
    for b in &boots {
        // Each attempt's owner, and its last `infer` event's tokens.
        let mut owners: BTreeMap<(u32, u8), String> = BTreeMap::new();
        let mut last: BTreeMap<(u32, u8), Option<(u64, u64)>> = BTreeMap::new();
        // Each attempt's open inference call: its line in the section, to
        // which the call's outcome and events are added, one line a call
        // (#394: the demo's report fits a page).
        let mut calls: BTreeMap<(u32, u8), usize> = BTreeMap::new();
        for bytes in &b.records {
            let Some(r) = Record::parse(bytes) else {
                continue;
            };
            let e = r.entry;
            let (actor, detail) = (
                String::from_utf8_lossy(e.actor),
                String::from_utf8_lossy(e.detail),
            );
            // Each line names its client, and a section takes records only
            // from the client that writes them (M6.7 review F4).
            let line = format!(
                "boot {} #{} client {}: {actor} {} {} {detail}",
                b.number,
                r.sequence,
                r.client,
                action::name(e.action),
                permission(e.permission)
            );
            let line = line.split_whitespace().collect::<Vec<_>>().join(" ");
            let runtime = r.client == client::RUNTIME;
            let section = match e.action {
                action::START if e.kind == Kind::Event && runtime => Some("Agents and owners"),
                action::GRANT | action::REVOKE if runtime || r.client == client::TRUST => {
                    Some("Grants and revocations")
                }
                action::APPROVE | action::REFUSE if runtime || r.client == client::TRUST => {
                    Some("Approvals and refusals by people")
                }
                // An ask no one answered in time (#330); a grant's own
                // expiry is OK.
                action::EXPIRE if runtime && e.outcome == outcome::REFUSED => {
                    Some("Approvals and refusals by people")
                }
                action::POLICY if runtime => Some("Policy"),
                action::STOP if runtime || r.client == client::TRUST => Some("Stops"),
                _ => None,
            };
            if let Some(s) = section {
                sections.entry(s).or_default().push(line.clone());
            }
            if e.outcome == outcome::REFUSED {
                sections.entry("Refusals").or_default().push(line.clone());
            }
            let attempt = (e.task, e.attempt);
            if runtime && e.action == action::START && e.kind == Kind::Event {
                let owner = detail
                    .strip_prefix("owner ")
                    .and_then(|d| d.split(' ').next());
                owners.insert(attempt, owner.unwrap_or("").to_owned());
            }
            if e.action == action::INFER && runtime && e.kind == Kind::Event {
                match RemoteEvent::parse(e.detail) {
                    Some(r) => {
                        let model = format!(
                            "{} via {}",
                            permission(e.permission),
                            String::from_utf8_lossy(r.route)
                        );
                        let owner = owners.get(&attempt).cloned().unwrap_or_default();
                        let sum = remote
                            .entry((actor.to_string(), owner, model.trim().to_owned()))
                            .or_default();
                        sum[0] += 1;
                        sum[2] += u64::from(r.redactions.unwrap_or(0));
                        // The `o` event just before it; a fallback's tokens
                        // are the local model's.
                        match (r.fallback, last.remove(&attempt).flatten()) {
                            (Some(_), _) => sum[1] += 1,
                            (None, Some((i, o))) => {
                                sum[3] += i;
                                sum[4] += o;
                            }
                            (None, None) => {}
                        }
                    }
                    None => {
                        last.insert(attempt, tokens(&detail));
                    }
                }
            }
            if e.action == action::INFER && runtime {
                if e.kind == Kind::Intent {
                    infer.0 += 1;
                }
                if let Some((i, o)) = tokens(&detail) {
                    infer.1 += i;
                    infer.2 += o;
                }
                let section = sections.entry("Inference (HMACs only)").or_default();
                match (e.kind, calls.get(&attempt)) {
                    (Kind::Intent, _) => {
                        calls.insert(attempt, section.len());
                        section.push(line);
                    }
                    // Its outcome: said only if not OK.
                    (Kind::Outcome, Some(&at)) => {
                        if e.outcome != outcome::OK {
                            section[at] += &format!("; {}", outcome_name(e.outcome));
                        }
                    }
                    (Kind::Event, Some(&at)) => {
                        let d = detail.split_whitespace().collect::<Vec<_>>().join(" ");
                        section[at] += &format!("; {d}");
                    }
                    _ => section.push(line),
                }
            }
        }
    }
    let _ = writeln!(
        md,
        "\n**Inference:** {} calls, {} prompt tokens, {} generated tokens.",
        infer.0, infer.1, infer.2
    );
    if !remote.is_empty() {
        let _ = writeln!(
            md,
            "\n## Remote models\n\nThe tokens are the provider's, as the broker reported them; \
             a fallback's are the local model's and not counted here. The gateway's records of \
             each request are in the trail beside them.\n\n\
             | Agent | Owner | Model | Calls | Fallbacks | Redactions | Input tokens | Output tokens |\n\
             | --- | --- | --- | --- | --- | --- | --- | --- |"
        );
        for ((agent, owner, model), u) in &remote {
            let _ = writeln!(
                md,
                "| {agent} | {owner} | {model} | {} | {} | {} | {} | {} |",
                u[0], u[1], u[2], u[3], u[4]
            );
        }
    }
    for (title, lines) in &sections {
        let _ = writeln!(md, "\n## {title}\n");
        for l in lines {
            let _ = writeln!(md, "- {l}");
        }
    }
    let mut unverified = log_findings(dir, 120);
    if let Some(export) = export {
        let f = crate::collector::verify(export, dir, public)?;
        unverified.extend(f.problems);
        unverified.extend(f.notes);
    }
    let _ = writeln!(md, "\n## What did not verify\n");
    if unverified.is_empty() {
        let _ = writeln!(md, "Nothing: no gap over 120 s, no refused batch.");
    }
    for u in unverified {
        let _ = writeln!(md, "- {u}");
    }
    Ok(md)
}

#[cfg(test)]
mod tests {
    use super::*;
    use pharos_crypto::sha256;
    use pharos_image::head::anchor_seed;
    use pharos_proto::audit::{Entry, client};

    fn rec(
        seq: u64,
        act: u8,
        k: Kind,
        actor: &str,
        perm: Option<Permission>,
        o: u8,
        d: &str,
    ) -> Vec<u8> {
        let r = Record {
            sequence: seq,
            time: seq * 1000,
            client: client::RUNTIME,
            entry: Entry {
                kind: k,
                refers: 0,
                actor: actor.as_bytes(),
                task: 1,
                attempt: 1,
                action: act,
                permission: perm,
                service: b"",
                outcome: o,
                detail: d.as_bytes(),
            },
        };
        let mut out = [0u8; 512];
        let n = r.encode(&mut out).unwrap();
        out[..n].to_vec()
    }

    /// A collector directory with one boot of `records` and its head.
    fn collector(name: &str, records: &[Vec<u8>]) -> (std::path::PathBuf, [u8; 32]) {
        let dir =
            std::env::temp_dir().join(format!("pharos-evidence-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let seed = anchor_seed(&[5; 32]);
        let mut log = Vec::new();
        let mut chain = [0u8; 32];
        for r in records {
            log.extend_from_slice(&(r.len() as u32).to_le_bytes());
            log.extend_from_slice(r);
            chain = sha256(&[&chain, r]);
        }
        fs::write(dir.join("log-1"), log).unwrap();
        let head = Head {
            boot: 1,
            records: records.len() as u64,
            chain,
            measurement: [0xab; 32],
            uptime_us: 9_500_000,
        }
        .sign(&seed);
        fs::write(dir.join("head-1"), head).unwrap();
        fs::write(
            dir.join("collector.log"),
            "1796000000 ok 1 2\n1796000300 ok 1 3\n1796000301 refused Chain\n",
        )
        .unwrap();
        (dir, pharos_image::public_key(&seed))
    }

    fn trail() -> Vec<Vec<u8>> {
        vec![
            rec(
                0,
                action::START,
                Kind::Event,
                "worker",
                None,
                outcome::OK,
                "owner alice policy compiled",
            ),
            rec(
                1,
                action::INFER,
                Kind::Intent,
                "worker",
                Some(Permission::Model(1)),
                outcome::NONE,
                "p0123456789abcdef0123456789abcdef",
            ),
            rec(
                2,
                action::INFER,
                Kind::Event,
                "worker",
                None,
                outcome::OK,
                "ofedcba9876543210fedcba9876543210 233 17",
            ),
            rec(
                3,
                action::GRANT,
                Kind::Event,
                "worker",
                None,
                outcome::REFUSED,
                "over \"budget\"",
            ),
        ]
    }

    #[test]
    fn otlp_maps_each_record_and_the_genai_attributes() {
        let (dir, public) = collector("otlp", &trail());
        let json = otlp(&dir, &public).unwrap();
        assert!(json.starts_with("{\"resourceLogs\":[{\"resource\""));
        assert_eq!(json.matches("\"severityText\"").count(), 4);
        assert!(json.contains(GENAI_SCHEMA));
        assert!(json.contains(
            "{\"key\":\"gen_ai.operation.name\",\"value\":{\"stringValue\":\"text_completion\"}}"
        ));
        assert!(
            json.contains("{\"key\":\"gen_ai.request.model\",\"value\":{\"stringValue\":\"1\"}}")
        );
        assert!(
            json.contains(
                "{\"key\":\"gen_ai.usage.input_tokens\",\"value\":{\"intValue\":\"233\"}}"
            )
        );
        assert!(
            json.contains(
                "{\"key\":\"gen_ai.usage.output_tokens\",\"value\":{\"intValue\":\"17\"}}"
            )
        );
        assert!(json.contains("over \\\"budget\\\""), "escaped");
        assert!(json.contains("pharos.boot_measurement"));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn otlp_carries_correlation_causation_and_depth() {
        let int =
            |k: &str, v: u64| format!("{{\"key\":\"{k}\",\"value\":{{\"intValue\":\"{v}\"}}}}");
        let records = [
            rec(
                0,
                action::MESSAGE,
                Kind::Intent,
                "talker",
                None,
                outcome::NONE,
                "kind 1 len 3 c4 s#4 d1",
            ),
            rec(
                1,
                action::MESSAGE,
                Kind::Intent,
                "hearer",
                None,
                outcome::NONE,
                "kind 2 len 0 c9 s0 d2",
            ),
            rec(
                2,
                action::SUBMIT,
                Kind::Intent,
                "boss",
                None,
                outcome::NONE,
                "helper 7 c4 d3",
            ),
            rec(
                3,
                action::REFUSE,
                Kind::Event,
                "boss",
                None,
                outcome::REFUSED,
                "over depth c4 s1 d9",
            ),
            // From before #381: no trace, no attributes.
            rec(
                4,
                action::MESSAGE,
                Kind::Intent,
                "old",
                None,
                outcome::NONE,
                "kind 1 len 3",
            ),
        ];
        let lines: Vec<String> = records.iter().map(|r| log_record(r).unwrap()).collect();
        assert!(lines[0].contains(&int("pharos.correlation", 4)));
        assert!(lines[0].contains(&int("pharos.causation.task", 4)));
        assert!(lines[0].contains(&int("pharos.depth", 1)));
        assert!(lines[1].contains(&int("pharos.causation.sequence", 0)));
        assert!(lines[1].contains(&int("pharos.depth", 2)));
        assert!(lines[2].contains(&int("pharos.correlation", 4)));
        assert!(
            !lines[2].contains("pharos.causation"),
            "a subtask records none"
        );
        assert!(lines[2].contains(&int("pharos.depth", 3)));
        assert!(lines[3].contains(&int("pharos.depth", 9)));
        assert!(!lines[4].contains("pharos.correlation"));
        assert!(!lines[4].contains("pharos.depth"));
    }

    #[test]
    fn the_report_lists_what_happened_and_what_did_not_verify() {
        let (dir, public) = collector("report", &trail());
        let sums = dir.join("SHA256SUMS");
        fs::write(
            &sums,
            format!("x  a\nboot-measurement {}\n", crate::sign::hex(&[0xab; 32])),
        )
        .unwrap();
        let md = report(&dir, &public, Some(&sums), None).unwrap();
        assert!(
            md.contains("| 1 | 4 | 9.5 s after boot | matches `SHA256SUMS` |"),
            "{md}"
        );
        assert!(md.contains(
            "## Agents and owners\n\n- boot 1 #0 client 3: worker start owner alice policy compiled"
        ));
        assert!(md.contains("**Inference:** 1 calls, 233 prompt tokens, 17 generated tokens."));
        // A call on one line: its intent, then its events (#394).
        assert!(
            md.contains(
                "## Inference (HMACs only)\n\n- boot 1 #1 client 3: worker infer model 1 \
             p0123456789abcdef0123456789abcdef; ofedcba9876543210fedcba9876543210 233 17\n\n"
            ),
            "{md}"
        );
        assert!(md.contains("## Refusals\n\n- boot 1 #3 client 3: worker grant over \"budget\""));
        assert!(md.contains("- no batch taken from 2026-11-30 "), "{md}");
        assert!(md.contains("(300 s)"));
        assert!(md.contains("refused Chain"));
        fs::write(
            &sums,
            format!("boot-measurement {}\n", crate::sign::hex(&[0xcd; 32])),
        )
        .unwrap();
        let md = report(&dir, &public, Some(&sums), None).unwrap();
        assert!(md.contains("**differs from `SHA256SUMS`**"));
        let other = pharos_image::public_key(&anchor_seed(&[6; 32]));
        assert!(
            report(&dir, &other, None, None).is_err(),
            "another key's heads"
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn remote_models_in_the_report_and_the_export() {
        // #369: by agent, owner, and model, with the `o` event's tokens.
        let hex = "s0123456789abcdef0123456789abcdef";
        let mut t = trail();
        t.extend([
            rec(
                4,
                action::INFER,
                Kind::Event,
                "worker",
                None,
                outcome::OK,
                "o00 300 40",
            ),
            rec(
                5,
                action::INFER,
                Kind::Event,
                "worker",
                // A remote model (D-041, #373).
                Some(Permission::Model(32)),
                outcome::OK,
                &format!("remote claude claude-sonnet r2 {hex}"),
            ),
            rec(
                6,
                action::INFER,
                Kind::Event,
                "worker",
                None,
                outcome::OK,
                "o00 9 9",
            ),
            rec(
                7,
                action::INFER,
                Kind::Event,
                "worker",
                Some(Permission::Model(32)),
                outcome::OK,
                &format!("remote claude - r0 f2 {hex}"),
            ),
        ]);
        let (dir, public) = collector("remote", &t);
        let md = report(&dir, &public, None, None).unwrap();
        assert!(
            md.contains("| worker | alice | model 32 via claude | 2 | 1 | 2 | 300 | 40 |"),
            "{md}"
        );
        assert!(md.contains("**Inference:** 1 calls, 542 prompt tokens, 66 generated tokens."));
        let json = otlp(&dir, &public).unwrap();
        assert!(json.contains(
            "{\"key\":\"pharos.remote.model\",\"value\":{\"stringValue\":\"claude-sonnet\"}}"
        ));
        assert!(
            json.contains("{\"key\":\"pharos.remote.fallback\",\"value\":{\"intValue\":\"2\"}}")
        );
        assert!(json.contains("pharos.remote.route"));
        assert!(
            json.contains("{\"key\":\"gen_ai.request.model\",\"value\":{\"stringValue\":\"32\"}}"),
            "{json}"
        );
        // No remote model, no section.
        let (dir2, public) = collector("no-remote", &trail());
        let md = report(&dir2, &public, None, None).unwrap();
        assert!(!md.contains("## Remote models"));
        let _ = (fs::remove_dir_all(&dir), fs::remove_dir_all(&dir2));
    }

    #[test]
    fn a_gap_taken_at_once_after_is_the_service_asking() {
        // #394: the `evidence` service's first head alone, refused as a
        // gap by a fresh collector, then the records from there, taken.
        let (dir, public) = collector("asked", &trail());
        fs::write(
            dir.join("collector.log"),
            "1796000000 refused Gap\n1796000001 ok 1 4\n1796000002 refused Gap\n1796000003 ok 5 8\n",
        )
        .unwrap();
        let md = report(&dir, &public, None, None).unwrap();
        let unverified = md.split("## What did not verify").nth(1).unwrap();
        // Only the first line is the service asking: a later gap is listed,
        // though a batch was taken after it.
        assert_eq!(unverified.matches("refused Gap").count(), 1, "{md}");
        assert!(
            unverified.contains(&format!("{}: refused Gap", utc(1_796_000_002))),
            "{md}"
        );
        fs::write(
            dir.join("collector.log"),
            "1796000000 refused Gap\n1796000001 ok 1 4\n",
        )
        .unwrap();
        let md = report(&dir, &public, None, None).unwrap();
        assert!(
            md.contains("Nothing: no gap over 120 s, no refused batch."),
            "{md}"
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn utc_dates() {
        assert_eq!(utc(0), "1970-01-01 00:00:00 UTC");
        assert_eq!(utc(1_796_034_169), "2026-11-30 10:22:49 UTC");
        assert_eq!(utc(951_782_400), "2000-02-29 00:00:00 UTC");
    }
}
