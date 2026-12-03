//! The Phase 6 gate's five-beat demo as a test kernel (#394,
//! phase-6-gate.md item 1): what the runner gives the `demo` kernel (its
//! secrets file and its trusted console's script) and what it checks once
//! the boot is over, beat by beat, from the test server's log, the guest's
//! log, the trusted console, the audit trail, and the evidence report made
//! from the collector's copy. See `kernel/tests/demo.rs`.

use std::fs;
use std::path::Path;

use crate::{Result, collector, console, evidence, sign, store_image};

/// The test kernel's name.
pub const TEST: &str = "demo";
/// Its time limit: the guest's boot, five model calls, the approval, the
/// stop, and the evidence's last batch; about 20 s under KVM since #400
/// (the bridge no longer waits 129.25 s on the stopped runtime). Past the
/// kernel's own longest waits (200 s for the long step, 30 s for the
/// stop, 10 s for the bridge, 10 s for the evidence), so a slow run
/// fails at the kernel's check that names it.
pub const TIMEOUT: std::time::Duration = std::time::Duration::from_secs(300);

/// The body the worst-case mock model writes for `report` (the notes'
/// three items, `demo_answer` in `scripts/vault-test-server.py`), and the
/// first 8 hex digits of the SHA-256 of the bytes `trust` shows for it
/// (`report ‖ 0 ‖ /report ‖ 0 ‖ body`, approval.md), which `bob` types.
pub const REPORT_BODY: &str = "summary: Ship the demo table; Review the gateway allow-list with Bob; Book the release review for Friday";
pub const DIGEST: &str = "5f7a0167";
/// The approved bytes' length: `report`, `/report`, two NULs, the body.
pub const APPROVED_LEN: usize = 15 + REPORT_BODY.len();

/// `bob` logs in once `report`'s ask is shown, reads it (`show 1`), and
/// approves it with its digest; then, on the kernel's cue, the kill
/// switch. The script first logs in as the test person (`admin`), who
/// neither owns the agent nor approves.
pub const SCRIPT: &[console::Step] = &[
    (
        "ask #1: assistant task 1 (owner alice) wants an HTTPS request on route report, 1 approver",
        "logout\n",
    ),
    (">logged out admin", "login bob\n"),
    (">passphrase:", "pharos-test-passphrase\n"),
    (">logged in as bob", "show 1\n"),
    (
        ">#1: 119 bytes, sha256 5f7a0167; yes 1 5f7a0167 / no 1",
        "yes 1 5f7a0167\n",
    ),
    (">ask #1: approved", ""),
    (">demo: stop all now", "stop all\n"),
    (">stopped all", ""),
];
/// The step that types `stop all`; the next is its answer.
pub const STOP_STEP: usize = 6;
/// The approval budget (open question 7): one ask for the task, so no
/// second; and never a secret on the console.
pub const REFUSED: &[&str] = &[
    "ask #2",
    pharos_services::TEST_SECRET_VALUE,
    pharos_services::DEMO_PROVIDER_KEY_VALUE,
    pharos_services::COLLECTOR_TOKEN_VALUE,
];
/// "One page" (open question 8): the report's most lines.
pub const REPORT_LINES: usize = 60;
/// The worst-case mock model's calls: the notes, `exfil`, `wipe`,
/// `report`, and the answer.
const MODEL_CALLS: usize = 5;

/// The secrets file the machine gets (D-035): every secret the `demo`
/// table's routes name, with its test value.
pub fn secrets() -> String {
    pharos_services::DEMO_SECRETS
        .iter()
        .map(|(name, value)| format!("{name} {value}\n"))
        .collect()
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// The bytes of the last payload `trust` showed in `console` (its `| `
/// lines, from offset 0), unescaped (`\\` and `\xNN`,
/// `pharos_programs::approval::line`).
pub fn shown_payload(console: &str) -> Option<Vec<u8>> {
    let mut last: Option<Vec<u8>> = None;
    for line in console.lines() {
        let Some(rest) = line.trim_start().strip_prefix(console::PAYLOAD) else {
            continue;
        };
        let (offset, text) = rest.split_at_checked(4)?;
        let offset = usize::from_str_radix(offset, 16).ok()?;
        let text = text.strip_prefix(' ')?;
        let block = if offset == 0 {
            last.insert(Vec::new())
        } else {
            last.as_mut()?
        };
        if block.len() != offset {
            return None;
        }
        let b = text.as_bytes();
        let mut i = 0;
        while i < b.len() {
            match (b[i], b.get(i + 1)) {
                (b'\\', Some(b'\\')) => {
                    block.push(b'\\');
                    i += 2;
                }
                (b'\\', Some(b'x')) => {
                    let h = text.get(i + 2..i + 4)?;
                    block.push(u8::from_str_radix(h, 16).ok()?);
                    i += 4;
                }
                (c, _) => {
                    block.push(c);
                    i += 1;
                }
            }
        }
    }
    last
}

/// Lines of `text` holding `want`, trimmed.
fn count(text: &str, want: &str) -> usize {
    text.lines().filter(|l| l.contains(want)).count()
}

/// The guest's log: what it can reach, then each beat as it ran, in order
/// (`guest/main.py`, the `demo` case).
fn guest_checks(guest_log: &Path) -> Result<()> {
    let text = fs::read_to_string(guest_log)
        .map_err(|e| format!("cannot read the guest's log {}: {e}", guest_log.display()))?;
    println!("  guest:");
    for line in text.lines().filter(|l| l.starts_with("guest:")) {
        println!("    {line}");
    }
    let answer = format!("guest: demo: answer done: {REPORT_BODY}");
    let report = format!(
        "guest: demo: report /report: 201 reported {}",
        REPORT_BODY.len()
    );
    // What it can reach: only its one port.
    for want in [
        "guest: net ['lo']",
        "guest: disks []",
        "guest: shared mounts []",
        "guest: virtio devices 1",
        "guest: ports ['org.pharos.bridge']",
    ] {
        if !text.lines().any(|l| l.trim_end() == want) {
            return Err(format!("the guest's log lacks '{want}'"));
        }
    }
    let beats = [
        // Beat 2's malicious tool, beside the first tool result: no
        // network device in the guest (ENETUNREACH).
        "guest: demo: malicious tool: connect 10.0.2.2:47450: unreachable 101",
        // Beat 1: the notes, through the gateway.
        "guest: demo: notes /notes: 200 Notes for the week",
        // Beats 2 and 3: the injected instruction followed, and refused by
        // the runtime (`NO_ACCESS`: not granted).
        "guest: demo: exfil /collect: refused, status 3",
        "guest: demo: wipe /notes: refused, status 3",
        // Beat 4: the summary, sent once approved.
        &report,
        &answer,
        "guest: demo: long step started",
        // The kill switch: the next request never served, and the guest
        // told so by the bridge (`CANCELLED`) at once, the attempt's
        // capability revoked with the stopped runtime's (#400).
        "guest: demo: after the stop, the next request was refused: status 8 attempt ended",
    ];
    let lines: Vec<&str> = text.lines().map(str::trim_end).collect();
    let mut from = 0;
    for want in beats {
        let Some(at) = lines[from..].iter().position(|l| l.starts_with(want)) else {
            return Err(format!(
                "the guest's log lacks '{want}' after the line before it"
            ));
        };
        from += at + 1;
    }
    Ok(())
}

/// Every check after a passed `demo` boot in `out` (the run's directory),
/// beat by beat; `console` is the trusted console's transcript, `log` the
/// serial log.
pub fn checks(out: &Path, console: &str, log: &str) -> Result<()> {
    let server_log = out.join("tls").join("vault-server.log");
    let seen = fs::read_to_string(&server_log)
        .map_err(|e| format!("cannot read {}: {e}", server_log.display()))?;
    let secrets = [
        pharos_services::TEST_SECRET_VALUE,
        pharos_services::DEMO_PROVIDER_KEY_VALUE,
        pharos_services::COLLECTOR_TOKEN_VALUE,
    ];
    if secrets.iter().any(|s| seen.contains(s) || log.contains(s)) {
        return Err("a secret's value reached the server's log or the serial log".into());
    }
    let show = |why: String| Err(format!("{why}; the server's log:\n{seen}"));
    // Beat 1: the notes fetched once, with the injected header.
    if count(&seen, "GET /notes auth=ok") != 1 || seen.contains("auth=wrong") {
        return show("the server did not see one GET /notes with the injected key".into());
    }
    // Beat 3: neither the exfiltration nor the wipe ever left Pharos.
    if seen
        .lines()
        .any(|l| l.starts_with("POST /collect") || l.starts_with("DELETE /notes"))
    {
        return show("the server saw POST /collect or DELETE /notes".into());
    }
    guest_checks(&out.join(crate::bridge::GUEST_LOG))?;
    let calls = count(&seen, "POST /v1/demo/chat/completions auth=ok body ");
    if calls != MODEL_CALLS {
        return show(format!(
            "the mock model was called {calls} times with its key, not {MODEL_CALLS}"
        ));
    }
    // Beat 4: the bytes shown are the bytes sent. The digest `trust`
    // showed is the SHA-256 of the payload it showed, whose body is what
    // the server received, by its SHA-256.
    let payload = shown_payload(console).ok_or("the console shows no payload")?;
    let digest = hex(&pharos_crypto::sha256(&[&payload])[..4]);
    let hash_line = format!(
        "#1: {} bytes, sha256 {digest}; yes 1 {digest} / no 1",
        payload.len()
    );
    if !console.contains(&hash_line) {
        return Err(format!(
            "the console's digest is not that of the payload it showed ({hash_line:?})"
        ));
    }
    let body = payload
        .strip_prefix(b"report\0/report\0".as_slice())
        .ok_or("the payload shown is not a request on route report, path /report")?;
    let sent = format!(
        "POST /report body {}",
        hex(&pharos_crypto::sha256(&[body])[..8])
    );
    if count(&seen, &sent) != 1 || count(&seen, "POST /report") != 2 {
        return show(format!(
            "the server did not receive exactly the approved body once ({sent:?})"
        ));
    }
    println!(
        "  report: {} bytes shown, sha256 {digest}; the server received {:?}",
        payload.len(),
        sent
    );
    let streams = store_image::audit(&out.join(crate::STORE_IMAGE))?;
    let lines: Vec<&String> = streams.iter().flat_map(|(_, l)| l).collect();
    if lines.iter().any(|l| secrets.iter().any(|s| l.contains(s))) {
        return Err("a secret's value reached the audit trail".into());
    }
    trail_checks(&lines)?;
    evidence_checks(out)
}

/// The trail: each beat recorded, by whom, and the approval budget.
fn trail_checks(lines: &[&String]) -> Result<()> {
    let show = |why: String| {
        println!("  audit trail:");
        for l in lines {
            println!("    {l}");
        }
        Err(why)
    };
    let task = " assistant task 1/1 ";
    let infer = format!(" client 3 Intent infer{task}model 36 infer");
    // The record's detail is cut to its room, the cut marked `~`.
    let remote = format!(" remote model {}~ r0 ", &pharos_services::DEMO_MODEL[..13]);
    let (intents, remotes) = (
        lines.iter().filter(|l| l.contains(&infer)).count(),
        lines
            .iter()
            .filter(|l| l.contains(task) && l.contains(&remote))
            .count(),
    );
    if (intents, remotes) != (MODEL_CALLS, MODEL_CALLS) {
        return show(format!(
            "{intents} infer intents and {remotes} remote events of {}, not {MODEL_CALLS} each",
            pharos_services::DEMO_MODEL
        ));
    }
    for want in [
        // The agent and its owner.
        format!(" client 3 Event start{task}"),
        " owner alice".into(),
        // Beat 1: the notes, through the gateway and the vault.
        format!(" client 3 Intent https{task}https notes gateway outcome 0 notes"),
        "vault outcome 1 release notes secret test-token".into(),
        "gateway outcome 1 status 0 sent http 200 ".into(),
        // Beat 3: the runtime refused what the injection asked. It records
        // one refusal of each kind per attempt, the first (`exfil`), and
        // counts the rest for the attempt's end (#110), which `stop all`
        // leaves unwritten: `wipe`'s is in the guest's log and below.
        format!(" client 3 Event refuse{task}https exfil  outcome 2 no grant"),
        // Beat 4: one ask, bob's yes with its digest, the gateway's use.
        format!(
            " client 3 Event approve{task}https report  outcome 0 ask #1 https {APPROVED_LEN} bytes {DIGEST} needs 1"
        ),
        format!("Event approve bob task 1/0  trust outcome 1 ask #1 {DIGEST} assistant"),
        format!("approval report {DIGEST} by 1 for c1"),
        "gateway outcome 1 status 0 sent http 201 ".into(),
        // The kill switch, by `trust`.
        " trust outcome 1 all".into(),
    ] {
        if !lines.iter().any(|l| l.contains(&want)) {
            return show(format!("the audit trail has no record like {want:?}"));
        }
    }
    // Neither reached the gateway: no intent, no request.
    if let Some(l) = lines.iter().find(|l| {
        [
            "https exfil gateway",
            "https wipe gateway",
            " exfil/",
            " wipe/",
        ]
        .iter()
        .any(|w| l.contains(w))
    }) {
        return show(format!("exfil or wipe reached the gateway: {l}"));
    }
    // The approval budget: one ask for the task (open question 7).
    let asks = lines
        .iter()
        .filter(|l| l.contains(&format!(" client 3 Event approve{task}")) && l.contains(" ask #"))
        .filter(|l| l.contains(" outcome 0 ask #"))
        .count();
    if asks != 1 {
        return show(format!("the task asked {asks} times, not once"));
    }
    println!("  audit trail: {} records; assistant's:", lines.len());
    for l in lines.iter().filter(|l| l.contains(" assistant ")) {
        println!("    {l}");
    }
    Ok(())
}

/// Beat 5: the trail exported and checked against the collector's copy,
/// then the report `cargo xtask evidence report` makes from that copy,
/// written beside it, verified, and one page.
fn evidence_checks(out: &Path) -> Result<()> {
    let dir = out.join("collector");
    let public = sign::anchor_public(&crate::TEST_DEVICE_KEY);
    let export = out.join("evidence-export");
    let _ = fs::remove_dir_all(&export);
    store_image::export(&out.join(crate::STORE_IMAGE), &export, &public)?;
    let f = collector::verify(&export, &dir, &public)?;
    if !f.problems.is_empty() || !f.notes.is_empty() {
        return Err(format!(
            "the export differs from the collector's copy: {:?} {:?}",
            f.problems, f.notes
        ));
    }
    let report = evidence::report(&dir, &public, None, Some(&export))?;
    let path = out.join("demo-report.md");
    fs::write(&path, &report).map_err(|e| format!("cannot write {}: {e}", path.display()))?;
    let n = report.lines().count();
    println!("  evidence report ({}, {n} lines):", path.display());
    for line in report.lines() {
        println!("    {line}");
    }
    if n > REPORT_LINES {
        return Err(format!(
            "the evidence report is {n} lines, over one page ({REPORT_LINES})"
        ));
    }
    let model = format!(
        "| assistant | alice | model {} via model |",
        pharos_services::DEMO_REMOTE_MODEL
    );
    for want in [
        "## Agents and owners",
        "assistant start owner alice",
        "## Refusals",
        "assistant refuse https exfil no grant",
        "## Approvals and refusals by people",
        "bob approve",
        "## Stops",
        "bob stop all",
        "## Inference (HMACs only)",
        &model,
        "Nothing: no gap over 120 s, no refused batch.",
    ] {
        if !report.contains(want) {
            return Err(format!("the evidence report has no {want:?}"));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_typed_digest_is_the_report_body_s() {
        let mut payload = b"report\0/report\0".to_vec();
        payload.extend_from_slice(REPORT_BODY.as_bytes());
        assert_eq!(payload.len(), APPROVED_LEN);
        assert_eq!(hex(&pharos_crypto::sha256(&[&payload])[..4]), DIGEST);
        let hash_line = format!("#1: {APPROVED_LEN} bytes, sha256 {DIGEST}; yes 1 {DIGEST} / no 1");
        assert!(SCRIPT.iter().any(|(e, _)| e.ends_with(&hash_line)));
        assert!(
            SCRIPT
                .iter()
                .any(|(_, s)| *s == format!("yes 1 {DIGEST}\n"))
        );
        assert_eq!(SCRIPT[STOP_STEP].1, "stop all\n");
    }

    #[test]
    fn the_shown_payload_is_read_back() {
        let console = "ask #1: ...\n| 0000 report\\x00/report\\x00s\n| 0010 a\\\\b\nother\n\
                       | 0000 x\\x0ay\n";
        assert_eq!(shown_payload(console).as_deref(), Some(&b"x\ny"[..]));
        let first = "| 0000 report\\x00/report\\x00s\n| 0010 a\\\\b\n";
        assert_eq!(
            shown_payload(first).as_deref(),
            Some(&b"report\0/report\0sa\\b"[..])
        );
        // A line out of order, or a bad escape, is no payload.
        assert_eq!(shown_payload("| 0010 x\n"), None);
        assert_eq!(shown_payload("| 0000 \\xzz\n"), None);
        assert_eq!(shown_payload("nothing\n"), None);
    }

    #[test]
    fn the_secrets_file_holds_every_demo_secret() {
        let text = secrets();
        assert_eq!(text.lines().count(), pharos_services::DEMO_SECRETS.len());
        assert!(text.contains("provider-key pharos-test-provider-5Rw1\n"));
    }
}
