//! The page: one HTML file, no script, refreshed by the browser with a
//! `<meta http-equiv="refresh">` while `--watch` rewrites it.

use std::fmt::Write as _;
use std::fs;
use std::path::Path;

use pharos_image::head::{Head, LEN};

use crate::trail::{Result, checked_logs};

/// How often the page asks the browser to reload it, in seconds.
pub const REFRESH: u32 = 5;

/// `text` with `&`, `<`, `>`, `"`, and `'` escaped: every value a record
/// carries goes through here.
pub fn escape(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            c => out.push(c),
        }
    }
    out
}

/// The Unix time of the collector's last batch taken, from
/// `collector.log`.
fn last_taken(dir: &Path) -> Option<u64> {
    let log = fs::read_to_string(dir.join("collector.log")).ok()?;
    log.lines()
        .filter(|l| l.split(' ').nth(1) == Some("ok"))
        .filter_map(|l| l.split(' ').next()?.parse().ok())
        .next_back()
}

/// What the page takes beyond the copy: the first boot drift counts
/// from, and the policy text in force, for a proposal.
#[derive(Default)]
pub struct Options {
    pub since: u32,
    pub policy: Option<String>,
}

/// The page for the collector's copy in `dir`, at Unix time `now`, and
/// the proposal to write beside it, if a policy was given.
pub fn render(
    dir: &Path,
    public: &[u8; 32],
    now: u64,
    options: &Options,
) -> Result<(String, Option<String>)> {
    let logs = checked_logs(dir, public)?;
    let mut html = String::new();
    let _ = write!(
        html,
        "<!doctype html>\n<html lang=\"en\"><head><meta charset=\"utf-8\">\
         <meta http-equiv=\"refresh\" content=\"{REFRESH}\">\
         <title>Pharos dashboard</title></head><body>\n<h1>Pharos dashboard</h1>\n\
         <p><strong>Read-only.</strong> Everything here comes from the evidence \
         collector's copy of the audit trail, each boot checked against its last \
         signed head. Nothing here is approved or applied: approvals happen only on \
         Pharos's trusted console.</p>\n"
    );
    let key: String = public.iter().map(|b| format!("{b:02x}")).collect();
    let _ = writeln!(
        html,
        "<p>Device audit key: <code>{}</code></p>",
        escape(&key)
    );
    let age = match last_taken(dir) {
        Some(t) => format!("{} s ago", now.saturating_sub(t)),
        None => "never".into(),
    };
    let _ = writeln!(
        html,
        "<p>Last batch the collector took: {}</p>",
        escape(&age)
    );
    let _ = writeln!(
        html,
        "<h2>Boots</h2>\n<table>\n<tr><th>Boot</th><th>Records anchored</th>\
         <th>Last head, after boot</th></tr>"
    );
    for (boot, records) in &logs {
        let heads = fs::read(dir.join(format!("head-{boot}"))).unwrap_or_default();
        let uptime = heads
            .len()
            .checked_sub(LEN)
            .and_then(|at| Head::verify(&heads[at..], public).ok())
            .map_or(0.0, |h| h.uptime_us as f64 / 1e6);
        let _ = writeln!(
            html,
            "<tr><td>{boot}</td><td>{}</td><td>{uptime:.1} s</td></tr>",
            records.len()
        );
    }
    html.push_str("</table>\n");
    html.push_str(&crate::views::render(&logs));
    let drift = crate::drift::drift(&logs, options.since);
    let _ = writeln!(
        html,
        "<h2>Drift, from boot {}</h2>\n<table>\n<tr><th>Agent</th><th>Granted, never used</th>\
         <th>Used without a grant</th></tr>",
        options.since
    );
    let list = |ps: &[pharos_proto::permission::Permission]| {
        ps.iter()
            .map(|p| {
                let mut t = [0u8; pharos_proto::permission::TEXT];
                escape(&String::from_utf8_lossy(p.text(&mut t)))
            })
            .collect::<Vec<_>>()
            .join(", ")
    };
    for (agent, d) in &drift {
        let _ = writeln!(
            html,
            "<tr><td>{}</td><td>{}</td><td style=\"color:#b00000\">{}</td></tr>",
            escape(agent),
            list(&d.unused),
            list(&d.ungranted)
        );
    }
    html.push_str("</table>\n");
    let proposal = match &options.policy {
        Some(text) => {
            let (proposal, changed) = crate::drift::propose(text, &drift)?;
            let _ = writeln!(
                html,
                "<h2>Proposal</h2>\n<p><strong>{}</strong></p>\n<p>Written beside this page. \
                 It narrows the policy given by removing each unused grant:</p>\n<ul>",
                escape(crate::drift::NOT_APPLIED)
            );
            for c in &changed {
                let _ = writeln!(html, "<li><code>{}</code></li>", escape(c));
            }
            if changed.is_empty() {
                html.push_str("<li>Nothing to narrow.</li>\n");
            }
            html.push_str("</ul>\n");
            Some(proposal)
        }
        None => None,
    };
    html.push_str("</body></html>\n");
    Ok((html, proposal))
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use pharos_crypto::sha256;
    use pharos_image::head::anchor_seed;
    use std::path::PathBuf;

    /// A collector directory holding `records` as boot 1, with its head;
    /// its public key.
    pub(crate) fn collector(name: &str, records: &[Vec<u8>]) -> (PathBuf, [u8; 32]) {
        let dir =
            std::env::temp_dir().join(format!("pharos-dashboard-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let seed = anchor_seed(&[5; 32]);
        let (mut log, mut chain) = (Vec::new(), [0u8; 32]);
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
            measurement: [0; 32],
            uptime_us: 12_300_000,
        }
        .sign(&seed);
        fs::write(dir.join("head-1"), head).unwrap();
        fs::write(dir.join("collector.log"), "1000 ok 1 2\n1010 refused Gap\n").unwrap();
        (dir, pharos_image::public_key(&seed))
    }

    #[test]
    fn the_page_shows_each_boot_and_the_last_batch() {
        let (dir, public) = collector("boots", &[b"a".to_vec(), b"b".to_vec()]);
        let (html, proposal) = render(&dir, &public, 1030, &Options::default()).unwrap();
        assert!(proposal.is_none());
        assert!(html.contains("<h2>Drift, from boot 0</h2>"));
        assert!(
            html.contains("<tr><td>1</td><td>2</td><td>12.3 s</td></tr>"),
            "{html}"
        );
        assert!(html.contains("Last batch the collector took: 30 s ago"));
        assert!(html.contains("approvals happen only on Pharos's trusted console"));
        assert!(!html.contains("<script"), "no script");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_changed_copy_is_refused_not_shown() {
        let (dir, public) = collector("changed", &[b"a".to_vec(), b"b".to_vec()]);
        let mut log = fs::read(dir.join("log-1")).unwrap();
        let last = log.len() - 1;
        log[last] ^= 1;
        fs::write(dir.join("log-1"), log).unwrap();
        assert!(render(&dir, &public, 0, &Options::default()).is_err());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn values_are_escaped() {
        assert_eq!(
            escape("<a href='x'>&\"</a>"),
            "&lt;a href=&#39;x&#39;&gt;&amp;&quot;&lt;/a&gt;"
        );
    }
}
