//! The views (dashboard.md, #358): agents, grants, pending approvals,
//! spend, and refusals, each from records the collector's copy holds and
//! citing them as `boot/sequence`. Every value is escaped.

use std::collections::BTreeMap;
use std::fmt::Write as _;

use pharos_proto::audit::{Kind, Record, action, client, outcome};
use pharos_proto::permission::{Permission, TEXT};

use crate::page::escape;

/// One record and where it is.
struct At<'a> {
    boot: u32,
    r: Record<'a>,
}

impl At<'_> {
    fn cite(&self) -> String {
        format!("{}/{}", self.boot, self.r.sequence)
    }
    fn actor(&self) -> String {
        String::from_utf8_lossy(self.r.entry.actor).into_owned()
    }
    fn detail(&self) -> String {
        String::from_utf8_lossy(self.r.entry.detail).into_owned()
    }
    fn runtime(&self) -> bool {
        self.r.client == client::RUNTIME
    }
}

fn text(p: Permission) -> String {
    let mut t = [0u8; TEXT];
    String::from_utf8_lossy(p.text(&mut t)).into_owned()
}

/// `usage` counts: CPU ms, tokens, bytes in and out, requests.
fn usage(detail: &str) -> [u64; 5] {
    let mut out = [0u64; 5];
    let mut words = detail.split_whitespace();
    while let Some(w) = words.next() {
        let value = words.next().unwrap_or("");
        match w {
            "cpu" => out[0] += value.parse().unwrap_or(0),
            "tok" => out[1] += value.parse().unwrap_or(0),
            "net" => {
                let (i, o) = value.split_once('/').unwrap_or(("0", "0"));
                out[2] += i.parse().unwrap_or(0);
                out[3] += o.parse().unwrap_or(0);
            }
            "req" => out[4] += value.parse().unwrap_or(0),
            _ => {}
        }
    }
    out
}

/// The views' HTML for the records of each boot, oldest first.
pub fn render(logs: &BTreeMap<u32, Vec<Vec<u8>>>) -> String {
    let all: Vec<At<'_>> = logs
        .iter()
        .flat_map(|(&boot, rs)| {
            rs.iter().filter_map(move |b| {
                Some(At {
                    boot,
                    r: Record::parse(b)?,
                })
            })
        })
        .collect();
    let mut html = String::new();

    // Each agent's last start: its owner, and whether that attempt ended.
    let mut starts: BTreeMap<String, usize> = BTreeMap::new();
    for (i, a) in all.iter().enumerate() {
        if a.runtime() && a.r.entry.action == action::START && a.r.entry.kind == Kind::Event {
            starts.insert(a.actor(), i);
        }
    }
    let same_attempt = |s: &At<'_>, a: &At<'_>| {
        a.boot == s.boot
            && a.r.entry.task == s.r.entry.task
            && a.r.entry.attempt == s.r.entry.attempt
    };
    let owner = |s: &At<'_>| {
        s.detail()
            .strip_prefix("owner ")
            .and_then(|d| d.split(' ').next())
            .unwrap_or("")
            .to_owned()
    };
    let _ = writeln!(
        html,
        "<h2>Agents</h2>\n<table>\n<tr><th>Agent</th><th>Owner</th><th>Task/attempt</th>\
         <th>State</th><th>Start</th></tr>"
    );
    for (name, &i) in &starts {
        let s = &all[i];
        let ended = all[i..]
            .iter()
            .any(|a| a.runtime() && same_attempt(s, a) && a.r.entry.action == action::USAGE);
        let _ = writeln!(
            html,
            "<tr><td>{}</td><td>{}</td><td>{}/{}</td><td>{}</td><td>{} ({})</td></tr>",
            escape(name),
            escape(&owner(s)),
            s.r.entry.task,
            s.r.entry.attempt,
            if ended { "ended" } else { "running" },
            escape(&s.detail()),
            s.cite()
        );
    }
    html.push_str("</table>\n");

    // Grants of each agent's last attempt: given at its start or approved
    // since, less those revoked or expired since.
    let _ = writeln!(
        html,
        "<h2>Grants</h2>\n<table>\n<tr><th>Agent</th><th>Permission</th><th>From</th></tr>"
    );
    for (name, &i) in &starts {
        let s = &all[i];
        let mut held: BTreeMap<String, String> = BTreeMap::new();
        for a in &all[i..] {
            let Some(p) = a.r.entry.permission else {
                continue;
            };
            let mine = a.actor() == *name;
            match a.r.entry.action {
                action::GRANT if a.runtime() && same_attempt(s, a) => {
                    held.insert(text(p), a.cite());
                }
                action::APPROVE
                    if a.runtime() && same_attempt(s, a) && a.r.entry.outcome == outcome::OK =>
                {
                    held.insert(text(p), format!("{} approved", a.cite()));
                }
                action::REVOKE | action::EXPIRE
                    if mine && (a.runtime() || a.r.client == client::TRUST) =>
                {
                    held.remove(&text(p));
                }
                _ => {}
            }
        }
        for (p, from) in held {
            let _ = writeln!(
                html,
                "<tr><td>{}</td><td>{}</td><td>{}</td></tr>",
                escape(name),
                escape(&p),
                escape(&from)
            );
        }
    }
    html.push_str("</table>\n");

    let _ = writeln!(
        html,
        "<h2>Pending approvals</h2>\n<p>Not shown: an ask is recorded only when it is \
         answered, so asks waiting for an answer are not in the trail (#361). They are on \
         Pharos's trusted console, the only place they are answered.</p>"
    );

    // Spend: each attempt's `usage`, summed by agent and by owner.
    let mut by_agent: BTreeMap<String, [u64; 5]> = BTreeMap::new();
    let mut by_owner: BTreeMap<String, [u64; 5]> = BTreeMap::new();
    for (i, a) in all.iter().enumerate() {
        if !(a.runtime() && a.r.entry.action == action::USAGE) {
            continue;
        }
        let u = usage(&a.detail());
        let who = all[..i]
            .iter()
            .rev()
            .find(|s| s.runtime() && s.r.entry.action == action::START && same_attempt(s, a))
            .map(owner)
            .unwrap_or_default();
        for (map, key) in [(&mut by_agent, a.actor()), (&mut by_owner, who)] {
            let sum = map.entry(key).or_default();
            for k in 0..5 {
                sum[k] += u[k];
            }
        }
    }
    let _ = writeln!(html, "<h2>Spend</h2>");
    for (title, map) in [("Agent", &by_agent), ("Owner", &by_owner)] {
        let _ = writeln!(
            html,
            "<table>\n<tr><th>{title}</th><th>CPU ms</th><th>Tokens</th><th>Bytes in</th>\
             <th>Bytes out</th><th>Requests</th></tr>"
        );
        for (k, u) in map {
            let _ = writeln!(
                html,
                "<tr><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td></tr>",
                escape(k),
                u[0],
                u[1],
                u[2],
                u[3],
                u[4]
            );
        }
        html.push_str("</table>\n");
    }

    // Refusals, newest first, with the client that recorded each.
    let _ = writeln!(
        html,
        "<h2>Refusals</h2>\n<table>\n<tr><th>Record</th><th>Client</th><th>Actor</th>\
         <th>Action</th><th>Detail</th></tr>"
    );
    for a in all
        .iter()
        .rev()
        .filter(|a| a.r.entry.outcome == outcome::REFUSED)
    {
        let _ = writeln!(
            html,
            "<tr><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td></tr>",
            a.cite(),
            a.r.client,
            escape(&a.actor()),
            action::name(a.r.entry.action),
            escape(&a.detail())
        );
    }
    html.push_str("</table>\n");
    html
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use pharos_proto::audit::Entry;

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn rec(
        seq: u64,
        cl: u8,
        act: u8,
        kind: Kind,
        actor: &str,
        task: u32,
        perm: Option<Permission>,
        o: u8,
        d: &str,
    ) -> Vec<u8> {
        let r = Record {
            sequence: seq,
            time: seq,
            client: cl,
            entry: Entry {
                kind,
                refers: 0,
                actor: actor.as_bytes(),
                task,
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

    pub(crate) fn trail() -> Vec<Vec<u8>> {
        let (rt, ev, ok) = (client::RUNTIME, Kind::Event, outcome::OK);
        vec![
            rec(
                0,
                rt,
                action::START,
                ev,
                "worker",
                1,
                None,
                ok,
                "owner alice policy 4",
            ),
            rec(
                1,
                rt,
                action::GRANT,
                ev,
                "worker",
                1,
                Some(Permission::Model(2)),
                ok,
                "",
            ),
            rec(
                2,
                rt,
                action::GRANT,
                ev,
                "worker",
                1,
                Some(Permission::DataWrite),
                ok,
                "",
            ),
            rec(
                3,
                client::TRUST,
                action::REVOKE,
                ev,
                "worker",
                0,
                Some(Permission::DataWrite),
                ok,
                "worker",
            ),
            rec(
                4,
                rt,
                action::INFER,
                Kind::Intent,
                "worker",
                1,
                Some(Permission::Model(2)),
                outcome::NONE,
                "p00",
            ),
            rec(
                5,
                rt,
                action::REFUSE,
                ev,
                "worker",
                1,
                Some(Permission::DataRead),
                outcome::REFUSED,
                "<b>nope</b>",
            ),
            rec(
                6,
                rt,
                action::USAGE,
                ev,
                "worker",
                1,
                None,
                ok,
                "cpu 41 tok 46 net 10/20 req 3",
            ),
            rec(
                7,
                rt,
                action::START,
                ev,
                "reader",
                2,
                None,
                ok,
                "owner bob policy 4",
            ),
        ]
    }

    #[test]
    fn each_view_from_the_records() {
        let logs: BTreeMap<u32, Vec<Vec<u8>>> = [(1, trail())].into();
        let html = render(&logs);
        assert!(
            html.contains("<tr><td>worker</td><td>alice</td><td>1/1</td><td>ended</td>"),
            "{html}"
        );
        assert!(html.contains("<tr><td>reader</td><td>bob</td><td>2/1</td><td>running</td>"));
        assert!(
            html.contains("<tr><td>worker</td><td>model 2</td><td>1/1</td></tr>"),
            "{html}"
        );
        assert!(!html.contains("<td>data write</td>"), "revoked");
        assert!(html.contains("asks waiting for an answer are not in the trail"));
        assert!(html.contains(
            "<tr><td>worker</td><td>41</td><td>46</td><td>10</td><td>20</td><td>3</td></tr>"
        ));
        assert!(html.contains("<tr><td>alice</td><td>41</td>"), "by owner");
        assert!(html.contains("<td>1/5</td><td>3</td><td>worker</td><td>refuse</td><td>&lt;b&gt;nope&lt;/b&gt;</td>"), "{html}");
        assert!(!html.contains("<b>nope"), "escaped");
    }
}
