//! The views (dashboard.md, #358): agents, grants, pending approvals,
//! spend, and refusals, each from records the collector's copy holds and
//! citing them as `boot/sequence`. Every value is escaped.

use std::collections::BTreeMap;
use std::fmt::Write as _;

use pharos_proto::audit::{Kind, Record, action, client, outcome};
use pharos_proto::infer::RemoteEvent;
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

/// `usage` counts: CPU ms, tokens, datagrams sent and their bytes
/// (`net <datagrams>/<bytes>`, resources.md), requests. Sums saturate.
fn usage(detail: &str) -> [u64; 5] {
    let mut out = [0u64; 5];
    let mut words = detail.split_whitespace();
    while let Some(w) = words.next() {
        let value = words.next().unwrap_or("");
        match w {
            "cpu" => out[0] = out[0].saturating_add(value.parse().unwrap_or(0)),
            "tok" => out[1] = out[1].saturating_add(value.parse().unwrap_or(0)),
            "net" => {
                let (i, o) = value.split_once('/').unwrap_or(("0", "0"));
                out[2] = out[2].saturating_add(i.parse().unwrap_or(0));
                out[3] = out[3].saturating_add(o.parse().unwrap_or(0));
            }
            "req" => out[4] = out[4].saturating_add(value.parse().unwrap_or(0)),
            _ => {}
        }
    }
    out
}

/// The token counts of an `infer` end event: `o<hex> <in> <out>`.
fn tokens(detail: &str) -> Option<(u64, u64)> {
    let mut parts = detail.strip_prefix('o')?.split(' ').skip(1);
    Some((parts.next()?.parse().ok()?, parts.next()?.parse().ok()?))
}

/// One remote model's calls (#369): calls, fallbacks, redactions, and the
/// provider's input and output tokens. Sums saturate.
type Remote = [u64; 5];

/// Each runtime `remote` event (broker.md, "The records"), with the
/// tokens of the `o` event the runtime records just before it for the
/// same attempt; a fallback's are the local model's, so not counted. The
/// key is the model's permission, if the record has one, and the route.
fn remote_uses<'a>(all: &'a [At<'a>]) -> Vec<(usize, String, Remote)> {
    let mut out = Vec::new();
    for (i, a) in all.iter().enumerate() {
        if !(a.runtime() && a.r.entry.action == action::INFER && a.r.entry.kind == Kind::Event) {
            continue;
        }
        let Some(e) = RemoteEvent::parse(a.r.entry.detail) else {
            continue;
        };
        let route = String::from_utf8_lossy(e.route);
        let key = match a.r.entry.permission {
            Some(p) => format!("{} via {route}", text(p)),
            None => format!("via {route}"),
        };
        let mut u = [1, 0, u64::from(e.redactions.unwrap_or(0)), 0, 0];
        if e.fallback.is_some() {
            u[1] = 1;
        } else if let Some((input, output)) = all[..i]
            .iter()
            .rev()
            .take_while(|o| o.boot == a.boot)
            .find(|o| {
                o.runtime()
                    && o.r.entry.action == action::INFER
                    && o.r.entry.task == a.r.entry.task
                    && o.r.entry.attempt == a.r.entry.attempt
            })
            .and_then(|o| tokens(&o.detail()))
        {
            u[3] = input;
            u[4] = output;
        }
        out.push((i, key, u));
    }
    out
}

/// The number of the ask a runtime record is of (#361), `ask #<n> ...`,
/// and whether it is the record that opened the ask: a permission or
/// payload ask's `approve` with no outcome yet, or a policy load's
/// `offered`.
fn ask(a: &At<'_>) -> Option<(u16, bool)> {
    if !a.runtime() {
        return None;
    }
    let detail = std::str::from_utf8(a.r.entry.detail).ok()?;
    let (n, rest) = detail.strip_prefix("ask #")?.split_once(' ')?;
    let n = n.parse().ok()?;
    let e = &a.r.entry;
    let opens = e.kind == Kind::Event
        && match e.action {
            action::APPROVE => e.outcome == outcome::NONE,
            action::POLICY => rest.starts_with("offered "),
            _ => false,
        };
    Some((n, opens))
}

/// The asks waiting for an answer at the end of boot `boot` (#361), by
/// number, each its open record's index: opened, with no later runtime
/// record of the same number. An ask the runtime opened again by number
/// is the new one (a restarted runtime counts from 1); one open when
/// `init` recorded the runtime failing, restarting, or stopping went with
/// it. An earlier boot's asks ended with it.
fn pending(all: &[At<'_>], boot: u32) -> BTreeMap<u16, usize> {
    let mut open = BTreeMap::new();
    for (i, a) in all.iter().enumerate().filter(|(_, a)| a.boot == boot) {
        if a.r.client == client::INIT
            && a.r.entry.action == action::SERVICE
            && a.r.entry.actor == b"agents"
        {
            open.clear();
        }
        match ask(a) {
            Some((n, true)) => {
                open.insert(n, i);
            }
            Some((n, false)) => {
                open.remove(&n);
            }
            None => {}
        }
    }
    open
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

    // Each agent's last start that was not refused (a refused one is in
    // Refusals): its owner, and whether that attempt ended (M6.8 review F5).
    let mut starts: BTreeMap<String, usize> = BTreeMap::new();
    for (i, a) in all.iter().enumerate() {
        if a.runtime()
            && a.r.entry.action == action::START
            && a.r.entry.kind == Kind::Event
            && a.r.entry.outcome == outcome::OK
        {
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
    let last_boot = logs.keys().next_back().copied().unwrap_or(0);
    let _ = writeln!(
        html,
        "<h2>Agents</h2>\n<p>Running means no <code>usage</code> is recorded for the \
         attempt yet, in the last boot: an attempt that failed to spawn records none.</p>\n\
         <table>\n<tr><th>Agent</th><th>Owner</th><th>Task/attempt</th>\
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
            match (ended, s.boot < last_boot) {
                (true, _) => "ended",
                (false, true) => "ended with its boot",
                (false, false) => "running",
            },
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
            match a.r.entry.action {
                action::GRANT if a.runtime() && same_attempt(s, a) => {
                    held.insert(text(p), a.cite());
                }
                action::APPROVE
                    if a.runtime() && same_attempt(s, a) && a.r.entry.outcome == outcome::OK =>
                {
                    held.insert(text(p), format!("{} approved", a.cite()));
                }
                // The runtime records each, `trust`'s revocations too,
                // with the agent as actor (M6.8 review F8).
                // An ask that expired unanswered (refused, #330) took
                // nothing away; a grant's expiry (OK) does.
                action::EXPIRE if a.r.entry.outcome != outcome::OK => {}
                action::REVOKE | action::EXPIRE if a.runtime() && same_attempt(s, a) => {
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

    // Pending approvals (#361): asks the runtime opened in the last boot
    // with no later record of theirs.
    let _ = writeln!(
        html,
        "<h2>Pending approvals</h2>\n<p>Asks the runtime recorded when it put them, in the \
         last boot, with no answer, expiry, or end recorded yet: as of the last record \
         anchored. They are answered only on Pharos's trusted console.</p>\n\
         <table>\n<tr><th>Ask</th><th>Asked by</th><th>Task/attempt</th>\
         <th>Permission</th><th>Detail</th><th>Opened</th></tr>"
    );
    for &i in pending(&all, last_boot).values() {
        let a = &all[i];
        let (who, number) = match ask(a) {
            Some((n, _)) if a.r.entry.action == action::POLICY => ("policy load".to_owned(), n),
            Some((n, _)) => (a.actor(), n),
            None => continue,
        };
        let _ = writeln!(
            html,
            "<tr><td>#{number}</td><td>{}</td><td>{}/{}</td><td>{}</td><td>{}</td>\
             <td>{}</td></tr>",
            escape(&who),
            a.r.entry.task,
            a.r.entry.attempt,
            escape(&a.r.entry.permission.map(text).unwrap_or_default()),
            escape(&a.detail()),
            a.cite()
        );
    }
    html.push_str("</table>\n");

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
                sum[k] = sum[k].saturating_add(u[k]);
            }
        }
    }
    let _ = writeln!(html, "<h2>Spend</h2>");
    for (title, map) in [("Agent", &by_agent), ("Owner", &by_owner)] {
        let _ = writeln!(
            html,
            "<table>\n<tr><th>{title}</th><th>CPU ms</th><th>Tokens</th><th>Datagrams</th>\
             <th>Datagram bytes</th><th>Requests</th></tr>"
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

    // Remote models (#369): tokens by model, per agent and owner.
    let mut by_agent: BTreeMap<(String, String), Remote> = BTreeMap::new();
    let mut by_owner: BTreeMap<(String, String), Remote> = BTreeMap::new();
    for (i, model, u) in remote_uses(&all) {
        let a = &all[i];
        let who = all[..i]
            .iter()
            .rev()
            .find(|s| s.runtime() && s.r.entry.action == action::START && same_attempt(s, a))
            .map(owner)
            .unwrap_or_default();
        for (map, key) in [(&mut by_agent, a.actor()), (&mut by_owner, who)] {
            let sum = map.entry((key, model.clone())).or_default();
            for k in 0..5 {
                sum[k] = sum[k].saturating_add(u[k]);
            }
        }
    }
    let _ = writeln!(
        html,
        "<h2>Remote models</h2>\n<p>From the runtime's <code>remote</code> records: the tokens \
         are the provider's, as the broker reported them; a fallback's are the local model's \
         and not counted here. The gateway's own records of each request stand apart.</p>"
    );
    for (title, map) in [("Agent", &by_agent), ("Owner", &by_owner)] {
        let _ = writeln!(
            html,
            "<table>\n<tr><th>{title}</th><th>Model</th><th>Calls</th><th>Fallbacks</th>\
             <th>Redactions</th><th>Input tokens</th><th>Output tokens</th></tr>"
        );
        for ((k, model), u) in map {
            let _ = writeln!(
                html,
                "<tr><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td>\
                 <td>{}</td></tr>",
                escape(k),
                escape(model),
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
                rt,
                action::REVOKE,
                ev,
                "worker",
                1,
                Some(Permission::DataWrite),
                ok,
                "user",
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
        assert!(html.contains("<h2>Pending approvals</h2>"));
        assert!(
            !html.contains("<td>#"),
            "no ask in the trail, none pending: {html}"
        );
        assert!(html.contains(
            "<tr><td>worker</td><td>41</td><td>46</td><td>10</td><td>20</td><td>3</td></tr>"
        ));
        assert!(html.contains("<tr><td>alice</td><td>41</td>"), "by owner");
        assert!(html.contains("<td>1/5</td><td>3</td><td>worker</td><td>refuse</td><td>&lt;b&gt;nope&lt;/b&gt;</td>"), "{html}");
        assert!(!html.contains("<b>nope"), "escaped");
    }

    #[test]
    fn pending_approvals_are_asks_opened_with_no_end_in_the_last_boot() {
        // #361: each record as the runtime and `trust` write it.
        let (rt, ev) = (client::RUNTIME, Kind::Event);
        let (none, ok, no) = (outcome::NONE, outcome::OK, outcome::REFUSED);
        let (m3, dr, dw) = (
            Some(Permission::Model(3)),
            Some(Permission::DataRead),
            Some(Permission::DataWrite),
        );
        let net = Some(Permission::Net {
            addr: [10, 0, 2, 2],
            port: 47000,
        });
        let open = "ask #1 permission needs 1";
        // An earlier boot's ask ended with its boot.
        let boot1 = vec![rec(0, rt, action::APPROVE, ev, "old", 1, m3, none, open)];
        let boot2 = vec![
            rec(
                0,
                rt,
                action::START,
                ev,
                "w",
                1,
                None,
                ok,
                "owner a policy 1",
            ),
            rec(1, rt, action::APPROVE, ev, "w", 1, m3, none, open),
            // `trust`'s record of the answer: not the runtime's end.
            rec(
                2,
                client::TRUST,
                action::APPROVE,
                ev,
                "a",
                0,
                None,
                ok,
                "#1",
            ),
            rec(3, rt, action::APPROVE, ev, "w", 1, m3, ok, "ask #1 user"),
            rec(
                4,
                rt,
                action::APPROVE,
                ev,
                "w",
                1,
                net,
                none,
                "ask #2 send 4 bytes 0123abcd needs 1",
            ),
            // The runtime restarted: its asks went with it.
            rec(
                5,
                client::INIT,
                action::SERVICE,
                ev,
                "agents",
                0,
                None,
                ok,
                "failed; restarting",
            ),
            rec(
                6,
                rt,
                action::APPROVE,
                ev,
                "w",
                1,
                dr,
                none,
                "ask #1 permission for 60000 ms needs 1",
            ),
            rec(
                7,
                rt,
                action::APPROVE,
                ev,
                "w",
                1,
                net,
                none,
                "ask #2 send 4 bytes 89abcdef needs 2",
            ),
            rec(
                8,
                rt,
                action::APPROVE,
                ev,
                "w",
                1,
                dw,
                none,
                "ask #3 permission needs 1",
            ),
            rec(
                9,
                rt,
                action::EXPIRE,
                ev,
                "w",
                1,
                dw,
                no,
                "ask #3 no answer",
            ),
            rec(
                10,
                rt,
                action::POLICY,
                ev,
                "agents",
                0,
                None,
                ok,
                "ask #4 offered 4 a3448557",
            ),
            rec(
                11,
                rt,
                action::POLICY,
                ev,
                "agents",
                0,
                None,
                ok,
                "ask #5 offered 5 <b>",
            ),
            rec(
                12,
                rt,
                action::POLICY,
                ev,
                "agents",
                0,
                None,
                no,
                "ask #5 refused 5 no",
            ),
            // Another client's record is no ask.
            rec(
                13,
                client::TRUST,
                action::APPROVE,
                ev,
                "w",
                1,
                dw,
                none,
                "ask #6 x",
            ),
        ];
        let html = render(&[(1, boot1), (2, boot2)].into());
        let rows: Vec<&str> = html
            .lines()
            .filter(|l| l.starts_with("<tr><td>#"))
            .collect();
        assert_eq!(
            rows,
            [
                "<tr><td>#1</td><td>w</td><td>1/1</td><td>data read</td>\
                 <td>ask #1 permission for 60000 ms needs 1</td><td>2/6</td></tr>",
                "<tr><td>#2</td><td>w</td><td>1/1</td><td>net 10.0.2.2:47000</td>\
                 <td>ask #2 send 4 bytes 89abcdef needs 2</td><td>2/7</td></tr>",
                "<tr><td>#4</td><td>policy load</td><td>0/1</td><td></td>\
                 <td>ask #4 offered 4 a3448557</td><td>2/10</td></tr>",
            ],
            "{html}"
        );
        // An open ask is no grant.
        assert!(!html.contains("<td>data read</td><td>2/"), "{html}");
    }

    #[test]
    fn remote_models_tokens_by_agent_and_owner() {
        // #369: each `remote` event with the `o` event just before it.
        let (rt, ev, ok) = (client::RUNTIME, Kind::Event, outcome::OK);
        let hex = "s0123456789abcdef0123456789abcdef";
        let mut t = trail();
        t.extend([
            rec(8, rt, action::INFER, ev, "worker", 1, None, ok, "o00 30 7"),
            rec(
                9,
                rt,
                action::INFER,
                ev,
                "worker",
                1,
                None,
                ok,
                &format!("remote claude claude-sonnet r2 {hex}"),
            ),
            rec(10, rt, action::INFER, ev, "worker", 1, None, ok, "o00 5 3"),
            // A fallback: the local model's tokens are not the provider's.
            rec(
                11,
                rt,
                action::INFER,
                ev,
                "worker",
                1,
                None,
                ok,
                &format!("remote claude - r1 f2 {hex}"),
            ),
            rec(12, rt, action::INFER, ev, "reader", 2, None, ok, "o00 11 4"),
            rec(
                13,
                rt,
                action::INFER,
                ev,
                "reader",
                2,
                // A remote model (D-041, #373).
                Some(Permission::Model(40)),
                ok,
                "remote gpu <q>~ r0",
            ),
            // Not the runtime's: ignored.
            rec(
                14,
                client::TRUST,
                action::INFER,
                ev,
                "reader",
                2,
                None,
                ok,
                "remote gpu q r0",
            ),
        ]);
        let html = render(&[(1, t)].into());
        assert!(
            html.contains(
                "<tr><td>worker</td><td>via claude</td><td>2</td><td>1</td><td>3</td>\
                 <td>30</td><td>7</td></tr>"
            ),
            "{html}"
        );
        assert!(
            html.contains(
                "<tr><td>reader</td><td>model 40 via gpu</td><td>1</td><td>0</td><td>0</td>\
                 <td>11</td><td>4</td></tr>"
            ),
            "{html}"
        );
        assert!(html.contains("<tr><td>alice</td><td>via claude</td><td>2</td>"));
        assert!(html.contains("<tr><td>bob</td><td>model 40 via gpu</td><td>1</td>"));
        assert!(!html.contains("<q>"), "escaped");
    }

    #[test]
    fn states_revocations_and_sums() {
        let (rt, ev, ok) = (client::RUNTIME, Kind::Event, outcome::OK);
        let m2 = Some(Permission::Model(2));
        let boot1 = vec![
            rec(
                0,
                rt,
                action::START,
                ev,
                "old",
                1,
                None,
                ok,
                "owner a policy 1",
            ),
            rec(1, rt, action::GRANT, ev, "w", 2, m2, ok, ""),
        ];
        let boot2 = vec![
            rec(
                0,
                rt,
                action::START,
                ev,
                "w",
                3,
                None,
                ok,
                "owner a policy 1",
            ),
            rec(1, rt, action::GRANT, ev, "w", 3, m2, ok, ""),
            // `trust`'s own record: a person named like the agent.
            rec(2, client::TRUST, action::REVOKE, ev, "w", 0, m2, ok, "x"),
            // Another task's expiry.
            rec(3, rt, action::EXPIRE, ev, "w", 2, m2, ok, ""),
            rec(
                4,
                rt,
                action::START,
                ev,
                "w",
                4,
                None,
                outcome::REFUSED,
                "no such person",
            ),
            rec(
                5,
                rt,
                action::USAGE,
                ev,
                "old",
                1,
                None,
                ok,
                "cpu 18446744073709551615",
            ),
            rec(
                6,
                rt,
                action::USAGE,
                ev,
                "old",
                1,
                None,
                ok,
                "cpu 1 net 3/700",
            ),
            // An ask of the same permission that no one answered (#330):
            // it takes no grant away.
            rec(
                7,
                rt,
                action::EXPIRE,
                ev,
                "w",
                3,
                m2,
                outcome::REFUSED,
                "no answer",
            ),
        ];
        let html = render(&[(1, boot1), (2, boot2)].into());
        assert!(
            html.contains("<tr><td>w</td><td>a</td><td>3/1</td><td>running</td>"),
            "{html}"
        );
        assert!(
            html.contains("<tr><td>old</td><td>a</td><td>1/1</td><td>ended with its boot</td>")
        );
        assert!(
            html.contains("<tr><td>w</td><td>model 2</td><td>2/1</td></tr>"),
            "{html}"
        );
        assert!(html.contains("<th>Datagrams</th><th>Datagram bytes</th>"));
        assert!(
            html.contains(
                "<tr><td>old</td><td>18446744073709551615</td><td>0</td><td>3</td><td>700</td>"
            ),
            "{html}"
        );
    }
}
