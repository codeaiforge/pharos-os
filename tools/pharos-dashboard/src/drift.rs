//! Drift and narrowing proposals (dashboard.md, #359).
//!
//! An agent's permission is **unused** if it was granted (at a start, or
//! approved) and no record of the agent's names it otherwise, and **used
//! without a grant** if a record of its use names one it was never
//! granted. Reading its own files (`data read`) and reading knowledge
//! (`knowledge read`, knowledge.md: reads are not audited) leave no
//! record, so neither is ever listed as unused (M6.8 review F6).
//!
//! A proposal is the policy text given, with each unused permission's
//! value removed from its agent's section: it only narrows. The dashboard
//! never signs or stages it; it is approved only through `trust`.

use std::collections::{BTreeMap, BTreeSet};

/// Adds `p` once.
fn add(set: &mut Vec<Permission>, p: Permission) {
    if !set.contains(&p) {
        set.push(p);
    }
}

use pharos_proto::audit::{Record, action, client};
use pharos_proto::permission::{Permission, TEXT};

use crate::trail::Result;

/// What every proposal says, in its file and on the page.
pub const NOT_APPLIED: &str = "Not applied. Review it, sign it on the host (cargo xtask \
policy sign), stage it (cargo xtask store put), and approve it on Pharos's trusted console \
(policy), which shows its diff.";

/// Per agent: permissions granted and unused, and used without a grant.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Drift {
    pub unused: Vec<Permission>,
    pub ungranted: Vec<Permission>,
}

/// Drift over the boots from `since` on.
pub fn drift(logs: &BTreeMap<u32, Vec<Vec<u8>>>, since: u32) -> BTreeMap<String, Drift> {
    let mut granted: BTreeMap<String, Vec<Permission>> = BTreeMap::new();
    let mut used: BTreeMap<String, Vec<Permission>> = BTreeMap::new();
    for (_, records) in logs.range(since..) {
        for r in records.iter().filter_map(|b| Record::parse(b)) {
            let e = r.entry;
            let (Some(p), true) = (e.permission, r.client == client::RUNTIME) else {
                continue;
            };
            let actor = String::from_utf8_lossy(e.actor).into_owned();
            match e.action {
                action::GRANT => add(granted.entry(actor).or_default(), p),
                action::APPROVE if e.outcome == pharos_proto::audit::outcome::OK => {
                    add(granted.entry(actor).or_default(), p);
                }
                // Not a use: refused, revoked, expired, or asked.
                action::REFUSE | action::REVOKE | action::EXPIRE | action::APPROVE => {}
                _ => add(used.entry(actor).or_default(), p),
            }
        }
    }
    let agents: BTreeSet<&String> = granted.keys().chain(used.keys()).collect();
    let none = Vec::new();
    agents
        .into_iter()
        .map(|a| {
            let (g, u) = (
                granted.get(a).unwrap_or(&none),
                used.get(a).unwrap_or(&none),
            );
            // Writing includes reading; reading leaves no record.
            let covered = |p: &Permission| {
                u.contains(p)
                    || matches!(p, Permission::DataRead | Permission::KnowledgeRead { .. })
            };
            let d = Drift {
                unused: g.iter().filter(|p| !covered(p)).copied().collect(),
                ungranted: u
                    .iter()
                    .filter(|p| {
                        !g.contains(p)
                            && !(**p == Permission::DataRead && g.contains(&Permission::DataWrite))
                    })
                    .copied()
                    .collect(),
            };
            (a.clone(), d)
        })
        .collect()
}

/// The policy key and value an unused permission is narrowed by, and
/// what the value becomes when it is a single one (`data`, `update`).
fn key_value(p: Permission) -> Option<(&'static str, String)> {
    let mut t = [0u8; TEXT];
    let text = String::from_utf8_lossy(p.text(&mut t)).into_owned();
    let last = text.rsplit(' ').next().unwrap_or("").to_owned();
    Some(match p {
        Permission::Model(n) => ("models", n.to_string()),
        Permission::Net { .. } => ("net", last),
        Permission::File { .. } => ("files", last),
        Permission::Channel { .. } => ("channels", last),
        Permission::KnowledgeRead { .. } => ("knowledge_read", last),
        Permission::KnowledgeWrite { .. } => ("knowledge_write", last),
        Permission::Https { .. } => ("https", last),
        Permission::DataWrite => ("data", "write".into()),
        Permission::UpdatePropose => ("update", "propose".into()),
        Permission::DataRead => return None,
    })
}

/// The policy `text` with each agent's unused permissions removed, and
/// the lines changed; refused if `text` or the result is not a policy.
pub fn propose(text: &str, drift: &BTreeMap<String, Drift>) -> Result<(String, Vec<String>)> {
    pharos_proto::policy::parse(text.as_bytes())
        .map_err(|e| format!("the policy given is not a policy: {e:?}"))?;
    let mut out = String::new();
    let mut changed = Vec::new();
    let mut agent = String::new();
    for (n, line) in text.lines().enumerate() {
        let Some((key, value)) = line.split_once('=') else {
            out.push_str(line);
            out.push('\n');
            continue;
        };
        let (key, value) = (key.trim(), value.trim());
        if key == "agent" {
            agent = value.to_owned();
        }
        // An `approve` mark goes with its route (M6.8 review F3): a mark
        // on a route no longer in `https` does not parse.
        let wanted = if key == "approve" { "https" } else { key };
        let remove: Vec<String> = drift
            .get(&agent)
            .map(|d| {
                (d.unused.iter().filter_map(|p| key_value(*p)))
                    .filter(|(k, _)| *k == wanted)
                    .map(|(_, v)| v)
                    .collect()
            })
            .unwrap_or_default();
        let gone = |v: &str| {
            let route = if key == "approve" {
                v.split(':').next().unwrap_or(v)
            } else {
                v
            };
            remove.iter().any(|r| r == route)
        };
        let new = match key {
            _ if remove.is_empty() => value.to_owned(),
            // `write` narrows to `read`; `propose` to nothing.
            "data" if value == "write" => "read".to_owned(),
            "update" if value == "propose" => String::new(),
            "data" | "update" => value.to_owned(),
            _ => value
                .split(',')
                .map(str::trim)
                .filter(|v| !v.is_empty() && !gone(v))
                .collect::<Vec<_>>()
                .join(", "),
        };
        if new == value {
            out.push_str(line);
        } else {
            let after = format!("{key} = {new}");
            changed.push(format!("line {}: {agent}: {line} -> {after}", n + 1));
            out.push_str(after.trim_end());
        }
        out.push('\n');
        if n == 0 {
            for l in NOT_APPLIED.split(". ") {
                out.push_str("# ");
                out.push_str(l.trim_end_matches('.'));
                out.push_str(".\n");
            }
        }
    }
    pharos_proto::policy::parse(out.as_bytes())
        .map_err(|e| format!("the proposal does not parse ({e:?}); not written"))?;
    Ok((out, changed))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::views::tests::rec;
    use pharos_proto::audit::{Kind, outcome};

    fn trail() -> BTreeMap<u32, Vec<Vec<u8>>> {
        let (rt, ev, ok) = (client::RUNTIME, Kind::Event, outcome::OK);
        let m = |n| Some(Permission::Model(n));
        [(
            1,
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
                rec(1, rt, action::GRANT, ev, "worker", 1, m(1), ok, ""),
                rec(2, rt, action::GRANT, ev, "worker", 1, m(2), ok, ""),
                rec(
                    3,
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
                    4,
                    rt,
                    action::INFER,
                    Kind::Intent,
                    "worker",
                    1,
                    m(2),
                    outcome::NONE,
                    "",
                ),
                rec(
                    5,
                    rt,
                    action::INFER,
                    Kind::Intent,
                    "worker",
                    1,
                    m(3),
                    outcome::NONE,
                    "",
                ),
                rec(
                    6,
                    rt,
                    action::REFUSE,
                    ev,
                    "worker",
                    1,
                    m(4),
                    outcome::REFUSED,
                    "",
                ),
            ],
        )]
        .into()
    }

    #[test]
    fn unused_and_ungranted() {
        let d = drift(&trail(), 0);
        let w = &d["worker"];
        assert_eq!(w.unused, [Permission::Model(1), Permission::DataWrite]);
        assert_eq!(
            w.ungranted,
            [Permission::Model(3)],
            "a refusal is not a use"
        );
        assert!(drift(&trail(), 2).is_empty(), "--since past every boot");
    }

    fn policy(models: &str, data: &str) -> String {
        format!(
            "policy = 1\nagent = worker\napprove =\nask_data = none\nask_files =\nask_knowledge =\n\
             ask_models =\nask_net =\nattempts = 3\nbudget.cpu_ms = 4294967295\n\
             budget.data_kb = 4294967295\nbudget.depth = 32\nbudget.file_kb = 4294967295\n\
             budget.knowledge = 4294967295\nbudget.messages = 4294967295\n\
             budget.net_bytes = 4294967295\nbudget.net_sends = 4294967295\n\
             budget.rate = 4294967295\nbudget.tokens = 1000\nchannels =\ndata = {data}\n\
             files =\nhttps =\nknowledge_read =\nknowledge_write =\nmodels = {models}\nnet =\n\
             pages = 256\nprogress_ms = 2000\ntask_ms = 20000\ntools =\nupdate =\n"
        )
    }

    #[test]
    fn a_proposal_only_narrows_and_says_where_it_is_approved() {
        let (text, changed) = propose(&policy("1, 2", "write"), &drift(&trail(), 0)).unwrap();
        assert!(text.contains("\nmodels = 2\n"), "{text}");
        assert!(text.contains("\ndata = read\n"));
        assert!(text.contains("# Not applied.\n"));
        assert!(
            text.contains(
                "approve it on Pharos's trusted console (policy), which shows its diff.\n"
            )
        );
        assert!(text.starts_with("policy = 1\n"));
        assert_eq!(changed.len(), 2, "{changed:?}");
        assert!(changed[0].contains("worker: data = write -> data = read"));
        // Nothing to narrow: the text is kept, with the note.
        let (same, none) = propose(&policy("2", "read"), &drift(&trail(), 0)).unwrap();
        assert!(
            none.is_empty() && same.contains("\nmodels = 2\n") && same.contains("\ndata = read\n")
        );
        assert!(propose("not a policy", &BTreeMap::new()).is_err());
    }

    #[test]
    fn knowledge_read_is_never_unused() {
        let k = Permission::knowledge(b"notes", false);
        let logs = [(
            1,
            vec![rec(
                0,
                client::RUNTIME,
                action::GRANT,
                Kind::Event,
                "w",
                1,
                k,
                outcome::OK,
                "",
            )],
        )]
        .into();
        assert!(
            drift(&logs, 0)["w"].unused.is_empty(),
            "reads are not audited"
        );
    }

    #[test]
    fn an_approve_mark_goes_with_its_route() {
        let d: BTreeMap<String, Drift> = [(
            "worker".to_owned(),
            Drift {
                unused: vec![Permission::https(b"mail").unwrap()],
                ungranted: Vec::new(),
            },
        )]
        .into();
        let text = policy("2", "read")
            .replace(
                "
approve =
",
                "
approve = mail:one
",
            )
            .replace(
                "
https =
",
                "
https = mail, news
",
            );
        let (out, changed) = propose(&text, &d).unwrap();
        assert!(
            out.contains(
                "
https = news
"
            ) && out.contains(
                "
approve =
"
            ),
            "{out}"
        );
        assert_eq!(changed.len(), 2, "{changed:?}");
    }
}
