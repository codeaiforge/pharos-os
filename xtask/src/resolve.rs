//! Actor resolution (#312, identity.md): each audit record's actor, read
//! with its audit client, resolved to a person, an agent and its owner,
//! or a service, from the trail's own records alone, so an auditor's copy
//! of the trail resolves the same way.

use std::collections::{HashMap, HashSet};

use pharos_proto::audit::{action, client, outcome};

/// What resolution reads of one record.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Fields {
    pub client: u8,
    pub action: u8,
    pub actor: String,
    /// 0: not an attempt's (a control client's request).
    pub task: u32,
    /// The task's attempt; 0: none started yet.
    pub attempt: u8,
    pub outcome: u8,
    pub detail: String,
}

/// What the trail has shown so far, read in boot order: this boot's
/// people (a login they passed, or a `person add`), every person any boot
/// showed, and each attempt's owner (its `start`), by agent, task, and
/// attempt (M6.5 review F8).
#[derive(Default)]
pub struct Resolver {
    people: HashSet<String>,
    shown: HashSet<String>,
    /// By audit client too: each tenant's runtime has its own (#385).
    owners: HashMap<(u8, String, u32, u8), String>,
    services: HashSet<&'static str>,
}

impl Resolver {
    pub fn new() -> Self {
        let services = (0..)
            .map(pharos_services::table)
            .take_while(|t| !t.is_empty())
            .flatten()
            .map(|s| s.name)
            .collect();
        Self {
            services,
            ..Self::default()
        }
    }

    /// A new boot's stream starts (M6.5 review F8): its people log in
    /// again, since no session outlives a boot and a rotation records no
    /// people. Owners stay: an attempt's task and number outlive a boot.
    pub fn new_boot(&mut self) {
        self.people.clear();
    }

    /// Resolves `r`, the next record of the trail, after learning what it
    /// shows; `Err` says why it does not resolve.
    pub fn resolve(&mut self, r: &Fields) -> Result<String, String> {
        let ok = r.outcome == outcome::OK;
        let after = |prefix: &str| r.detail.strip_prefix(prefix).map(str::to_owned);
        match r.client {
            client::TRUST => {
                let joined = match r.action {
                    action::LOGIN if ok => after("login "),
                    action::IDENTITY if ok => after("person add ")
                        .map(|rest| rest.split(' ').next().unwrap_or("").to_owned()),
                    _ => None,
                };
                self.shown.extend(joined.clone());
                self.people.extend(joined);
                match r.actor.as_str() {
                    "console" => Ok("the console, no one logged in".into()),
                    "user" => Ok("the console, before identities".into()),
                    a if self.people.contains(a) => Ok(format!("person {a}")),
                    a => Err(format!("{a} is no person the trail shows")),
                }
            }
            // A policy load's records (#337, #338): the runtime's own.
            c if runtime(c) && r.action == action::POLICY => {
                Ok("the runtime, loading policy".into())
            }
            // A control client's request (`submit`), before any attempt:
            // the runtime's own, naming the agent it is for. No other
            // runtime record has task 0 (M6.5 review F8).
            c if runtime(c) && r.task == 0 => match r.action {
                action::SUBMIT => Ok(format!(
                    "the runtime, for a control client (agent {})",
                    r.actor
                )),
                a => Err(format!(
                    "agent {}: a {} record with task 0 is no control request",
                    r.actor,
                    action::name(a)
                )),
            },
            // A task not started yet (a queued task's revoke): no attempt,
            // so no owner.
            c if runtime(c) && r.attempt == 0 => Ok(format!(
                "agent {} (task {} not started, no owner)",
                r.actor, r.task
            )),
            c if runtime(c) => {
                let key = (c, r.actor.clone(), r.task, r.attempt);
                if r.action == action::START {
                    // `owner <name> policy <v>` since #338.
                    let owner = after("owner ")
                        .map(|rest| rest.split(' ').next().unwrap_or_default().to_owned());
                    match owner {
                        Some(owner) if ok => {
                            self.owners.insert(key.clone(), owner);
                        }
                        // A start refused for its owner names no owner;
                        // that is what it records.
                        _ => return Ok(format!("agent {} (refused: {})", r.actor, r.detail)),
                    }
                }
                match self.owners.get(&key) {
                    // A long owner is cut to fit (#342): not a name.
                    Some(owner) if owner.ends_with('~') => {
                        Ok(format!("agent {} (owner unknown, cut to {owner})", r.actor))
                    }
                    // The runtime checked the owner with `trust`; the trail
                    // may not show them (a person the host seeded who has
                    // not logged in): flagged, not refused.
                    Some(owner) if !self.shown.contains(owner) => Ok(format!(
                        "agent {} (owner {owner}, unchecked: no person the trail shows)",
                        r.actor
                    )),
                    Some(owner) => Ok(format!("agent {} (owner {owner})", r.actor)),
                    None => Err(format!(
                        "agent {} has no start record for task {} attempt {}",
                        r.actor, r.task, r.attempt
                    )),
                }
            }
            client::INIT => match r.actor.as_str() {
                "init" => Ok("init".into()),
                a if self.services.contains(a) => Ok(format!("service {a}")),
                a => Err(format!("{a} is no service in init's tables")),
            },
            client::AUDIT => Ok("service audit".into()),
            client::TLS => Ok("service tls".into()),
            client::VAULT => Ok("service vault".into()),
            client::GATEWAY => Ok("service gateway".into()),
            client::EVIDENCE => Ok("service evidence".into()),
            c => Err(format!("client {c} is no audit client")),
        }
    }
}

/// Whether audit client `c` is a tenant's runtime: tenant 0's (3) or
/// tenants 1 to 3's (8 to 10; #378, #385).
fn runtime(c: u8) -> bool {
    client::RUNTIMES.contains(&c)
}

/// The asks each task put to a person (#329, approval fatigue): one per
/// runtime record that ends one, `approve` or `refuse` with `user`, `task
/// ended`, or `digest did not match`, or `expire` with `no answer` (since
/// #330; before, `refuse` with `no answer`), each after the ask's `ask
/// #<n> ` since #361; a refusal for any other reason (`no grant`,
/// `malformed`, ...) asked no one, nor did the ask's own record. Keyed by
/// agent and task.
pub fn asks<'a>(records: impl IntoIterator<Item = &'a Fields>) -> HashMap<(String, u32), usize> {
    let mut count = HashMap::new();
    for r in records {
        let why = r
            .detail
            .strip_prefix("ask #")
            .and_then(|d| d.split_once(' '))
            .filter(|(n, _)| n.parse::<u16>().is_ok())
            .map_or(r.detail.as_str(), |(_, why)| why);
        let ended = match r.action {
            action::APPROVE | action::REFUSE => matches!(
                why,
                "user" | "no answer" | "task ended" | "digest did not match"
            ),
            action::EXPIRE => why == "no answer",
            _ => false,
        };
        if r.client == client::RUNTIME && ended {
            *count.entry((r.actor.clone(), r.task)).or_default() += 1;
        }
    }
    count
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn asks_count_only_what_a_person_answered() {
        let rec = |act, detail: &str, task| Fields {
            client: client::RUNTIME,
            action: act,
            actor: "fetcher".into(),
            task,
            attempt: 1,
            outcome: outcome::OK,
            detail: detail.into(),
        };
        let trail = [
            rec(action::APPROVE, "user", 1),
            rec(action::REFUSE, "no answer", 1),
            rec(action::REFUSE, "user", 1),
            rec(action::REFUSE, "no grant", 1),
            rec(action::REFUSE, "malformed", 1),
            rec(action::GRANT, "user", 1),
            rec(action::REFUSE, "task ended", 2),
            // Since #330: an expiry, a mismatch; not the ask's own record,
            // nor a grant's expiry.
            rec(action::EXPIRE, "no answer", 2),
            rec(action::REFUSE, "digest did not match", 2),
            rec(action::APPROVE, "ask #3 send 29 bytes 0123abcd needs 1", 2),
            rec(action::EXPIRE, "", 2),
            // Since #361: each end names its ask; the open record asked
            // no one yet, nor did an ask `trust` never took.
            rec(action::APPROVE, "ask #4 permission needs 1", 3),
            rec(action::APPROVE, "ask #4 user", 3),
            rec(action::EXPIRE, "ask #5 no answer", 3),
            rec(action::REFUSE, "ask #6 trust not answering", 3),
            Fields {
                client: client::TRUST,
                ..rec(action::APPROVE, "user", 1)
            },
        ];
        let n = asks(&trail);
        assert_eq!(n.get(&("fetcher".into(), 1)), Some(&3));
        assert_eq!(n.get(&("fetcher".into(), 2)), Some(&3));
        assert_eq!(n.get(&("fetcher".into(), 3)), Some(&2));
    }

    fn rec(client: u8, act: u8, actor: &str, result: u8, detail: &str) -> Fields {
        Fields {
            client,
            action: act,
            actor: actor.into(),
            task: 1,
            attempt: 1,
            outcome: result,
            detail: detail.into(),
        }
    }

    #[test]
    fn each_tenant_s_runtime_resolves_its_own_agents() {
        // #385: tenant 1's runtime is audit client 8; its agent's owner is
        // its own, and tenant 0's runtime's record of the same agent, task,
        // and attempt does not borrow it.
        let mut r = Resolver::new();
        let start = rec(
            8,
            action::START,
            "bworker",
            outcome::OK,
            "owner bob policy 0",
        );
        assert!(r.resolve(&start).unwrap().contains("owner bob"));
        let infer = rec(8, action::INFER, "bworker", outcome::OK, "");
        assert!(r.resolve(&infer).unwrap().contains("owner bob"));
        let forged = rec(client::RUNTIME, action::REFUSE, "bworker", outcome::OK, "");
        assert!(r.resolve(&forged).is_err());
        // Not started (attempt 0): resolves, with no owner.
        let queued = Fields {
            attempt: 0,
            ..forged
        };
        assert!(r.resolve(&queued).unwrap().contains("not started"));
        for c in [9, 10] {
            let x = rec(c, action::INFER, "bworker", outcome::OK, "");
            assert!(r.resolve(&x).is_err(), "client {c}");
        }
        assert!(
            r.resolve(&rec(11, action::INFER, "x", outcome::OK, ""))
                .is_err()
        );
    }

    #[test]
    fn people_agents_and_services_resolve_from_the_trail_alone() {
        let mut r = Resolver::new();
        let trail = [
            (
                rec(client::AUDIT, action::BOOT, "audit", 0, ""),
                Ok("service audit"),
            ),
            (
                rec(client::INIT, action::SERVICE, "init", 1, "ready"),
                Ok("init"),
            ),
            (
                rec(client::INIT, action::SERVICE, "tls", 1, "started"),
                Ok("service tls"),
            ),
            (rec(client::INIT, action::SERVICE, "nosuch", 1, ""), Err(())),
            (
                rec(client::TRUST, action::STOP, "console", 0, "all"),
                Ok("the console, no one logged in"),
            ),
            (
                rec(client::TRUST, action::STOP, "user", 0, "all"),
                Ok("the console, before identities"),
            ),
            // Before its login, a name is no person.
            (rec(client::TRUST, action::STOP, "admin", 0, "x"), Err(())),
            // A refused login teaches nothing.
            (
                rec(
                    client::TRUST,
                    action::LOGIN,
                    "console",
                    outcome::REFUSED,
                    "login admin",
                ),
                Ok("the console, no one logged in"),
            ),
            (rec(client::TRUST, action::STOP, "admin", 0, "x"), Err(())),
            (
                rec(
                    client::TRUST,
                    action::LOGIN,
                    "admin",
                    outcome::OK,
                    "login admin",
                ),
                Ok("person admin"),
            ),
            (
                rec(
                    client::TRUST,
                    action::IDENTITY,
                    "admin",
                    outcome::OK,
                    "person add alice roles ops",
                ),
                Ok("person admin"),
            ),
            (
                rec(client::TRUST, action::STOP, "alice", 0, "x"),
                Ok("person alice"),
            ),
            // An agent named like a person is still an agent, and needs
            // its own start record.
            (rec(client::RUNTIME, action::GRANT, "alice", 0, ""), Err(())),
            (
                rec(
                    client::RUNTIME,
                    action::START,
                    "fetcher",
                    outcome::OK,
                    "owner alice policy 3",
                ),
                Ok("agent fetcher (owner alice)"),
            ),
            (
                rec(
                    client::RUNTIME,
                    action::POLICY,
                    "agents",
                    outcome::OK,
                    "applied 3 1f0c9a2e",
                ),
                Ok("the runtime, loading policy"),
            ),
            (
                rec(client::RUNTIME, action::GRANT, "fetcher", 0, ""),
                Ok("agent fetcher (owner alice)"),
            ),
            (
                rec(
                    client::RUNTIME,
                    action::START,
                    "orphan",
                    outcome::REFUSED,
                    "no owner nobody",
                ),
                Ok("agent orphan (refused: no owner nobody)"),
            ),
            (
                rec(client::RUNTIME, action::GRANT, "orphan", 0, ""),
                Err(()),
            ),
            (
                rec(client::GATEWAY, action::HTTPS, "fetcher", 0, ""),
                Ok("service gateway"),
            ),
            (rec(9, action::STOP, "x", 0, ""), Err(())),
        ];
        let submit = Fields {
            task: 0,
            ..rec(client::RUNTIME, action::SUBMIT, "keeper", 0, "")
        };
        assert_eq!(
            Resolver::new().resolve(&submit).as_deref(),
            Ok("the runtime, for a control client (agent keeper)")
        );
        for (i, (f, want)) in trail.iter().enumerate() {
            let got = r.resolve(f);
            match want {
                Ok(w) => assert_eq!(got.as_deref(), Ok(*w), "record {i}"),
                Err(()) => assert!(got.is_err(), "record {i}: {got:?}"),
            }
        }
    }

    fn login(name: &str) -> Fields {
        rec(
            client::TRUST,
            action::LOGIN,
            name,
            outcome::OK,
            &format!("login {name}"),
        )
    }

    fn start(agent: &str, task: u32, attempt: u8, owner: &str) -> Fields {
        Fields {
            task,
            attempt,
            ..rec(
                client::RUNTIME,
                action::START,
                agent,
                outcome::OK,
                &format!("owner {owner} policy 3"),
            )
        }
    }

    fn grant(agent: &str, task: u32, attempt: u8) -> Fields {
        Fields {
            task,
            attempt,
            ..rec(client::RUNTIME, action::GRANT, agent, outcome::OK, "")
        }
    }

    /// M6.5 review F8: a login is the boot's own; a person's records in a
    /// later boot follow a login in that boot.
    #[test]
    fn a_login_in_one_boot_does_not_resolve_the_next() {
        let mut r = Resolver::new();
        let stop = rec(client::TRUST, action::STOP, "admin", outcome::OK, "x");
        r.new_boot();
        assert!(r.resolve(&login("admin")).is_ok());
        assert_eq!(r.resolve(&stop).as_deref(), Ok("person admin"));
        r.new_boot();
        assert!(r.resolve(&stop).is_err(), "boot 2, before its login");
        assert!(r.resolve(&login("admin")).is_ok());
        assert_eq!(r.resolve(&stop).as_deref(), Ok("person admin"));
    }

    /// M6.5 review F8: each attempt resolves through its own start, not
    /// the agent's last.
    #[test]
    fn owners_are_kept_per_attempt() {
        let mut r = Resolver::new();
        for p in ["alice", "bob"] {
            r.resolve(&login(p)).unwrap();
        }
        r.resolve(&start("fetcher", 1, 1, "alice")).unwrap();
        r.resolve(&start("fetcher", 2, 1, "bob")).unwrap();
        assert_eq!(
            r.resolve(&grant("fetcher", 1, 1)).as_deref(),
            Ok("agent fetcher (owner alice)")
        );
        assert_eq!(
            r.resolve(&grant("fetcher", 2, 1)).as_deref(),
            Ok("agent fetcher (owner bob)")
        );
        // An attempt with no start record of its own does not resolve.
        assert!(r.resolve(&grant("fetcher", 1, 2)).is_err());
        assert!(r.resolve(&grant("helper", 1, 1)).is_err());
        // A task not started yet (attempt 0, a queued task's revoke)
        // names no owner.
        assert_eq!(
            r.resolve(&grant("fetcher", 3, 0)).as_deref(),
            Ok("agent fetcher (task 3 not started, no owner)")
        );
        // Owners outlive a boot: the attempt is the same.
        r.new_boot();
        assert_eq!(
            r.resolve(&grant("fetcher", 1, 1)).as_deref(),
            Ok("agent fetcher (owner alice)")
        );
    }

    /// M6.5 review F8: an owner the trail shows no person for is flagged,
    /// and one cut to fit (`~`) is not read as another person.
    #[test]
    fn an_owner_the_trail_shows_no_person_for_is_flagged() {
        let mut r = Resolver::new();
        r.resolve(&login("alice")).unwrap();
        r.new_boot();
        // A person shown in an earlier boot is still a person.
        assert_eq!(
            r.resolve(&start("fetcher", 1, 1, "alice")).as_deref(),
            Ok("agent fetcher (owner alice)")
        );
        assert_eq!(
            r.resolve(&start("helper", 2, 1, "ghost")).as_deref(),
            Ok("agent helper (owner ghost, unchecked: no person the trail shows)")
        );
        r.resolve(&login("ali")).unwrap();
        assert_eq!(
            r.resolve(&start("aide", 3, 1, "ali~")).as_deref(),
            Ok("agent aide (owner unknown, cut to ali~)")
        );
        assert_eq!(
            r.resolve(&grant("aide", 3, 1)).as_deref(),
            Ok("agent aide (owner unknown, cut to ali~)")
        );
    }

    /// M6.5 review F8: a runtime record with task 0 is a control client's
    /// only if it is a `submit`.
    #[test]
    fn task_zero_is_a_control_request_only_for_a_submit() {
        let mut r = Resolver::new();
        assert!(r.resolve(&grant("keeper", 0, 0)).is_err());
        let submit = Fields {
            task: 0,
            attempt: 0,
            ..rec(client::RUNTIME, action::SUBMIT, "keeper", outcome::OK, "")
        };
        assert_eq!(
            r.resolve(&submit).as_deref(),
            Ok("the runtime, for a control client (agent keeper)")
        );
    }
}
