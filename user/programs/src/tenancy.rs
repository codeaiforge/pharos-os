//! `trust`'s state for each tenant's runtime (tenants.md, D-042, #379).
//!
//! One `trust` serves every tenant. It keeps, per tenant, what it kept for
//! the one runtime before: the runtime's process capability (`STOP`,
//! `WAIT`), its channel, the approval numbers it has open, and the agents
//! it registered. A runtime's request is routed by the badge it sends with
//! ([`pharos_proto::trust::runtime_tenant`]) and reads or changes only its
//! own tenant's state: tenant 1's runtime cannot answer, close, replace,
//! or drop anything of tenant 0's.
//!
//! People belong to one tenant (`pharos_proto::identity::Person::tenant`):
//! an agent's owner and the people who answer its asks must be of its
//! tenant ([`owner_status`], [`may_answer`]); the stops stay open to
//! anyone, logged in or not.

use alloc::vec::Vec;
use pharos_proto::identity::Person;
use pharos_proto::service::Action;
use pharos_proto::status;
use pharos_proto::trust::{self, Command, MAX_NAME, SLOTS, agent_ref};
use pharos_user::Handle;

use crate::output::Limit;

/// Most tenants.
pub const TENANTS: usize = trust::TENANTS;
/// Approval numbers a runtime may have open at once; the last
/// ([`POLICY_SLOT`]) is a policy load's only.
pub const OPEN: usize = 5;
/// The slot of [`Runtime::open`] kept for a policy load (the runtime
/// stages one at a time; M6.6 review F5).
pub const POLICY_SLOT: usize = 4;

/// A name of at most [`MAX_NAME`] bytes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Name {
    b: [u8; MAX_NAME],
    len: usize,
}

impl Name {
    pub fn new(s: &[u8]) -> Self {
        let mut b = [0u8; MAX_NAME];
        let len = s.len().min(MAX_NAME);
        b[..len].copy_from_slice(&s[..len]);
        Self { b, len }
    }
    pub fn get(&self) -> &[u8] {
        &self.b[..self.len]
    }
}

/// A registered agent: its name, its group (#136), its process
/// capability (`STOP`, `WAIT`; 0 for a guest), the attempt (#304), and its
/// policy entry's owner (#311).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Agent {
    pub name: Name,
    pub group: Name,
    pub process: Handle,
    pub task: u32,
    pub attempt: u8,
    pub owner: Name,
}

/// One tenant's runtime as `trust` knows it.
#[derive(Clone, Copy, Debug, Default)]
pub struct Runtime {
    /// Its process capability, from `init`.
    pub process: Option<Handle>,
    /// `SEND` on the runtime, badged as `trust` (`CHANNEL`).
    pub channel: Option<Handle>,
    /// Approval requests shown and not yet resolved, by the runtime's own
    /// numbers.
    pub open: [u16; OPEN],
    pub agents: [Option<Agent>; SLOTS as usize],
}

/// Every tenant's [`Runtime`].
#[derive(Debug, Default)]
pub struct Runtimes {
    all: [Runtime; TENANTS],
}

/// What a console name matches: an agent's name or its group.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum By {
    Name,
    Group,
}

impl Runtimes {
    pub fn new() -> Self {
        Self::default()
    }

    /// Tenant `t`'s runtime (`t` below [`TENANTS`]).
    pub fn get(&self, t: u8) -> &Runtime {
        &self.all[usize::from(t)]
    }

    pub fn get_mut(&mut self, t: u8) -> &mut Runtime {
        &mut self.all[usize::from(t)]
    }

    /// Each tenant with its runtime.
    pub fn iter(&self) -> impl Iterator<Item = (u8, &Runtime)> {
        self.all.iter().enumerate().map(|(t, r)| (t as u8, r))
    }

    /// `REGISTER` from tenant `t`'s runtime: `a` in its slot `slot`,
    /// replacing (and returning) only what that tenant had there.
    pub fn register(&mut self, t: u8, slot: u8, a: Agent) -> Option<Agent> {
        self.get_mut(t).agents[usize::from(slot)].replace(a)
    }

    /// `ENDED` from tenant `t`'s runtime: drops the guest attempt in its
    /// slot only if the registration names it (#304); whether it did.
    pub fn ended(&mut self, t: u8, slot: u8, task: u32, attempt: u8) -> bool {
        let entry = &mut self.get_mut(t).agents[usize::from(slot)];
        let named = entry.is_some_and(|a| a.process == 0 && a.task == task && a.attempt == attempt);
        if named {
            *entry = None;
        }
        named
    }

    /// Keeps tenant `t`'s request `number` open, a policy load's in its
    /// own slot; false if that tenant has no room (other tenants' open
    /// requests never take it).
    pub fn open(&mut self, t: u8, number: u16, policy: bool) -> bool {
        let open = &mut self.get_mut(t).open;
        let slots = if policy {
            &mut open[POLICY_SLOT..]
        } else {
            &mut open[..POLICY_SLOT]
        };
        match slots.iter_mut().find(|n| **n == 0) {
            Some(free) => {
                *free = number;
                true
            }
            None => false,
        }
    }

    /// Whether tenant `t` has request `number` open.
    pub fn is_open(&self, t: u8, number: u16) -> bool {
        number != 0 && self.get(t).open.contains(&number)
    }

    /// Closes tenant `t`'s request `number` (`RESOLVED`, an answer, or its
    /// deadline); whether it was open there.
    pub fn close(&mut self, t: u8, number: u16) -> bool {
        let open = self.is_open(t, number);
        for n in self.get_mut(t).open.iter_mut().filter(|n| **n == number) {
            *n = 0;
        }
        open
    }

    /// `CHANNEL` from tenant `t`'s runtime, sent once at its start: the
    /// new channel, the old one to delete, and every number it left open,
    /// which can no longer be answered (#206). Other tenants keep theirs.
    pub fn channel(&mut self, t: u8, cap: Handle) -> (Option<Handle>, Vec<u16>) {
        let r = self.get_mut(t);
        let old = r.channel.replace(cap);
        let closed = r.open.iter().copied().filter(|n| *n != 0).collect();
        r.open = [0; OPEN];
        (old, closed)
    }

    /// Forgets tenant `t`'s guests once its runtime is stopped: their
    /// attempts ended with it (#304).
    pub fn drop_guests(&mut self, t: u8) {
        for entry in &mut self.get_mut(t).agents {
            if entry.is_some_and(|a| a.process == 0) {
                *entry = None;
            }
        }
    }

    /// Every registered agent `text` names (an agent or a group, as
    /// [`agent_ref`] reads it): in tenant `<t>` only for `<t>/<name>`, in
    /// every tenant for a bare name; with its tenant and slot.
    pub fn matching(&self, text: &[u8], by: By) -> Vec<(u8, usize, Agent)> {
        let Some((only, name)) = agent_ref(text) else {
            return Vec::new();
        };
        let mut found = Vec::new();
        for (t, r) in self.iter().filter(|(t, _)| only.is_none_or(|o| o == *t)) {
            for (slot, a) in r.agents.iter().enumerate() {
                let Some(a) = a else { continue };
                let n = match by {
                    By::Name => a.name.get(),
                    By::Group => a.group.get(),
                };
                if n == name {
                    found.push((t, slot, *a));
                }
            }
        }
        found
    }

    /// The tenant whose runtime a command about `text` goes to (`revoke`):
    /// `<t>` for `<t>/<name>`; for a bare name, the one tenant with an
    /// agent of that name, tenant 0 if none has (its runtime answers that
    /// none runs), and `Err` if more than one has: the person must say
    /// which.
    pub fn tenant_of(&self, text: &[u8]) -> Result<u8, Ambiguous> {
        match agent_ref(text) {
            Some((Some(t), _)) => Ok(t),
            Some((None, _)) => {
                let mut tenants: Vec<u8> = (self.matching(text, By::Name).iter())
                    .map(|(t, _, _)| *t)
                    .collect();
                tenants.dedup();
                match tenants[..] {
                    [] => Ok(0),
                    [t] => Ok(t),
                    _ => Err(Ambiguous),
                }
            }
            None => Err(Ambiguous),
        }
    }

    /// The owner of tenant `t`'s agent `name` (an ask's requester): only
    /// that tenant's registrations count.
    pub fn owner(&self, t: u8, name: &[u8]) -> Option<Name> {
        (self.get(t).agents.iter().flatten())
            .find(|a| a.name.get() == name)
            .map(|a| a.owner)
    }
}

/// A bare name that more than one tenant's agents have.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Ambiguous;

/// How the console writes tenant `t`'s agent, group, or request number:
/// as before for tenant 0, `<t>/<name>` for tenants 1 to 3 (#379), so
/// tenant 0's lines are unchanged and no other tenant's can be mistaken
/// for one of its.
pub fn shown(t: u8, name: &[u8]) -> Vec<u8> {
    if t == 0 {
        return name.to_vec();
    }
    [&[b'0' + t, b'/'][..], name].concat()
}

/// [`shown`] for a request number.
pub fn shown_number(t: u8, number: u16) -> Vec<u8> {
    let mut d = Vec::new();
    let mut n = number;
    loop {
        d.push(b'0' + (n % 10) as u8);
        n /= 10;
        if n == 0 {
            break;
        }
    }
    d.reverse();
    shown(t, &d)
}

/// `trust`'s answer to tenant `t`'s runtime's `OWNER` for a person record
/// `found` (#311, #379): `OK` only for a person of that tenant;
/// `NO_ACCESS` for another tenant's, which the runtime refuses as an
/// owner of another tenant; `NOT_FOUND` for no person.
pub fn owner_status(found: Option<&Person>, t: u8) -> u8 {
    match found {
        Some(p) if p.tenant == t => status::OK,
        Some(_) => status::NO_ACCESS,
        None => status::NOT_FOUND,
    }
}

/// `trust`'s answer to tenant `t`'s runtime's `OWNER` for what reading
/// the person gave (`None`: no store), and whether to keep the name among
/// the owners `person remove` refuses (#311): kept only for `OK`, so a
/// name the runtime asks about that is another tenant's, or asked while
/// the store failed (`BUSY`), never makes that person unremovable (M6.10
/// review R7).
pub fn owner_answer<E>(read: Option<Result<Option<Person>, E>>, t: u8) -> (u8, bool) {
    let answer = match read {
        Some(Ok(found)) => owner_status(found.as_ref(), t),
        _ => status::BUSY,
    };
    (answer, answer == status::OK)
}

/// What `person remove` does after reading the person (#379, M6.10 review
/// R8).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Removal {
    /// No such person: the removal goes on and says so.
    Absent,
    /// A person of this tenant: removed only if the person logged in
    /// manages it ([`may_manage`]).
    Check(u8),
    /// The record could not be read: refused, never removed unchecked.
    Unread,
}

/// [`Removal`] for what reading the person gave.
pub fn removal<E>(read: &Result<Option<Person>, E>) -> Removal {
    match read {
        Ok(Some(p)) => Removal::Check(p.tenant),
        Ok(None) => Removal::Absent,
        Err(_) => Removal::Unread,
    }
}

/// Whether a person of tenant `person` may have `c` shown: `more` and
/// `show` of an ask only of their own tenant's, as answering it (M6.10
/// review R9); every other command is [`may_type`]'s.
pub fn may_see(person: u8, c: &Command<'_>) -> bool {
    match c {
        Command::More(n) | Command::Show(n) => may_answer(person, n.tenant),
        _ => true,
    }
}

/// The rate of the console lines each tenant's runtime's messages make
/// (#228): one [`Limit`] per tenant, so one runtime's flood never takes
/// the lines of another (M6.10 review R6).
#[derive(Default)]
pub struct Lines {
    limits: [Limit; TENANTS],
}

impl Lines {
    pub fn new() -> Self {
        Self::default()
    }

    /// Tenant `t`'s rate; none past the last tenant.
    pub fn get(&mut self, t: u8) -> Option<&mut Limit> {
        self.limits.get_mut(usize::from(t))
    }
}

/// Whether a person of tenant `person` may answer, revoke for, or load a
/// policy into tenant `t`'s runtime (#379): only their own tenant's.
pub fn may_answer(person: u8, t: u8) -> bool {
    person == t
}

/// Whether a person of tenant `actor` may change a person of tenant
/// `person` (`person roles`, `passphrase`, `remove`): their own tenant's,
/// and tenant 0's people anyone's, since they set people's tenants
/// (`person tenant`, which only they may).
pub fn may_manage(actor: u8, person: u8) -> bool {
    actor == 0 || actor == person
}

/// Whether a person of tenant `t` may type `c` (#379): the commands that
/// act on the whole system (starting or restarting a service, the next
/// boot, updates and rollback, rotating the trail, verifying knowledge,
/// setting a person's tenant) are tenant 0's people's only. The stops are
/// anyone's.
pub fn may_type(t: u8, c: &Command<'_>) -> bool {
    t == 0
        || !matches!(
            c,
            Command::Manage(Action::Start | Action::Restart, _)
                | Command::NextBoot(_)
                | Command::Update
                | Command::UpdateAnswer(..)
                | Command::Rollback
                | Command::AuditRotate(_)
                | Command::Verify { .. }
                | Command::PersonTenant(..)
        )
}

#[cfg(test)]
mod tests {
    use super::*;
    use pharos_proto::trust::{RUNTIMES, command, runtime_tenant};

    fn agent(name: &[u8], group: &[u8], process: Handle) -> Agent {
        Agent {
            name: Name::new(name),
            group: Name::new(group),
            process,
            task: 1,
            attempt: 0,
            owner: Name::new(b"alice"),
        }
    }

    /// The tenant `trust` acts for on a runtime's message: its badge's.
    fn from(badge: u32) -> u8 {
        runtime_tenant(badge).unwrap()
    }

    #[test]
    fn a_runtime_s_registrations_are_its_tenant_s_only() {
        let mut r = Runtimes::new();
        let zero = agent(b"worker", b"crew", 10);
        assert_eq!(r.register(from(RUNTIMES[0]), 0, zero), None);
        // Tenant 1's runtime registers the same slot and name: tenant 0's
        // entry, and so its `STOP`, stays.
        let one = agent(b"worker", b"crew", 11);
        assert_eq!(r.register(from(RUNTIMES[1]), 0, one), None);
        assert_eq!(r.get(0).agents[0], Some(zero));
        assert_eq!(r.get(1).agents[0], Some(one));
        // Nor does its `ENDED` drop tenant 0's guest.
        let guest = agent(b"guest", b"", 0);
        r.register(0, 1, guest);
        assert!(!r.ended(from(RUNTIMES[1]), 1, 1, 0));
        assert_eq!(r.get(0).agents[1], Some(guest));
        assert!(r.ended(from(RUNTIMES[0]), 1, 1, 0));
        // An owner is looked up in the asking tenant only.
        assert_eq!(r.owner(1, b"worker"), Some(Name::new(b"alice")));
        assert_eq!(r.owner(2, b"worker"), None);
    }

    #[test]
    fn a_runtime_resolves_and_ends_only_its_own_requests() {
        let mut r = Runtimes::new();
        assert!(r.open(0, 7, false));
        // Tenant 1's runtime cannot close tenant 0's #7 (a line on the
        // console it made up, #193), nor clear it by starting again.
        assert!(!r.close(from(RUNTIMES[1]), 7));
        assert!(r.is_open(0, 7));
        let (old, closed) = r.channel(from(RUNTIMES[1]), 5);
        assert_eq!((old, closed), (None, Vec::new()));
        assert!(r.is_open(0, 7));
        assert_eq!(r.get(0).channel, None, "tenant 0's channel is not its");
        // Each tenant's room is its own: tenant 1 filling its slots
        // leaves tenant 0 room, and the policy slot apart.
        for n in 1..=4 {
            assert!(r.open(1, n, false));
        }
        assert!(!r.open(1, 5, false));
        assert!(r.open(1, 6, true));
        assert!(r.open(0, 8, false));
        let (_, closed) = r.channel(0, 6);
        assert_eq!(closed, [7, 8]);
        assert!(r.is_open(1, 1) && !r.is_open(0, 7));
        assert!(!r.close(0, 0) && !r.is_open(1, 0));
    }

    #[test]
    fn stops_find_a_tenant_s_agents_by_name_group_or_tenant() {
        let mut r = Runtimes::new();
        r.register(0, 0, agent(b"worker", b"crew", 10));
        r.register(1, 0, agent(b"worker", b"crew", 11));
        r.register(1, 1, agent(b"solo", b"", 12));
        let processes = |v: Vec<(u8, usize, Agent)>| -> Vec<Handle> {
            v.iter().map(|(_, _, a)| a.process).collect()
        };
        assert_eq!(processes(r.matching(b"worker", By::Name)), [10, 11]);
        assert_eq!(processes(r.matching(b"1/worker", By::Name)), [11]);
        assert_eq!(processes(r.matching(b"0/worker", By::Name)), [10]);
        assert_eq!(processes(r.matching(b"2/worker", By::Name)), []);
        assert_eq!(processes(r.matching(b"1/crew", By::Group)), [11]);
        assert_eq!(processes(r.matching(b"crew", By::Group)), [10, 11]);
        // `revoke` needs one tenant: a bare name in two is refused.
        assert_eq!(r.tenant_of(b"worker"), Err(Ambiguous));
        assert_eq!(r.tenant_of(b"1/worker"), Ok(1));
        assert_eq!(r.tenant_of(b"solo"), Ok(1));
        assert_eq!(r.tenant_of(b"nobody"), Ok(0));
        // `stop tenant 1`'s guests go with its runtime, not tenant 0's.
        r.register(0, 2, agent(b"g", b"", 0));
        r.register(1, 2, agent(b"g", b"", 0));
        r.drop_guests(1);
        assert!(r.get(0).agents[2].is_some() && r.get(1).agents[2].is_none());
    }

    #[test]
    fn tenant_0_is_written_as_before_and_others_with_their_tenant() {
        assert_eq!(shown(0, b"worker"), b"worker");
        assert_eq!(shown(2, b"worker"), b"2/worker");
        assert_eq!(shown_number(0, 65_535), b"65535");
        assert_eq!(shown_number(3, 7), b"3/7");
        // What is shown is what is typed.
        assert_eq!(
            command(&[b"stop ", &shown(2, b"w")[..]].concat()),
            Command::Stop(b"2/w")
        );
    }

    #[test]
    fn owners_and_approvers_are_of_the_agent_s_tenant() {
        let mut bob = Person::new(b"bob", b"", [0; 32], 1, [0; 32]).unwrap();
        bob.tenant = 1;
        assert_eq!(owner_status(Some(&bob), 1), status::OK);
        assert_eq!(owner_status(Some(&bob), 0), status::NO_ACCESS);
        assert_eq!(owner_status(None, 1), status::NOT_FOUND);
        // A person of tenant 1 cannot approve for tenant 0, nor 0 for 1.
        assert!(!may_answer(1, 0));
        assert!(!may_answer(0, 1));
        assert!(may_answer(2, 2));
        assert!(may_manage(0, 3) && may_manage(1, 1) && !may_manage(1, 0) && !may_manage(1, 2));
    }

    #[test]
    fn only_an_owner_of_the_runtime_s_tenant_is_kept() {
        // M6.10 review R7: `person remove` refuses only a kept owner.
        let mut bob = Person::new(b"bob", b"", [0; 32], 1, [0; 32]).unwrap();
        bob.tenant = 1;
        let read = |p: Option<Person>| Some(Ok::<_, ()>(p));
        assert_eq!(owner_answer(read(Some(bob.clone())), 1), (status::OK, true));
        assert_eq!(
            owner_answer(read(Some(bob.clone())), 0),
            (status::NO_ACCESS, false)
        );
        assert_eq!(owner_answer(read(None), 1), (status::NOT_FOUND, false));
        assert_eq!(owner_answer(Some(Err(())), 1), (status::BUSY, false));
        assert_eq!(owner_answer::<()>(None, 1), (status::BUSY, false));
    }

    #[test]
    fn a_person_not_read_is_not_removed() {
        // M6.10 review R8: fail closed.
        let mut bob = Person::new(b"bob", b"", [0; 32], 1, [0; 32]).unwrap();
        bob.tenant = 2;
        assert_eq!(removal::<()>(&Ok(Some(bob))), Removal::Check(2));
        assert_eq!(removal::<()>(&Ok(None)), Removal::Absent);
        assert_eq!(removal(&Err(())), Removal::Unread);
    }

    #[test]
    fn an_ask_is_shown_only_to_its_tenant_s_people() {
        // M6.10 review R9: `more` and `show` as answering.
        for line in [&b"more 3"[..], b"show 3"] {
            assert!(may_see(0, &command(line)));
            assert!(!may_see(1, &command(line)), "{line:?}");
        }
        for line in [&b"more 1/3"[..], b"show 1/3"] {
            assert!(may_see(1, &command(line)));
            assert!(!may_see(0, &command(line)), "{line:?}");
            assert!(!may_see(2, &command(line)), "{line:?}");
        }
        assert!(may_see(1, &command(b"stop all")));
    }

    #[test]
    fn each_tenant_s_runtime_lines_have_their_own_rate() {
        // M6.10 review R6: tenant 1's flood leaves tenant 0's lines.
        let mut l = Lines::new();
        let t = 5_000_000;
        let shown = |l: &mut Lines, k: u8| (0..100).filter(|_| l.get(k).unwrap().admit(t)).count();
        assert_eq!(shown(&mut l, 1) as u64, crate::output::BURST);
        assert_eq!(shown(&mut l, 0) as u64, crate::output::BURST);
        assert_eq!(shown(&mut l, 3) as u64, crate::output::BURST);
        assert!(l.get(TENANTS as u8).is_none());
    }

    #[test]
    fn the_table_s_runtime_badges_are_the_runtime_s() {
        // M6.10 review R4: what `check` holds other entries to.
        use pharos_proto::agents;
        let control = pharos_services::CONTROL_BADGES;
        assert_eq!(control, agents::CONTROL..agents::GUEST);
        assert_eq!(pharos_services::BRIDGE_BADGE, agents::BRIDGE);
        assert!(!control.contains(&agents::TRUST));
        assert!((1..=agents::SLOTS as u32).all(|s| !control.contains(&s)));
    }

    #[test]
    fn system_commands_are_tenant_0_s_people_s_and_stops_anyone_s() {
        for line in [
            &b"start agents"[..],
            b"restart agents",
            b"safe",
            b"update",
            b"apply 1",
            b"rollback",
            b"audit rotate 0123456789abcdef",
            b"verify notes k 1 0ab1c2d3",
            b"person tenant bob 0",
        ] {
            assert!(may_type(0, &command(line)), "{line:?}");
            assert!(!may_type(1, &command(line)), "{line:?}");
        }
        for line in [
            &b"stop all"[..],
            b"stop tenant 0",
            b"stop service agents",
            b"stop 0/worker",
            b"list",
            b"yes 1/3",
            b"person add carol",
        ] {
            assert!(may_type(1, &command(line)), "{line:?}");
        }
    }
}
