//! Agent manifests, version 1 (agents.md, #97): what an agent asks for, as
//! a text file in the read-only filesystem image. At most 4 KiB, one
//! `key = value` per line, `#` lines are comments, blank lines are
//! ignored. Every key appears exactly once:
//!
//! ```text
//! manifest = 1
//! name = summarize
//! program = agents/summarize
//! pages = 2048
//! models = 1
//! attempts = 3
//! progress_ms = 30000
//! task_ms = 600000
//! data = read
//! net = 10.0.2.2:47000
//! ```
//!
//! `models` lists model numbers, comma-separated, or is empty for none.
//! `data` is `none`, `read`, or `write`: the agent's own files, kept by the
//! runtime (capabilities.md, #105); `write` includes reading.
//! `net` lists UDP destinations, `address:port`, comma-separated, at most
//! [`MAX_NET`], or is empty for none (#109).
//! The optional `update = propose` (#165) asks for `update propose`:
//! proposing one of its files as a system update, which only the user's
//! `apply` on the trusted console can make run.
//! The optional `approve` (#326, approval.md) lists `route:one` or
//! `route:two` for routes of its `https` list: it asks that each request on
//! that route be approved by that many people, raising the route's own
//! mark, never lowering it (the gateway enforces the route's).
//! A manifest is untrusted: [`parse`] refuses unknown, repeated, and
//! missing keys and values out of range, and never panics. It only asks:
//! [`Manifest::within`] checks it against the runtime's reviewed policy
//! entry, and a manifest asking for more is refused, never narrowed.

use crate::Writer;
use crate::permission::Permission;
use crate::trust::valid_name;

pub const VERSION: u32 = 1;
/// Largest manifest file.
pub const MAX_SIZE: usize = 4096;
/// Longest program path.
pub const MAX_PROGRAM: usize = 64;
/// Most pages a manifest may ask for (1 GiB).
pub const MAX_PAGES: u32 = 262_144;
/// Highest model number.
pub const MAX_MODEL: u8 = crate::permission::MAX_MODEL;
/// Most attempts per task.
pub const MAX_ATTEMPTS: u8 = 10;
/// Longest `progress_ms`: one hour.
pub const MAX_PROGRESS_MS: u32 = 3_600_000;
/// Longest `task_ms`: one day.
pub const MAX_TASK_MS: u32 = 86_400_000;
/// Most network destinations a manifest may list.
pub const MAX_NET: usize = 4;
/// Most files a manifest may list (#127), and channels and knowledge
/// scopes.
pub const MAX_FILES: usize = 4;
/// Most gateway routes a manifest may list (#325): eight, so an agent can
/// hold an approval-marked route beside the others.
pub const MAX_ROUTES: usize = 8;

/// The names a manifest lists (`file <name>` permissions, #127; channels,
/// scopes, and at most `N` of them; routes, [`MAX_ROUTES`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Files<'a, const N: usize = MAX_FILES> {
    list: [&'a [u8]; N],
    len: u8,
}

impl<const N: usize> Default for Files<'_, N> {
    fn default() -> Self {
        Self {
            list: [&[]; N],
            len: 0,
        }
    }
}

impl<'a, const N: usize> Files<'a, N> {
    /// `None` if more than `N`, repeated, or not file names.
    pub fn new(names: &[&'a [u8]]) -> Option<Self> {
        Self::new_with(names, crate::permission::valid_file)
    }

    /// As [`Files::new`], with names checked by `valid`.
    pub fn new_with(names: &[&'a [u8]], valid: fn(&[u8]) -> bool) -> Option<Self> {
        let mut f = Self::default();
        for (i, n) in names.iter().enumerate() {
            if !valid(n) || names[..i].contains(n) {
                return None;
            }
            *f.list.get_mut(i)? = n;
        }
        f.len = names.len() as u8;
        Some(f)
    }

    pub fn as_slice(&self) -> &[&'a [u8]] {
        &self.list[..usize::from(self.len)]
    }
}

/// The tools a manifest or policy entry lists: bit `n` for tool number `n`
/// (`pharos_proto::tool::number`).
pub fn tool_bit(name: &[u8]) -> Option<u32> {
    crate::tool::TOOLS
        .iter()
        .position(|t| t.name == name)
        .map(|i| 1 << (i + 1))
}

/// A UDP destination: IPv4 address and port (1 or above).
pub type Dest = ([u8; 4], u16);

/// The destinations a manifest lists; unused entries are zero.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Net {
    list: [Dest; MAX_NET],
    len: u8,
}

impl Net {
    /// `None` if more than [`MAX_NET`], repeated, or with port 0.
    pub fn new(dests: &[Dest]) -> Option<Self> {
        let mut n = Self::default();
        for (i, d) in dests.iter().enumerate() {
            if d.1 == 0 || dests[..i].contains(d) {
                return None;
            }
            *n.list.get_mut(i)? = *d;
        }
        n.len = dests.len() as u8;
        Some(n)
    }

    pub fn as_slice(&self) -> &[Dest] {
        &self.list[..usize::from(self.len)]
    }
}

/// Access to the agent's own files; `Write` includes reading.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Data {
    None,
    Read,
    Write,
}

/// A parsed manifest, borrowing its text.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Manifest<'a> {
    pub name: &'a [u8],
    pub program: &'a [u8],
    pub pages: u32,
    /// Bit `n` set: model `n` may be used.
    pub models: u64,
    pub attempts: u8,
    pub progress_ms: u32,
    pub task_ms: u32,
    pub data: Data,
    pub net: Net,
    /// Optional keys (#126, #127): the tools it may call, a bit per tool
    /// number, and the files it gets; none when absent.
    pub tools: u32,
    pub files: Files<'a>,
    /// Optional (#133): the agents it may send messages to.
    pub channels: Files<'a>,
    /// Optional (#144): the knowledge scopes it may read and write.
    pub knowledge_read: Files<'a>,
    pub knowledge_write: Files<'a>,
    /// Optional (#165): `update = propose`.
    pub propose: bool,
    /// Optional (#282): the gateway's routes it may use.
    pub https: Files<'a, MAX_ROUTES>,
    /// Optional (#326): `route:one` or `route:two`, each a route of
    /// `https`, at most once.
    pub approve: Files<'a, MAX_ROUTES>,
}

impl Manifest<'_> {
    /// How many people it asks to approve each request on `route`: 0, 1,
    /// or 2 (#326).
    pub fn approvers(&self, route: &[u8]) -> u8 {
        approvers(self.approve.as_slice(), route)
    }
}

/// The mark `marks` give `route`: 0, 1, or 2.
pub(crate) fn approvers(marks: &[&[u8]], route: &[u8]) -> u8 {
    (marks.iter())
        .filter_map(|a| approve_item(a))
        .find(|(r, _)| *r == route)
        .map_or(0, |(_, n)| n)
}

/// Each route of `marks` once, and each one of `https` (#326).
pub(crate) fn approve_fits(marks: &[&[u8]], https: &[&[u8]]) -> bool {
    fn route(a: &[u8]) -> Option<&[u8]> {
        approve_item(a).map(|(r, _)| r)
    }
    let unique =
        (marks.iter().enumerate()).all(|(i, a)| marks[..i].iter().all(|b| route(b) != route(a)));
    unique
        && marks
            .iter()
            .all(|a| route(a).is_some_and(|r| https.contains(&r)))
}

/// `route:one` or `route:two` (#326): the route and the approvers.
pub(crate) fn approve_item(item: &[u8]) -> Option<(&[u8], u8)> {
    let at = item.iter().position(|b| *b == b':')?;
    let n = match &item[at + 1..] {
        b"one" => 1,
        b"two" => 2,
        _ => return None,
    };
    let route = &item[..at];
    crate::vault::valid_name(route).then_some((route, n))
}

pub(crate) fn approves(v: &[u8]) -> Option<Files<'_, MAX_ROUTES>> {
    let mut items = [&b""[..]; MAX_ROUTES + 1];
    let n = list(v, &mut items)?;
    Files::new_with(&items[..n], |i| approve_item(i).is_some())
}

/// What the runtime's policy table allows one agent: the most it may get.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Entry {
    pub name: &'static [u8],
    pub program: &'static [u8],
    pub pages: u32,
    pub models: u64,
    pub attempts: u8,
    pub progress_ms: u32,
    pub task_ms: u32,
    pub data: Data,
    /// What the agent may ask the user for on top (#106): models, and data
    /// access up to this level. A manifest cannot ask for these; the agent
    /// asks while it runs, and gets each only with the user's approval.
    pub ask_models: u64,
    pub ask_data: Data,
    /// UDP destinations it may get (#109); the network service lets the
    /// runtime reach only the union of every entry's `net` and `ask_net`.
    pub net: &'static [Dest],
    pub ask_net: &'static [Dest],
    /// What each attempt may use, and its group (D-022, #116).
    pub budget: Budget,
    /// The tools it may call, a bit per tool number (#126; never askable),
    /// and the files of the store's `files` namespace it may get and ask
    /// for (#127).
    pub tools: u32,
    pub files: &'static [&'static [u8]],
    pub ask_files: &'static [&'static [u8]],
    /// The agents it may send messages to (#133; not askable).
    pub channels: &'static [&'static [u8]],
    /// The knowledge scopes it may read and write (#144), and what it may
    /// ask for, typed as after `knowledge `: `read <scope>` or `write
    /// <scope>`.
    pub knowledge_read: &'static [&'static [u8]],
    pub knowledge_write: &'static [&'static [u8]],
    pub ask_knowledge: &'static [&'static [u8]],
    /// May get `update propose` (#165; not askable).
    pub propose: bool,
    /// The egress gateway's routes it may use (#282, gateway.md; not
    /// askable).
    pub https: &'static [&'static [u8]],
    /// A Tier 3 guest's entry (#298, bridge.md): the runtime starts no
    /// program for it; its attempts wait for the bridge's `BIND`.
    pub guest: bool,
    /// The person who owns it (D-038, #311): checked with `trust` at each
    /// attempt's start. A manifest cannot name or change it; [`owned`]
    /// refuses a compiled table where an entry has none.
    pub owner: &'static [u8],
}

/// Every entry of `table` names an owner, a valid person name (#311).
/// The runtime asserts it of each table when it compiles.
pub const fn owned(table: &[Entry]) -> bool {
    let mut i = 0;
    while i < table.len() {
        if !crate::identity::valid_person(table[i].owner) {
            return false;
        }
        i += 1;
    }
    true
}

/// What one attempt of an agent may use (D-022, resources.md). Each limit
/// is per attempt except `data_kb`, the agent's stored files in total.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Budget {
    /// CPU time; over it, the attempt is stopped.
    pub cpu_ms: u32,
    /// Inference tokens, prompt and generated.
    pub tokens: u32,
    pub net_sends: u32,
    pub net_bytes: u32,
    pub data_kb: u32,
    /// Granted files read with `read_file` (#127), in KiB.
    pub file_kb: u32,
    /// Messages sent to other agents (#133).
    pub messages: u32,
    /// Knowledge versions put (#144).
    pub knowledge: u32,
    /// Requests per second, with a burst of as many; one past it is held
    /// until the rate allows (#117).
    pub rate: u32,
    /// How deep a chain of messages and subtasks its attempts may extend
    /// (#381, `pharos_proto::trace`): a message or subtask past it is
    /// refused. At most [`MAX_DEPTH`]; [`DEFAULT_DEPTH`] unless set.
    pub depth: u32,
    /// The [`Group`] it belongs to; empty for none.
    pub group: &'static [u8],
}

/// A budget's `depth` unless an entry sets another (#381, D-042).
pub const DEFAULT_DEPTH: u32 = 8;
/// The deepest a budget's `depth` may be.
pub const MAX_DEPTH: u32 = 32;

impl Budget {
    /// No limit on anything, no group.
    pub const UNLIMITED: Self = Self {
        cpu_ms: u32::MAX,
        tokens: u32::MAX,
        net_sends: u32::MAX,
        net_bytes: u32::MAX,
        data_kb: u32::MAX,
        file_kb: u32::MAX,
        messages: u32::MAX,
        knowledge: u32::MAX,
        rate: u32::MAX,
        depth: MAX_DEPTH,
        group: b"",
    };
}

/// Totals shared by the agents of one group (D-022 item 5).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Group {
    pub name: &'static [u8],
    /// Attempts running at once; another waits to start.
    pub agents: u32,
    /// Their page limits together; an attempt that would exceed it waits.
    pub pages: u32,
    /// Inference tokens and network payload bytes, per minute.
    pub tokens_per_min: u32,
    pub net_bytes_per_min: u32,
    /// Coordination (#134, coordination.md): the agent that submits
    /// subtasks to `workers` (empty for a budget-only group), and the check
    /// its results pass before they count as done.
    pub supervisor: &'static [u8],
    pub workers: &'static [&'static [u8]],
    pub verifier: Verifier,
}

/// A compiled-in check of a group's results (#137, coordination.md).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Verifier {
    /// No check: a budget-only group, which cannot have a supervisor.
    None,
    /// Text of at most this many bytes.
    Text(u32),
}

/// Why a manifest was refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Why {
    TooLarge,
    /// A byte other than printable ASCII or `\n`.
    BadByte,
    /// A line that is not `key = value`.
    BadLine,
    UnknownKey,
    RepeatedKey,
    MissingKey,
    /// `manifest` is not [`VERSION`].
    Version,
    /// A value that is malformed or out of range.
    BadValue,
    /// `progress_ms` above `task_ms`.
    ProgressOverTask,
    /// [`Manifest::within`]: no policy entry for this name.
    NoEntry,
    /// [`Manifest::within`]: a different program than the entry's.
    WrongProgram,
    /// [`Manifest::within`]: more than the entry allows.
    OverPolicy,
}

/// A refusal and the line it happened on (1-based; 0 for the whole file).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Refusal {
    pub line: usize,
    pub why: Why,
}

/// The keys; the last eight are optional.
const KEYS: [&[u8]; 18] = [
    b"manifest",
    b"name",
    b"program",
    b"pages",
    b"models",
    b"attempts",
    b"progress_ms",
    b"task_ms",
    b"data",
    b"net",
    b"tools",
    b"files",
    b"channels",
    b"knowledge_read",
    b"knowledge_write",
    b"update",
    b"https",
    b"approve",
];
const REQUIRED: usize = 10;

pub(crate) fn trim(s: &[u8]) -> &[u8] {
    let start = s.iter().position(|b| *b != b' ').unwrap_or(s.len());
    let end = s.iter().rposition(|b| *b != b' ').map_or(start, |i| i + 1);
    &s[start..end]
}

/// A decimal number from 1 to `max`, digits only, no leading zero.
pub(crate) fn number(v: &[u8], max: u32) -> Option<u32> {
    if v.is_empty() || v.len() > 10 || v[0] == b'0' {
        return None;
    }
    let mut n: u32 = 0;
    for &b in v {
        if !b.is_ascii_digit() {
            return None;
        }
        n = n.checked_mul(10)?.checked_add(u32::from(b - b'0'))?;
    }
    (n <= max).then_some(n)
}

/// A program path: `/`-separated parts of letters, digits, `-`, `_`, `.`,
/// none empty, `.`, or `..`.
pub(crate) fn valid_program(p: &[u8]) -> bool {
    (1..=MAX_PROGRAM).contains(&p.len())
        && p.split(|b| *b == b'/').all(|part| {
            !part.is_empty()
                && part != b"."
                && part != b".."
                && part
                    .iter()
                    .all(|b| b.is_ascii_alphanumeric() || b"-_.".contains(b))
        })
}

/// Model numbers, comma-separated (spaces allowed around them), each at
/// most once; empty for none.
pub(crate) fn models(v: &[u8]) -> Option<u64> {
    let mut mask = 0u64;
    if v.is_empty() {
        return Some(0);
    }
    for part in v.split(|b| *b == b',') {
        let bit = 1u64 << number(trim(part), u32::from(MAX_MODEL))?;
        if mask & bit != 0 {
            return None;
        }
        mask |= bit;
    }
    Some(mask)
}

/// Destinations, comma-separated (spaces allowed around them), as the
/// trusted console types them after `net `; empty for none.
pub(crate) fn destinations(v: &[u8]) -> Option<Net> {
    let mut list = [([0u8; 4], 0u16); MAX_NET + 1];
    let mut n = 0;
    if !v.is_empty() {
        for part in v.split(|b| *b == b',') {
            let Permission::Net { addr, port } = Permission::parse(&[b"net", trim(part)])? else {
                return None;
            };
            *list.get_mut(n)? = (addr, port);
            n += 1;
        }
    }
    Net::new(&list[..n])
}

/// A comma-separated list (spaces allowed around each); empty for none.
pub(crate) fn list<'a>(v: &'a [u8], out: &mut [&'a [u8]]) -> Option<usize> {
    if v.is_empty() {
        return Some(0);
    }
    let mut n = 0;
    for part in v.split(|b| *b == b',') {
        *out.get_mut(n)? = trim(part);
        n += 1;
    }
    Some(n)
}

/// Tool names, each at most once.
pub(crate) fn tools(v: &[u8]) -> Option<u32> {
    let mut names = [&b""[..]; MAX_FILES + 1];
    let n = list(v, &mut names)?;
    let mut mask = 0;
    for name in &names[..n] {
        let bit = tool_bit(name)?;
        if mask & bit != 0 {
            return None;
        }
        mask |= bit;
    }
    Some(mask)
}

/// Agent names, each at most once.
pub(crate) fn channels(v: &[u8]) -> Option<Files<'_>> {
    let mut names = [&b""[..]; MAX_FILES + 1];
    let n = list(v, &mut names)?;
    Files::new_with(&names[..n], valid_name)
}

/// Route names (`pharos_proto::vault::valid_name`), each at most once.
pub(crate) fn routes(v: &[u8]) -> Option<Files<'_, MAX_ROUTES>> {
    let mut names = [&b""[..]; MAX_ROUTES + 1];
    let n = list(v, &mut names)?;
    Files::new_with(&names[..n], crate::vault::valid_name)
}

pub(crate) fn files(v: &[u8]) -> Option<Files<'_>> {
    let mut names = [&b""[..]; MAX_FILES + 1];
    let n = list(v, &mut names)?;
    Files::new(&names[..n])
}

pub fn parse(text: &[u8]) -> Result<Manifest<'_>, Refusal> {
    let whole = |why| Refusal { line: 0, why };
    if text.len() > MAX_SIZE {
        return Err(whole(Why::TooLarge));
    }
    let mut values: [Option<&[u8]>; 18] = [None; 18];
    for (i, line) in text.split(|b| *b == b'\n').enumerate() {
        let at = |why| Refusal { line: i + 1, why };
        if !line.iter().all(|b| (b' '..=b'~').contains(b)) {
            return Err(at(Why::BadByte));
        }
        let line = trim(line);
        if line.is_empty() || line[0] == b'#' {
            continue;
        }
        let eq = line
            .iter()
            .position(|b| *b == b'=')
            .ok_or(at(Why::BadLine))?;
        let (key, value) = (trim(&line[..eq]), trim(&line[eq + 1..]));
        let k = KEYS
            .iter()
            .position(|k| *k == key)
            .ok_or(at(Why::UnknownKey))?;
        if values[k].replace(value).is_some() {
            return Err(at(Why::RepeatedKey));
        }
    }
    let mut v = [&b""[..]; 18];
    for (k, (out, value)) in v.iter_mut().zip(values).enumerate() {
        *out = match value {
            Some(value) => value,
            None if k >= REQUIRED => b"",
            None => return Err(whole(Why::MissingKey)),
        };
    }
    let [
        version,
        name,
        program,
        pages,
        model_list,
        attempts,
        progress,
        task,
        data,
        net,
        tool_list,
        file_list,
        channel_list,
        read_list,
        write_list,
        update,
        route_list,
        approve_list,
    ] = v;
    let bad = whole(Why::BadValue);
    if number(version, u32::MAX) != Some(VERSION) {
        return Err(whole(Why::Version));
    }
    let m = Manifest {
        name: Some(name).filter(|n| valid_name(n)).ok_or(bad)?,
        program: Some(program).filter(|p| valid_program(p)).ok_or(bad)?,
        pages: number(pages, MAX_PAGES).ok_or(bad)?,
        models: models(model_list).ok_or(bad)?,
        attempts: number(attempts, u32::from(MAX_ATTEMPTS)).ok_or(bad)? as u8,
        progress_ms: number(progress, MAX_PROGRESS_MS).ok_or(bad)?,
        task_ms: number(task, MAX_TASK_MS).ok_or(bad)?,
        data: match data {
            b"none" => Data::None,
            b"read" => Data::Read,
            b"write" => Data::Write,
            _ => return Err(bad),
        },
        net: destinations(net).ok_or(bad)?,
        tools: tools(tool_list).ok_or(bad)?,
        files: files(file_list).ok_or(bad)?,
        channels: channels(channel_list).ok_or(bad)?,
        // Scopes follow agent-name rules, as channels do.
        knowledge_read: channels(read_list).ok_or(bad)?,
        knowledge_write: channels(write_list).ok_or(bad)?,
        propose: match update {
            b"" => false,
            b"propose" => true,
            _ => return Err(bad),
        },
        https: routes(route_list).ok_or(bad)?,
        approve: approves(approve_list).ok_or(bad)?,
    };
    if !approve_fits(m.approve.as_slice(), m.https.as_slice()) {
        return Err(bad);
    }
    if m.progress_ms > m.task_ms {
        return Err(whole(Why::ProgressOverTask));
    }
    Ok(m)
}

/// Writes `n` in decimal.
pub(crate) fn decimal(w: &mut Writer<'_>, mut n: u32) -> Option<()> {
    let mut digits = [0u8; 10];
    let mut i = digits.len();
    loop {
        i -= 1;
        digits[i] = b'0' + (n % 10) as u8;
        n /= 10;
        if n == 0 {
            break;
        }
    }
    w.bytes(&digits[i..])
}

impl Manifest<'_> {
    /// Checks this manifest against the policy `table`: its name's entry
    /// must exist, name the same program, and allow at least everything
    /// asked for. Returns the entry.
    pub fn within<'t>(&self, table: &'t [Entry]) -> Result<&'t Entry, Why> {
        let e = table
            .iter()
            .find(|e| e.name == self.name)
            .ok_or(Why::NoEntry)?;
        if e.program != self.program {
            return Err(Why::WrongProgram);
        }
        let fits = self.pages <= e.pages
            && self.models & !e.models == 0
            && self.attempts <= e.attempts
            && self.progress_ms <= e.progress_ms
            && self.task_ms <= e.task_ms
            && self.data <= e.data
            && self.net.as_slice().iter().all(|d| e.net.contains(d))
            && self.tools & !e.tools == 0
            && self.files.as_slice().iter().all(|f| e.files.contains(f))
            && self
                .channels
                .as_slice()
                .iter()
                .all(|c| e.channels.contains(c))
            && (self.knowledge_read.as_slice().iter()).all(|k| e.knowledge_read.contains(k))
            && (self.knowledge_write.as_slice().iter()).all(|k| e.knowledge_write.contains(k))
            && (!self.propose || e.propose)
            && self.https.as_slice().iter().all(|r| e.https.contains(r));
        if fits { Ok(e) } else { Err(Why::OverPolicy) }
    }

    /// Writes the manifest in its canonical form; `None` if `out` is too
    /// small.
    pub fn encode(&self, out: &mut [u8]) -> Option<usize> {
        let mut w = Writer::new(out);
        w.bytes(b"manifest = 1\nname = ")?;
        w.bytes(self.name)?;
        w.bytes(b"\nprogram = ")?;
        w.bytes(self.program)?;
        w.bytes(b"\npages = ")?;
        decimal(&mut w, self.pages)?;
        w.bytes(b"\nmodels =")?;
        let mut sep = &b" "[..];
        for n in 1..=MAX_MODEL {
            if self.models & (1 << n) != 0 {
                w.bytes(sep)?;
                decimal(&mut w, u32::from(n))?;
                sep = b", ";
            }
        }
        w.bytes(b"\nattempts = ")?;
        decimal(&mut w, u32::from(self.attempts))?;
        w.bytes(b"\nprogress_ms = ")?;
        decimal(&mut w, self.progress_ms)?;
        w.bytes(b"\ntask_ms = ")?;
        decimal(&mut w, self.task_ms)?;
        w.bytes(match self.data {
            Data::None => b"\ndata = none",
            Data::Read => b"\ndata = read",
            Data::Write => b"\ndata = write",
        })?;
        w.bytes(b"\nnet =")?;
        let mut sep = &b" "[..];
        for &(addr, port) in self.net.as_slice() {
            let mut text = [0u8; crate::permission::TEXT];
            w.bytes(sep)?;
            // Without the `net ` the typed form starts with.
            w.bytes(&Permission::Net { addr, port }.text(&mut text)[4..])?;
            sep = b", ";
        }
        if self.tools != 0 {
            w.bytes(b"\ntools =")?;
            let mut sep = &b" "[..];
            for (i, t) in crate::tool::TOOLS.iter().enumerate() {
                if self.tools & 1 << (i + 1) != 0 {
                    w.bytes(sep)?;
                    w.bytes(t.name)?;
                    sep = b", ";
                }
            }
        }
        for (key, list) in [
            (&b"\nfiles ="[..], self.files.as_slice()),
            (b"\nchannels =", self.channels.as_slice()),
            (b"\nknowledge_read =", self.knowledge_read.as_slice()),
            (b"\nknowledge_write =", self.knowledge_write.as_slice()),
            (b"\nhttps =", self.https.as_slice()),
            (b"\napprove =", self.approve.as_slice()),
        ] {
            if list.is_empty() {
                continue;
            }
            w.bytes(key)?;
            let mut sep = &b" "[..];
            for f in list {
                w.bytes(sep)?;
                w.bytes(f)?;
                sep = b", ";
            }
        }
        if self.propose {
            w.bytes(b"\nupdate = propose")?;
        }
        w.bytes(b"\n")?;
        Some(w.len())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const S: &[u8] = b"manifest = 1\nname = summarize\nprogram = agents/summarize\n\
pages = 2048\nmodels = 1\nattempts = 3\nprogress_ms = 30000\ntask_ms = 600000\ndata = read\nnet = 10.0.2.2:47000\n";

    const TABLE: &[Entry] = &[Entry {
        name: b"summarize",
        program: b"agents/summarize",
        pages: 4096,
        models: 1 << 1 | 1 << 2,
        attempts: 3,
        progress_ms: 30_000,
        task_ms: 600_000,
        data: Data::Read,
        ask_models: 0,
        ask_data: Data::None,
        net: &[([10, 0, 2, 2], 47_000), ([10, 0, 2, 3], 53)],
        ask_net: &[],
        budget: Budget::UNLIMITED,
        tools: 1 << 1,
        files: &[b"report.txt", b"notes"],
        ask_files: &[],
        channels: &[b"listener"],
        knowledge_read: &[b"notes", b"ops"],
        knowledge_write: &[b"notes"],
        ask_knowledge: &[],
        propose: false,
        https: &[],
        guest: false,
        owner: b"alice",
    }];

    #[test]
    fn every_compiled_entry_names_an_owner() {
        assert!(owned(TABLE) && owned(&[]));
        for bad in [&b""[..], b"two words", &[b'o'; 33], b"console", b"user"] {
            let e = Entry {
                owner: bad,
                ..TABLE[0]
            };
            assert!(!owned(&[TABLE[0], e]), "owner {bad:?}");
        }
    }

    fn with(key: &str, value: &str) -> std::string::String {
        let text = std::str::from_utf8(S).unwrap();
        text.lines()
            .map(|l| {
                if l.split(" = ").next() == Some(key) {
                    std::format!("{key} = {value}\n")
                } else {
                    std::format!("{l}\n")
                }
            })
            .collect()
    }

    /// `S` with one more line.
    fn plus(line: &str) -> std::string::String {
        std::format!("{}{line}\n", std::str::from_utf8(S).unwrap())
    }

    fn why(text: &[u8]) -> Option<Why> {
        parse(text).err().map(|r| r.why)
    }

    #[test]
    fn every_field_parses() {
        let m = parse(S).unwrap();
        assert_eq!(
            m,
            Manifest {
                name: b"summarize",
                program: b"agents/summarize",
                pages: 2048,
                models: 1 << 1,
                attempts: 3,
                progress_ms: 30_000,
                task_ms: 600_000,
                data: Data::Read,
                net: Net::new(&[([10, 0, 2, 2], 47_000)]).unwrap(),
                tools: 0,
                files: Files::default(),
                channels: Files::default(),
                knowledge_read: Files::default(),
                knowledge_write: Files::default(),
                propose: false,
                https: Files::default(),
                approve: Files::default(),
            }
        );
        let text = plus("tools = send , read_file\nfiles = report.txt,a-b_c.1");
        let m = parse(text.as_bytes()).unwrap();
        assert_eq!(m.tools, 1 << 1 | 1 << 2);
        assert_eq!(m.files.as_slice(), &[&b"report.txt"[..], b"a-b_c.1"]);
        let text = plus("tools =\nfiles =");
        let m = parse(text.as_bytes()).unwrap();
        assert_eq!(
            (m.tools, m.files.as_slice().len()),
            (0, 0),
            "empty for none"
        );
        let text = "# an agent\n\n  manifest=1  \nname =summarize\nprogram= agents/summarize\n\
pages = 262144\nmodels = 31 , 2,1\nattempts = 10\n   # comment\nprogress_ms = 1\ntask_ms = 86400000\ndata=write\nnet=";
        let m = parse(text.as_bytes()).unwrap();
        assert_eq!(
            (m.pages, m.models, m.attempts, m.progress_ms, m.task_ms),
            (MAX_PAGES, 1 << 31 | 1 << 2 | 1 << 1, 10, 1, MAX_TASK_MS),
            "spaces, comments, maxima, no final newline"
        );
        assert_eq!(parse(with("models", "").as_bytes()).unwrap().models, 0);
        let four = "1.2.3.4:1 , 10.0.2.2:47000,0.0.0.0:65535, 255.255.255.255:9";
        assert_eq!(
            parse(with("net", four).as_bytes()).unwrap().net.as_slice(),
            &[
                ([1, 2, 3, 4], 1),
                ([10, 0, 2, 2], 47_000),
                ([0, 0, 0, 0], 65_535),
                ([255, 255, 255, 255], 9)
            ]
        );
        assert_eq!(parse(with("pages", "1").as_bytes()).unwrap().pages, 1);
        let program = std::format!("a/{}", "b".repeat(MAX_PROGRAM - 2));
        assert!(parse(with("program", &program).as_bytes()).is_ok());
    }

    #[test]
    fn manifests_round_trip() {
        for text in [
            std::string::String::from_utf8(S.to_vec()).unwrap(),
            with("models", ""),
            with("models", "3, 1, 31"),
            with("name", &"n".repeat(32)),
            with("net", ""),
            with("net", "10.0.2.3:53, 10.0.2.2:47000"),
            std::format!(
                "{}tools = read_file, send\nfiles = a, b, c, d\nchannels = x-1, y_2\n\
knowledge_read = notes, ops\nknowledge_write = notes\n",
                std::str::from_utf8(S).unwrap()
            ),
        ] {
            let m = parse(text.as_bytes()).unwrap();
            let mut out = [0u8; MAX_SIZE];
            let n = m.encode(&mut out).unwrap();
            assert_eq!(parse(&out[..n]), Ok(m), "{text}");
            assert_eq!(m.encode(&mut out[..n - 1]), None, "too small");
        }
        let mut out = [0u8; MAX_SIZE];
        let n = parse(S).unwrap().encode(&mut out).unwrap();
        assert_eq!(&out[..n], S, "the canonical form");
    }

    /// Remote models 32 to 63 (D-041, #373): listed, encoded in order, and
    /// held to the policy entry like any model.
    #[test]
    fn remote_models() {
        let text = with("models", "63, 32, 1");
        let m = parse(text.as_bytes()).unwrap();
        assert_eq!(m.models, 1 << 63 | 1 << 32 | 1 << 1);
        let mut out = [0u8; MAX_SIZE];
        let n = m.encode(&mut out).unwrap();
        let text = core::str::from_utf8(&out[..n]).unwrap();
        assert!(text.contains("\nmodels = 1, 32, 63\n"), "{text}");
        assert_eq!(parse(&out[..n]), Ok(m));
        for v in ["64", "1, 64", "99"] {
            assert_eq!(
                why(with("models", v).as_bytes()),
                Some(Why::BadValue),
                "{v}"
            );
        }
        let text = with("models", "1, 32");
        let over = parse(text.as_bytes()).unwrap();
        assert_eq!(over.within(TABLE), Err(Why::OverPolicy));
        let wide = Entry {
            models: 1 << 1 | 1 << 2 | 1 << 32,
            ..TABLE[0]
        };
        assert!(over.within(&[wide]).is_ok());
    }

    #[test]
    fn every_refusal() {
        let at = |text: &str| parse(text.as_bytes()).err();
        assert_eq!(
            at(&std::format!(
                "{}\n{}",
                std::str::from_utf8(S).unwrap(),
                "#".repeat(MAX_SIZE)
            )),
            Some(Refusal {
                line: 0,
                why: Why::TooLarge
            })
        );
        assert_eq!(
            at("manifest = 1\nname = a\tb\n"),
            Some(Refusal {
                line: 2,
                why: Why::BadByte
            }),
            "tab"
        );
        assert_eq!(why(b"manifest = 1\r\n"), Some(Why::BadByte), "CR");
        assert_eq!(
            why("name = é\n".as_bytes()),
            Some(Why::BadByte),
            "non-ASCII"
        );
        assert_eq!(why(b"\0"), Some(Why::BadByte));
        assert_eq!(
            at("# x\nmanifest 1\n"),
            Some(Refusal {
                line: 2,
                why: Why::BadLine
            })
        );
        let extra = std::format!("{}colour = red\n", std::str::from_utf8(S).unwrap());
        assert_eq!(
            at(&extra),
            Some(Refusal {
                line: 11,
                why: Why::UnknownKey
            })
        );
        assert_eq!(
            why(b"Name = x\n"),
            Some(Why::UnknownKey),
            "keys are case-sensitive"
        );
        let twice = std::format!("{}pages = 1\n", std::str::from_utf8(S).unwrap());
        assert_eq!(
            at(&twice),
            Some(Refusal {
                line: 11,
                why: Why::RepeatedKey
            })
        );
        for key in &KEYS[..REQUIRED] {
            let key = std::str::from_utf8(key).unwrap();
            let missing: std::string::String = std::str::from_utf8(S)
                .unwrap()
                .lines()
                .filter(|l| !l.starts_with(&std::format!("{key} ")))
                .map(|l| std::format!("{l}\n"))
                .collect();
            assert_eq!(why(missing.as_bytes()), Some(Why::MissingKey), "{key}");
        }
        for v in ["2", "0", "01", "", "one"] {
            assert_eq!(
                why(with("manifest", v).as_bytes()),
                Some(Why::Version),
                "{v:?}"
            );
        }
        for (key, value) in [
            ("name", ""),
            ("name", "a b"),
            ("name", &"n".repeat(33)),
            ("program", ""),
            ("program", "/agents/x"),
            ("program", "agents//x"),
            ("program", "agents/../init"),
            ("program", "agents/./x"),
            ("program", "agents/x/"),
            ("program", "agents/x y"),
            (
                "program",
                &std::format!("a/{}", "b".repeat(MAX_PROGRAM - 1)),
            ),
            ("pages", "0"),
            ("pages", "262145"),
            ("pages", "-1"),
            ("pages", "+1"),
            ("pages", "1 2"),
            ("pages", "4294967296"),
            ("pages", "99999999999"),
            ("pages", "02"),
            ("models", "0"),
            ("models", "64"),
            ("models", "1,1"),
            ("models", "1,"),
            ("models", ",1"),
            ("models", "1 2"),
            ("attempts", "0"),
            ("attempts", "11"),
            ("progress_ms", "0"),
            ("progress_ms", "3600001"),
            ("task_ms", "0"),
            ("task_ms", "86400001"),
            ("data", ""),
            ("data", "Read"),
            ("data", "rw"),
            ("net", "10.0.2.2"),
            ("net", "10.0.2.2:0"),
            ("net", "10.0.2.2:65536"),
            ("net", "10.0.2.256:1"),
            ("net", "10.0.2:1"),
            ("net", "10.0.2.2.1:1"),
            ("net", "10.0.2.2:01"),
            ("net", "10.0.2.2:1,"),
            ("net", "10.0.2.2:1,10.0.2.2:1"),
            ("net", "1.1.1.1:1,1.1.1.1:2,1.1.1.1:3,1.1.1.1:4,1.1.1.1:5"),
            ("net", "net 10.0.2.2:1"),
        ] {
            assert_eq!(
                why(with(key, value).as_bytes()),
                Some(Why::BadValue),
                "{key} = {value:?}"
            );
        }
        for line in [
            "tools = shell",
            "tools = read_file, read_file",
            "tools = read_file,",
            "tools = Read_file",
            "files = ../secrets.txt",
            "files = a/b",
            "files = .hidden",
            "files = a, a",
            "files = a,",
            "files = a, b, c, d, e",
            "files = aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            "channels = a.b",
            "channels = a, a",
            "channels = a b",
        ] {
            assert_eq!(why(plus(line).as_bytes()), Some(Why::BadValue), "{line}");
        }
        assert_eq!(
            why(std::format!("{}tools =\ntools =\n", std::str::from_utf8(S).unwrap()).as_bytes()),
            Some(Why::RepeatedKey)
        );
        assert_eq!(
            why(with("progress_ms", "600001").as_bytes()),
            Some(Why::ProgressOverTask)
        );
        assert!(
            parse(with("progress_ms", "600000").as_bytes()).is_ok(),
            "equal"
        );
    }

    #[test]
    fn checked_against_the_policy() {
        let check = |key: &str, value: &str| {
            let text = with(key, value);
            parse(text.as_bytes()).unwrap().within(TABLE).map(|_| ())
        };
        assert_eq!(parse(S).unwrap().within(TABLE), Ok(&TABLE[0]));
        assert_eq!(check("pages", "4096"), Ok(()), "the entry's maximum");
        assert_eq!(check("models", "2, 1"), Ok(()));
        assert_eq!(check("models", ""), Ok(()));
        assert_eq!(check("data", "none"), Ok(()), "less than the entry");
        assert_eq!(check("net", ""), Ok(()));
        assert_eq!(check("net", "10.0.2.3:53, 10.0.2.2:47000"), Ok(()));
        assert_eq!(check("name", "other"), Err(Why::NoEntry));
        assert_eq!(check("program", "agents/other"), Err(Why::WrongProgram));
        for (key, value) in [
            ("pages", "4097"),
            ("models", "3"),
            ("models", "1, 3"),
            ("attempts", "4"),
            ("progress_ms", "30001"),
            ("task_ms", "600001"),
            ("data", "write"),
            ("net", "10.0.2.2:47001"),
            ("net", "10.0.2.2:47000, 10.0.2.4:53"),
        ] {
            assert_eq!(check(key, value), Err(Why::OverPolicy), "{key} = {value}");
        }
        assert_eq!(parse(S).unwrap().within(&[]), Err(Why::NoEntry));
        let check = |line: &str| {
            parse(plus(line).as_bytes())
                .unwrap()
                .within(TABLE)
                .map(|_| ())
        };
        assert_eq!(check("tools = read_file"), Ok(()));
        assert_eq!(check("files = notes, report.txt"), Ok(()));
        assert_eq!(
            check("tools = send"),
            Err(Why::OverPolicy),
            "a tool not listed"
        );
        assert_eq!(
            check("files = secrets.txt"),
            Err(Why::OverPolicy),
            "a file not listed"
        );
        assert_eq!(check("channels = listener"), Ok(()));
        assert_eq!(
            check("channels = boss"),
            Err(Why::OverPolicy),
            "a channel not listed"
        );
        assert_eq!(check("knowledge_read = ops, notes"), Ok(()));
        assert_eq!(check("knowledge_write = notes"), Ok(()));
        assert_eq!(
            check("knowledge_write = ops"),
            Err(Why::OverPolicy),
            "readable is not writable"
        );
        assert_eq!(check("knowledge_read = hr"), Err(Why::OverPolicy));
        assert_eq!(
            check("update = propose"),
            Err(Why::OverPolicy),
            "not in the entry"
        );
        assert_eq!(
            check("https = issues"),
            Err(Why::OverPolicy),
            "a route not listed"
        );
        let mut entry = TABLE[0];
        entry.https = &[b"issues", b"search"];
        for (line, fits) in [
            ("https = issues", true),
            ("https = search, issues", true),
            ("https = other", false),
        ] {
            let text = plus(line);
            let m = parse(text.as_bytes()).unwrap();
            assert_eq!(m.within(&[entry]).is_ok(), fits, "{line}");
            let mut out = [0u8; MAX_SIZE];
            let n = m.encode(&mut out).unwrap();
            assert_eq!(parse(&out[..n]), Ok(m), "{line} round trips");
        }
        for bad in [
            "https = Issues",
            "https = a.b",
            "https = a, a",
            "https = a b",
        ] {
            assert!(parse(plus(bad).as_bytes()).is_err(), "{bad}");
        }
        // `approve` (#326): marks for routes it lists, each once.
        let with = |line: &str| plus(&std::format!("https = issues, search\n{line}"));
        let text = with("approve = issues:two, search:one");
        let m = parse(text.as_bytes()).unwrap();
        assert_eq!((m.approvers(b"issues"), m.approvers(b"search")), (2, 1));
        assert_eq!(m.approvers(b"other"), 0);
        let mut out = [0u8; MAX_SIZE];
        let n = m.encode(&mut out).unwrap();
        assert_eq!(parse(&out[..n]), Ok(m), "approve round trips");
        for bad in [
            "approve = other:one",
            "approve = issues:three",
            "approve = issues",
            "approve = issues:one, issues:two",
            "approve = Issues:one",
            "approve = :one",
        ] {
            assert!(parse(with(bad).as_bytes()).is_err(), "{bad}");
        }
        // Up to MAX_ROUTES routes (#325); files stay at MAX_FILES.
        let names = |key: &str, n: usize| {
            let list: std::vec::Vec<std::string::String> =
                (0..n).map(|i| std::format!("r{i}")).collect();
            plus(&std::format!("{key} = {}", list.join(", ")))
        };
        let eight = names("https", MAX_ROUTES);
        assert_eq!(
            parse(eight.as_bytes()).map(|m| m.https.as_slice().len()),
            Ok(MAX_ROUTES)
        );
        assert!(parse(names("https", MAX_ROUTES + 1).as_bytes()).is_err());
        assert!(parse(names("files", MAX_FILES + 1).as_bytes()).is_err());
        let mut entry = TABLE[0];
        entry.propose = true;
        let text = plus("update = propose");
        let m = parse(text.as_bytes()).unwrap();
        assert!(m.propose);
        assert_eq!(m.within(&[entry]).map(|_| ()), Ok(()));
        let mut out = [0u8; MAX_SIZE];
        let n = m.encode(&mut out).unwrap();
        assert_eq!(parse(&out[..n]), Ok(m));
        for bad in [
            "update = yes",
            "update = propose propose",
            "update = Propose",
        ] {
            assert_eq!(why(plus(bad).as_bytes()), Some(Why::BadValue), "{bad}");
        }
        assert_eq!(
            why(plus("knowledge_read = a.b").as_bytes()),
            Some(Why::BadValue)
        );
        assert_eq!(
            why(plus("knowledge_write = ops, ops").as_bytes()),
            Some(Why::BadValue)
        );
    }

    #[test]
    fn fuzzed() {
        // Bytes from a manifest's alphabet, then mutations of a valid one.
        let alphabet = b"manifest=1\n #,.0/_-pgsoidkr:";
        crate::fuzz(100_000, alphabet.len() as u8, |m| {
            let text: std::vec::Vec<u8> = m.iter().map(|b| alphabet[usize::from(*b)]).collect();
            let _ = parse(&text);
            let _ = parse(m);
        });
        let mut x = 0x9e37_79b9_7f4a_7c15u64;
        // With an `https` line too (#283).
        let with_https = [S, b"https = issues, search-2\n"].concat();
        for round in 0..100_000 {
            let mut text = if round % 2 == 0 {
                S.to_vec()
            } else {
                with_https.clone()
            };
            for _ in 0..1 + x % 4 {
                x ^= x << 13;
                x ^= x >> 7;
                x ^= x << 17;
                let i = (x as usize >> 8) % text.len();
                text[i] = x as u8;
            }
            if let Ok(m) = parse(&text) {
                assert!(valid_name(m.name) && valid_program(m.program));
                assert!(m.attempts <= MAX_ATTEMPTS && m.progress_ms <= m.task_ms);
                assert_eq!(m.models & 1, 0, "no model 0");
                assert!(
                    m.https
                        .as_slice()
                        .iter()
                        .all(|r| crate::vault::valid_name(r))
                );
                let mut out = [0u8; MAX_SIZE];
                let n = m.encode(&mut out).unwrap();
                assert_eq!(parse(&out[..n]), Ok(m));
                let _ = m.within(TABLE);
            }
        }
    }
}
