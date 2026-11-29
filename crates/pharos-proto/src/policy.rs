//! Runtime policy bundles (D-039, policy.md, #336): what the agent runtime
//! allows each agent, as text the host signs (`cargo xtask policy sign`,
//! header magic `PHAROSPL`) and the runtime loads after a person's yes on
//! the trusted console. The body is at most [`MAX_SIZE`] bytes in the
//! manifest's syntax: the first line `policy = 1`, then one section per
//! agent, each starting `agent = <name>`, with every key of [`KEYS`]
//! exactly once:
//!
//! ```text
//! policy = 1
//! agent = fetcher
//! approve =
//! ask_data = none
//! ask_files =
//! ask_knowledge =
//! ask_models =
//! ask_net =
//! attempts = 3
//! budget.cpu_ms = 5000
//! budget.data_kb = 64
//! budget.file_kb = 0
//! budget.knowledge = 0
//! budget.messages = 0
//! budget.net_bytes = 0
//! budget.net_sends = 0
//! budget.rate = 20
//! budget.tokens = 4000
//! channels =
//! data = read
//! files =
//! https = issues
//! knowledge_read =
//! knowledge_write =
//! models = 1
//! net =
//! pages = 512
//! progress_ms = 2000
//! task_ms = 20000
//! tools =
//! update =
//! ```
//!
//! Values are typed as in a manifest; `ask_*` as the key without `ask_`
//! (`ask_knowledge` lists `read <scope>` or `write <scope>`), `budget.*` is
//! a number from 0 to 4294967295, and `update` is `propose` or empty.
//! `program`, `owner`, `guest`, and the budget's group are not keys: they
//! stay the compiled entry's. An agent with no section does not run.
//!
//! A bundle is untrusted until checked: [`parse`] refuses what
//! [`manifest::parse`] refuses (as a [`manifest::Refusal`], on the line it
//! happened), a repeated agent, and more than [`MAX_AGENTS`], and never
//! panics. [`Policy::check`] holds every entry to its compiled entry, the
//! ceiling; [`diff`] writes what a bundle changes, for the person to see.
//! Entries borrow the body, as a manifest borrows its text: this crate does
//! not allocate, so the runtime keeps the bundle.

use crate::Writer;
use crate::manifest::{
    self, Data, Dest, Files, MAX_ATTEMPTS, MAX_PAGES, MAX_PROGRESS_MS, MAX_ROUTES, MAX_TASK_MS,
    Manifest, Net, Refusal, Why, approve_fits, approvers, approves, channels, decimal,
    destinations, files, list, models, number, routes, tools, trim,
};
use crate::permission::Permission;
use crate::trust::valid_name;

pub const VERSION: u32 = 1;
/// Largest body: 16 store slots of 4 KiB.
pub const MAX_SIZE: usize = 64 * 1024;
/// Most agents a bundle may list.
pub const MAX_AGENTS: usize = 32;

/// The keys of a section, sorted, so the diff's lines are too.
pub const KEYS: [&[u8]; 29] = [
    b"approve",
    b"ask_data",
    b"ask_files",
    b"ask_knowledge",
    b"ask_models",
    b"ask_net",
    b"attempts",
    b"budget.cpu_ms",
    b"budget.data_kb",
    b"budget.file_kb",
    b"budget.knowledge",
    b"budget.messages",
    b"budget.net_bytes",
    b"budget.net_sends",
    b"budget.rate",
    b"budget.tokens",
    b"channels",
    b"data",
    b"files",
    b"https",
    b"knowledge_read",
    b"knowledge_write",
    b"models",
    b"net",
    b"pages",
    b"progress_ms",
    b"task_ms",
    b"tools",
    b"update",
];
const N: usize = KEYS.len();

/// What one attempt may use (`manifest::Budget` without its group, which
/// stays compiled).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Budget {
    pub cpu_ms: u32,
    pub tokens: u32,
    pub net_sends: u32,
    pub net_bytes: u32,
    pub data_kb: u32,
    pub file_kb: u32,
    pub messages: u32,
    pub knowledge: u32,
    pub rate: u32,
}

/// One agent's section: a whole `manifest::Entry` but its program, owner,
/// guest mark, and budget group, borrowing the bundle's text.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Entry<'a> {
    pub name: &'a [u8],
    pub pages: u32,
    pub models: u32,
    pub attempts: u8,
    pub progress_ms: u32,
    pub task_ms: u32,
    pub data: Data,
    pub ask_models: u32,
    pub ask_data: Data,
    pub net: Net,
    pub ask_net: Net,
    pub budget: Budget,
    pub tools: u32,
    pub files: Files<'a>,
    pub ask_files: Files<'a>,
    pub channels: Files<'a>,
    pub knowledge_read: Files<'a>,
    pub knowledge_write: Files<'a>,
    pub ask_knowledge: Files<'a>,
    pub propose: bool,
    pub https: Files<'a, MAX_ROUTES>,
    /// `route:one` or `route:two` for routes of `https`: raises the route's
    /// mark (the gateway's, and a manifest's), never lowers it.
    pub approve: Files<'a, MAX_ROUTES>,
}

/// A parsed bundle body: its sections, sorted by agent name.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Policy<'a> {
    /// Name, the section's text after its `agent` line, and that line's
    /// number.
    sections: [(&'a [u8], &'a [u8], usize); MAX_AGENTS],
    len: usize,
}

/// Why [`Policy::check`] refused a bundle.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Over<'a> {
    /// An agent the runtime has no compiled entry for.
    NoEntry(&'a [u8]),
    /// An agent's key over its compiled entry.
    Ceiling(&'a [u8], &'static [u8]),
}

/// `read <scope>` or `write <scope>`, as typed after `knowledge `.
fn valid_ask_knowledge(item: &[u8]) -> bool {
    let scope = item
        .strip_prefix(b"read ")
        .or_else(|| item.strip_prefix(b"write "));
    scope.is_some_and(valid_name)
}

/// A number from 0 to `u32::MAX`, digits only, no leading zero.
fn budget(v: &[u8]) -> Option<u32> {
    if v == b"0" {
        Some(0)
    } else {
        number(v, u32::MAX)
    }
}

fn data(v: &[u8]) -> Option<Data> {
    match v {
        b"none" => Some(Data::None),
        b"read" => Some(Data::Read),
        b"write" => Some(Data::Write),
        _ => None,
    }
}

/// One section's lines (`first` is its `agent` line's number); every line
/// already holds only printable ASCII.
fn section<'a>(name: &'a [u8], text: &'a [u8], first: usize) -> Result<Entry<'a>, Refusal> {
    let mut values: [Option<(&[u8], usize)>; N] = [None; N];
    for (i, line) in text.split(|b| *b == b'\n').enumerate() {
        let line_no = first + 1 + i;
        let at = |why| Refusal { line: line_no, why };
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
        if values[k].replace((value, line_no)).is_some() {
            return Err(at(Why::RepeatedKey));
        }
    }
    let mut v = [(&b""[..], 0); N];
    for (out, value) in v.iter_mut().zip(values) {
        *out = value.ok_or(Refusal {
            line: first,
            why: Why::MissingKey,
        })?;
    }
    let [
        approve,
        ask_data,
        ask_files,
        ask_knowledge,
        ask_models,
        ask_net,
        attempts,
        cpu_ms,
        data_kb,
        file_kb,
        knowledge,
        messages,
        net_bytes,
        net_sends,
        rate,
        tokens,
        channel_list,
        data_v,
        file_list,
        https,
        read_list,
        write_list,
        model_list,
        net,
        pages,
        progress,
        task,
        tool_list,
        update,
    ] = v;
    let bad = |(_, line): (&[u8], usize)| Refusal {
        line,
        why: Why::BadValue,
    };
    let num = |(v, line), max| number(v, max).ok_or(bad((v, line)));
    let budget = |(v, line)| budget(v).ok_or(bad((v, line)));
    let mut items = [&b""[..]; manifest::MAX_FILES + 1];
    let ask_knowledge_list = list(ask_knowledge.0, &mut items)
        .and_then(|n| Files::new_with(&items[..n], valid_ask_knowledge))
        .ok_or(bad(ask_knowledge))?;
    let e = Entry {
        name,
        pages: num(pages, MAX_PAGES)?,
        models: models(model_list.0).ok_or(bad(model_list))?,
        attempts: num(attempts, u32::from(MAX_ATTEMPTS))? as u8,
        progress_ms: num(progress, MAX_PROGRESS_MS)?,
        task_ms: num(task, MAX_TASK_MS)?,
        data: data(data_v.0).ok_or(bad(data_v))?,
        ask_models: models(ask_models.0).ok_or(bad(ask_models))?,
        ask_data: data(ask_data.0).ok_or(bad(ask_data))?,
        net: destinations(net.0).ok_or(bad(net))?,
        ask_net: destinations(ask_net.0).ok_or(bad(ask_net))?,
        budget: Budget {
            cpu_ms: budget(cpu_ms)?,
            tokens: budget(tokens)?,
            net_sends: budget(net_sends)?,
            net_bytes: budget(net_bytes)?,
            data_kb: budget(data_kb)?,
            file_kb: budget(file_kb)?,
            messages: budget(messages)?,
            knowledge: budget(knowledge)?,
            rate: budget(rate)?,
        },
        tools: tools(tool_list.0).ok_or(bad(tool_list))?,
        files: files(file_list.0).ok_or(bad(file_list))?,
        ask_files: files(ask_files.0).ok_or(bad(ask_files))?,
        channels: channels(channel_list.0).ok_or(bad(channel_list))?,
        // Scopes follow agent-name rules, as in a manifest.
        knowledge_read: channels(read_list.0).ok_or(bad(read_list))?,
        knowledge_write: channels(write_list.0).ok_or(bad(write_list))?,
        ask_knowledge: ask_knowledge_list,
        propose: match update.0 {
            b"" => false,
            b"propose" => true,
            _ => return Err(bad(update)),
        },
        https: routes(https.0).ok_or(bad(https))?,
        approve: approves(approve.0).ok_or(bad(approve))?,
    };
    if !approve_fits(e.approve.as_slice(), e.https.as_slice()) {
        return Err(bad(approve));
    }
    if e.progress_ms > e.task_ms {
        return Err(Refusal {
            line: progress.1,
            why: Why::ProgressOverTask,
        });
    }
    Ok(e)
}

/// Checks the open section, which ends at `end`, and keeps its text.
fn close<'a>(
    body: &'a [u8],
    p: &mut Policy<'a>,
    open: Option<(&'a [u8], usize, usize)>,
    end: usize,
) -> Result<(), Refusal> {
    let Some((name, start, line)) = open else {
        return Ok(());
    };
    let text = &body[start..end.max(start)];
    section(name, text, line)?;
    p.sections[p.len - 1].1 = text;
    Ok(())
}

/// Parses a bundle's body (after the signed header), checking every
/// section; never panics.
pub fn parse(body: &[u8]) -> Result<Policy<'_>, Refusal> {
    if body.len() > MAX_SIZE {
        return Err(Refusal {
            line: 0,
            why: Why::TooLarge,
        });
    }
    let mut p = Policy {
        sections: [(&[][..], &[][..], 0); MAX_AGENTS],
        len: 0,
    };
    let mut versioned = false;
    // The open section: name, its text's start, its `agent` line.
    let mut open: Option<(&[u8], usize, usize)> = None;
    let mut offset = 0;
    for (i, raw) in body.split(|b| *b == b'\n').enumerate() {
        let start = offset;
        offset += raw.len() + 1;
        let at = |why| Refusal { line: i + 1, why };
        if !raw.iter().all(|b| (b' '..=b'~').contains(b)) {
            return Err(at(Why::BadByte));
        }
        let line = trim(raw);
        if line.is_empty() || line[0] == b'#' {
            continue;
        }
        let eq = line
            .iter()
            .position(|b| *b == b'=')
            .ok_or(at(Why::BadLine))?;
        let (key, value) = (trim(&line[..eq]), trim(&line[eq + 1..]));
        if !versioned {
            if key != b"policy" || number(value, u32::MAX) != Some(VERSION) {
                return Err(at(Why::Version));
            }
            versioned = true;
        } else if key == b"agent" {
            close(body, &mut p, open, start)?;
            if !valid_name(value) {
                return Err(at(Why::BadValue));
            }
            if p.sections[..p.len].iter().any(|s| s.0 == value) {
                return Err(at(Why::RepeatedKey));
            }
            *p.sections.get_mut(p.len).ok_or(at(Why::TooLarge))? = (value, &[], i + 1);
            p.len += 1;
            open = Some((value, offset.min(body.len()), i + 1));
        } else if open.is_none() {
            return Err(at(if key == b"policy" {
                Why::RepeatedKey
            } else {
                Why::UnknownKey
            }));
        }
        // Keys inside a section are checked when it closes.
    }
    close(body, &mut p, open, body.len())?;
    if !versioned {
        return Err(Refusal {
            line: 0,
            why: Why::Version,
        });
    }
    p.sections[..p.len].sort_unstable_by_key(|s| s.0);
    Ok(p)
}

impl<'a> Policy<'a> {
    /// The agents it lists, sorted.
    pub fn names(&self) -> impl Iterator<Item = &'a [u8]> + '_ {
        self.sections[..self.len].iter().map(|s| s.0)
    }

    /// Agent `name`'s entry; `None` if it has no section.
    pub fn get(&self, name: &[u8]) -> Option<Entry<'a>> {
        let (name, text, line) = self.sections[..self.len].iter().find(|s| s.0 == name)?;
        section(name, text, *line).ok()
    }

    /// Every entry, sorted by name.
    pub fn entries(&self) -> impl Iterator<Item = Entry<'a>> + '_ {
        self.sections[..self.len]
            .iter()
            .filter_map(|(n, t, l)| section(n, t, *l).ok())
    }

    /// Holds every entry to the compiled `table`, the ceilings: each agent
    /// must have a compiled entry, and every key be within it. The first
    /// failure refuses the whole bundle.
    pub fn check(&self, table: &[manifest::Entry]) -> Result<(), Over<'a>> {
        for e in self.entries() {
            let c = table
                .iter()
                .find(|c| c.name == e.name)
                .ok_or(Over::NoEntry(e.name))?;
            e.within(c).map_err(|key| Over::Ceiling(e.name, key))?;
        }
        Ok(())
    }
}

/// A key's value, from any side, for comparing and showing.
#[derive(Clone, Copy, Debug)]
enum Value<'e> {
    Num(u32),
    Models(u32),
    Tools(u32),
    Data(Data),
    Net(&'e [Dest]),
    List(&'e [&'e [u8]]),
    Bool(bool),
    /// The marks and the routes they may name.
    Approve(&'e [&'e [u8]], &'e [&'e [u8]]),
}

/// Whether `new` allows something `old` does not.
fn wider(new: &Value<'_>, old: &Value<'_>) -> bool {
    use Value::*;
    match (new, old) {
        (Num(n), Num(o)) => n > o,
        (Models(n), Models(o)) | (Tools(n), Tools(o)) => n & !o != 0,
        (Data(n), Data(o)) => n > o,
        (Net(n), Net(o)) => !n.iter().all(|d| o.contains(d)),
        (List(n), List(o)) => !n.iter().all(|x| o.contains(x)),
        (Bool(n), Bool(o)) => *n && !*o,
        // A route it still lists, marked lower than before.
        (Approve(n, https), Approve(o, _)) => (o.iter())
            .filter_map(|a| manifest::approve_item(a))
            .any(|(r, m)| https.contains(&r) && approvers(n, r) < m),
        // ponytail: never happens (each key has one kind); counted as wider.
        _ => true,
    }
}

fn write(w: &mut Writer<'_>, v: &Value<'_>) -> Option<()> {
    let start = w.len();
    let sep = |w: &mut Writer<'_>| {
        if w.len() == start {
            Some(())
        } else {
            w.bytes(b", ")
        }
    };
    match v {
        Value::Num(n) => decimal(w, *n)?,
        Value::Models(m) => {
            for n in 1..=manifest::MAX_MODEL {
                if m & (1 << n) != 0 {
                    sep(w)?;
                    decimal(w, u32::from(n))?;
                }
            }
        }
        Value::Tools(t) => {
            for (i, tool) in crate::tool::TOOLS.iter().enumerate() {
                if t & 1 << (i + 1) != 0 {
                    sep(w)?;
                    w.bytes(tool.name)?;
                }
            }
        }
        Value::Data(d) => w.bytes(match d {
            Data::None => b"none",
            Data::Read => b"read",
            Data::Write => b"write",
        })?,
        Value::Net(list) => {
            for &(addr, port) in *list {
                let mut text = [0u8; crate::permission::TEXT];
                sep(w)?;
                // Without the `net ` the typed form starts with.
                w.bytes(&Permission::Net { addr, port }.text(&mut text)[4..])?;
            }
        }
        Value::List(list) | Value::Approve(list, _) => {
            for item in *list {
                sep(w)?;
                w.bytes(item)?;
            }
        }
        Value::Bool(b) => {
            if *b {
                w.bytes(b"propose")?;
            }
        }
    }
    if w.len() == start {
        w.bytes(b"(none)")?;
    }
    Some(())
}

impl<'a> Entry<'a> {
    /// How many people its `approve` asks for each request on `route`: 0,
    /// 1, or 2 (#338); the runtime takes the larger of this and the
    /// manifest's.
    pub fn approvers(&self, route: &[u8]) -> u8 {
        approvers(self.approve.as_slice(), route)
    }

    fn values(&self) -> [Value<'_>; N] {
        use Value::*;
        let b = &self.budget;
        [
            Approve(self.approve.as_slice(), self.https.as_slice()),
            Data(self.ask_data),
            List(self.ask_files.as_slice()),
            List(self.ask_knowledge.as_slice()),
            Models(self.ask_models),
            Net(self.ask_net.as_slice()),
            Num(u32::from(self.attempts)),
            Num(b.cpu_ms),
            Num(b.data_kb),
            Num(b.file_kb),
            Num(b.knowledge),
            Num(b.messages),
            Num(b.net_bytes),
            Num(b.net_sends),
            Num(b.rate),
            Num(b.tokens),
            List(self.channels.as_slice()),
            Data(self.data),
            List(self.files.as_slice()),
            List(self.https.as_slice()),
            List(self.knowledge_read.as_slice()),
            List(self.knowledge_write.as_slice()),
            Models(self.models),
            Net(self.net.as_slice()),
            Num(self.pages),
            Num(self.progress_ms),
            Num(self.task_ms),
            Tools(self.tools),
            Bool(self.propose),
        ]
    }

    /// Checks this entry against its compiled entry `c`, the ceiling:
    /// every key no wider (an `approve` mark may only be raised). Returns
    /// the first key over it.
    pub fn within(&self, c: &manifest::Entry) -> Result<(), &'static [u8]> {
        let ceiling = compiled_values(c);
        match (self.values().iter().zip(&ceiling)).position(|(v, c)| wider(v, c)) {
            Some(k) => Err(KEYS[k]),
            None => Ok(()),
        }
    }

    /// Checks manifest `m` (already held to its compiled entry with
    /// `Manifest::within`, which checks its name and program) against this
    /// entry: every v1 key no wider. Returns the first key over it.
    /// `approve` is not compared: a manifest's marks only raise.
    pub fn admits(&self, m: &Manifest<'_>) -> Result<(), &'static [u8]> {
        let asked = manifest_values(m);
        let ours = self.values();
        for (k, a) in asked.iter().enumerate() {
            if let Some(a) = a
                && wider(a, &ours[k])
            {
                return Err(KEYS[k]);
            }
        }
        Ok(())
    }
}

fn compiled_values(c: &manifest::Entry) -> [Value<'_>; N] {
    use Value::*;
    let b = &c.budget;
    [
        // The compiled entry marks no route; the gateway's own mark holds.
        Approve(&[], c.https),
        Data(c.ask_data),
        List(c.ask_files),
        List(c.ask_knowledge),
        Models(c.ask_models),
        Net(c.ask_net),
        Num(u32::from(c.attempts)),
        Num(b.cpu_ms),
        Num(b.data_kb),
        Num(b.file_kb),
        Num(b.knowledge),
        Num(b.messages),
        Num(b.net_bytes),
        Num(b.net_sends),
        Num(b.rate),
        Num(b.tokens),
        List(c.channels),
        Data(c.data),
        List(c.files),
        List(c.https),
        List(c.knowledge_read),
        List(c.knowledge_write),
        Models(c.models),
        Net(c.net),
        Num(c.pages),
        Num(c.progress_ms),
        Num(c.task_ms),
        Tools(c.tools),
        Bool(c.propose),
    ]
}

/// A manifest's v1 keys; `None` for the keys it cannot have, and for
/// `approve`.
fn manifest_values<'e>(m: &'e Manifest<'_>) -> [Option<Value<'e>>; N] {
    use Value::*;
    [
        None,
        None,
        None,
        None,
        None,
        None,
        Some(Num(u32::from(m.attempts))),
        None,
        None,
        None,
        None,
        None,
        None,
        None,
        None,
        None,
        Some(List(m.channels.as_slice())),
        Some(Data(m.data)),
        Some(List(m.files.as_slice())),
        Some(List(m.https.as_slice())),
        Some(List(m.knowledge_read.as_slice())),
        Some(List(m.knowledge_write.as_slice())),
        Some(Models(m.models)),
        Some(Net(m.net.as_slice())),
        Some(Num(m.pages)),
        Some(Num(m.progress_ms)),
        Some(Num(m.task_ms)),
        Some(Tools(m.tools)),
        Some(Bool(m.propose)),
    ]
}

/// The policy in force, which a new bundle is compared with.
#[derive(Clone, Copy, Debug)]
pub enum Current<'p, 'a> {
    /// No bundle: the compiled table.
    Compiled(&'p [manifest::Entry]),
    Policy(&'p Policy<'a>),
}

/// What [`diff`] wrote.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Changes {
    pub len: usize,
    pub widen: u32,
    pub narrow: u32,
}

/// Writes what `new` changes from `current` into `out`, one change a
/// line, sorted by agent and key, the same bytes on every run:
///
/// - `! <agent> <key> <old> -> <new>`: a widening (the new value is not
///   within the old);
/// - `- <agent> <key> <old> -> <new>`: a narrowing;
/// - `+ <agent> <key> <value>`, for every key: an agent it adds (one
///   widening), within its ceiling;
/// - `- <agent>`: an agent it drops, which no longer runs.
///
/// An empty list shows as `(none)`. `None` if `out` is too small. A diff
/// of length 0 changes nothing.
pub fn diff(new: &Policy<'_>, current: Current<'_, '_>, out: &mut [u8]) -> Option<Changes> {
    let mut w = Writer::new(out);
    let (mut widen, mut narrow) = (0, 0);
    let mut prev: Option<&[u8]> = None;
    loop {
        // The next name after `prev` on either side (O(n²); n is small).
        let next = match current {
            Current::Compiled(t) => (new.names())
                .chain(t.iter().map(|e| e.name))
                .filter(|n| prev.is_none_or(|p| *n > p))
                .min(),
            Current::Policy(p) => (new.names())
                .chain(p.names())
                .filter(|n| prev.is_none_or(|p| *n > p))
                .min(),
        };
        let Some(name) = next else { break };
        prev = Some(name);
        let after = new.get(name);
        let (compiled, before) = match current {
            Current::Compiled(t) => (t.iter().find(|e| e.name == name), None),
            Current::Policy(p) => (None, p.get(name)),
        };
        let old = match (compiled, &before) {
            (Some(c), _) => Some(compiled_values(c)),
            (None, Some(b)) => Some(b.values()),
            (None, None) => None,
        };
        match (old, &after) {
            (None, Some(a)) => {
                // Every key, so a yes never covers a grant not shown.
                for (k, v) in a.values().iter().enumerate() {
                    w.bytes(b"+ ")?;
                    w.bytes(name)?;
                    w.bytes(b" ")?;
                    w.bytes(KEYS[k])?;
                    w.bytes(b" ")?;
                    write(&mut w, v)?;
                    w.bytes(b"\n")?;
                }
                widen += 1;
            }
            (Some(_), None) => {
                w.bytes(b"- ")?;
                w.bytes(name)?;
                w.bytes(b"\n")?;
                narrow += 1;
            }
            (Some(old), Some(a)) => {
                for (k, (n, o)) in a.values().iter().zip(&old).enumerate() {
                    let widens = wider(n, o);
                    if !widens && !wider(o, n) {
                        continue;
                    }
                    w.bytes(if widens { b"! " } else { b"- " })?;
                    w.bytes(name)?;
                    w.bytes(b" ")?;
                    w.bytes(KEYS[k])?;
                    w.bytes(b" ")?;
                    write(&mut w, o)?;
                    w.bytes(b" -> ")?;
                    write(&mut w, n)?;
                    w.bytes(b"\n")?;
                    if widens {
                        widen += 1;
                    } else {
                        narrow += 1;
                    }
                }
            }
            (None, None) => {}
        }
    }
    Some(Changes {
        len: w.len(),
        widen,
        narrow,
    })
}

#[cfg(test)]
mod tests;
