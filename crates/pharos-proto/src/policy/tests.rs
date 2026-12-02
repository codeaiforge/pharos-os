use super::*;
use crate::manifest::Budget as Compiled;
use std::format;
use std::string::String;
use std::vec::Vec;

const C: manifest::Entry = manifest::Entry {
    name: b"fetcher",
    program: b"bin/fetcher",
    pages: 512,
    models: 1 << 1 | 1 << 2,
    attempts: 3,
    progress_ms: 2_000,
    task_ms: 20_000,
    data: Data::Read,
    ask_models: 1 << 3,
    ask_data: Data::Read,
    net: &[([10, 0, 2, 2], 47_000)],
    ask_net: &[([10, 0, 2, 3], 53)],
    budget: Compiled {
        cpu_ms: 5_000,
        tokens: 4_000,
        net_sends: 10,
        net_bytes: 1_000,
        data_kb: 64,
        file_kb: 8,
        messages: 2,
        knowledge: 1,
        rate: 20,
        depth: 5,
        group: b"g",
    },
    tools: 1 << 1,
    files: &[b"report.txt"],
    ask_files: &[b"big.txt"],
    channels: &[b"hearer"],
    knowledge_read: &[b"notes", b"ops"],
    knowledge_write: &[b"notes"],
    ask_knowledge: &[b"read hr", b"write hr"],
    propose: false,
    https: &[b"issues", b"search"],
    guest: false,
    owner: b"alice",
};
const W: manifest::Entry = manifest::Entry {
    name: b"worker",
    ..C
};
const TABLE: &[manifest::Entry] = &[C, W];

/// `C` as a section: every key at its ceiling.
const BASE: [(&str, &str); 30] = [
    ("approve", ""),
    ("ask_data", "read"),
    ("ask_files", "big.txt"),
    ("ask_knowledge", "read hr, write hr"),
    ("ask_models", "3"),
    ("ask_net", "10.0.2.3:53"),
    ("attempts", "3"),
    ("budget.cpu_ms", "5000"),
    ("budget.data_kb", "64"),
    ("budget.depth", "5"),
    ("budget.file_kb", "8"),
    ("budget.knowledge", "1"),
    ("budget.messages", "2"),
    ("budget.net_bytes", "1000"),
    ("budget.net_sends", "10"),
    ("budget.rate", "20"),
    ("budget.tokens", "4000"),
    ("channels", "hearer"),
    ("data", "read"),
    ("files", "report.txt"),
    ("https", "issues, search"),
    ("knowledge_read", "notes, ops"),
    ("knowledge_write", "notes"),
    ("models", "1, 2"),
    ("net", "10.0.2.2:47000"),
    ("pages", "512"),
    ("progress_ms", "2000"),
    ("task_ms", "20000"),
    ("tools", "read_file"),
    ("update", ""),
];

/// A section for `agent`: `BASE` with `set` replacing values (a value of
/// `None` drops the key).
fn section_text(agent: &str, set: &[(&str, Option<&str>)]) -> String {
    let mut s = format!("agent = {agent}\n");
    for (key, value) in BASE {
        match set.iter().find(|(k, _)| *k == key) {
            Some((_, None)) => {}
            Some((_, Some(v))) => s += &format!("{key} = {v}\n"),
            None => s += &format!("{key} = {value}\n"),
        }
    }
    s
}

fn bundle(sections: &[String]) -> String {
    format!("policy = 1\n{}", sections.concat())
}

/// A bundle of `fetcher` with one key changed.
fn one(key: &str, value: &str) -> String {
    bundle(&[section_text("fetcher", &[(key, Some(value))])])
}

fn why(text: &str) -> Option<Why> {
    parse(text.as_bytes()).err().map(|r| r.why)
}

fn diff_text(new: &Policy<'_>, current: Current<'_, '_>) -> (String, Changes) {
    let mut out = [0u8; 4096];
    let c = diff(new, current, &mut out).unwrap();
    (String::from_utf8(out[..c.len].to_vec()).unwrap(), c)
}

#[test]
fn keys_are_sorted_and_base_lists_each() {
    assert!(KEYS.windows(2).all(|w| w[0] < w[1]));
    for (k, (key, _)) in KEYS.iter().zip(BASE) {
        assert_eq!(*k, key.as_bytes());
    }
}

#[test]
fn every_field_parses() {
    let text = bundle(&[section_text("fetcher", &[])]);
    let p = parse(text.as_bytes()).unwrap();
    let e = p.get(b"fetcher").unwrap();
    assert_eq!(
        e,
        Entry {
            name: b"fetcher",
            pages: 512,
            models: 1 << 1 | 1 << 2,
            attempts: 3,
            progress_ms: 2_000,
            task_ms: 20_000,
            data: Data::Read,
            ask_models: 1 << 3,
            ask_data: Data::Read,
            net: Net::new(&[([10, 0, 2, 2], 47_000)]).unwrap(),
            ask_net: Net::new(&[([10, 0, 2, 3], 53)]).unwrap(),
            budget: Budget {
                cpu_ms: 5_000,
                tokens: 4_000,
                net_sends: 10,
                net_bytes: 1_000,
                data_kb: 64,
                file_kb: 8,
                messages: 2,
                knowledge: 1,
                rate: 20,
                depth: 5,
            },
            tools: 1 << 1,
            files: Files::new(&[&b"report.txt"[..]]).unwrap(),
            ask_files: Files::new(&[&b"big.txt"[..]]).unwrap(),
            channels: Files::new_with(&[&b"hearer"[..]], valid_name).unwrap(),
            knowledge_read: Files::new_with(&[&b"notes"[..], b"ops"], valid_name).unwrap(),
            knowledge_write: Files::new_with(&[&b"notes"[..]], valid_name).unwrap(),
            ask_knowledge: Files::new_with(&[&b"read hr"[..], b"write hr"], valid_ask_knowledge)
                .unwrap(),
            propose: false,
            https: Files::new_with(&[&b"issues"[..], b"search"], crate::vault::valid_name).unwrap(),
            approve: Files::default(),
        }
    );
    assert_eq!(p.get(b"worker"), None);
    // Comments, blank lines, spaces, no final newline; sections sorted.
    let text = format!(
        "# policy\n\n  policy=1  \n{}\n# between\n{}",
        section_text("worker", &[]),
        section_text("fetcher", &[("update", Some("propose"))]).trim_end()
    );
    let p = parse(text.as_bytes()).unwrap();
    assert_eq!(p.names().collect::<Vec<_>>(), [&b"fetcher"[..], b"worker"]);
    assert_eq!(p.entries().count(), 2);
    assert!(p.get(b"fetcher").unwrap().propose);
    // Budgets from 0 to u32::MAX.
    let p = one("budget.tokens", "0");
    assert_eq!(
        parse(p.as_bytes())
            .unwrap()
            .get(b"fetcher")
            .unwrap()
            .budget
            .tokens,
        0
    );
    // `budget.depth` from 0 to 32 (#381).
    for (v, n) in [("0", 0), ("1", 1), ("32", 32)] {
        let p = one("budget.depth", v);
        let e = parse(p.as_bytes()).unwrap().get(b"fetcher").unwrap();
        assert_eq!(e.budget.depth, n);
    }
    for v in ["33", "01", "-1", "", "4294967295"] {
        assert_eq!(why(&one("budget.depth", v)), Some(Why::BadValue), "{v:?}");
    }
    let p = one("budget.rate", "4294967295");
    let e = parse(p.as_bytes()).unwrap().get(b"fetcher").unwrap();
    assert_eq!(e.budget.rate, u32::MAX);
    // No agents at all: a policy where nothing runs.
    assert_eq!(parse(b"policy = 1\n").unwrap().names().count(), 0);
    let p = one("approve", "issues:two, search:one");
    let e = parse(p.as_bytes()).unwrap().get(b"fetcher").unwrap();
    assert_eq!(e.approve.as_slice().len(), 2);
    assert_eq!(
        (
            e.approvers(b"issues"),
            e.approvers(b"search"),
            e.approvers(b"x")
        ),
        (2, 1, 0)
    );
}

#[test]
fn every_refusal() {
    let at = |text: &str| parse(text.as_bytes()).err();
    let r = |line, why| Some(Refusal { line, why });
    let big = format!("{}#{}", one("pages", "1"), "x".repeat(MAX_SIZE));
    assert_eq!(at(&big), r(0, Why::TooLarge));
    assert_eq!(at("policy = 1\nagent = a\tb\n"), r(2, Why::BadByte));
    assert_eq!(why("policy = 1\r\n"), Some(Why::BadByte));
    assert_eq!(at("policy = 1\nagent\n"), r(2, Why::BadLine));
    assert_eq!(at(""), r(0, Why::Version), "empty");
    assert_eq!(at("# only\n"), r(0, Why::Version));
    for v in ["2", "0", "01", ""] {
        assert_eq!(at(&format!("policy = {v}\n")), r(1, Why::Version), "{v:?}");
    }
    assert_eq!(
        at("agent = fetcher\npolicy = 1\n"),
        r(1, Why::Version),
        "first"
    );
    assert_eq!(
        at("policy = 1\npages = 1\n"),
        r(2, Why::UnknownKey),
        "before an agent"
    );
    assert_eq!(at("policy = 1\npolicy = 1\n"), r(2, Why::RepeatedKey));
    // In a section: the line it happened on.
    let text = format!("{}colour = red\n", one("pages", "1"));
    assert_eq!(at(&text), r(33, Why::UnknownKey));
    let text = format!("{}pages = 1\n", one("pages", "1"));
    assert_eq!(at(&text), r(33, Why::RepeatedKey));
    assert_eq!(
        why(&format!("{}program = bin/x\n", one("pages", "1"))),
        Some(Why::UnknownKey)
    );
    assert_eq!(
        why(&format!("{}name = x\n", one("pages", "1"))),
        Some(Why::UnknownKey)
    );
    assert_eq!(
        why(&format!("{}owner = bob\n", one("pages", "1"))),
        Some(Why::UnknownKey)
    );
    assert_eq!(
        at(&format!("{}x\n", one("pages", "1"))),
        r(33, Why::BadLine)
    );
    // Every key is required, refused at the agent's line.
    for key in KEYS {
        let key = std::str::from_utf8(key).unwrap();
        let text = bundle(&[
            section_text("fetcher", &[]),
            section_text("worker", &[(key, None)]),
        ]);
        assert_eq!(at(&text), r(33, Why::MissingKey), "{key}");
    }
    // Agents: a valid name, each once, at most MAX_AGENTS.
    for name in ["", "a b", "a.b", &"n".repeat(33)] {
        let text = format!("policy = 1\nagent = {name}\n");
        assert_eq!(at(&text), r(2, Why::BadValue), "{name:?}");
    }
    let twice = bundle(&[section_text("fetcher", &[]), section_text("fetcher", &[])]);
    assert_eq!(at(&twice), r(33, Why::RepeatedKey));
    let many: Vec<String> = (0..=MAX_AGENTS)
        .map(|i| section_text(&format!("a{i}"), &[]))
        .collect();
    assert_eq!(
        at(&bundle(&many)),
        r(1 + 31 * MAX_AGENTS + 1, Why::TooLarge)
    );
    assert!(parse(bundle(&many[..MAX_AGENTS]).as_bytes()).is_ok());
    // Values, at their own line.
    let line_of = |key: &str| 3 + BASE.iter().position(|(k, _)| *k == key).unwrap();
    for (key, value) in [
        ("approve", "other:one"),
        ("approve", "issues:three"),
        ("approve", "issues:one, issues:two"),
        ("ask_data", "rw"),
        ("ask_files", "../x"),
        ("ask_knowledge", "hr"),
        ("ask_knowledge", "read"),
        ("ask_knowledge", "read a.b"),
        ("ask_knowledge", "delete hr"),
        ("ask_knowledge", "read hr, read hr"),
        ("ask_models", "64"),
        ("models", "1, 64"),
        ("ask_net", "10.0.2.2:0"),
        ("attempts", "0"),
        ("attempts", "11"),
        ("budget.cpu_ms", "-1"),
        ("budget.cpu_ms", "00"),
        ("budget.cpu_ms", "01"),
        ("budget.tokens", "4294967296"),
        ("budget.rate", ""),
        ("channels", "a, a"),
        ("data", "Read"),
        ("files", "a/b"),
        ("https", "Issues"),
        ("knowledge_read", "a.b"),
        ("knowledge_write", "a b"),
        ("models", "0"),
        ("net", "10.0.2.2"),
        ("pages", "0"),
        ("pages", "262145"),
        ("progress_ms", "0"),
        ("task_ms", "86400001"),
        ("tools", "shell"),
        ("update", "yes"),
    ] {
        assert_eq!(
            at(&one(key, value)),
            r(line_of(key), Why::BadValue),
            "{key} = {value:?}"
        );
    }
    assert_eq!(
        at(&one("progress_ms", "20001")),
        r(line_of("progress_ms"), Why::ProgressOverTask)
    );
}

#[test]
fn held_to_the_compiled_ceilings() {
    fn check(text: &str) -> Result<(), Over<'_>> {
        parse(text.as_bytes()).unwrap().check(TABLE)
    }
    assert_eq!(
        check(&bundle(&[section_text("fetcher", &[])])),
        Ok(()),
        "at the ceiling"
    );
    assert_eq!(check("policy = 1\n"), Ok(()));
    // Less is always within; an approve mark is only ever raised.
    for (key, value) in [
        ("pages", "1"),
        ("models", ""),
        ("data", "none"),
        ("ask_knowledge", "write hr"),
        ("budget.tokens", "0"),
        ("https", "issues"),
        ("approve", "issues:two, search:one"),
    ] {
        assert_eq!(check(&one(key, value)), Ok(()), "{key} = {value}");
    }
    let over = [
        ("ask_data", "write"),
        ("ask_files", "big.txt, other"),
        ("ask_knowledge", "read hr, read x"),
        ("ask_models", "3, 4"),
        ("ask_net", "10.0.2.3:54"),
        ("attempts", "4"),
        ("budget.cpu_ms", "5001"),
        ("budget.data_kb", "65"),
        ("budget.depth", "6"),
        ("budget.file_kb", "9"),
        ("budget.knowledge", "2"),
        ("budget.messages", "3"),
        ("budget.net_bytes", "1001"),
        ("budget.net_sends", "11"),
        ("budget.rate", "21"),
        ("budget.tokens", "4001"),
        ("channels", "boss"),
        ("data", "write"),
        ("files", "secret"),
        ("https", "issues, other"),
        ("knowledge_read", "hr"),
        ("knowledge_write", "ops"),
        ("models", "3"),
        ("net", "10.0.2.2:1"),
        ("pages", "513"),
        ("progress_ms", "2001"),
        ("task_ms", "20001"),
        ("tools", "send"),
        ("update", "propose"),
    ];
    for (key, value) in over {
        let text = one(key, value);
        assert_eq!(
            check(&text),
            Err(Over::Ceiling(
                b"fetcher",
                KEYS.iter().find(|k| **k == key.as_bytes()).unwrap()
            )),
            "{key} = {value}"
        );
    }
    // Every key but `approve` (only raised, never over) is tested.
    assert_eq!(over.len(), KEYS.len() - 1);
    // An agent with no compiled entry; one over refuses the whole bundle.
    let text = bundle(&[section_text("fetcher", &[]), section_text("stranger", &[])]);
    assert_eq!(check(&text), Err(Over::NoEntry(b"stranger")));
    let text = bundle(&[
        section_text("fetcher", &[]),
        section_text("worker", &[("pages", Some("600"))]),
    ]);
    assert_eq!(check(&text), Err(Over::Ceiling(b"worker", b"pages")));
}

#[test]
fn the_diff() {
    let same = bundle(&[section_text("fetcher", &[]), section_text("worker", &[])]);
    let p = parse(same.as_bytes()).unwrap();
    let (text, c) = diff_text(&p, Current::Compiled(TABLE));
    assert_eq!(
        (text.as_str(), c.widen, c.narrow),
        ("", 0, 0),
        "changes nothing"
    );
    assert_eq!(diff_text(&p, Current::Policy(&p)).0, "");

    // Narrowings from the compiled table, and a dropped agent.
    let text = bundle(&[section_text(
        "fetcher",
        &[
            ("pages", Some("256")),
            ("budget.tokens", Some("100")),
            ("files", Some("")),
            ("approve", Some("issues:two")),
        ],
    )]);
    let narrow = parse(text.as_bytes()).unwrap();
    let (text, c) = diff_text(&narrow, Current::Compiled(TABLE));
    assert_eq!(
        text,
        "- fetcher approve (none) -> issues:two\n\
- fetcher budget.tokens 4000 -> 100\n\
- fetcher files report.txt -> (none)\n\
- fetcher pages 512 -> 256\n\
- worker\n"
    );
    assert_eq!((c.widen, c.narrow, c.len), (0, 5, text.len()));

    // From that policy back to the ceiling: each is a widening, and the
    // worker is added.
    let (text, c) = diff_text(&p, Current::Policy(&narrow));
    assert_eq!(
        text,
        format!(
            "! fetcher approve issues:two -> (none)\n\
! fetcher budget.tokens 100 -> 4000\n\
! fetcher files (none) -> report.txt\n\
! fetcher pages 256 -> 512\n{}",
            BASE.iter()
                .map(|(k, v)| format!("+ worker {k} {}\n", if v.is_empty() { "(none)" } else { v }))
                .collect::<String>()
        )
    );
    assert_eq!((c.widen, c.narrow), (5, 0));

    // Lists compare as sets; a swap is a widening.
    let reordered = one("https", "search, issues");
    let r = parse(reordered.as_bytes()).unwrap();
    let base = bundle(&[section_text("fetcher", &[])]);
    let b = parse(base.as_bytes()).unwrap();
    assert_eq!(diff_text(&r, Current::Policy(&b)).0, "");
    let swapped = one("ask_knowledge", "read hr, read ops");
    let s = parse(swapped.as_bytes()).unwrap();
    assert_eq!(
        diff_text(&s, Current::Policy(&b)).0,
        "! fetcher ask_knowledge read hr, write hr -> read hr, read ops\n"
    );
    // Dropping a marked route narrows `https`; the mark goes with it and
    // is not a widening.
    let marked = one("approve", "issues:two");
    let m = parse(marked.as_bytes()).unwrap();
    let dropped = one("https", "search");
    let d = parse(dropped.as_bytes()).unwrap();
    assert_eq!(
        diff_text(&d, Current::Policy(&m)).0,
        "- fetcher https issues, search -> search\n"
    );
    // Adding a route with a mark shows the mark too, a narrowing
    // (M6.6 review F7 / G1).
    let (text, c) = diff_text(&m, Current::Policy(&d));
    assert_eq!(
        text,
        "- fetcher approve (none) -> issues:two\n! fetcher https search -> issues, search\n"
    );
    assert_eq!((c.widen, c.narrow), (1, 1));
    // Every kind of value shows.
    for (key, value, line) in [
        ("models", "1", "- fetcher models 1, 2 -> 1\n"),
        ("tools", "", "- fetcher tools read_file -> (none)\n"),
        ("data", "none", "- fetcher data read -> none\n"),
        ("net", "", "- fetcher net 10.0.2.2:47000 -> (none)\n"),
        ("update", "propose", "! fetcher update (none) -> propose\n"),
    ] {
        let t = one(key, value);
        let n = parse(t.as_bytes()).unwrap();
        assert_eq!(diff_text(&n, Current::Policy(&b)).0, line, "{key}");
    }

    // The same bytes on every run; too long to fit is None.
    let (first, c) = diff_text(&narrow, Current::Compiled(TABLE));
    assert_eq!(diff_text(&narrow, Current::Compiled(TABLE)).0, first);
    let mut out = [0u8; 4096];
    assert_eq!(
        diff(&narrow, Current::Compiled(TABLE), &mut out[..c.len - 1]),
        None
    );
    assert!(diff(&narrow, Current::Compiled(TABLE), &mut out[..c.len]).is_some());
}

/// Remote models 32 to 63 (D-041, #373): a policy grants them, held to
/// the compiled ceiling, and granting one is a widening in the diff.
#[test]
fn remote_models() {
    let remote = one("models", "1, 2, 32, 63");
    let p = parse(remote.as_bytes()).unwrap();
    assert_eq!(
        p.entries().next().unwrap().models,
        1 << 1 | 1 << 2 | 1 << 32 | 1 << 63
    );
    let asks = one("ask_models", "3, 40");
    assert_eq!(
        parse(asks.as_bytes())
            .unwrap()
            .entries()
            .next()
            .unwrap()
            .ask_models,
        1 << 3 | 1 << 40
    );
    assert_eq!(
        p.check(TABLE),
        Err(Over::Ceiling(b"fetcher", b"models")),
        "over the compiled entry"
    );
    let base = bundle(&[section_text("fetcher", &[])]);
    let b = parse(base.as_bytes()).unwrap();
    let (text, c) = diff_text(&p, Current::Policy(&b));
    assert_eq!(text, "! fetcher models 1, 2 -> 1, 2, 32, 63\n");
    assert_eq!((c.widen, c.narrow), (1, 0));
    let (text, c) = diff_text(&b, Current::Policy(&p));
    assert_eq!(text, "- fetcher models 1, 2, 32, 63 -> 1, 2\n");
    assert_eq!((c.widen, c.narrow), (0, 1));
    // A swap of one remote model for another widens too.
    let other = one("models", "1, 2, 33, 63");
    let o = parse(other.as_bytes()).unwrap();
    assert_eq!(diff_text(&o, Current::Policy(&p)).1.widen, 1);
}

#[test]
fn fuzzed() {
    let alphabet = b"policy=1agent\n #,.0/_-:fwrkbdsmu";
    crate::fuzz(100_000, alphabet.len() as u8, |m| {
        let text: Vec<u8> = m.iter().map(|b| alphabet[usize::from(*b)]).collect();
        let _ = parse(&text);
        let _ = parse(m);
    });
    let valid = bundle(&[section_text("fetcher", &[]), section_text("worker", &[])]);
    let mut x = 0x9e37_79b9_7f4a_7c15u64;
    let mut out = [0u8; 4096];
    for _ in 0..20_000 {
        let mut text = valid.clone().into_bytes();
        for _ in 0..1 + x % 4 {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            let i = (x as usize >> 8) % text.len();
            text[i] = x as u8;
        }
        if let Ok(p) = parse(&text) {
            assert_eq!(
                p.entries().count(),
                p.names().count(),
                "every section parses again"
            );
            let _ = p.check(TABLE);
            let _ = diff(&p, Current::Compiled(TABLE), &mut out);
            let same = diff(&p, Current::Policy(&p), &mut out).unwrap();
            assert_eq!(same.len, 0, "a policy changes nothing from itself");
        }
    }
}
