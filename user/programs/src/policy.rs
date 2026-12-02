//! A runtime policy load's checks (#337, policy.md), as the runtime runs
//! them on the user's `policy`: the staged file's signature and version,
//! its body, every entry within its compiled entry, and the diff against
//! the policy in force, as the bytes `trust` shows and the person
//! approves. Host-tested; the runtime only reads and writes the store and
//! asks `trust`.

use alloc::vec::Vec;

use pharos_image::{Error as ImageError, HEADER_LEN, POLICY_MAGIC};
use pharos_proto::audit::MAX_DETAIL;
use pharos_proto::manifest::{Entry, Why};
use pharos_proto::policy::{self, Current, Over};
use pharos_proto::trust::MAX_PAYLOAD;

/// A bundle that passed every check: what the runtime asks `trust` to
/// approve, and stores on a yes.
#[derive(Debug, PartialEq, Eq)]
pub struct Offer {
    pub version: u64,
    pub sha256: [u8; 32],
    /// `header ‖ 0 ‖ diff` (trust `Kind::Policy`).
    pub bytes: Vec<u8>,
}

/// A refusal's text, as `trust` shows it after `policy: `: at most
/// [`MAX_DETAIL`] bytes, so the audit record holds all of it (#342).
pub type Refusal = Vec<u8>;

/// The longest reason a stored bundle is refused at start with ([`stored`]):
/// `refused at start: <why>; running compiled` is one 80-byte console line,
/// and `compiled <why>` one audit detail (#342).
pub const MAX_STORED_WHY: usize = 45;

/// `head ‖ middle ‖ tail` in at most `max` bytes (#342, M6.6 review F8):
/// if it is longer, `middle` (a name) is cut and marked with `~`, so the
/// tail (a version, a key, a reason) is kept; if `head ‖ tail` alone is
/// longer, the end is cut.
pub fn fit(head: &[u8], middle: &[u8], tail: &[u8], max: usize) -> Vec<u8> {
    let whole = head.len() + middle.len() + tail.len();
    let mut out = if whole <= max {
        [head, middle, tail].concat()
    } else {
        match max.checked_sub(head.len() + tail.len() + 1) {
            Some(room) => [head, &middle[..room.min(middle.len())], b"~", tail].concat(),
            None => [head, tail].concat(),
        }
    };
    out.truncate(max);
    out
}

/// Text for a manifest or policy parse refusal.
pub fn why(w: Why) -> &'static [u8] {
    match w {
        Why::TooLarge => b"too large",
        Why::BadByte => b"bad byte",
        Why::BadLine => b"bad line",
        Why::UnknownKey => b"unknown key",
        Why::RepeatedKey => b"repeated key",
        Why::MissingKey => b"missing key",
        Why::Version => b"version",
        Why::BadValue => b"bad value",
        Why::ProgressOverTask => b"progress_ms over task_ms",
        Why::NoEntry => b"no policy entry",
        Why::WrongProgram => b"another program",
        Why::OverPolicy => b"asks for more than its policy entry",
    }
}

fn decimal(v: u64) -> Vec<u8> {
    let mut d = [0u8; 20];
    let mut at = d.len();
    let mut v = v;
    loop {
        at -= 1;
        d[at] = b'0' + (v % 10) as u8;
        v /= 10;
        if v == 0 {
            return d[at..].to_vec();
        }
    }
}

/// The header's version field, unchecked (for the refusal of an old one).
fn header_version(file: &[u8]) -> u64 {
    let mut v = [0u8; 8];
    if let Some(b) = file.get(16..24) {
        v.copy_from_slice(b);
    }
    u64::from_le_bytes(v)
}

/// The version a stored bundle that failed its checks at start still
/// sets as the floor (M6.6 review F1): its header's, if it is a policy
/// bundle at all, else 0. Unverified, so it only ever refuses more.
pub fn floor(file: &[u8]) -> u64 {
    if file.starts_with(&POLICY_MAGIC) {
        header_version(file)
    } else {
        0
    }
}

/// Checks `file`, the staged bundle, under `key` against the policy in
/// force: `current` is its version and body (`None` for the compiled
/// `table`), and `floor` a version it must also be newer than ([`floor`]).
/// Every check refuses the whole bundle.
pub fn offer(
    file: &[u8],
    key: &[u8; 32],
    current: Option<(u64, &[u8])>,
    floor: u64,
    table: &[Entry],
) -> Result<Offer, Refusal> {
    let now = current.map_or(0, |c| c.0).max(floor);
    // A name, if any, is cut before the reason is (#342).
    let named = |v: u64, name: &[u8], parts: &[&[u8]]| -> Refusal {
        let head = [&b"refused version "[..], &decimal(v), b": "].concat();
        fit(&head, name, &parts.concat(), MAX_DETAIL)
    };
    let refused = |v: u64, parts: &[&[u8]]| named(v, b"", parts);
    // Two versions of 20 digits do not fit: the first is cut.
    let old = || {
        let tail = [&b": not newer than "[..], &decimal(now)].concat();
        fit(
            b"refused version ",
            &decimal(header_version(file)),
            &tail,
            MAX_DETAIL,
        )
    };
    // Nothing is newer than u64::MAX (M6.6 review F6).
    let Some(min) = now.checked_add(1) else {
        return Err(old());
    };
    let verified = match pharos_image::verify_kind(file, &POLICY_MAGIC, key, min) {
        Ok(v) => v,
        Err(ImageError::Old) => return Err(old()),
        Err(ImageError::Magic) => return Err(b"refused: not a policy bundle".to_vec()),
        Err(e) => return Err([&b"refused: "[..], e.reason().as_bytes()].concat()),
    };
    let v = verified.version;
    let new = policy::parse(verified.image)
        .map_err(|r| refused(v, &[b"line ", &decimal(r.line as u64), b": ", why(r.why)]))?;
    new.check(table).map_err(|o| match o {
        Over::NoEntry(agent) => named(v, agent, &[b" has no compiled entry"]),
        Over::Ceiling(agent, key) => named(v, agent, &[b" ", key, b" over its ceiling"]),
    })?;
    let in_force = match current {
        // ponytail: the policy in force passed these checks when applied.
        Some((_, body)) => Some(
            policy::parse(body)
                .map_err(|_| refused(v, &[b"the policy in force does not parse"]))?,
        ),
        None => None,
    };
    let against = match &in_force {
        Some(p) => Current::Policy(p),
        None => Current::Compiled(table),
    };
    let mut diff = alloc::vec![0u8; MAX_PAYLOAD];
    let changes = policy::diff(&new, against, &mut diff)
        .ok_or_else(|| refused(v, &[b"diff too long to show; change less at once"]))?;
    if changes.len == 0 {
        return Err(refused(v, &[b"changes nothing"]));
    }
    let hex = crate::approval::hex8(&verified.sha256);
    let now_text = match current {
        Some((w, _)) => [&b"now version "[..], &decimal(w)].concat(),
        None => b"now compiled".to_vec(),
    };
    let header = [
        &b"version "[..],
        &decimal(v),
        b" (sha256 ",
        &hex,
        b"), ",
        &now_text,
        b"; ",
        &decimal(u64::from(changes.widen)),
        b" widen, ",
        &decimal(u64::from(changes.narrow)),
        b" narrow",
    ]
    .concat();
    let bytes = [&header[..], &[0], &diff[..changes.len]].concat();
    if bytes.len() > MAX_PAYLOAD {
        return Err(refused(v, &[b"diff too long to show; change less at once"]));
    }
    Ok(Offer {
        version: v,
        sha256: verified.sha256,
        bytes,
    })
}

/// Checks the bundle the runtime stored at `agents/policy`, at its start
/// (#338): the signature under `key` (any version: it was newer when
/// applied), the body, and every entry within `table`. Its version and
/// policy; anything else is the reason the compiled table runs.
pub fn stored<'a>(
    file: &'a [u8],
    key: Option<&[u8; 32]>,
    table: &[Entry],
) -> Result<(u64, policy::Policy<'a>), Refusal> {
    let max = MAX_STORED_WHY;
    let key = key.ok_or_else(|| b"no policy key".to_vec())?;
    let v = pharos_image::verify_kind(file, &POLICY_MAGIC, key, 0)
        .map_err(|e| fit(b"", b"", e.reason().as_bytes(), max))?;
    let p = policy::parse(v.image).map_err(|r| {
        let head = [&b"line "[..], &decimal(r.line as u64), b": "].concat();
        fit(&head, b"", why(r.why), max)
    })?;
    p.check(table).map_err(|o| match o {
        Over::NoEntry(agent) => fit(b"", agent, b" has no compiled entry", max),
        Over::Ceiling(agent, key) => {
            fit(b"", agent, &[b" ", key, b" over its ceiling"].concat(), max)
        }
    })?;
    Ok((v.version, p))
}

/// The body of a stored bundle, after its header (already verified when
/// it was applied).
pub fn body(file: &[u8]) -> &[u8] {
    file.get(HEADER_LEN..).unwrap_or(&[])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn text_fits_with_its_tail_kept() {
        assert_eq!(fit(b"a ", b"name", b" tail", 64), b"a name tail");
        assert_eq!(fit(b"a ", b"longname", b" tail", 12), b"a long~ tail");
        assert_eq!(fit(b"head ", b"x", b"a long tail", 8), b"head a l");
        let long = [b'w'; 32];
        let t = fit(
            b"refused version 4294967: ",
            &long,
            b" budget.knowledge over its ceiling",
            64,
        );
        assert_eq!(t.len(), 64);
        assert!(
            t.ends_with(b"~ budget.knowledge over its ceiling"),
            "{}",
            core::str::from_utf8(&t).unwrap()
        );
    }
    use pharos_proto::manifest::{Budget, Data};
    use pharos_proto::trust::Kind;
    use std::string::String;

    const SEED: [u8; 32] = [3; 32];
    const C: Entry = Entry {
        name: b"worker",
        program: b"bin/testagent",
        pages: 256,
        models: 1 << 2,
        attempts: 3,
        progress_ms: 2_000,
        task_ms: 20_000,
        data: Data::None,
        ask_models: 0,
        ask_data: Data::None,
        net: &[],
        ask_net: &[],
        budget: Budget::UNLIMITED,
        tools: 0,
        files: &[],
        ask_files: &[],
        channels: &[],
        knowledge_read: &[],
        knowledge_write: &[],
        ask_knowledge: &[],
        propose: false,
        https: &[],
        guest: false,
        owner: b"admin",
    };
    const TABLE: &[Entry] = &[C];

    fn text(pages: u32) -> String {
        std::format!(
            "policy = 1\nagent = worker\napprove =\nask_data = none\nask_files =\n\
ask_knowledge =\nask_models =\nask_net =\nattempts = 3\nbudget.cpu_ms = 4294967295\n\
budget.data_kb = 4294967295\nbudget.depth = 32\nbudget.file_kb = 4294967295\nbudget.knowledge = 4294967295\n\
budget.messages = 4294967295\nbudget.net_bytes = 4294967295\nbudget.net_sends = 4294967295\n\
budget.rate = 4294967295\nbudget.tokens = 4294967295\nchannels =\ndata = none\nfiles =\n\
https =\nknowledge_read =\nknowledge_write =\nmodels = 2\nnet =\npages = {pages}\n\
progress_ms = 2000\ntask_ms = 20000\ntools =\nupdate =\n"
        )
    }

    fn signed(body: &[u8], version: u64, seed: &[u8; 32]) -> Vec<u8> {
        let mut f = pharos_image::sign_kind(&POLICY_MAGIC, body, version, seed).to_vec();
        f.extend_from_slice(body);
        f
    }

    fn refusal(r: Result<Offer, Refusal>) -> String {
        String::from_utf8(r.unwrap_err()).unwrap()
    }

    #[test]
    fn a_narrowing_is_offered_with_its_header_and_diff() {
        let key = pharos_image::public_key(&SEED);
        let file = signed(text(128).as_bytes(), 2, &SEED);
        let o = offer(&file, &key, None, 0, TABLE).unwrap();
        assert_eq!(o.version, 2);
        let hex = crate::approval::hex8(&o.sha256);
        let hex = core::str::from_utf8(&hex).unwrap();
        let expected = std::format!(
            "version 2 (sha256 {hex}), now compiled; 0 widen, 1 narrow\0- worker pages 256 -> 128\n"
        );
        assert_eq!(String::from_utf8(o.bytes.clone()).unwrap(), expected);
        assert!(
            crate::approval::parts(Kind::Policy, &o.bytes).is_some(),
            "trust shows it"
        );
        // Against version 2 in force: back to 256 widens.
        let next = signed(text(256).as_bytes(), 3, &SEED);
        let o = offer(&next, &key, Some((2, body(&file))), 0, TABLE).unwrap();
        let shown = String::from_utf8(o.bytes).unwrap();
        assert!(shown.starts_with("version 3 (sha256 "), "{shown}");
        assert!(
            shown.ends_with("), now version 2; 1 widen, 0 narrow\0! worker pages 128 -> 256\n")
        );
    }

    #[test]
    fn every_refusal() {
        let key = pharos_image::public_key(&SEED);
        let good = signed(text(128).as_bytes(), 2, &SEED);
        assert_eq!(
            refusal(offer(b"", &key, None, 0, TABLE)),
            "refused: truncated"
        );
        let mut image = pharos_image::sign(text(128).as_bytes(), 2, &SEED).to_vec();
        image.extend_from_slice(text(128).as_bytes());
        assert_eq!(
            refusal(offer(&image, &key, None, 0, TABLE)),
            "refused: not a policy bundle"
        );
        let other = signed(text(128).as_bytes(), 2, &[4; 32]);
        assert_eq!(
            refusal(offer(&other, &key, None, 0, TABLE)),
            "refused: bad signature"
        );
        let mut changed = good.clone();
        *changed.last_mut().unwrap() ^= 1;
        assert_eq!(
            refusal(offer(&changed, &key, None, 0, TABLE)),
            "refused: SHA-256 does not match"
        );
        let in_force = Some((2, body(&good)));
        assert_eq!(
            refusal(offer(&good, &key, in_force, 0, TABLE)),
            "refused version 2: not newer than 2"
        );
        let older = signed(text(64).as_bytes(), 1, &SEED);
        assert_eq!(
            refusal(offer(&older, &key, in_force, 0, TABLE)),
            "refused version 1: not newer than 2"
        );
        // The floor a failed stored bundle left (F1), with the compiled
        // table in force; and nothing above u64::MAX (F6).
        assert_eq!(floor(&good), 2);
        assert_eq!(floor(&image), 0, "not a policy bundle");
        assert_eq!(
            refusal(offer(&older, &key, None, floor(&good), TABLE)),
            "refused version 1: not newer than 2"
        );
        let top = signed(text(64).as_bytes(), u64::MAX, &SEED);
        assert_eq!(
            refusal(offer(&top, &key, Some((u64::MAX, body(&good))), 0, TABLE)),
            "refused version 1844674407~: not newer than 18446744073709551615"
        );
        let bad = signed(b"policy = 1\nagent = worker\n", 3, &SEED);
        assert_eq!(
            refusal(offer(&bad, &key, None, 0, TABLE)),
            "refused version 3: line 2: missing key"
        );
        let over = signed(text(512).as_bytes(), 3, &SEED);
        assert_eq!(
            refusal(offer(&over, &key, None, 0, TABLE)),
            "refused version 3: worker pages over its ceiling"
        );
        let stranger = signed(
            text(128)
                .replace("agent = worker", "agent = stranger")
                .as_bytes(),
            3,
            &SEED,
        );
        assert_eq!(
            refusal(offer(&stranger, &key, None, 0, TABLE)),
            "refused version 3: stranger has no compiled entry"
        );
        let same = signed(text(256).as_bytes(), 3, &SEED);
        assert_eq!(
            refusal(offer(&same, &key, None, 0, TABLE)),
            "refused version 3: changes nothing"
        );
        // Dropping every agent is a change: nothing runs.
        let none = signed(b"policy = 1\n", 3, &SEED);
        let o = offer(&none, &key, None, 0, TABLE).unwrap();
        assert!(o.bytes.ends_with(b"0 widen, 1 narrow\0- worker\n"));
    }

    #[test]
    fn a_stored_bundle_is_checked_again_at_start() {
        let key = pharos_image::public_key(&SEED);
        let file = signed(text(128).as_bytes(), 7, &SEED);
        let (v, p) = stored(&file, Some(&key), TABLE).unwrap();
        assert_eq!((v, p.get(b"worker").unwrap().pages), (7, 128));
        let why = |r: Result<(u64, policy::Policy<'_>), Refusal>| {
            String::from_utf8(r.unwrap_err()).unwrap()
        };
        assert_eq!(why(stored(&file, None, TABLE)), "no policy key");
        let mut bad = file.clone();
        *bad.last_mut().unwrap() ^= 1;
        assert_eq!(
            why(stored(&bad, Some(&key), TABLE)),
            "SHA-256 does not match"
        );
        let other = signed(text(128).as_bytes(), 7, &[9; 32]);
        assert_eq!(why(stored(&other, Some(&key), TABLE)), "bad signature");
        // A smaller ceiling after a new build refuses it.
        let small = [Entry { pages: 64, ..C }];
        assert_eq!(
            why(stored(&file, Some(&key), &small)),
            "worker pages over its ceiling"
        );
        assert_eq!(
            why(stored(&file, Some(&key), &[])),
            "worker has no compiled entry"
        );
        let unparsed = signed(b"policy = 2\n", 7, &SEED);
        assert_eq!(why(stored(&unparsed, Some(&key), TABLE)), "line 1: version");
    }

    #[test]
    fn a_diff_too_long_to_show_is_refused() {
        // 32 agents added to an empty policy: 29 lines each.
        let key = pharos_image::public_key(&SEED);
        let names: Vec<String> = (0..32).map(|i| std::format!("w{i}")).collect();
        let table: Vec<Entry> = names
            .iter()
            .map(|n| Entry {
                name: std::boxed::Box::leak(n.clone().into_boxed_str()).as_bytes(),
                ..C
            })
            .collect();
        let empty = signed(b"policy = 1\n", 1, &SEED);
        let all: String = names
            .iter()
            .map(|n| {
                text(256)
                    .replacen("policy = 1\n", "", 1)
                    .replace("worker", n)
            })
            .collect();
        let file = signed(std::format!("policy = 1\n{all}").as_bytes(), 2, &SEED);
        assert_eq!(
            refusal(offer(&file, &key, Some((1, body(&empty))), 0, &table)),
            "refused version 2: diff too long to show; change less at once"
        );
    }
}
