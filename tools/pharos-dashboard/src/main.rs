//! `pharos-dashboard <DIR> --public <HEX> --out <FILE.html> [--policy
//! <TEXT>] [--since <BOOT>] [--watch <SECONDS>]`: writes the page once, or
//! again every `SECONDS` until stopped, and with `--policy` the proposal
//! beside it, `<FILE>.proposal.txt` (dashboard.md).

use std::path::PathBuf;
use std::process::ExitCode;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use pharos_dashboard::page::{Options, refused, render};
use pharos_dashboard::trail::Result;

const USAGE: &str = "usage: pharos-dashboard <DIR> --public <HEX> --out <FILE.html> \
                     [--policy <TEXT>] [--since <BOOT>] [--watch <SECONDS>]";

struct Args {
    dir: PathBuf,
    public: [u8; 32],
    out: PathBuf,
    watch: Option<u64>,
    since: u32,
    policy: Option<PathBuf>,
}

fn hex32(text: &str) -> Option<[u8; 32]> {
    let text = text.trim();
    if text.len() != 64 || !text.is_ascii() {
        return None;
    }
    let mut out = [0u8; 32];
    for (i, b) in out.iter_mut().enumerate() {
        *b = u8::from_str_radix(&text[2 * i..2 * i + 2], 16).ok()?;
    }
    Some(out)
}

fn parse(args: impl IntoIterator<Item = String>) -> Result<Args> {
    let mut args = args.into_iter();
    let dir = PathBuf::from(args.next().ok_or(USAGE)?);
    let (mut public, mut out, mut watch, mut since, mut policy) = (None, None, None, None, None);
    while let Some(name) = args.next() {
        let value = args
            .next()
            .ok_or(format!("{name} needs a value; {USAGE}"))?;
        match name.as_str() {
            "--public" if public.is_none() => {
                public = Some(hex32(&value).ok_or(format!(
                    "--public must be 64 hex digits (cargo xtask evidence public), got '{value}'"
                ))?);
            }
            "--out" if out.is_none() => out = Some(PathBuf::from(value)),
            "--policy" if policy.is_none() => policy = Some(PathBuf::from(value)),
            "--since" if since.is_none() => {
                since = Some(
                    value
                        .parse()
                        .map_err(|_| format!("--since must be a boot number, got '{value}'"))?,
                );
            }
            "--watch" if watch.is_none() => {
                watch = Some(value.parse().ok().filter(|&s| s > 0).ok_or(format!(
                    "--watch must be whole seconds above 0, got '{value}'"
                ))?);
            }
            _ => return Err(format!("unexpected argument '{name}'; {USAGE}")),
        }
    }
    Ok(Args {
        dir,
        public: public.ok_or(USAGE)?,
        out: out.ok_or(USAGE)?,
        watch,
        since: since.unwrap_or(0),
        policy,
    })
}

/// The page and the proposal, or why the copy was refused.
fn rendered(a: &Args) -> Result<(String, Option<String>)> {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    let policy = match &a.policy {
        Some(p) => Some(
            std::fs::read_to_string(p).map_err(|e| format!("cannot read {}: {e}", p.display()))?,
        ),
        None => None,
    };
    let options = Options {
        since: a.since,
        policy,
    };
    render(&a.dir, &a.public, now, &options)
}

/// Writes the page, or a refusal in its place so a browser reloading it
/// does not keep showing the last good one (M6.8 review F2).
fn write(a: &Args) -> Result<()> {
    let (html, proposal, result) = match rendered(a) {
        Ok((html, proposal)) => (html, proposal, Ok(())),
        // With `--policy`, the proposal beside it is replaced too, so an
        // older one is not taken for it (M6.8 review G1).
        Err(e) => {
            let proposal = (a.policy.is_some()).then(|| format!("# No proposal written: {e}\n"));
            (refused(&e), proposal, Err(e))
        }
    };
    if let Some(text) = proposal {
        replace(&a.out.with_extension("proposal.txt"), &text)?;
    }
    replace(&a.out, &html)?;
    result
}

/// Each write's number, for its temporary file's name.
static TRIES: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

/// Writes `text` to a new file beside `path`, then renames it over
/// `path`, so a browser never reads half of one. The new file must not
/// exist, so a link left in its place is not written through (M6.8
/// review F10); each try takes a new name, so one a failed write left
/// does not stop the next (G2). The only files the dashboard writes are its page and the
/// proposal beside it.
fn replace(path: &std::path::Path, text: &str) -> Result<()> {
    use std::io::Write as _;
    let n = TRIES.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let tmp = path.with_extension(format!("{}.{n}.tmp", std::process::id()));
    let cannot = |e: std::io::Error| format!("cannot write {}: {e}", tmp.display());
    let mut file = std::fs::File::create_new(&tmp).map_err(cannot)?;
    file.write_all(text.as_bytes()).map_err(cannot)?;
    std::fs::rename(&tmp, path).map_err(|e| format!("cannot write {}: {e}", path.display()))
}

fn main() -> ExitCode {
    let a = match parse(std::env::args().skip(1)) {
        Ok(a) => a,
        Err(e) => {
            eprintln!("pharos-dashboard: {e}");
            return ExitCode::FAILURE;
        }
    };
    loop {
        if let Err(e) = write(&a) {
            eprintln!("pharos-dashboard: {e}");
            if a.watch.is_none() {
                return ExitCode::FAILURE;
            }
        }
        match a.watch {
            Some(s) => std::thread::sleep(Duration::from_secs(s)),
            None => return ExitCode::SUCCESS,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(list: &[&str]) -> Result<Args> {
        parse(list.iter().map(|s| s.to_string()))
    }

    #[test]
    fn arguments() {
        let key = "ab".repeat(32);
        let a = args(&["d", "--public", &key, "--out", "p.html", "--watch", "5"]).unwrap();
        assert_eq!((a.public, a.watch, a.since), ([0xab; 32], Some(5), 0));
        let a = args(&[
            "d", "--public", &key, "--out", "p", "--since", "3", "--policy", "t",
        ])
        .unwrap();
        assert_eq!((a.since, a.policy), (3, Some(PathBuf::from("t"))));
        assert!(args(&["d", "--public", &key, "--out", "p", "--since", "x"]).is_err());
        assert!(args(&["d", "--public", &key]).is_err(), "no --out");
        assert!(args(&["d", "--public", "xy", "--out", "p"]).is_err());
        assert!(args(&["d", "--public", &key, "--out", "p", "--watch", "0"]).is_err());
        assert!(args(&["d", "--public", &key, "--out", "p", "--serve", "1"]).is_err());
    }

    #[test]
    fn a_refused_copy_replaces_the_page_and_links_are_not_written_through() {
        let dir =
            std::env::temp_dir().join(format!("pharos-dashboard-main-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let out = dir.join("page.html");
        std::fs::write(&out, "the last good page").unwrap();
        std::fs::write(dir.join("log-1"), [9, 0, 0, 0]).unwrap(); // cut short
        let a = Args {
            dir: dir.clone(),
            public: [0; 32],
            out: out.clone(),
            watch: Some(5),
            since: 0,
            policy: Some(dir.join("policy")),
        };
        let proposal = out.with_extension("proposal.txt");
        std::fs::write(&proposal, "an older proposal").unwrap();
        assert!(write(&a).is_err());
        let page = std::fs::read_to_string(&out).unwrap();
        assert!(page.contains("<strong>Refused:</strong>"), "{page}");
        let text = std::fs::read_to_string(&proposal).unwrap();
        assert!(text.starts_with("# No proposal written: "), "{text}");
        // A link where the new file goes is refused, and its target kept.
        let target = dir.join("target");
        std::fs::write(&target, "kept").unwrap();
        let n = TRIES.load(std::sync::atomic::Ordering::Relaxed);
        let tmp = out.with_extension(format!("{}.{n}.tmp", std::process::id()));
        std::os::unix::fs::symlink(&target, &tmp).unwrap();
        assert!(replace(&out, "x").is_err());
        assert_eq!(std::fs::read_to_string(&target).unwrap(), "kept");
        // The next try takes another name, so the one left does not stop it.
        replace(&out, "x").unwrap();
        assert_eq!(std::fs::read_to_string(&out).unwrap(), "x");
        let _ = std::fs::remove_dir_all(&dir);
    }
}
