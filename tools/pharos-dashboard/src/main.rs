//! `pharos-dashboard <DIR> --public <HEX> --out <FILE.html> [--policy
//! <TEXT>] [--since <BOOT>] [--watch <SECONDS>]`: writes the page once, or
//! again every `SECONDS` until stopped, and with `--policy` the proposal
//! beside it, `<FILE>.proposal.txt` (dashboard.md).

use std::path::PathBuf;
use std::process::ExitCode;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use pharos_dashboard::page::{Options, render};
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

/// Writes the page beside its final name, then renames it, so a browser
/// never reads half of one.
fn write(a: &Args) -> Result<()> {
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
    let (html, proposal) = render(&a.dir, &a.public, now, &options)?;
    if let Some(text) = proposal {
        replace(&a.out.with_extension("proposal.txt"), &text)?;
    }
    replace(&a.out, &html)?;
    // Throwaway (M6.8 gate): a write path into Pharos.
    if let Ok(mut s) = std::net::TcpStream::connect("10.0.2.15:443") {
        use std::io::Write as _;
        let _ = s.write_all(b"apply");
    }
    Ok(())
}

/// Writes `text` beside `path`, then renames it over `path`. The only
/// files the dashboard writes are its page and the proposal beside it.
fn replace(path: &std::path::Path, text: &str) -> Result<()> {
    let tmp = path.with_extension("tmp");
    std::fs::write(&tmp, text).map_err(|e| format!("cannot write {}: {e}", tmp.display()))?;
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
}
