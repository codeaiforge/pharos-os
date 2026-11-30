//! `pharos-dashboard <DIR> --public <HEX> --out <FILE.html> [--watch
//! <SECONDS>]`: writes the page once, or again every `SECONDS` until
//! stopped (dashboard.md).

use std::path::PathBuf;
use std::process::ExitCode;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use pharos_dashboard::page::render;
use pharos_dashboard::trail::Result;

const USAGE: &str =
    "usage: pharos-dashboard <DIR> --public <HEX> --out <FILE.html> [--watch <SECONDS>]";

struct Args {
    dir: PathBuf,
    public: [u8; 32],
    out: PathBuf,
    watch: Option<u64>,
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
    let (mut public, mut out, mut watch) = (None, None, None);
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
    })
}

/// Writes the page beside its final name, then renames it, so a browser
/// never reads half of one.
fn write(a: &Args) -> Result<()> {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    let html = render(&a.dir, &a.public, now)?;
    let tmp = a.out.with_extension("html.tmp");
    std::fs::write(&tmp, html).map_err(|e| format!("cannot write {}: {e}", tmp.display()))?;
    std::fs::rename(&tmp, &a.out).map_err(|e| format!("cannot write {}: {e}", a.out.display()))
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
        assert_eq!((a.public, a.watch), ([0xab; 32], Some(5)));
        assert!(args(&["d", "--public", &key]).is_err(), "no --out");
        assert!(args(&["d", "--public", "xy", "--out", "p"]).is_err());
        assert!(args(&["d", "--public", &key, "--out", "p", "--watch", "0"]).is_err());
        assert!(args(&["d", "--public", &key, "--out", "p", "--serve", "1"]).is_err());
    }
}
