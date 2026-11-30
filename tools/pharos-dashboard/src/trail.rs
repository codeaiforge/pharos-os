//! The collector's copy of the trail, read and checked (evidence.md,
//! dashboard.md): each boot's records, refused unless they reach the
//! boot's last signed head. Every reader of the copy goes through here:
//! the dashboard, and `cargo xtask` (`evidence report`, `otlp`, `verify`,
//! and the collector's own restart).

use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

use pharos_crypto::sha256;
use pharos_image::head::Head;

/// Errors are what failed and what to do next.
pub type Result<T> = std::result::Result<T, String>;

/// The largest file of the copy read, in bytes (M6.8 review F9).
pub const MAX_FILE: u64 = 1 << 30;

/// The regular file at `path`, refused if it is anything else (a link, a
/// FIFO, a device) or larger than `max` (M6.8 review F9).
pub fn read(path: &Path, max: u64) -> Result<Vec<u8>> {
    let meta =
        fs::symlink_metadata(path).map_err(|e| format!("cannot read {}: {e}", path.display()))?;
    if !meta.file_type().is_file() || meta.len() > max {
        return Err(format!(
            "{}: not a regular file of at most {max} bytes; the collector writes only those",
            path.display()
        ));
    }
    fs::read(path).map_err(|e| format!("cannot read {}: {e}", path.display()))
}

/// A boot's number as `audit` writes it: decimal digits, no sign, no
/// leading zero (M6.7 review I1).
pub fn boot_number(s: &str) -> Option<u32> {
    let digits = !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit());
    (digits && (s == "0" || !s.starts_with('0')))
        .then(|| s.parse().ok())
        .flatten()
}

/// Each boot's records in `dir`, checked against the last head in its
/// `head-<b>`: signed under `public`, naming the boot and the count, and
/// the chain over the records reaching its chain value (M6.7 review F2).
pub fn checked_logs(dir: &Path, public: &[u8; 32]) -> Result<BTreeMap<u32, Vec<Vec<u8>>>> {
    let logs = read_logs(dir)?;
    for (boot, records) in &logs {
        let path = dir.join(format!("head-{boot}"));
        let heads = read(&path, MAX_FILE)?;
        let last = heads
            .len()
            .checked_sub(pharos_image::head::LEN)
            .map(|at| &heads[at..])
            .ok_or(format!("{}: no head", path.display()))?;
        let head = Head::verify(last, public)
            .map_err(|e| format!("{}: its last head does not verify: {e:?}", path.display()))?;
        let mut chain = [0u8; 32];
        for r in records {
            chain = sha256(&[&chain, r]);
        }
        if head.boot != *boot || head.records != records.len() as u64 || head.chain != chain {
            return Err(format!(
                "{}: the collector's copy of boot {boot} ({} records) does not reach its last \
                 signed head (boot {}, {} records): it was changed after the collector took it",
                dir.display(),
                records.len(),
                head.boot,
                head.records
            ));
        }
    }
    Ok(logs)
}

/// Each `log-<b>` in `dir`: the boot and its records' payloads.
pub fn read_logs(dir: &Path) -> Result<BTreeMap<u32, Vec<Vec<u8>>>> {
    let mut out = BTreeMap::new();
    let entries = fs::read_dir(dir).map_err(|e| format!("cannot read {}: {e}", dir.display()))?;
    for entry in entries.flatten() {
        let name = entry.file_name();
        let Some(boot) = name
            .to_str()
            .and_then(|n| n.strip_prefix("log-"))
            .and_then(boot_number)
        else {
            continue;
        };
        let bytes = read(&entry.path(), MAX_FILE)?;
        let mut records = Vec::new();
        let mut rest = &bytes[..];
        while !rest.is_empty() {
            let len = rest
                .get(..4)
                .map(|l| u32::from_le_bytes(l.try_into().unwrap_or_default()) as usize);
            let Some(r) = len.and_then(|len| rest.get(4..4 + len)) else {
                return Err(format!(
                    "{}: record {} is cut short; the collector stopped while writing it. \
                     Truncate the file after record {} to go on",
                    entry.path().display(),
                    records.len(),
                    records.len()
                ));
            };
            records.push(r.to_vec());
            rest = &rest[4 + r.len()..];
        }
        out.insert(boot, records);
    }
    Ok(out)
}
