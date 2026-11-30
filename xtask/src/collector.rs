//! The evidence collector and the outside verifier (evidence.md, D-040,
//! #349). The collector keeps an append-only copy of one device's audit
//! trail: a batch (`pharos_proto::evidence`) is kept only if its head
//! verifies under the device's audit public key, it starts where the copy
//! ends, and its records reach the head's chain value. So a head that goes
//! back or forks is refused, and so is a record left out.
//!
//! The directory holds `PUBLIC` (the key, hex), and for each boot `b`
//! `log-<b>` (each record as its length, u32, and payload) and `head-<b>`
//! (the heads it took, 160 bytes each), and `collector.log`, a line per
//! batch.

use std::collections::BTreeMap;
use std::fs::{self, OpenOptions};
use std::io::{Read, Write};
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use pharos_crypto::sha256;
use pharos_image::head::Head;
use pharos_proto::evidence::{Batch, MAX_BODY};
use pharos_store::Store;

use crate::Result;
use crate::store_image::{ARCHIVE, FileDevice};

/// Why a batch was refused. Each but [`Refused::Malformed`] and
/// [`Refused::Token`] is answered with what the collector holds.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refused {
    /// Not a request or not a batch.
    Malformed,
    /// No bearer token, or the wrong one.
    Token,
    /// The head does not verify under the device's key.
    Signature,
    /// The head counts fewer records than the copy holds.
    Back,
    /// The records do not start where the copy ends.
    Gap,
    /// The records do not reach the head's chain value: one was left out
    /// or changed, or the head forks from the copy.
    Chain,
}

impl Refused {
    fn status(self) -> &'static str {
        match self {
            Self::Malformed => "400 Bad Request",
            Self::Token => "401 Unauthorized",
            _ => "409 Conflict",
        }
    }
}

/// A refusal, and what the collector holds for the head's boot once the
/// head has verified.
pub type Refusal = (Refused, Option<(u32, u64)>);
/// A batch's boot and the count now held, or a refusal.
pub type Taken = std::result::Result<(u32, u64), Refusal>;

pub struct Collector {
    dir: PathBuf,
    public: [u8; 32],
    /// Each boot's record count and chain value.
    boots: BTreeMap<u32, (u64, [u8; 32])>,
}

impl Collector {
    /// Opens `dir` for the device whose audit public key is `public`,
    /// creating it on first use. A directory kept for another key is
    /// refused.
    pub fn open(dir: &Path, public: [u8; 32]) -> Result<Self> {
        fs::create_dir_all(dir).map_err(|e| format!("cannot create {}: {e}", dir.display()))?;
        let key = dir.join("PUBLIC");
        let hex = crate::sign::hex(&public);
        match fs::read_to_string(&key) {
            Ok(held) if held.trim() == hex => {}
            Ok(held) => {
                return Err(format!(
                    "{} keeps the trail of key {}, not {hex}; use another directory",
                    dir.display(),
                    held.trim()
                ));
            }
            // Written only when absent: a key file it cannot read is not
            // taken as none (M6.7 review I2).
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                fs::write(&key, format!("{hex}\n"))
                    .map_err(|e| format!("cannot write {}: {e}", key.display()))?;
            }
            Err(e) => return Err(format!("cannot read {}: {e}", key.display())),
        }
        // Its own copy, checked against its own heads (M6.7 review F2).
        let mut boots = BTreeMap::new();
        for (boot, records) in checked_logs(dir, &public)? {
            let mut chain = [0u8; 32];
            for r in &records {
                chain = sha256(&[&chain, r]);
            }
            boots.insert(boot, (records.len() as u64, chain));
        }
        Ok(Self {
            dir: dir.to_owned(),
            public,
            boots,
        })
    }

    /// What the copy holds for `boot`: its record count.
    #[cfg(test)]
    pub fn holds(&self, boot: u32) -> u64 {
        self.boots.get(&boot).map_or(0, |b| b.0)
    }

    /// Takes a batch: the boot and the count now held, or why not (with
    /// the boot and count held, once the head has verified).
    pub fn accept(&mut self, body: &[u8]) -> Taken {
        let batch = Batch::parse(body).ok_or((Refused::Malformed, None))?;
        let head =
            Head::verify(batch.head, &self.public).map_err(|_| (Refused::Signature, None))?;
        let (count, mut chain) = self.boots.get(&head.boot).copied().unwrap_or((0, [0; 32]));
        let held = Some((head.boot, count));
        if head.records < count {
            return Err((Refused::Back, held));
        }
        if batch.from != count {
            return Err((Refused::Gap, held));
        }
        let mut log = Vec::new();
        let mut n = count;
        for r in batch.records() {
            chain = sha256(&[&chain, r]);
            log.extend_from_slice(&(r.len() as u32).to_le_bytes());
            log.extend_from_slice(r);
            n += 1;
        }
        if n != head.records || chain != head.chain {
            return Err((Refused::Chain, held));
        }
        // Each file is cut back to its length before on any error, so a
        // retry does not keep the records twice (M6.7 review F6).
        let (log_path, head_path) = (
            self.dir.join(format!("log-{}", head.boot)),
            self.dir.join(format!("head-{}", head.boot)),
        );
        let before = |p: &Path| fs::metadata(p).map_or(0, |m| m.len());
        let (log_len, head_len) = (before(&log_path), before(&head_path));
        let append = |path: &Path, bytes: &[u8]| -> std::io::Result<()> {
            let mut f = OpenOptions::new().create(true).append(true).open(path)?;
            f.write_all(bytes)?;
            f.sync_data()
        };
        if append(&log_path, &log)
            .and_then(|()| append(&head_path, batch.head))
            .is_err()
        {
            for (path, len) in [(&log_path, log_len), (&head_path, head_len)] {
                let _ = OpenOptions::new()
                    .write(true)
                    .open(path)
                    .and_then(|f| f.set_len(len));
            }
            return Err((Refused::Malformed, held));
        }
        self.boots.insert(head.boot, (n, chain));
        Ok((head.boot, n))
    }

    /// Answers one HTTP request: the status line and the body. `request`
    /// is the whole request, headers and body.
    pub fn answer(&mut self, request: &[u8], token: &str) -> (&'static str, String) {
        let result = parse_request(request, token).and_then(|body| self.accept(body));
        // Requests that did not authenticate are not logged: anyone who
        // reaches the port could fill the log and the report (M6.7 review
        // F8).
        match &result {
            Ok((b, n)) => self.note(&format!("ok {b} {n}")),
            Err((Refused::Malformed | Refused::Token, _)) => {}
            Err((why, _)) => self.note(&format!("refused {why:?}")),
        }
        match result {
            Ok((b, n)) => ("200 OK", format!("{b} {n}")),
            Err((why, held)) => (
                why.status(),
                held.map_or(String::new(), |(b, n)| format!("{b} {n}")),
            ),
        }
    }

    fn note(&self, line: &str) {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_secs());
        let _ = OpenOptions::new()
            .create(true)
            .append(true)
            .open(self.dir.join("collector.log"))
            .and_then(|mut f| writeln!(f, "{now} {line}"));
    }
}

/// The body of `POST /v1/batch` with `Authorization: Bearer <token>` and
/// a `Content-Length` that matches.
fn parse_request<'a>(request: &'a [u8], token: &str) -> std::result::Result<&'a [u8], Refusal> {
    let malformed = (Refused::Malformed, None);
    let end = request
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .ok_or(malformed)?;
    let head = std::str::from_utf8(&request[..end]).map_err(|_| malformed)?;
    let mut lines = head.split("\r\n");
    if lines.next() != Some("POST /v1/batch HTTP/1.1") {
        return Err(malformed);
    }
    let (mut length, mut bearer) = (None, None);
    for line in lines {
        let (name, value) = line.split_once(':').ok_or(malformed)?;
        let value = value.trim();
        if name.eq_ignore_ascii_case("content-length") {
            length = Some(value.parse::<usize>().map_err(|_| malformed)?);
        } else if name.eq_ignore_ascii_case("authorization") {
            bearer = value.strip_prefix("Bearer ");
        }
    }
    let given = bearer.unwrap_or("").as_bytes();
    let same = given.len() == token.len()
        && given
            .iter()
            .zip(token.as_bytes())
            .fold(0u8, |d, (a, b)| d | (a ^ b))
            == 0;
    if !same || token.is_empty() {
        return Err((Refused::Token, None));
    }
    let body = &request[end + 4..];
    if length != Some(body.len()) {
        return Err(malformed);
    }
    Ok(body)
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
        let heads = fs::read(&path).map_err(|e| format!("cannot read {}: {e}", path.display()))?;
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
        let bytes = fs::read(entry.path())
            .map_err(|e| format!("cannot read {}: {e}", entry.path().display()))?;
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

/// Serves `POST /v1/batch` over TLS on `listen`, one connection at a
/// time, until stopped.
pub fn serve(
    collector: Collector,
    listen: &str,
    cert: &Path,
    key: &Path,
    token: &str,
) -> Result<()> {
    let listener = bind(listen)?;
    println!(
        "collector: listening on {listen}, keeping {}",
        collector.dir.display()
    );
    serve_until(collector, &listener, cert, key, token, &|| false)
}

/// Listens on `listen`.
pub fn bind(listen: &str) -> Result<TcpListener> {
    TcpListener::bind(listen).map_err(|e| format!("cannot listen on {listen}: {e}"))
}

/// Serves on `listener` until `stop` says so (checked every 50 ms between
/// connections): the `evidence` kernel's runner stops it mid-run (#352).
pub fn serve_until(
    mut collector: Collector,
    listener: &TcpListener,
    cert: &Path,
    key: &Path,
    token: &str,
    stop: &dyn Fn() -> bool,
) -> Result<()> {
    use rustls::pki_types::pem::PemObject as _;
    use rustls::pki_types::{CertificateDer, PrivateKeyDer};
    let certs = CertificateDer::pem_file_iter(cert)
        .and_then(Iterator::collect::<std::result::Result<Vec<_>, _>>)
        .map_err(|e| format!("cannot read the certificate {}: {e}", cert.display()))?;
    let key = PrivateKeyDer::from_pem_file(key)
        .map_err(|e| format!("cannot read the key {}: {e}", key.display()))?;
    let config = rustls::ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_protocol_versions(&[&rustls::version::TLS13])
    .and_then(|b| b.with_no_client_auth().with_single_cert(certs, key))
    .map_err(|e| format!("cannot use that certificate and key: {e}"))?;
    let config = Arc::new(config);
    listener
        .set_nonblocking(true)
        .map_err(|e| format!("cannot poll the listener: {e}"))?;
    while !stop() {
        let tcp = match listener.accept() {
            Ok((tcp, _)) => tcp,
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                std::thread::sleep(Duration::from_millis(50));
                continue;
            }
            Err(_) => continue,
        };
        let _ = tcp.set_nonblocking(false);
        let _ = tcp.set_read_timeout(Some(Duration::from_secs(10)));
        let _ = tcp.set_write_timeout(Some(Duration::from_secs(10)));
        let Ok(conn) = rustls::ServerConnection::new(config.clone()) else {
            continue;
        };
        let mut tls = rustls::StreamOwned::new(conn, tcp);
        // A whole connection, handshake to answer, within 20 s: one that
        // trickles bytes cannot hold the collector (M6.7 review F5).
        let deadline = std::time::Instant::now() + Duration::from_secs(20);
        if let Some(request) = read_request(&mut tls, deadline) {
            let (status, body) = collector.answer(&request, token);
            let _ = write!(
                tls,
                "HTTP/1.1 {status}\r\nContent-Type: text/plain\r\nContent-Length: {}\r\n\
                 Connection: close\r\n\r\n{body}",
                body.len()
            );
            let _ = tls.flush();
            tls.conn.send_close_notify();
            let _ = tls.flush();
        }
    }
    Ok(())
}

/// Reads one request: its headers, then as many bytes as its
/// `Content-Length` says, within [`MAX_BODY`]. `None` on an error.
fn read_request(stream: &mut impl Read, deadline: std::time::Instant) -> Option<Vec<u8>> {
    let mut buf = Vec::new();
    let mut chunk = [0u8; 4096];
    loop {
        if std::time::Instant::now() > deadline {
            return None;
        }
        if let Some(end) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            let headers = std::str::from_utf8(&buf[..end]).ok()?.to_ascii_lowercase();
            let length = headers
                .split("\r\n")
                .find_map(|l| l.strip_prefix("content-length:"))
                .and_then(|v| v.trim().parse::<usize>().ok())
                .unwrap_or(0);
            if length > MAX_BODY {
                return Some(buf);
            }
            if buf.len() >= end + 4 + length {
                return Some(buf);
            }
        } else if buf.len() > 8192 {
            return Some(buf);
        }
        let n = stream.read(&mut chunk).ok()?;
        if n == 0 {
            return Some(buf);
        }
        buf.extend_from_slice(&chunk[..n]);
    }
}

/// The 32 hex digits an `infer` record carries for `content` (#350): the
/// first 16 bytes of HMAC-SHA256 under the `EvidenceHash` key derived
/// from `device_key` with the kernel's label.
pub fn hashed(device_key: &[u8; 32], content: &[u8]) -> String {
    let key = pharos_crypto::derive(device_key, b"pharos evidence v1");
    crate::sign::hex(&pharos_crypto::hmac(&key, &[content])[..16])
}

/// What `verify` found: problems fail the check, notes do not.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Findings {
    pub problems: Vec<String>,
    pub notes: Vec<String>,
}

/// Compares the export in `export` (`cargo xtask store export`) with the
/// collector's copy in `dir`, boot by boot: a record the export lacks or
/// changes is a problem; records past the copy are noted as not yet
/// anchored.
pub fn verify(export: &Path, dir: &Path, public: &[u8; 32]) -> Result<Findings> {
    // The collector's copy, checked against its signed heads first (M6.7
    // review F2): a copy rewritten at the collector is refused, not
    // compared.
    let anchored = checked_logs(dir, public)?;
    let archive = export.join(ARCHIVE);
    let mut store = Store::mount(FileDevice::open(&archive)?)
        .map_err(|e| format!("{}: {e}", archive.display()))?;
    let mut exported = BTreeMap::new();
    let paths: Vec<Vec<u8>> = store.list(b"audit/log/").map(<[u8]>::to_vec).collect();
    for p in paths {
        let Some(boot) = std::str::from_utf8(&p["audit/log/".len()..])
            .ok()
            .and_then(boot_number)
        else {
            continue;
        };
        let mut records = Vec::new();
        store
            .records(&p, |r| records.push(r.to_vec()))
            .map_err(|e| format!("{}: {e}", String::from_utf8_lossy(&p)))?;
        exported.insert(boot, records);
    }
    Ok(compare(&exported, &anchored))
}

fn compare(
    exported: &BTreeMap<u32, Vec<Vec<u8>>>,
    anchored: &BTreeMap<u32, Vec<Vec<u8>>>,
) -> Findings {
    let mut f = Findings::default();
    let none = Vec::new();
    let boots: std::collections::BTreeSet<u32> =
        exported.keys().chain(anchored.keys()).copied().collect();
    for b in boots {
        let (e, a) = (
            exported.get(&b).unwrap_or(&none),
            anchored.get(&b).unwrap_or(&none),
        );
        if let Some(i) = e.iter().zip(a).position(|(x, y)| x != y) {
            f.problems.push(format!(
                "boot {b}: record {i} differs from the anchored copy: rewritten"
            ));
        }
        if e.len() < a.len() {
            f.problems.push(format!(
                "boot {b}: the export has {} records, the collector holds {}: dropped or rolled back",
                e.len(),
                a.len()
            ));
        } else if e.len() > a.len() {
            f.notes.push(format!(
                "boot {b}: records {} to {} are not yet anchored",
                a.len(),
                e.len() - 1
            ));
        }
    }
    f
}

#[cfg(test)]
mod tests {
    use super::*;
    use pharos_image::head::anchor_seed;
    use pharos_proto::evidence::{push, start};

    const TOKEN: &str = "test-token";

    struct Trail {
        seed: [u8; 32],
        records: Vec<Vec<u8>>,
    }

    impl Trail {
        fn new() -> Self {
            Self {
                seed: anchor_seed(&[3; 32]),
                records: (0..5).map(|i| format!("record {i}").into_bytes()).collect(),
            }
        }

        fn public(&self) -> [u8; 32] {
            pharos_image::public_key(&self.seed)
        }

        fn head(&self, boot: u32, n: usize) -> [u8; 160] {
            let mut chain = [0u8; 32];
            for r in &self.records[..n] {
                chain = sha256(&[&chain, r]);
            }
            Head {
                boot,
                records: n as u64,
                chain,
                measurement: [0; 32],
                uptime_us: 0,
            }
            .sign(&self.seed)
        }

        /// A batch of `records[from..to]` under the head for `head_n`.
        fn batch(&self, boot: u32, from: usize, to: usize, head_n: usize) -> Vec<u8> {
            let mut out = vec![0u8; MAX_BODY];
            let mut at = start(&mut out, &self.head(boot, head_n), from as u64).unwrap();
            for r in &self.records[from..to] {
                at = push(&mut out, at, r).unwrap();
            }
            out.truncate(at);
            out
        }
    }

    fn request(body: &[u8], token: &str) -> Vec<u8> {
        let mut r = format!(
            "POST /v1/batch HTTP/1.1\r\nHost: c\r\nAuthorization: Bearer {token}\r\n\
             Content-Length: {}\r\n\r\n",
            body.len()
        )
        .into_bytes();
        r.extend_from_slice(body);
        r
    }

    fn temp(name: &str) -> PathBuf {
        let dir =
            std::env::temp_dir().join(format!("pharos-collector-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        dir
    }

    #[test]
    fn a_trail_is_kept_batch_by_batch_and_survives_a_restart() {
        let (t, dir) = (Trail::new(), temp("keep"));
        let mut c = Collector::open(&dir, t.public()).unwrap();
        assert_eq!(c.accept(&t.batch(1, 0, 3, 3)), Ok((1, 3)));
        assert_eq!(c.accept(&t.batch(1, 3, 5, 5)), Ok((1, 5)));
        assert_eq!(c.accept(&t.batch(1, 5, 5, 5)), Ok((1, 5)), "a head alone");
        let c = Collector::open(&dir, t.public()).unwrap();
        assert_eq!(c.holds(1), 5);
        let other = pharos_image::public_key(&anchor_seed(&[9; 32]));
        assert!(
            Collector::open(&dir, other).is_err(),
            "another device's key"
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn each_refusal_keeps_nothing() {
        let (t, dir) = (Trail::new(), temp("refuse"));
        let mut c = Collector::open(&dir, t.public()).unwrap();
        assert_eq!(c.accept(&t.batch(1, 0, 3, 3)), Ok((1, 3)));
        let held = Some((1, 3));
        assert_eq!(c.accept(&t.batch(1, 3, 3, 2)), Err((Refused::Back, held)));
        assert_eq!(c.accept(&t.batch(1, 4, 5, 5)), Err((Refused::Gap, held)));
        assert_eq!(
            c.accept(&t.batch(1, 5, 5, 5)),
            Err((Refused::Gap, held)),
            "an ask"
        );
        // A record left out: records 3 and 4's head, record 4 only.
        let mut skipped = t.batch(1, 4, 5, 5);
        skipped[160..168].copy_from_slice(&3u64.to_le_bytes());
        assert_eq!(c.accept(&skipped), Err((Refused::Chain, held)));
        // A record changed.
        let mut changed = t.batch(1, 3, 5, 5);
        let last = changed.len() - 1;
        changed[last] ^= 1;
        assert_eq!(c.accept(&changed), Err((Refused::Chain, held)));
        // A fork: another trail's head at the same count.
        let mut fork = Trail::new();
        fork.records[1] = b"forked".to_vec();
        assert_eq!(
            c.accept(&fork.batch(1, 3, 3, 3)),
            Err((Refused::Chain, held))
        );
        // Another key's head.
        let mut stranger = Trail::new();
        stranger.seed = anchor_seed(&[9; 32]);
        assert_eq!(
            c.accept(&stranger.batch(1, 3, 5, 5)),
            Err((Refused::Signature, None))
        );
        assert_eq!(c.accept(b"short"), Err((Refused::Malformed, None)));
        assert_eq!(Collector::open(&dir, t.public()).unwrap().holds(1), 3);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn requests_need_the_token_and_the_length() {
        let (t, dir) = (Trail::new(), temp("http"));
        let mut c = Collector::open(&dir, t.public()).unwrap();
        let body = t.batch(2, 0, 2, 2);
        assert_eq!(
            c.answer(&request(&body, "wrong"), TOKEN),
            ("401 Unauthorized", String::new())
        );
        assert_eq!(
            c.answer(&request(&body, ""), ""),
            ("401 Unauthorized", String::new())
        );
        let mut short = request(&body, TOKEN);
        short.pop();
        assert_eq!(c.answer(&short, TOKEN).0, "400 Bad Request");
        assert_eq!(
            c.answer(&request(&body, TOKEN), TOKEN),
            ("200 OK", "2 2".into())
        );
        let ask = t.batch(2, 5, 5, 5);
        assert_eq!(
            c.answer(&request(&ask, TOKEN), TOKEN),
            ("409 Conflict", "2 2".into())
        );
        let log = fs::read_to_string(dir.join("collector.log")).unwrap();
        // Only the two that authenticated (M6.7 review F8).
        assert_eq!(log.lines().count(), 2);
        assert!(log.lines().next().unwrap().ends_with(" ok 2 2"));
        assert!(log.lines().nth(1).unwrap().ends_with(" refused Gap"));
        let _ = fs::remove_dir_all(&dir);
    }

    fn far() -> std::time::Instant {
        std::time::Instant::now() + Duration::from_secs(60)
    }

    #[test]
    fn a_copy_changed_at_the_collector_is_refused_not_trusted() {
        // M6.7 review F2: same count, one record changed.
        let (t, dir) = (Trail::new(), temp("tampered"));
        let mut c = Collector::open(&dir, t.public()).unwrap();
        assert_eq!(c.accept(&t.batch(1, 0, 3, 3)), Ok((1, 3)));
        assert!(checked_logs(&dir, &t.public()).is_ok());
        let path = dir.join("log-1");
        let mut bytes = fs::read(&path).unwrap();
        let last = bytes.len() - 1;
        bytes[last] ^= 1;
        fs::write(&path, &bytes).unwrap();
        assert!(checked_logs(&dir, &t.public()).is_err());
        assert!(Collector::open(&dir, t.public()).is_err());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn boot_numbers_are_strict() {
        // M6.7 review I1.
        assert_eq!(boot_number("7"), Some(7));
        assert_eq!(boot_number("0"), Some(0));
        for bad in ["07", "+7", "", "7a", "-1", "99999999999"] {
            assert_eq!(boot_number(bad), None, "{bad}");
        }
    }

    #[test]
    fn a_request_past_its_deadline_is_dropped() {
        // M6.7 review F5.
        let r = request(b"abc", TOKEN);
        let past = std::time::Instant::now() - Duration::from_secs(1);
        assert_eq!(read_request(&mut &r[..], past), None);
    }

    #[test]
    fn read_request_stops_at_the_body() {
        let r = request(b"abc", TOKEN);
        let mut more = r.clone();
        more.extend_from_slice(b"trailing");
        assert_eq!(read_request(&mut &r[..], far()), Some(r.clone()));
        assert!(read_request(&mut &more[..], far()).is_some());
    }

    #[test]
    fn a_hash_is_keyed_by_the_device() {
        let a = hashed(&[3; 32], b"prompt");
        assert_eq!(a.len(), 32);
        assert_ne!(a, hashed(&[4; 32], b"prompt"), "another device");
        assert_ne!(a, hashed(&[3; 32], b"prompt!"));
        let key = pharos_crypto::derive(&[3; 32], b"pharos evidence v1");
        assert_eq!(
            a,
            crate::sign::hex(&pharos_crypto::hmac(&key, &[b"prompt"])[..16])
        );
    }

    #[test]
    fn compare_finds_each_tampering() {
        let t = Trail::new();
        let a: BTreeMap<u32, Vec<Vec<u8>>> = [(1, t.records[..4].to_vec())].into();
        let same = compare(&a, &a);
        assert_eq!(same, Findings::default());
        let rolled: BTreeMap<_, _> = [(1, t.records[..2].to_vec())].into();
        assert_eq!(compare(&rolled, &a).problems.len(), 1);
        let mut rewritten = a.clone();
        rewritten.get_mut(&1).unwrap()[1] = b"other".to_vec();
        let p = compare(&rewritten, &a).problems;
        assert_eq!(
            p,
            ["boot 1: record 1 differs from the anchored copy: rewritten"]
        );
        let mut dropped = a.clone();
        dropped.get_mut(&1).unwrap().remove(1);
        assert!(!compare(&dropped, &a).problems.is_empty());
        let later: BTreeMap<_, _> = [(1, t.records.clone())].into();
        let f = compare(&later, &a);
        assert!(f.problems.is_empty());
        assert_eq!(f.notes, ["boot 1: records 4 to 4 are not yet anchored"]);
        let gone: BTreeMap<u32, Vec<Vec<u8>>> = BTreeMap::new();
        assert_eq!(
            compare(&gone, &a).problems.len(),
            1,
            "a boot the export lacks"
        );
    }
}
