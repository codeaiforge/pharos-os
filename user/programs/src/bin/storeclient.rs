//! A storage-service client for the `store` test kernel (#77). Handles: 1
//! the console, 2 `SEND` on the service (badged by the kernel with a
//! namespace), and for argument 4 also 3 (another badge). Each step prints
//! `ok <step>` or `FAIL <step>`; the exit code is the number of failures.
//!
//! - 1: namespace 1, read-write: files through a shared buffer, streams,
//!   listing, deletion, bad paths and ranges, and `NO_SPACE`.
//! - 2: namespace 1, read-only: reads what 1 left, every write refused.
//! - 3: namespace 2: sees nothing of namespace 1, and is refused `SPACE`
//!   (the audit namespace's only, #217).
//! - 4: badge 0 (handle 2), `init`'s own, sees only namespace `system`
//!   (#163); an unknown namespace (handle 3) is refused.
//! - 5: namespace 3, read-only, for the `large_file` test kernel (#78):
//!   reads `model.gguf` (676 MB) into private memory through a 16 MiB
//!   window, checks it against `model.sha256`, and parses it as GGUF.
//! - 6: namespace 3, read-only, for the `inference_tiny` test kernel (#87):
//!   runs `tiny.gguf` with `pharos-infer` and compares the tokens and logit
//!   hash with `tiny.expected`, which `cargo xtask` computed on the host.
//! - 100 + k, for the `policy` test kernel (#339): handle 3 the root
//!   filesystem; writes its `test/policy/<k>` (one decimal digit) as
//!   `policy` in the namespace handle 2 is badged for (`system/incoming`
//!   to stage a bundle, `agents` to plant a stored one).

#![no_std]
#![no_main]

extern crate alloc;

use alloc::vec::Vec;
use pharos_infer::gguf::{Gguf, Value};
use pharos_infer::synth::run_tiny;
use pharos_programs::fp::Libm;
use pharos_proto::store::{MAX_BUFFER, NAME, Request, Status, VERSION, encode};
use pharos_proto::{Info, versions};
use pharos_store::sha256;
use pharos_user::rights::{READ, WRITE};
use pharos_user::{
    Handle, Mapped, Received, call_reply, debug_write, delete, endpoint_create, mem_map, mem_share,
    open, read, send,
};

pharos_user::entry!(main);

const CONSOLE: Handle = 1;
const SERVICE: Handle = 2;
/// Bigger than the 16 MiB test store.
const HUGE: u64 = 17 << 20;

fn report(failures: &mut u64, step: &str, ok: bool) {
    let mut line = [0u8; 96];
    let prefix: &[u8] = if ok { b"ok " } else { b"FAIL " };
    let n = (prefix.len() + step.len()).min(line.len());
    line[..prefix.len()].copy_from_slice(prefix);
    line[prefix.len()..n].copy_from_slice(&step.as_bytes()[..n - prefix.len()]);
    let _ = debug_write(CONSOLE, &line[..n]);
    if !ok {
        *failures += 1;
    }
}

/// A client: the service handle and a reply endpoint.
struct Client {
    service: Handle,
    reply: Handle,
}

impl Client {
    fn new(service: Handle) -> Self {
        Self {
            service,
            reply: endpoint_create().unwrap_or(0),
        }
    }

    /// Sends `req` by `call`; returns the status and the whole reply.
    fn call(&self, req: Request<'_>) -> (Status, [u8; 256]) {
        let mut msg = [0u8; 256];
        let Some(n) = encode(&req, &mut msg) else {
            return (Status::BadRequest, msg);
        };
        let mut buf = [0u8; 256];
        match call_reply(self.service, &msg[..n], self.reply, &mut buf) {
            Ok(Received::Message { len, .. }) if len >= 1 => (Status::from_code(buf[0]), buf),
            _ => (Status::IoError, buf),
        }
    }

    /// Sends raw bytes by `call`; returns the reply and its length.
    fn raw(&self, msg: &[u8]) -> ([u8; 256], usize) {
        let mut buf = [0u8; 256];
        match call_reply(self.service, msg, self.reply, &mut buf) {
            Ok(Received::Message { len, .. }) => (buf, len.min(buf.len())),
            _ => (buf, 0),
        }
    }

    fn status(&self, req: Request<'_>) -> Status {
        self.call(req).0
    }

    /// Maps a buffer of `len` bytes and attaches it; returns it if the
    /// service reports that size.
    fn attach(&self, len: u64) -> Option<Mapped> {
        let buf = mem_map(len).ok()?;
        let memory = mem_share(&buf).ok()?;
        let mut msg = [0u8; 16];
        let n = encode(&Request::Attach { len }, &mut msg)?;
        send(self.service, &msg[..n], memory, READ | WRITE, 0).ok()?;
        let (s, reply) = self.call(Request::Buffer);
        let size = u64::from_le_bytes(reply[1..9].try_into().ok()?);
        (s == Status::Ok && size == len).then_some(buf)
    }
}

fn u64_at(b: &[u8], at: usize) -> u64 {
    let mut v = [0u8; 8];
    v.copy_from_slice(&b[at..at + 8]);
    u64::from_le_bytes(v)
}

fn byte(i: usize) -> u8 {
    (i * 13 + 5) as u8
}

fn writer(f: &mut u64) {
    let c = Client::new(SERVICE);
    let Some(buf) = c.attach(65536) else {
        report(f, "attach a 64 KiB buffer", false);
        return;
    };
    report(f, "attach a 64 KiB buffer", true);
    for i in 0..10_000 {
        buf.write8(i, byte(i));
    }
    report(
        f,
        "write a file from the buffer",
        c.status(Request::Write {
            path: b"dir/a.txt",
            len: 10_000,
            at: 0,
        }) == Status::Ok,
    );
    let (s, r) = c.call(Request::Stat { path: b"dir/a.txt" });
    report(
        f,
        "stat it",
        s == Status::Ok && r[1] == 1 && u64_at(&r, 2) == 10_000,
    );
    let (s, r) = c.call(Request::Read {
        path: b"dir/a.txt",
        offset: 0,
        len: 10_000,
        at: 32_768,
    });
    let same = (0..10_000).all(|i| buf.read8(32_768 + i) == byte(i));
    report(
        f,
        "read it back into the buffer",
        s == Status::Ok && u64_at(&r, 1) == 10_000 && same,
    );
    let (s, r) = c.call(Request::Read {
        path: b"dir/a.txt",
        offset: 9_990,
        len: 100,
        at: 0,
    });
    report(
        f,
        "a read past the end stops there",
        s == Status::Ok && u64_at(&r, 1) == 10,
    );
    buf.write_bytes(0, b"hello");
    let replaced = c.status(Request::Write {
        path: b"dir/a.txt",
        len: 5,
        at: 0,
    }) == Status::Ok;
    let (_, r) = c.call(Request::Stat { path: b"dir/a.txt" });
    report(f, "replace it", replaced && u64_at(&r, 2) == 5);
    let (s1, r1) = c.call(Request::Append {
        path: b"log",
        record: b"one",
    });
    let (s2, r2) = c.call(Request::Append {
        path: b"log",
        record: b"two",
    });
    let h1 = sha256(&[&[0; 32], b"one"]);
    let h2 = sha256(&[&h1, b"two"]);
    report(
        f,
        "append records; numbers and chain head match",
        s1 == Status::Ok
            && s2 == Status::Ok
            && u64_at(&r1, 1) == 0
            && u64_at(&r2, 1) == 1
            && r2[9..41] == h2,
    );
    let (s, r) = c.call(Request::Stat { path: b"log" });
    report(
        f,
        "STAT names a stream's records and chain head (#217)",
        s == Status::Ok && u64_at(&r, 10) == 2 && r[18..50] == h2,
    );
    buf.write_bytes(0, b"kept");
    let kept = c.status(Request::Write {
        path: b"keep.txt",
        len: 4,
        at: 0,
    }) == Status::Ok;
    let (s, r) = c.call(Request::List {
        prefix: b"",
        start: 0,
    });
    let names: &[&[u8]] = &[b"dir/a.txt", b"keep.txt", b"log"];
    let mut at = 3;
    let mut listed = s == Status::Ok && r[1] == 3;
    for name in names {
        listed &= usize::from(r[at]) == name.len() && &r[at + 1..at + 1 + name.len()] == *name;
        at += 1 + name.len();
    }
    report(f, "list the namespace", kept && listed);
    report(
        f,
        "delete; then NOT_FOUND",
        c.status(Request::Delete { path: b"dir/a.txt" }) == Status::Ok
            && c.status(Request::Stat { path: b"dir/a.txt" }) == Status::NotFound,
    );
    report(
        f,
        "a path escaping the namespace: BAD_REQUEST",
        c.status(Request::Stat { path: b"../x" }) == Status::BadRequest,
    );
    report(
        f,
        "a range outside the buffer: NO_BUFFER",
        c.status(Request::Read {
            path: b"keep.txt",
            offset: 0,
            len: 10_000,
            at: 60_000,
        }) == Status::NoBuffer,
    );
    report(
        f,
        "a file as a stream: BAD_REQUEST",
        c.status(Request::Append {
            path: b"keep.txt",
            record: b"x",
        }) == Status::BadRequest,
    );
    let mut v2 = [0u8; 16];
    let n = encode(&Request::Stat { path: b"keep.txt" }, &mut v2).unwrap_or(0);
    v2[0] = VERSION + 1;
    let (r, len) = c.raw(&v2[..n]);
    report(
        f,
        "version 2: VERSION, supported 1 to 1",
        versions(&r[..len]) == Some((VERSION, VERSION)),
    );
    let mut info = [0u8; 4];
    let n = encode(&Request::Info, &mut info).unwrap_or(0);
    let (r, len) = c.raw(&info[..n]);
    report(
        f,
        "INFO names the interface and its versions",
        Info::parse(&r[..len]).is_some_and(|i| i.name == NAME && (i.low, i.high) == (1, 1)),
    );
    // A bigger buffer replaces the first; the write cannot fit.
    let big = c.attach(HUGE);
    report(f, "attach a 17 MiB buffer", big.is_some());
    let refused = c.attach(MAX_BUFFER + 4096).is_none();
    let (_, r) = c.call(Request::Buffer);
    report(
        f,
        "a buffer over 32 MiB is refused; the 17 MiB one stays",
        refused && u64_at(&r, 1) == HUGE,
    );
    report(
        f,
        "a write larger than the store: NO_SPACE, nothing written",
        c.status(Request::Write {
            path: b"big",
            len: HUGE,
            at: 0,
        }) == Status::NoSpace
            && c.status(Request::Stat { path: b"big" }) == Status::NotFound,
    );
}

fn reader(f: &mut u64) {
    let c = Client::new(SERVICE);
    let buf = c.attach(4096);
    let (s, r) = c.call(Request::Read {
        path: b"keep.txt",
        offset: 0,
        len: 4,
        at: 0,
    });
    let kept = buf
        .as_ref()
        .is_some_and(|b| (0..4).all(|i| b.read8(i) == b"kept"[i]));
    report(
        f,
        "read-only: reads what the writer left",
        s == Status::Ok && u64_at(&r, 1) == 4 && kept,
    );
    report(
        f,
        "read-only: write, append, and delete refused",
        c.status(Request::Write {
            path: b"keep.txt",
            len: 1,
            at: 0,
        }) == Status::ReadOnly
            && c.status(Request::Append {
                path: b"log",
                record: b"x",
            }) == Status::ReadOnly
            && c.status(Request::Delete { path: b"keep.txt" }) == Status::ReadOnly,
    );
    // RECORDS (#348): the writer left `log` with "one" and "two"; the
    // records go at 16 in the 4 KiB buffer, so 4,080 bytes fit.
    let records = |from, len| {
        let (s, r) = c.call(Request::Records {
            path: b"log",
            from,
            len,
            at: 16,
        });
        (s, u64_at(&r, 1), u64_at(&r, 9))
    };
    let mut want = [0u8; 14];
    want[..4].copy_from_slice(&3u32.to_le_bytes());
    want[4..7].copy_from_slice(b"one");
    want[7..11].copy_from_slice(&3u32.to_le_bytes());
    want[11..].copy_from_slice(b"two");
    let all = records(0, 4080) == (Status::Ok, 2, 14)
        && buf
            .as_ref()
            .is_some_and(|b| (0..14).all(|i| b.read8(16 + i) == want[i]));
    let second = records(1, 4080) == (Status::Ok, 1, 7)
        && buf
            .as_ref()
            .is_some_and(|b| (0..7).all(|i| b.read8(16 + i) == want[7 + i]));
    report(
        f,
        "read-only: RECORDS reads a stream's records from a number",
        all && second
            && records(0, 13) == (Status::Ok, 1, 7)
            && records(0, 6) == (Status::Ok, 0, 0)
            && records(2, 4080) == (Status::Ok, 0, 0)
            && records(0, 4081).0 == Status::NoBuffer
            && c.status(Request::Records {
                path: b"keep.txt",
                from: 0,
                len: 16,
                at: 0,
            }) == Status::BadRequest,
    );
}

fn other(f: &mut u64) {
    let c = Client::new(SERVICE);
    let (s, r) = c.call(Request::List {
        prefix: b"",
        start: 0,
    });
    report(
        f,
        "another namespace sees nothing of the first",
        c.status(Request::Stat { path: b"keep.txt" }) == Status::NotFound
            && s == Status::Ok
            && r[1] == 0,
    );
    report(
        f,
        "SPACE is refused outside the audit namespace",
        c.status(Request::Space) == Status::NoAccess,
    );
}

fn strangers(f: &mut u64) {
    let unbadged = Client::new(SERVICE);
    let unknown = Client::new(3);
    report(
        f,
        "badge 0 sees only system, an unknown namespace NO_ACCESS",
        unbadged.status(Request::Stat { path: b"keep.txt" }) == Status::NotFound
            && unknown.status(Request::Stat { path: b"keep.txt" }) == Status::NoAccess,
    );
}

/// Fills `file` from the start of `path` through `window` (`size` bytes),
/// copying each piece out; true if every piece arrived in full.
fn read_into(c: &Client, window: &Mapped, size: u64, path: &[u8], file: &mut [u8]) -> bool {
    let len = file.len() as u64;
    let mut done = 0;
    while done < len {
        let n = size.min(len - done);
        let (s, r) = c.call(Request::Read {
            path,
            offset: done,
            len: n,
            at: 0,
        });
        if s != Status::Ok || u64_at(&r, 1) != n {
            return false;
        }
        window.read_bytes(0, &mut file[done as usize..(done + n) as usize]);
        done += n;
    }
    true
}

/// Reads a whole small file into private memory.
fn read_file(c: &Client, window: &Mapped, size: u64, path: &[u8]) -> Option<Vec<u8>> {
    let (s, r) = c.call(Request::Stat { path });
    if s != Status::Ok || r[1] != 1 {
        return None;
    }
    let mut file = alloc::vec![0u8; usize::try_from(u64_at(&r, 2)).ok()?];
    read_into(c, window, size, path, &mut file).then_some(file)
}

/// Runs the tiny model and compares with the host's output.
fn inference(f: &mut u64) {
    const WINDOW: u64 = 1 << 20;
    let c = Client::new(SERVICE);
    let Some(window) = c.attach(WINDOW) else {
        report(f, "attach a 1 MiB window", false);
        return;
    };
    let model = read_file(&c, &window, WINDOW, b"tiny.gguf");
    let expected = read_file(&c, &window, WINDOW, b"tiny.expected");
    report(
        f,
        "read the tiny model and the host's output",
        model.is_some() && expected.is_some(),
    );
    let (Some(model), Some(expected)) = (model, expected) else {
        return;
    };
    let Ok((tokens, hash)) = run_tiny(&model, &Libm) else {
        report(f, "pharos-infer loads and runs the model", false);
        return;
    };
    report(f, "pharos-infer loads and runs the model", true);
    let mut got = hash.to_le_bytes().to_vec();
    for t in &tokens {
        got.extend((*t as u32).to_le_bytes());
    }
    let mut line: Vec<u8> = b"output ".to_vec();
    for b in &got {
        line.extend_from_slice(&[HEX[usize::from(b >> 4)], HEX[usize::from(b & 15)]]);
    }
    let _ = debug_write(CONSOLE, &line);
    report(
        f,
        "tokens and logit hash identical to the host's",
        got == expected,
    );
}

const HEX: &[u8; 16] = b"0123456789abcdef";

/// Reads the whole model file. The window is shared with the service,
/// which may write it at any time, so Rust code never borrows it as a
/// slice: each piece is copied into private memory (a heap `Vec`, its own
/// mapping), which the GGUF reader then borrows.
fn large(f: &mut u64) {
    const WINDOW: u64 = 16 << 20;
    let c = Client::new(SERVICE);
    let (s, r) = c.call(Request::Stat {
        path: b"model.gguf",
    });
    let len = u64_at(&r, 2);
    report(
        f,
        "stat the model file: at least 675,710,816 bytes",
        s == Status::Ok && r[1] == 1 && len >= 675_710_816,
    );
    let Some(window) = c.attach(WINDOW) else {
        report(f, "attach a 16 MiB window", false);
        return;
    };
    let (s, r) = c.call(Request::Read {
        path: b"model.sha256",
        offset: 0,
        len: 32,
        at: 0,
    });
    let mut want = [0u8; 32];
    window.read_bytes(0, &mut want);
    report(
        f,
        "read the expected SHA-256",
        s == Status::Ok && u64_at(&r, 1) == 32,
    );
    let mut file = Vec::new();
    if file.try_reserve_exact(len as usize).is_err() {
        report(f, "allocate the file's size in one process", false);
        return;
    }
    file.resize(len as usize, 0u8);
    report(f, "allocate the file's size in one process", true);
    report(
        f,
        "read the whole file through the window",
        read_into(&c, &window, WINDOW, b"model.gguf", &mut file),
    );
    report(f, "its SHA-256 matches", sha256(&[&file]) == want);
    let parsed = Gguf::parse(&file);
    if let Ok(g) = &parsed {
        let arch: &[u8] = match g.get(b"general.architecture") {
            Some(Value::Str(a)) => &a[..a.len().min(32)],
            _ => b"none",
        };
        let mut line: Vec<u8> = b"gguf: architecture ".to_vec();
        line.extend_from_slice(arch);
        line.extend_from_slice(b", tensors ");
        let mut digits = [0u8; 20];
        let mut i = digits.len();
        let mut n = g.tensors.len();
        loop {
            i -= 1;
            digits[i] = b'0' + (n % 10) as u8;
            n /= 10;
            if n == 0 {
                break;
            }
        }
        line.extend_from_slice(&digits[i..]);
        let _ = debug_write(CONSOLE, &line);
    }
    report(
        f,
        "pharos-infer's GGUF reader parses it",
        parsed.is_ok_and(|g| !g.tensors.is_empty()),
    );
}

/// Mode 100 + `k`: `test/policy/<k>` from the root filesystem, written
/// as `policy`.
fn stage(f: &mut u64, k: u64) {
    let mut path = *b"test/policy/0";
    path[12] += k as u8;
    let c = Client::new(SERVICE);
    // Over the runtime's 68 KiB, for bundle 7 (#342).
    let len = 72 << 10;
    let Some(buf) = c.attach(len) else {
        return report(f, "attach a buffer", false);
    };
    let Ok(file) = open(3, &path) else {
        return report(f, "open the bundle", false);
    };
    let mut bytes = alloc::vec![0u8; len as usize];
    let mut n = 0;
    while n < bytes.len() {
        let end = bytes.len().min(n + 4096);
        match read(file, n as u64, &mut bytes[n..end]) {
            Ok(0) | Err(_) => break,
            Ok(k) => n += k,
        }
    }
    let _ = delete(file);
    buf.write_bytes(0, &bytes[..n]);
    let req = Request::Write {
        path: b"policy",
        len: n as u64,
        at: 0,
    };
    report(f, "policy staged", n > 0 && c.status(req) == Status::Ok);
}

fn main(arg: u64) -> u64 {
    let mut f = 0;
    match arg {
        100..=109 => stage(&mut f, arg - 100),
        1 => writer(&mut f),
        2 => reader(&mut f),
        3 => other(&mut f),
        4 => strangers(&mut f),
        5 => large(&mut f),
        6 => inference(&mut f),
        _ => f = 0xbad,
    }
    f
}
