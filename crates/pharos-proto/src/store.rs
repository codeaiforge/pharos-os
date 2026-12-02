//! The storage interface, version 1 (storage.md part 8): requests,
//! replies, status codes, and the namespaces clients get from their badge.
//!
//! Every request is a `call` except `ATTACH` ([`crate::op::ATTACH`]), a
//! plain `send` that carries a `Memory` capability: the client's buffer for
//! file data. A `call` carries only its reply capability, so file data
//! cannot travel with each request; each client attaches one buffer, and
//! `read` and `write` name a range of it.

use crate::{Reader, Refused, Writer, op as common, split, status};

pub const NAME: &[u8] = b"store";
pub const VERSION: u8 = 1;

/// Operation codes.
pub mod op {
    pub const STAT: u8 = 1;
    pub const READ: u8 = 2;
    pub const WRITE: u8 = 3;
    pub const APPEND: u8 = 4;
    pub const LIST: u8 = 5;
    pub const DELETE: u8 = 6;
    /// Reports the attached buffer's size (0: none).
    pub const BUFFER: u8 = 8;
    /// From `init` only (no badge): forget client `badge`'s buffer, as its
    /// process ended (#100).
    pub const RELEASE: u8 = 9;
    /// From the `audit` namespace only: `[OK, percent]`, how full the
    /// trail is of the space it may use (D-048, #217).
    pub const SPACE: u8 = 10;
    /// A stream's records from a number into the buffer (#348,
    /// evidence.md): each as its length (u32) and payload, checked as
    /// they are read. `[OK, count (8), bytes (8)]`.
    pub const RECORDS: u8 = 11;
    /// A record of 1 to [`super::MAX_RECORD`] bytes from the attached
    /// buffer appended to a stream, as `APPEND` (#380, tenants.md):
    /// `[OK, number (8), head (32)]`.
    pub const APPEND_BUFFER: u8 = 12;
}

/// Reply status codes: the common ones this interface uses, then its own.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum Status {
    Ok = status::OK,
    BadRequest = status::BAD_REQUEST,
    Version = status::VERSION,
    NoAccess = status::NO_ACCESS,
    /// `read` or `write` with no attached buffer, or a range outside it.
    NoBuffer = status::NO_BUFFER,
    NotFound = status::NOT_FOUND,
    NoSpace = status::OWN,
    ReadOnly = status::OWN + 1,
    IoError = status::OWN + 2,
    Corrupt = status::OWN + 3,
}

impl Status {
    pub fn from_code(code: u8) -> Self {
        [
            Self::Ok,
            Self::Version,
            Self::NoAccess,
            Self::NoBuffer,
            Self::NotFound,
            Self::NoSpace,
            Self::ReadOnly,
            Self::IoError,
            Self::Corrupt,
        ]
        .into_iter()
        .find(|s| *s as u8 == code)
        .unwrap_or(Self::BadRequest)
    }
}

/// Largest record sent inline with `append`.
pub const MAX_INLINE: usize = 200;
/// Largest record `append_buffer` takes: a block less the store's own
/// header room (`pharos_store::MAX_RECORD`, 4,032 bytes).
pub const MAX_RECORD: u64 = 4096 - 64;
/// Largest path a client names (its namespace prefix is added).
pub const MAX_CLIENT_PATH: usize = 80;
/// Largest buffer a client may attach (bytes): 16 clients fit in the
/// service's limit, so one client cannot take it all.
pub const MAX_BUFFER: u64 = 32 << 20;
/// Badge bit: the client may only read.
pub const READ_ONLY: u32 = 1 << 16;

/// Namespaces by number (badge bits 0–15): the path prefix each sees.
/// Reviewed code, like `init`'s service table.
pub const NAMESPACES: &[(u16, &[u8])] = &[
    (1, b"test"),
    (2, b"spare"),
    (3, b"models"),
    (4, b"crash"),
    // The agent runtime's tasks (#99), held only by the runtime.
    (5, b"agents"),
    // The audit trail (#107), held only by the audit service.
    (6, b"audit"),
    // Files the user gives agents (#127, tools.md), filled by the host
    // tool; the runtime holds it read-only.
    (7, b"files"),
    // Shared knowledge (#143, knowledge.md), held only by the knowledge
    // service.
    (8, b"knowledge"),
    // Proposed system updates (#165, boot.md section 8), inside `init`'s
    // `system`: the agent runtime's, read-write, to add a file; only the
    // user's `apply` makes `init` use one.
    (9, b"system/incoming"),
    // People (#310, identity.md), held only by `trust`; the host seeds the
    // first person (`cargo xtask identity first`).
    (10, b"identity"),
    // Tenants 1 to 3's runtimes (#378, tenants.md): each its own tasks and
    // policy, read-write, as `agents` is tenant 0's.
    (11, b"agents-1"),
    (12, b"agents-2"),
    (13, b"agents-3"),
    // Their files, held read-only, as `files` is tenant 0's.
    (14, b"files-1"),
    (15, b"files-2"),
    (16, b"files-3"),
];

/// The namespace `init` reaches on its own unbadged capability (badge 0,
/// which no other process holds, services.md): the image slots and the
/// slot record (#163, boot.md section 8).
pub const SYSTEM: &[u8] = b"system";

/// The namespace prefix for `badge` and whether it is read-only; `None`
/// for an unknown namespace. Badge 0 is `init`'s: [`SYSTEM`], read-write.
pub fn namespace(badge: u32) -> Option<(&'static [u8], bool)> {
    if badge == 0 {
        return Some((SYSTEM, false));
    }
    let number = (badge & 0xffff) as u16;
    let (_, prefix) = NAMESPACES.iter().find(|(n, _)| *n == number && *n != 0)?;
    Some((prefix, badge & READ_ONLY != 0))
}

/// A parsed request. Paths are as the client sent them (relative to its
/// namespace) and not yet checked.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Request<'a> {
    Stat {
        path: &'a [u8],
    },
    /// File bytes `offset..offset + len` into the buffer at `at`.
    Read {
        path: &'a [u8],
        offset: u64,
        len: u64,
        at: u64,
    },
    /// `len` bytes from the buffer at `at` become the whole file.
    Write {
        path: &'a [u8],
        len: u64,
        at: u64,
    },
    Append {
        path: &'a [u8],
        record: &'a [u8],
    },
    /// A record of `len` bytes (1 to [`MAX_RECORD`]) from the buffer at
    /// `at`, appended to the stream at `path` (#380).
    AppendBuffer {
        path: &'a [u8],
        len: u64,
        at: u64,
    },
    /// Names under `prefix`, from the `start`-th.
    List {
        prefix: &'a [u8],
        start: u32,
    },
    Delete {
        path: &'a [u8],
    },
    /// The attached capability's size in bytes.
    Attach {
        len: u64,
    },
    Buffer,
    /// The client badge whose buffer to drop.
    Release {
        client: u32,
    },
    Info,
    Space,
    /// Records `from` on of the stream at `path`, as many whole ones as
    /// fit in the buffer's `at..at + len`.
    Records {
        path: &'a [u8],
        from: u64,
        len: u64,
        at: u64,
    },
}

fn path<'a>(r: &mut Reader<'a>) -> Option<&'a [u8]> {
    let n = usize::from(r.u8()?);
    if n > MAX_CLIENT_PATH {
        return None;
    }
    r.take(n)
}

/// Parses a request message (including trailing bytes: refused).
pub fn parse(msg: &[u8]) -> Result<Request<'_>, Refused> {
    let (code, body) = split(msg, VERSION)?;
    let mut r = Reader::new(body);
    let req = (|| {
        Some(match code {
            op::STAT => Request::Stat {
                path: path(&mut r)?,
            },
            op::READ => Request::Read {
                path: path(&mut r)?,
                offset: r.u64()?,
                len: r.u64()?,
                at: r.u64()?,
            },
            op::WRITE => Request::Write {
                path: path(&mut r)?,
                len: r.u64()?,
                at: r.u64()?,
            },
            op::APPEND => {
                let path = path(&mut r)?;
                let n = usize::from(r.u8()?);
                if n == 0 || n > MAX_INLINE {
                    return None;
                }
                Request::Append {
                    path,
                    record: r.take(n)?,
                }
            }
            op::APPEND_BUFFER => Request::AppendBuffer {
                path: path(&mut r)?,
                len: r.u64().filter(|n| (1..=MAX_RECORD).contains(n))?,
                at: r.u64()?,
            },
            op::LIST => Request::List {
                prefix: path(&mut r)?,
                start: r.u32()?,
            },
            op::DELETE => Request::Delete {
                path: path(&mut r)?,
            },
            op::BUFFER => Request::Buffer,
            op::RELEASE => Request::Release { client: r.u32()? },
            op::SPACE => Request::Space,
            op::RECORDS => Request::Records {
                path: path(&mut r)?,
                from: r.u64()?,
                len: r.u64()?,
                at: r.u64()?,
            },
            common::ATTACH => Request::Attach { len: r.u64()? },
            common::INFO => Request::Info,
            _ => return None,
        })
    })();
    match req {
        Some(req) if r.is_empty() => Ok(req),
        _ => Err(Refused::Bad),
    }
}

/// Writes `req` into `out`; returns its length (`None` if it does not fit
/// or a field is too long).
pub fn encode(req: &Request<'_>, out: &mut [u8]) -> Option<usize> {
    let mut w = Writer::new(out);
    let path_len = |p: &[u8]| (p.len() <= MAX_CLIENT_PATH).then_some(p.len() as u8);
    let head = |w: &mut Writer<'_>, code: u8| w.bytes(&[VERSION, code]);
    match *req {
        Request::Stat { path: p } | Request::Delete { path: p } => {
            let code = if matches!(req, Request::Stat { .. }) {
                op::STAT
            } else {
                op::DELETE
            };
            head(&mut w, code)?;
            w.bytes(&[path_len(p)?])?;
            w.bytes(p)?;
        }
        Request::Read {
            path: p,
            offset,
            len,
            at,
        } => {
            head(&mut w, op::READ)?;
            w.bytes(&[path_len(p)?])?;
            w.bytes(p)?;
            w.u64(offset)?;
            w.u64(len)?;
            w.u64(at)?;
        }
        Request::Write { path: p, len, at } => {
            head(&mut w, op::WRITE)?;
            w.bytes(&[path_len(p)?])?;
            w.bytes(p)?;
            w.u64(len)?;
            w.u64(at)?;
        }
        Request::Append { path: p, record } => {
            if record.is_empty() || record.len() > MAX_INLINE {
                return None;
            }
            head(&mut w, op::APPEND)?;
            w.bytes(&[path_len(p)?])?;
            w.bytes(p)?;
            w.bytes(&[record.len() as u8])?;
            w.bytes(record)?;
        }
        Request::AppendBuffer { path: p, len, at } => {
            if !(1..=MAX_RECORD).contains(&len) {
                return None;
            }
            head(&mut w, op::APPEND_BUFFER)?;
            w.bytes(&[path_len(p)?])?;
            w.bytes(p)?;
            w.u64(len)?;
            w.u64(at)?;
        }
        Request::List { prefix, start } => {
            head(&mut w, op::LIST)?;
            w.bytes(&[path_len(prefix)?])?;
            w.bytes(prefix)?;
            w.u32(start)?;
        }
        Request::Attach { len } => {
            head(&mut w, common::ATTACH)?;
            w.u64(len)?;
        }
        Request::Buffer => head(&mut w, op::BUFFER)?,
        Request::Space => head(&mut w, op::SPACE)?,
        Request::Records {
            path: p,
            from,
            len,
            at,
        } => {
            head(&mut w, op::RECORDS)?;
            w.bytes(&[path_len(p)?])?;
            w.bytes(p)?;
            w.u64(from)?;
            w.u64(len)?;
            w.u64(at)?;
        }
        Request::Release { client } => {
            head(&mut w, op::RELEASE)?;
            w.u32(client)?;
        }
        Request::Info => head(&mut w, common::INFO)?,
    }
    Some(w.len())
}

/// `prefix/path` (or `prefix` for an empty `path` in `list`) in `out`, if
/// the result is a valid store path; returns its length.
pub fn full_path(prefix: &[u8], path: &[u8], out: &mut [u8; 104]) -> Option<usize> {
    let n = prefix.len() + 1 + path.len();
    if n > out.len() {
        return None;
    }
    out[..prefix.len()].copy_from_slice(prefix);
    out[prefix.len()] = b'/';
    out[prefix.len() + 1..n].copy_from_slice(path);
    pharos_fs::valid_path(&out[..n]).then_some(n)
}

/// A `list` reply after its status byte: count, more, and the names
/// from the `start`-th in `out[3..]`, as many as fit; returns the reply's
/// length. `names` are relative to the client's namespace. A name longer
/// than [`MAX_CLIENT_PATH`] cannot be sent, so it is skipped and not
/// counted in `start`: the listing moves past it, and a client that
/// continues from the names it has (`start += count`) sees every later
/// one (#235). `out` holds at least 3 bytes.
pub fn list_reply<'a>(
    names: impl IntoIterator<Item = &'a [u8]>,
    start: u32,
    out: &mut [u8],
) -> usize {
    let (mut at, mut count, mut more) = (3, 0u8, 0u8);
    let sendable = names
        .into_iter()
        .filter(|name| name.len() <= MAX_CLIENT_PATH);
    for name in sendable.skip(start as usize) {
        if at + 1 + name.len() > out.len() || count == u8::MAX {
            more = 1;
            break;
        }
        out[at] = name.len() as u8;
        out[at + 1..at + 1 + name.len()].copy_from_slice(name);
        at += 1 + name.len();
        count += 1;
    }
    out[1] = count;
    out[2] = more;
    at
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn requests_round_trip() {
        let reqs = [
            Request::Stat { path: b"a/b" },
            Request::Read {
                path: b"m.bin",
                offset: 7,
                len: 1 << 40,
                at: 4096,
            },
            Request::Write {
                path: b"x",
                len: 3,
                at: 0,
            },
            Request::Append {
                path: b"log",
                record: &[9; MAX_INLINE],
            },
            Request::AppendBuffer {
                path: b"ch/a/b/0",
                len: 1,
                at: 0,
            },
            Request::AppendBuffer {
                path: b"ch/a/b/0",
                len: MAX_RECORD,
                at: 1 << 20,
            },
            Request::List {
                prefix: b"",
                start: 5,
            },
            Request::Delete { path: b"old" },
            Request::Attach { len: 65536 },
            Request::Buffer,
            Request::Space,
            Request::Records {
                path: b"log",
                from: 2,
                len: 4096,
                at: 8,
            },
            Request::Release {
                client: 3 | READ_ONLY,
            },
            Request::Info,
        ];
        for req in reqs {
            let mut buf = [0u8; 256];
            let n = encode(&req, &mut buf).unwrap();
            assert_eq!(
                &buf[..2],
                &[VERSION, buf[1]],
                "{req:?} starts with the version"
            );
            assert_eq!(parse(&buf[..n]), Ok(req));
            assert!(parse(&buf[..n - 1]).is_err(), "{req:?} truncated");
            let mut long = buf;
            long[n] = 0;
            assert_eq!(parse(&long[..n + 1]), Err(Refused::Bad), "{req:?} + byte");
            let mut other = buf;
            other[0] = VERSION + 1;
            assert_eq!(parse(&other[..n]), Err(Refused::Version), "{req:?} v2");
        }
    }

    #[test]
    fn bad_requests_are_refused() {
        assert_eq!(parse(&[]), Err(Refused::Bad));
        assert_eq!(parse(&[VERSION, 0]), Err(Refused::Bad), "unknown op");
        assert_eq!(
            parse(&[VERSION, op::STAT, 200]),
            Err(Refused::Bad),
            "path length past the message"
        );
        let mut long = [0u8; 100];
        long[..3].copy_from_slice(&[VERSION, op::STAT, 81]);
        assert_eq!(parse(&long[..84]), Err(Refused::Bad), "path over 80 bytes");
        assert_eq!(
            parse(&[VERSION, op::APPEND, 1, b'a', 0]),
            Err(Refused::Bad),
            "empty record"
        );
        // APPEND_BUFFER (#380): 1 to 4,032 bytes, never 0 or one more.
        for len in [0, MAX_RECORD + 1] {
            let req = Request::AppendBuffer {
                path: b"a",
                len,
                at: 0,
            };
            assert_eq!(encode(&req, &mut [0; 256]), None, "{len} bytes");
            let mut m = std::vec![VERSION, op::APPEND_BUFFER, 1, b'a'];
            m.extend_from_slice(&len.to_le_bytes());
            m.extend_from_slice(&0u64.to_le_bytes());
            assert_eq!(parse(&m), Err(Refused::Bad), "{len} bytes parsed");
        }
        let path = [b'a'; 81];
        assert_eq!(encode(&Request::Stat { path: &path }, &mut [0; 256]), None);
        let empty = Request::Append {
            path: b"a",
            record: &[],
        };
        assert_eq!(encode(&empty, &mut [0; 256]), None);
        assert_eq!(
            encode(&Request::Stat { path: b"abc" }, &mut [0; 4]),
            None,
            "too small"
        );
        crate::fuzz(100_000, 12, |m| {
            let _ = parse(m);
        });
        // With the right version, so the fuzzer reaches the bodies.
        crate::fuzz(100_000, 12, |m| {
            let mut v = [0u8; 302];
            v[0] = VERSION;
            v[1..1 + m.len()].copy_from_slice(m);
            let _ = parse(&v[..1 + m.len()]);
        });
    }

    #[test]
    fn namespaces_paths_and_statuses() {
        assert_eq!(namespace(1), Some((&b"test"[..], false)));
        assert_eq!(namespace(1 | READ_ONLY), Some((&b"test"[..], true)));
        assert_eq!(namespace(0), Some((SYSTEM, false)), "init's own");
        assert_eq!(namespace(READ_ONLY), None, "number 0, read-only");
        assert_eq!(namespace(99), None, "unknown");
        // Each tenant's own (#378): no prefix is another's with a suffix
        // that would reach it, as the store adds `/`.
        assert_eq!(namespace(11), Some((&b"agents-1"[..], false)));
        assert_eq!(namespace(16 | READ_ONLY), Some((&b"files-3"[..], true)));
        assert_eq!(namespace(17), None);
        let n = full_path(b"agents", b"x", &mut [0u8; 104]).unwrap();
        assert_eq!(n, b"agents/x".len());
        let mut out = [0u8; 104];
        let n = full_path(b"test", b"a/b.txt", &mut out).unwrap();
        assert_eq!(&out[..n], b"test/a/b.txt");
        assert_eq!(full_path(b"test", b"../x", &mut out), None, "no escape");
        assert_eq!(full_path(b"test", b"", &mut out), None, "empty path");
        assert_eq!(full_path(b"test", b"a//b", &mut out), None);
        assert_eq!(full_path(b"test", &[b'a'; 100], &mut out), None, "too long");
        for s in [
            Status::Ok,
            Status::Version,
            Status::NoAccess,
            Status::NoBuffer,
            Status::NotFound,
            Status::NoSpace,
            Status::ReadOnly,
            Status::IoError,
            Status::Corrupt,
        ] {
            assert_eq!(Status::from_code(s as u8), s);
        }
        assert_eq!(Status::from_code(200), Status::BadRequest);
        assert_eq!(Status::NoSpace as u8, status::OWN, "own codes from 32");
    }

    #[test]
    fn a_list_moves_past_names_it_cannot_send() {
        // #235: a name over the limit sits between two that fit.
        let long = [b'x'; MAX_CLIENT_PATH + 1];
        let names: [&[u8]; 4] = [b"a", &long, b"b", b"c"];
        let mut seen = std::vec::Vec::new();
        let mut start = 0u32;
        loop {
            // Room for one short name a page.
            let mut out = [0u8; 5];
            let n = list_reply(names, start, &mut out);
            let (count, more) = (out[1], out[2]);
            let mut at = 3;
            for _ in 0..count {
                let len = usize::from(out[at]);
                seen.push(out[at + 1..at + 1 + len].to_vec());
                at += 1 + len;
            }
            assert_eq!(at, n);
            start += u32::from(count);
            if more == 0 {
                break;
            }
            assert!(count > 0, "a page with more always moves");
        }
        assert_eq!(seen, [b"a".to_vec(), b"b".to_vec(), b"c".to_vec()]);
        let mut out = [0u8; 256];
        assert_eq!(list_reply(names, 0, &mut out), 9);
        assert_eq!(&out[1..9], b"\x03\x00\x01a\x01b\x01c");
        assert_eq!(list_reply(names, 3, &mut out), 3, "past the end");
        assert_eq!(&out[1..3], [0, 0]);
    }
}
