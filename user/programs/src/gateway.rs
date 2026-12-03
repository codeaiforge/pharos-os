//! The egress gateway's decisions (gateway.md, D-035, #282), apart from
//! its I/O so the host tests reach each one: which requests a route
//! allows, the request it writes, the answer it hands back with the
//! secret stripped, and the audit details, which never carry a secret, a
//! body, or an answer.

use alloc::vec;
use alloc::vec::Vec;

use pharos_proto::gateway::{
    APPROVAL_US, Answered, BAD_REQUEST, BUSY, KEY, MAX_APPROVALS, NO_ACCESS, NOT_FOUND, OK, TLS,
    TOO_LARGE,
};
use pharos_proto::http::{self, Head};
use pharos_proto::trust::Kind;
use pharos_services::Route;

/// Most bytes of a request head the gateway writes: the request line with
/// a 256-byte path and query, `Host`, 4 fixed headers, and the secret's.
pub const MAX_HEAD: usize = 4096;

/// Checks a client's request on `route` (`None`: no such route) before
/// anything is recorded or released. In order: `NOT_FOUND`, `NO_ACCESS`
/// (not listed for this client), `BAD_REQUEST` (a path the pattern
/// refuses), `TOO_LARGE` (a body over `max_body`).
pub fn check<'r>(
    route: Option<&'r Route>,
    client: u8,
    target: &[u8],
    body_len: usize,
) -> Result<&'r Route, u8> {
    let r = route.ok_or(NOT_FOUND)?;
    if !r.clients.contains(&client) {
        return Err(NO_ACCESS);
    }
    if !http::matches(r.path.as_bytes(), target, r.query) {
        return Err(BAD_REQUEST);
    }
    if body_len > r.max_body as usize {
        return Err(TOO_LARGE);
    }
    Ok(r)
}

/// The whole request: the head, with `secret` (`prefix ‖ value`) in the
/// route's header and, if the route names a key header, `client`'s
/// idempotency `key` (#382) as the server sees it ([`server_key`]) in hex,
/// then the body.
pub fn request(
    route: &Route,
    host: &[u8],
    target: &[u8],
    secret: &[u8],
    body: &[u8],
    (client, key): (u8, Option<&[u8; KEY]>),
) -> Option<Vec<u8>> {
    let mut out = vec![0u8; MAX_HEAD + body.len()];
    let hex = key.map(|k| key_hex(&server_key(client, k)));
    let head = Head {
        method: route.method,
        target,
        host,
        headers: route.headers,
        secret: route.secret.map(|_| (route.header.0, secret)),
        key: route.key_header.zip(hex.as_ref().map(|h| &h[..])),
        body_len: body.len(),
    };
    let n = http::write_head(&head, &mut out[..MAX_HEAD])?;
    out[n..n + body.len()].copy_from_slice(body);
    out.truncate(n + body.len());
    Some(out)
}

/// Overwrites `bytes` with zeros, best effort: user programs have no
/// volatile write, so `black_box` keeps the writes from being dropped.
pub fn erase(bytes: &mut [u8]) {
    bytes.fill(0);
    core::hint::black_box(bytes);
}

/// [`erase`] over the whole allocation, spare capacity too: what a
/// `truncate` left there is gone as well (#286).
pub fn erase_vec(v: &mut Vec<u8>) {
    v.resize(v.capacity(), 0);
    erase(v);
}

/// Bytes that may hold a server's echo of the secret (the raw answer,
/// #286): erased, capacity and all, when dropped, on every path.
pub struct Wiped(pub Vec<u8>);

impl Drop for Wiped {
    fn drop(&mut self) {
        erase_vec(&mut self.0);
    }
}

/// A parsed answer, before stripping: no secret is in the gateway's
/// memory while it is made. A server's echo of it may be, so both parts
/// are erased when dropped (#286).
pub struct Parsed {
    pub http: u16,
    pub content_type: Vec<u8>,
    pub body: Vec<u8>,
}

impl Drop for Parsed {
    fn drop(&mut self) {
        erase_vec(&mut self.content_type);
        erase_vec(&mut self.body);
    }
}

/// Parses the raw answer (`complete` if the server sent `close_notify`)
/// within the route's `max_answer`; `Err` is an
/// [`http::reason`](pharos_proto::http::reason).
pub fn parse(raw: &[u8], complete: bool, route: &Route) -> Result<Parsed, u8> {
    let max = route.max_answer as usize;
    let mut body = vec![0u8; max];
    let a = http::parse_answer(raw, complete, max, &mut body)?;
    body.truncate(a.body_len);
    Ok(Parsed {
        http: a.status,
        content_type: a.content_type.to_vec(),
        body,
    })
}

/// What the client gets: the content type then the body, every
/// `prefix ‖ value` and `value` replaced by `[secret]`, at most `room`
/// bytes; a content type holding the value is dropped (and counted).
/// `None` if it does not fit, which the gateway answers as too large.
pub fn strip(p: &Parsed, prefix: &[u8], value: &[u8], room: usize) -> Option<(Vec<u8>, Answered)> {
    let tainted = http::contains(&p.content_type, value);
    let ctype: &[u8] = if tainted { b"" } else { &p.content_type };
    let mut out = vec![0u8; room];
    if ctype.len() > room {
        return None;
    }
    out[..ctype.len()].copy_from_slice(ctype);
    let (n, count) = http::strip(&p.body, prefix, value, &mut out[ctype.len()..])?;
    out.truncate(ctype.len() + n);
    let stripped = count.saturating_add(u32::from(tainted));
    Some((
        out,
        Answered {
            status: OK,
            detail: 0,
            http: p.http,
            type_len: ctype.len() as u8,
            answer_len: n as u32,
            stripped: u8::try_from(stripped).unwrap_or(u8::MAX),
            // An answer was read: the request reached the server.
            sent: true,
        },
    ))
}

/// Appends `n` in decimal (no `format!` in user programs).
pub(crate) fn number(out: &mut Vec<u8>, mut n: u64) {
    let mut digits = [0u8; 20];
    let mut i = digits.len();
    loop {
        i -= 1;
        digits[i] = b'0' + (n % 10) as u8;
        n /= 10;
        if n == 0 {
            break;
        }
    }
    out.extend_from_slice(&digits[i..]);
}

fn cut(mut d: Vec<u8>) -> Vec<u8> {
    d.truncate(pharos_proto::audit::MAX_DETAIL);
    d
}

/// The vault's record of a release (gateway.md, Audit): `release <route
/// or its index>[ secret <name>][ status <n>]`, cut to the audit limit, as
/// two 32-byte names and a status would pass it and be refused, leaving
/// every release of that route `NO_AUDIT` (M6.2 review). The end is
/// what is cut, a refusal's status first; its outcome still says refused.
pub fn release_detail(
    route: Result<&[u8], u8>,
    secret: Option<&[u8]>,
    status: Option<u8>,
) -> Vec<u8> {
    let mut d = Vec::with_capacity(80);
    d.extend_from_slice(b"release ");
    match route {
        Ok(name) => d.extend_from_slice(name),
        Err(index) => number(&mut d, index.into()),
    }
    if let Some(name) = secret {
        d.extend_from_slice(b" secret ");
        d.extend_from_slice(name);
    }
    if let Some(s) = status {
        d.extend_from_slice(b" status ");
        number(&mut d, s.into());
    }
    cut(d)
}

/// The intent's detail: `c<client> <method> <body length> <hash> <route><path>`,
/// where the hash is the first 8 bytes of SHA-256 over the whole target
/// (path and query), a zero byte, and the body, in hex. Everything before
/// the route fits in the audit limit with any route name (#290, M6.2
/// review R-8), so the stored intent always identifies the target and the
/// body; only the path, last, is cut. A route name has no `/`, and a path
/// starts with one.
pub fn intent_detail(client: u8, route: &Route, target: &[u8], body: &[u8]) -> Vec<u8> {
    let path = target.split(|b| *b == b'?').next().unwrap_or(target);
    let mut d = Vec::with_capacity(128);
    d.push(b'c');
    number(&mut d, client.into());
    d.push(b' ');
    d.extend_from_slice(route.method.as_bytes());
    d.push(b' ');
    number(&mut d, body.len() as u64);
    d.push(b' ');
    let hash = pharos_crypto::sha256(&[target, &[0], body]);
    for b in &hash[..8] {
        d.extend_from_slice(&[hex(b >> 4), hex(b & 15)]);
    }
    d.push(b' ');
    d.extend_from_slice(route.name.as_bytes());
    d.extend_from_slice(path);
    cut(d)
}

fn hex(n: u8) -> u8 {
    b"0123456789abcdef"[usize::from(n)]
}

/// Malformed requests the gateway and the vault each record at once, then
/// one every [`MALFORMED_EVERY_US`] (#291, M6.2 review R-9); the others
/// are counted in the next record.
pub const MALFORMED_BURST: u64 = 4;
pub const MALFORMED_EVERY_US: u64 = 10_000_000;

/// The detail of a malformed request's record: the client's badge, why
/// (`bad` or `version`), and how many were not recorded since the last.
pub fn malformed_detail(badge: u32, why: pharos_proto::Refused, unrecorded: u64) -> Vec<u8> {
    let mut d = Vec::with_capacity(48);
    d.extend_from_slice(b"malformed c");
    number(&mut d, badge.into());
    d.extend_from_slice(match why {
        pharos_proto::Refused::Bad => b" bad",
        pharos_proto::Refused::Version => b" version",
    });
    if unrecorded > 0 {
        d.extend_from_slice(b" +");
        number(&mut d, unrecorded);
        d.extend_from_slice(b" unrecorded");
    }
    d
}

/// A refusal's detail, before anything was sent: the client, the route's
/// name as asked (a valid route name, whether or not the table has it),
/// and the status.
pub fn refusal_detail(client: u8, route: &[u8], status: u8) -> Vec<u8> {
    let mut d = Vec::with_capacity(64);
    d.push(b'c');
    number(&mut d, client.into());
    d.push(b' ');
    d.extend_from_slice(route);
    d.extend_from_slice(b" status ");
    number(&mut d, status.into());
    cut(d)
}

/// The outcome's detail: `status <s> [sent] [detail <d>] http <h> answer
/// <n> stripped <k>`. `sent` marks a request the server may have acted on,
/// whatever the status (#293, M6.2 review R-11); it comes early, so the
/// cut to the audit limit never drops it.
pub fn outcome_detail(a: &Answered) -> Vec<u8> {
    let mut d = Vec::with_capacity(64);
    d.extend_from_slice(b"status ");
    number(&mut d, a.status.into());
    if a.sent {
        d.extend_from_slice(b" sent");
    }
    if a.detail != 0 {
        d.extend_from_slice(b" detail ");
        number(&mut d, a.detail.into());
    }
    d.extend_from_slice(b" http ");
    number(&mut d, a.http.into());
    d.extend_from_slice(b" answer ");
    number(&mut d, a.answer_len.into());
    d.extend_from_slice(b" stripped ");
    number(&mut d, a.stripped.into());
    cut(d)
}

/// The runtime's outcome detail for a gateway request (#293): `status <s>
/// [sent][ unknown]`, the gateway's status, its `sent` mark, and, since
/// #382, `unknown` for a request that may have reached the server with no
/// answer from it ([`unknown`]), in place of #375's bare `status 9 sent`.
pub fn runtime_outcome_detail(a: &Answered) -> Vec<u8> {
    let mut d = Vec::with_capacity(24);
    d.extend_from_slice(b"status ");
    number(&mut d, a.status.into());
    if a.sent {
        d.extend_from_slice(b" sent");
    }
    if unknown(a) {
        d.extend_from_slice(b" unknown");
    }
    d
}

/// Whether `a` leaves the request's outcome unknown (#382, tenants.md):
/// it may have reached the server (`sent`), and no HTTP status came back
/// from it (on `TLS`, `http` is the TLS service's reason, not the
/// server's). No answer from the gateway at all ([`unanswered`]) is one.
pub fn unknown(a: &Answered) -> bool {
    a.sent && (a.http == 0 || a.status == TLS)
}

/// Whether the runtime keeps a request's key begun after answer `a`
/// (#382): an answer from the server ends it, and so does a refusal before
/// sending, unless the request was the approved `retry` of an earlier one
/// whose outcome is still unknown: what this one did not send says nothing
/// of that one.
pub fn keeps(a: &Answered, retry: bool) -> bool {
    unknown(a) || (retry && !a.sent)
}

/// What the runtime asks before it sends a request (#326, #382), from the
/// approvers it `need`s (the route's mark or the manifest's), whether the
/// route is `keyed`, and whether the request's key is `begun`: a request
/// whose key is begun went before with an unknown outcome, so it is a
/// retry, asked as one of at least one approver even on an unmarked route;
/// else a marked request is asked as itself, and an unmarked one is not.
pub fn ask_first(need: u8, keyed: bool, begun: bool) -> Option<(Kind, u8)> {
    match (begun && (keyed || need > 0), need) {
        (true, n) => Some((Kind::Retry, n.max(1))),
        (false, 0) => None,
        (false, n) => Some((Kind::Https, n)),
    }
}

/// `MARK`'s keys byte for `route` (#382): [`KEYED`](pharos_proto::gateway::KEYED)
/// when the runtime keys its requests (keyed or marked), and
/// [`KEY_SENT`](pharos_proto::gateway::KEY_SENT) when the gateway passes
/// the key to the server in the route's header.
pub fn mark_keys(route: &Route) -> u8 {
    use pharos_proto::gateway::{KEY_SENT, KEYED};
    let keyed = route.keyed || route.approve.count() > 0;
    (if keyed { KEYED } else { 0 })
        | (if keyed && route.key_header.is_some() {
            KEY_SENT
        } else {
            0
        })
}

/// The kind a retry is asked as (#382): [`Kind::RetryNoKey`] when the
/// server never receives the key, so it cannot tell the retry from a new
/// request and may act twice; the person is told so.
pub fn retry_kind(key_sent: bool) -> Kind {
    if key_sent {
        Kind::Retry
    } else {
        Kind::RetryNoKey
    }
}

/// The agent's answer while a retry's ask is open (#382): `UNKNOWN` in
/// place of `PENDING`, as the request was not sent and its earlier
/// outcome is still unknown; an approved retry goes on, and a refusal is
/// the ask's.
pub fn retry_answer(asked: Result<(), u8>) -> Result<(), u8> {
    asked.map_err(|e| match e {
        pharos_proto::agents::PENDING => pharos_proto::gateway::UNKNOWN,
        other => other,
    })
}

/// The runtime's idempotency key for a request (#382, tenants.md): the
/// first 16 bytes of SHA-256 over its tenant, its task, and the SHA-256
/// of its approved bytes ([`approved_bytes`]). The tenant is the runtime's
/// tenant number, which it knows from its argument (it does not know the
/// tenant's name), and the task is little-endian.
pub fn key(tenant: u8, task: u32, approved: &[u8]) -> [u8; KEY] {
    let digest = pharos_crypto::sha256(&[approved]);
    let whole = pharos_crypto::sha256(&[&[tenant], &task.to_le_bytes(), &digest]);
    let mut k = [0u8; KEY];
    k.copy_from_slice(&whole[..KEY]);
    k
}

/// The key the server sees for gateway client `client`'s idempotency key
/// `key` (M6.10 review R5): the first [`KEY`] bytes of SHA-256 over the
/// client and the key, so a client cannot present a key another client
/// sent and have the server take its request as that one's repeat. The
/// same client's same key is the same, so a retry is still one.
pub fn server_key(client: u8, key: &[u8; KEY]) -> [u8; KEY] {
    let whole = pharos_crypto::sha256(&[&[client], key]);
    let mut k = [0u8; KEY];
    k.copy_from_slice(&whole[..KEY]);
    k
}

/// A key in lowercase hex, as the gateway passes it to the server.
pub fn key_hex(key: &[u8; KEY]) -> [u8; 2 * KEY] {
    let mut out = [0u8; 2 * KEY];
    for (i, b) in key.iter().enumerate() {
        out[2 * i] = hex(b >> 4);
        out[2 * i + 1] = hex(b & 15);
    }
    out
}

/// The runtime's `https` intent detail (#382): the route, and for a keyed
/// request ` key <16 hex>`, the key's first 8 bytes (at most 53 bytes).
pub fn runtime_intent_detail(route: &[u8], key: Option<&[u8; KEY]>) -> Vec<u8> {
    let mut d = Vec::from(route);
    if let Some(k) = key {
        d.extend_from_slice(b" key ");
        d.extend_from_slice(&key_hex(k)[..16]);
    }
    cut(d)
}

/// What the runtime records when the gateway did not answer within its
/// wait (#375): `INTERNAL`, marked `sent`. The gateway may have begun
/// writing the request, so the server may have acted on it: the outcome
/// is unknown (`status 9 sent unknown` since #382), never recorded as a
/// request that did not leave.
pub fn unanswered() -> Answered {
    Answered {
        status: pharos_proto::status::INTERNAL,
        sent: true,
        ..Answered::default()
    }
}

/// The approvals `trust` sent (#325, approval.md): each lets one request
/// on its route, whose approved bytes have its digest, be sent once within
/// [`APPROVAL_US`], by the client it names (#331). At most
/// [`MAX_APPROVALS`] for each client (M6.10 review R3).
#[derive(Default)]
pub struct Approvals {
    held: Vec<Approval>,
}

struct Approval {
    route: u8,
    client: u8,
    approvers: u8,
    digest: [u8; 32],
    until: u64,
}

impl Approvals {
    /// Whether an approval on `route` (`None`: no such route) for
    /// `client` could be kept now: `NOT_FOUND` for no route or one that
    /// does not list `client` (M6.10 review R3), `BUSY` with
    /// [`MAX_APPROVALS`] held for that client (another client's never
    /// count, M6.10 review R3), else `OK`. A route the table does not mark
    /// may be marked by an agent's manifest (`approve`, M6.4 review F4), so
    /// it takes approvals too, though its requests need none here. Keeps
    /// nothing.
    pub fn room(&mut self, route: Option<(u8, &Route)>, client: u8, now: u64) -> u8 {
        self.held.retain(|a| a.until > now);
        let held = self.held.iter().filter(|a| a.client == client).count();
        match route {
            // One the route does not list could never use it (R3).
            Some((_, r)) if !r.clients.contains(&client) => NOT_FOUND,
            Some(_) if held >= MAX_APPROVALS => BUSY,
            Some(_) => OK,
            None => NOT_FOUND,
        }
    }

    /// Keeps an approval of request bytes with `digest` on `route` by
    /// `approvers` people, for `client` to use, if [`Self::room`] allows;
    /// its status. One for the same route, bytes, and client replaces it,
    /// so one decision never leaves two uses (M6.4 review F2); another
    /// client's stays (M6.10 review R3).
    pub fn add(
        &mut self,
        route: Option<(u8, &Route)>,
        client: u8,
        approvers: u8,
        digest: [u8; 32],
        now: u64,
    ) -> u8 {
        if let Some((route, _)) = route {
            self.held
                .retain(|a| !(a.route == route && a.client == client && a.digest == digest));
        }
        let status = self.room(route, client, now);
        if let (OK, Some((route, _))) = (status, route) {
            self.held.push(Approval {
                route,
                client,
                approvers,
                digest,
                until: now + APPROVAL_US,
            });
        }
        status
    }

    /// Whether `client`'s request on route `route` (`r`) whose approved
    /// bytes have `digest` may go: a route not marked always may; a marked
    /// one only with an unused, unexpired approval of that digest by at
    /// least its mark's approvers, given for `client` (M6.4 review F10,
    /// #331), which this uses up.
    pub fn take(&mut self, client: u8, route: u8, r: &Route, digest: &[u8; 32], now: u64) -> bool {
        let need = r.approve.count();
        if need == 0 {
            return true;
        }
        self.held.retain(|a| a.until > now);
        let found = self.held.iter().position(|a| {
            a.route == route && a.client == client && a.approvers >= need && &a.digest == digest
        });
        found.map(|i| self.held.remove(i)).is_some()
    }
}

/// A request's approved bytes: `route ‖ 0 ‖ target ‖ 0 ‖ body`, which
/// `trust` showed and hashed (approval.md, "What is approved").
pub fn approved_bytes(route: &[u8], target: &[u8], body: &[u8]) -> Vec<u8> {
    [route, &[0], target, &[0], body].concat()
}

/// The record of an approval used, before the request's intent:
/// `approved <route> <8 hex>`.
pub fn approved_detail(route: &[u8], digest: &[u8; 32]) -> Vec<u8> {
    let mut d = Vec::with_capacity(64);
    d.extend_from_slice(b"approved ");
    d.extend_from_slice(route);
    d.push(b' ');
    d.extend_from_slice(&crate::approval::hex8(digest));
    cut(d)
}

/// The record of an approval kept: `approval <route> <8 hex> by <k> for
/// c<client>` (#331).
pub fn approval_detail(route: &[u8], digest: &[u8; 32], approvers: u8, client: u8) -> Vec<u8> {
    let mut d = Vec::with_capacity(64);
    d.extend_from_slice(b"approval ");
    d.extend_from_slice(route);
    d.push(b' ');
    d.extend_from_slice(&crate::approval::hex8(digest));
    d.extend_from_slice(b" by ");
    number(&mut d, approvers.into());
    d.extend_from_slice(b" for c");
    number(&mut d, client.into());
    cut(d)
}

/// How long a client keeps offering its `ATTACH` (#374).
pub const ATTACH_US: u64 = 100_000;
/// How long it pauses between offers.
pub const ATTACH_EVERY_US: u64 = 10_000;

/// Offers an `ATTACH` (`offer`: a non-blocking send, true if taken) until
/// it is taken, pausing [`ATTACH_EVERY_US`] with `pause` between offers,
/// for at most [`ATTACH_US`] (#374). A non-blocking send reaches only a
/// gateway waiting in `receive`, and one that has just answered the
/// client's `INFO` may not be back there yet; a busy or hung gateway
/// holds the client no longer than the bound.
pub fn attach_within(mut offer: impl FnMut() -> bool, mut pause: impl FnMut(u64)) -> bool {
    let mut waited = 0;
    loop {
        if offer() {
            return true;
        }
        if waited >= ATTACH_US {
            return false;
        }
        pause(ATTACH_EVERY_US);
        waited += ATTACH_EVERY_US;
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn an_attach_is_offered_again_until_taken_within_its_bound() {
        // A gateway back in `receive` at the third offer takes it (#374):
        // the runtime offered once and had no gateway.
        let (mut offers, mut paused) = (0, 0);
        let taken = super::attach_within(
            || {
                offers += 1;
                offers == 3
            },
            |us| paused += us,
        );
        assert!(taken);
        assert_eq!((offers, paused), (3, 2 * super::ATTACH_EVERY_US));
        // One never back gives up at the bound.
        let (mut offers, mut paused) = (0, 0);
        let never = super::attach_within(
            || {
                offers += 1;
                false
            },
            |us| paused += us,
        );
        assert!(!never);
        assert_eq!(paused, super::ATTACH_US);
        assert_eq!(offers, super::ATTACH_US / super::ATTACH_EVERY_US + 1);
    }

    #[test]
    fn an_approval_lets_one_request_with_its_bytes_go_once() {
        use pharos_services::Approve;
        let one = Route {
            approve: Approve::One,
            quiet: false,
            ..ROUTE
        };
        let two = Route {
            approve: Approve::Two,
            quiet: false,
            ..ROUTE
        };
        let d = crate::approval::digest(&approved_bytes(b"issues", b"/x", b"body"));
        let other = crate::approval::digest(&approved_bytes(b"issues", b"/x", b"bodY"));
        let mut a = Approvals::default();
        // Not marked: always; marked: never without an approval.
        assert!(a.take(1, 0, &ROUTE, &d, 0));
        assert!(!a.take(1, 0, &one, &d, 0));
        assert_eq!(a.add(None, 1, 1, d, 0), NOT_FOUND);
        // A route the table does not mark takes one (review F4); its
        // requests go without, and leave it unused.
        assert_eq!(a.add(Some((0, &ROUTE)), 1, 1, d, 0), OK, "not marked");
        assert!(a.take(1, 0, &ROUTE, &d, 0));
        // The same bytes approved again replace the first (review F2).
        assert_eq!(a.add(Some((0, &one)), 1, 1, d, 0), OK);
        assert_eq!(a.add(Some((0, &one)), 1, 1, d, 0), OK);
        assert!(!a.take(1, 0, &one, &other, 1), "other bytes");
        assert!(!a.take(1, 1, &one, &d, 1), "another route");
        assert!(a.take(1, 0, &one, &d, 1));
        assert!(
            !a.take(1, 0, &one, &d, 2),
            "used once, though approved twice"
        );
        // Only by the client it was given for (M6.4 review F10, #331).
        assert_eq!(a.add(Some((0, &one)), 1, 1, d, 0), OK);
        assert!(!a.take(2, 0, &one, &d, 1), "another client");
        assert!(a.take(1, 0, &one, &d, 1), "still the runtime's");
        // Fewer approvers than the mark.
        assert_eq!(a.add(Some((0, &two)), 1, 1, d, 0), OK);
        assert!(!a.take(1, 0, &two, &d, 1));
        // Expired.
        assert_eq!(a.add(Some((0, &one)), 1, 1, d, 0), OK);
        assert!(!a.take(1, 0, &one, &d, APPROVAL_US));
        // At most MAX_APPROVALS (the one for `two` expired too).
        for i in 0..=MAX_APPROVALS {
            let want = if i < MAX_APPROVALS { OK } else { BUSY };
            assert_eq!(
                a.add(Some((0, &one)), 1, 1, [i as u8; 32], APPROVAL_US),
                want
            );
        }
        // Per client (M6.10 review R3): another's full room is not this
        // one's, and its approval of the same bytes does not replace this.
        let shared = Route {
            clients: &[1, 4, 5],
            ..one
        };
        let s = Some((0, &shared));
        assert_eq!(a.add(s, 4, 1, d, APPROVAL_US), OK);
        assert_eq!(a.room(s, 4, APPROVAL_US), OK);
        assert_eq!(a.room(s, 1, APPROVAL_US), BUSY);
        assert_eq!(a.add(s, 1, 1, d, APPROVAL_US), BUSY);
        assert!(a.take(4, 0, &shared, &d, APPROVAL_US), "client 4's kept");
        assert_eq!(a.add(s, 4, 1, d, APPROVAL_US), OK);
        assert_eq!(a.add(s, 5, 1, d, APPROVAL_US), OK);
        assert!(
            a.take(4, 0, &shared, &d, APPROVAL_US),
            "not replaced by 5's"
        );
        assert!(a.take(5, 0, &shared, &d, APPROVAL_US));
        // A client the route does not list gets none.
        assert_eq!(a.room(Some((0, &one)), 4, APPROVAL_US), NOT_FOUND);
        assert_eq!(a.add(Some((0, &one)), 4, 1, d, APPROVAL_US), NOT_FOUND);
        assert!(!a.take(4, 0, &one, &d, APPROVAL_US));
        assert_eq!(
            &approval_detail(b"issues", &d, 1, 1)[..16],
            b"approval issues "
        );
        assert!(approval_detail(b"issues", &d, 1, 1).ends_with(b" by 1 for c1"));
    }

    #[test]
    fn the_approvable_size_agrees_with_trusts() {
        assert_eq!(
            pharos_services::MAX_APPROVABLE,
            pharos_proto::trust::MAX_PAYLOAD
        );
        assert_eq!(
            usize::from(pharos_services::GATEWAY_TRUST),
            pharos_services::GATEWAY_CLIENTS as usize + 1
        );
    }

    use super::*;

    #[test]
    fn erase_vec_clears_what_truncate_left() {
        // As `parse` leaves a body: written to its limit, then cut (#286).
        let mut v = vec![0xaa_u8; 64];
        v.truncate(10);
        let cap = v.capacity();
        erase_vec(&mut v);
        assert_eq!(v.len(), cap, "the spare capacity is erased too");
        assert!(v.iter().all(|&b| b == 0));
    }

    #[test]
    fn a_key_names_the_tenant_the_task_and_the_approved_bytes() {
        // #382, tenants.md: 16 bytes of SHA-256(tenant ‖ task ‖
        // SHA-256(approved bytes)).
        let bytes = approved_bytes(b"once", b"/once", b"{\"k\":1}");
        let inner = pharos_crypto::sha256(&[&bytes]);
        let whole = pharos_crypto::sha256(&[&[0], &2u32.to_le_bytes(), &inner]);
        let k = key(0, 2, &bytes);
        assert_eq!(k[..], whole[..KEY]);
        // Each part changes it.
        assert_ne!(key(1, 2, &bytes), k, "another tenant");
        assert_ne!(key(0, 3, &bytes), k, "another task");
        let other = approved_bytes(b"once", b"/once", b"{\"k\":2}");
        assert_ne!(key(0, 2, &other), k, "other bytes");
        let route = approved_bytes(b"post", b"/once", b"{\"k\":1}");
        assert_ne!(key(0, 2, &route), k, "another route");
        // The same request in the same task shares it.
        assert_eq!(key(0, 2, &bytes), k);
        let hex = key_hex(&[0x0f; KEY]);
        assert_eq!(&hex[..], "0f".repeat(KEY).as_bytes());
        // Named in the runtime's intent, by its first 8 bytes.
        let d = runtime_intent_detail(b"once", Some(&[0xab; KEY]));
        assert_eq!(d, b"once key abababababababab");
        assert_eq!(runtime_intent_detail(b"items", None), b"items");
        let longest = runtime_intent_detail(&[b'n'; 32], Some(&k));
        assert_eq!(longest.len(), 32 + 5 + 16);
    }

    #[test]
    fn only_an_answer_from_the_server_or_a_request_never_sent_ends_a_key() {
        use pharos_proto::gateway::{ANSWER, NO_SECRET, NOT_APPROVED, TIMEOUT};
        let answered = |status, http| Answered {
            status,
            http,
            sent: true,
            ..Answered::default()
        };
        // An HTTP status from the server, whatever it is, or a failure
        // after it was read: known.
        for a in [answered(OK, 201), answered(OK, 503), answered(ANSWER, 200)] {
            assert!(!unknown(&a), "{a:?}");
            assert!(!keeps(&a, false) && !keeps(&a, true), "{a:?}");
        }
        // No answer within the runtime's wait, or a failure marked sent
        // with no HTTP status: unknown, kept, and recorded so.
        let tls = Answered {
            status: TLS,
            detail: 3,
            http: 5,
            sent: true,
            ..Answered::default()
        };
        for a in [unanswered(), answered(ANSWER, 0), answered(TIMEOUT, 0), tls] {
            assert!(unknown(&a), "{a:?}");
            assert!(keeps(&a, false) && keeps(&a, true), "{a:?}");
            assert!(runtime_outcome_detail(&a).ends_with(b" sent unknown"));
        }
        // A refusal before sending: the request did not leave, so its key
        // ends, unless it was the retry of one whose outcome is unknown.
        for status in [NOT_APPROVED, NO_SECRET, BUSY] {
            let a = Answered {
                status,
                ..Answered::default()
            };
            assert!(!unknown(&a));
            assert!(!keeps(&a, false), "{status}");
            assert!(keeps(&a, true), "{status}");
        }
    }

    #[test]
    fn a_repeat_of_an_unknown_outcome_is_asked_as_a_retry() {
        use pharos_proto::agents::{PENDING, REFUSED};
        use pharos_proto::gateway::UNKNOWN;
        // #382: begun, keyed or marked: a retry, of one approver at least.
        assert_eq!(ask_first(0, true, true), Some((Kind::Retry, 1)));
        assert_eq!(ask_first(1, false, true), Some((Kind::Retry, 1)));
        assert_eq!(ask_first(2, true, true), Some((Kind::Retry, 2)));
        // Not begun: as before #382.
        assert_eq!(ask_first(0, true, false), None);
        assert_eq!(ask_first(0, false, false), None);
        assert_eq!(ask_first(2, false, false), Some((Kind::Https, 2)));
        // While asked, the repeat is UNKNOWN and not sent; a yes sends it;
        // a no, no answer, or another call stays the ask's.
        assert_eq!(retry_answer(Err(PENDING)), Err(UNKNOWN));
        assert_eq!(retry_answer(Ok(())), Ok(()));
        assert_eq!(retry_answer(Err(REFUSED)), Err(REFUSED));
        assert_eq!(retry_answer(Err(BUSY)), Err(BUSY));
    }

    #[test]
    fn a_release_record_always_fits() {
        assert_eq!(
            release_detail(Ok(b"items"), Some(b"test-token"), None),
            b"release items secret test-token"
        );
        assert_eq!(release_detail(Err(9), None, Some(7)), b"release 9 status 7");
        let long = [b'a'; 32];
        let d = release_detail(Ok(&long), Some(&long), Some(40));
        assert!(d.len() <= pharos_proto::audit::MAX_DETAIL && d.starts_with(b"release aaaa"));
    }

    const ROUTE: Route = Route {
        name: "issues",
        dest: 0,
        method: "POST",
        path: "/repos/*/issues",
        query: false,
        secret: Some("github-token"),
        header: ("Authorization", "Bearer "),
        headers: &[("Accept", "application/json")],
        max_body: 100,
        max_answer: 200,
        clients: &[1],
        approve: pharos_services::Approve::None,
        quiet: false,
        keyed: false,
        key_header: None,
    };

    #[test]
    fn each_refusal_comes_in_order() {
        assert_eq!(check(None, 1, b"/repos/a/issues", 0).err(), Some(NOT_FOUND));
        assert_eq!(
            check(Some(&ROUTE), 2, b"/repos/a/issues", 0).err(),
            Some(NO_ACCESS)
        );
        assert_eq!(
            check(Some(&ROUTE), 1, b"/repos/a/b/issues", 0).err(),
            Some(BAD_REQUEST)
        );
        assert_eq!(
            check(Some(&ROUTE), 1, b"/repos/a/issues?x=1", 0).err(),
            Some(BAD_REQUEST)
        );
        assert_eq!(
            check(Some(&ROUTE), 1, b"/repos/a/issues", 101).err(),
            Some(TOO_LARGE)
        );
        assert!(check(Some(&ROUTE), 1, b"/repos/a/issues", 100).is_ok());
    }

    #[test]
    fn the_request_carries_the_secret_and_the_body() {
        let r = request(
            &ROUTE,
            b"api.test",
            b"/repos/a/issues",
            b"Bearer tok",
            b"{}",
            (1, None),
        )
        .unwrap();
        let text = core::str::from_utf8(&r).unwrap();
        assert!(text.starts_with("POST /repos/a/issues HTTP/1.1\r\nHost: api.test\r\n"));
        assert!(text.contains("\r\nAuthorization: Bearer tok\r\n"));
        assert!(text.contains("\r\nContent-Length: 2\r\n"));
        assert!(text.ends_with("\r\n\r\n{}"));
        let open = Route {
            secret: None,
            header: ("", ""),
            ..ROUTE
        };
        let r = request(&open, b"api.test", b"/repos/a/issues", b"", b"", (1, None)).unwrap();
        assert!(!r.windows(13).any(|w| w == b"Authorization"));
        // The runtime's key, in hex, in the route's key header (#382);
        // none without a header, or without a key.
        let keyed = Route {
            keyed: true,
            key_header: Some("Idempotency-Key"),
            ..ROUTE
        };
        let k = [0xab; KEY];
        let with = |route: &Route, client, key| {
            let r = request(
                route,
                b"api.test",
                b"/repos/a/issues",
                b"",
                b"",
                (client, key),
            );
            alloc::string::String::from_utf8(r.unwrap()).unwrap()
        };
        // Not the runtime's key as it is, but the client's (M6.10 review
        // R5): one client cannot present another's.
        let hex = |c| alloc::string::String::from_utf8(key_hex(&server_key(c, &k)).to_vec());
        let want = |c| std::format!("\r\nIdempotency-Key: {}\r\n", hex(c).unwrap());
        assert!(with(&keyed, 1, Some(&k)).contains(&want(1)));
        assert!(with(&keyed, 4, Some(&k)).contains(&want(4)));
        assert!(!with(&keyed, 1, Some(&k)).contains(&"ab".repeat(KEY)));
        assert_ne!(server_key(1, &k), server_key(4, &k));
        assert_ne!(server_key(1, &k), k);
        assert_eq!(server_key(1, &k), server_key(1, &k), "a retry is one");
        assert_eq!(
            server_key(1, &k)[..],
            pharos_crypto::sha256(&[&[1], &k])[..KEY],
        );
        assert!(!with(&keyed, 1, None).contains("Idempotency-Key"));
        assert!(!with(&ROUTE, 1, Some(&k)).contains("Idempotency-Key"));
        let mut secret = *b"Bearer tok";
        erase(&mut secret);
        assert_eq!(secret, [0; 10]);
    }

    #[test]
    fn the_answer_is_stripped_and_its_type_dropped_if_tainted() {
        let raw = b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 27\r\n\r\nyou sent: Bearer tok3n, ok.";
        let p = parse(raw, false, &ROUTE).unwrap();
        let (out, a) = strip(&p, b"Bearer ", b"tok3n", 4096).unwrap();
        assert_eq!(&out[..10], b"text/plain");
        assert_eq!(&out[10..], b"you sent: [secret], ok.");
        assert_eq!(
            (a.http, a.type_len, a.answer_len, a.stripped),
            (200, 10, 23, 1)
        );
        let raw = b"HTTP/1.1 200 OK\r\nContent-Type: x/tok3n\r\nContent-Length: 2\r\n\r\nok";
        let p = parse(raw, false, &ROUTE).unwrap();
        let (out, a) = strip(&p, b"Bearer ", b"tok3n", 4096).unwrap();
        assert_eq!((out.as_slice(), a.type_len, a.stripped), (&b"ok"[..], 0, 1));
        assert!(strip(&p, b"", b"tok3n", 1).is_none(), "no room");
        let big = b"HTTP/1.1 200 OK\r\nContent-Length: 201\r\n\r\n";
        assert_eq!(
            parse(big, true, &ROUTE).err(),
            Some(http::reason::TOO_LARGE)
        );
    }

    #[test]
    fn a_malformed_requests_record_says_who_why_and_how_many_more() {
        use pharos_proto::Refused;
        assert_eq!(malformed_detail(1, Refused::Bad, 0), b"malformed c1 bad");
        assert_eq!(
            malformed_detail(4_294_967_295, Refused::Version, 18_446_744_073_709_551_615),
            b"malformed c4294967295 version +18446744073709551615 unrecorded"
        );
        assert!(
            malformed_detail(u32::MAX, Refused::Version, u64::MAX).len()
                <= pharos_proto::audit::MAX_DETAIL
        );
    }

    #[test]
    fn details_name_no_secret_and_fit_the_trail() {
        let d = intent_detail(1, &ROUTE, b"/repos/pharos/issues", b"{\"title\":\"x\"}");
        let text = core::str::from_utf8(&d).unwrap();
        assert!(text.starts_with("c1 POST 13 "), "{text}");
        assert!(text.ends_with(" issues/repos/pharos/issues"), "{text}");
        // The longest route name, method, and body length (#290): the hash
        // is whole, and only the path is cut.
        let name: &'static str = std::string::String::leak("n".repeat(32));
        let worst = Route {
            name,
            method: "PATCH",
            ..ROUTE
        };
        let long = [b"/repos/".as_slice(), &[b'a'; 200], b"/issues?q=1"].concat();
        let body = std::vec![b'x'; 60 * 1024];
        let d = intent_detail(2, &worst, &long, &body);
        assert_eq!(d.len(), pharos_proto::audit::MAX_DETAIL);
        let hash = pharos_crypto::sha256(&[&long, &[0], &body]);
        let hex: std::string::String = hash[..8].iter().map(|b| std::format!("{b:02x}")).collect();
        let want = std::format!("c2 PATCH 61440 {hex} {name}");
        assert_eq!(core::str::from_utf8(&d).unwrap(), want, "fits exactly");
        // Targets differing only past the cut, or in the query, differ.
        let other = [&long[..long.len() - 1], b"2"].concat();
        assert_ne!(intent_detail(2, &worst, &other, &body), d);
        assert_eq!(
            refusal_detail(2, b"issues", NO_ACCESS),
            b"c2 issues status 3"
        );
        assert_eq!(refusal_detail(1, b"other", NOT_FOUND), b"c1 other status 7");
        let a = Answered {
            status: OK,
            http: 201,
            answer_len: 40,
            stripped: 2,
            sent: true,
            ..Answered::default()
        };
        assert_eq!(
            outcome_detail(&a),
            b"status 0 sent http 201 answer 40 stripped 2"
        );
        assert_eq!(runtime_outcome_detail(&a), b"status 0 sent");
        // #293: the server acted (`post` created an item) but the answer
        // was refused, the outcome failed: the mark says it was sent.
        let gzip = Answered {
            status: pharos_proto::gateway::ANSWER,
            detail: http::reason::ENCODED,
            sent: true,
            ..Answered::default()
        };
        assert_eq!(
            outcome_detail(&gzip),
            b"status 42 sent detail 3 http 0 answer 0 stripped 0"
        );
        let unsent = Answered {
            status: pharos_proto::gateway::NO_SECRET,
            ..Answered::default()
        };
        assert_eq!(
            outcome_detail(&unsent),
            b"status 40 http 0 answer 0 stripped 0"
        );
        assert_eq!(runtime_outcome_detail(&unsent), b"status 40");
        // #375: no answer within the wait is an unknown outcome, marked
        // sent, not a request that did not leave; since #382 it says so.
        assert_eq!(
            runtime_outcome_detail(&unanswered()),
            b"status 9 sent unknown"
        );
        assert_eq!(runtime_outcome_detail(&gzip), b"status 42 sent unknown");
        // Every field at its widest: cut, but the mark kept.
        let widest = Answered {
            status: u8::MAX,
            detail: u8::MAX,
            http: u16::MAX,
            type_len: u8::MAX,
            answer_len: u32::MAX,
            stripped: u8::MAX,
            sent: true,
        };
        let d = outcome_detail(&widest);
        assert_eq!(d.len(), pharos_proto::audit::MAX_DETAIL);
        assert!(d.starts_with(b"status 255 sent detail 255"));
    }

    #[test]
    fn fuzzed_routes_agree_with_the_gateways_http() {
        // #283: `pharos_services` checks routes with its own copy of the
        // HTTP rules (it has no dependencies); fuzzed patterns and headers
        // must be accepted there exactly when `pharos_proto::http` would,
        // and a route it accepts always gives a request head.
        use pharos_services::check_routes;
        const ALPHABET: &[u8] = b"/a*.%-~ :\r\nHostAccept";
        let mut x = 0x510e_527f_ade6_82d1u64;
        let mut next = move || {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            x
        };
        let mut accepted = 0;
        for _ in 0..50_000 {
            let pick = next();
            let mut word = |n: u64| -> &'static str {
                let len = (next() % n) as usize;
                let bytes: Vec<u8> = (0..len)
                    .map(|_| ALPHABET[(next() % ALPHABET.len() as u64) as usize])
                    .collect();
                alloc::boxed::Box::leak(
                    alloc::string::String::from_utf8(bytes)
                        .unwrap()
                        .into_boxed_str(),
                )
            };
            let path: &'static str =
                alloc::boxed::Box::leak([&"/"[..], word(12)].concat().into_boxed_str());
            // Whole names half the time, so reserved ones come often.
            const NAMES: [&str; 9] = [
                "Host",
                "content-length",
                "Connection",
                "Accept-Encoding",
                "transfer-encoding",
                "authorization",
                "Accept",
                "X-Key",
                "",
            ];
            let name = if pick % 2 == 0 {
                NAMES[(pick / 2 % 9) as usize]
            } else {
                word(10)
            };
            let value = word(10);
            let fixed: &'static [(&str, &str)] =
                alloc::boxed::Box::leak(alloc::boxed::Box::new([(name, value)]));
            let route = Route {
                path,
                headers: fixed,
                ..ROUTE
            };
            let ok = check_routes(&[route], None).is_ok();
            let expected = http::valid_pattern(path.as_bytes())
                && http::valid_token(name.as_bytes())
                && !http::reserved(name)
                && !name.eq_ignore_ascii_case(ROUTE.header.0)
                && http::valid_value(value.as_bytes());
            assert_eq!(ok, expected, "{path:?} {name:?}: {value:?}");
            if ok {
                accepted += 1;
                let target: Vec<u8> = path
                    .bytes()
                    .map(|b| if b == b'*' { b'x' } else { b })
                    .collect();
                if http::matches(path.as_bytes(), &target, false) {
                    assert!(
                        request(&route, b"api.test", &target, b"Bearer v", b"", (1, None))
                            .is_some()
                    );
                }
            }
        }
        assert!(accepted > 100, "only {accepted} fuzzed routes accepted");
    }

    #[test]
    fn a_retry_says_when_the_server_gets_no_key() {
        use pharos_proto::gateway::{KEY_SENT, KEYED};
        // #382 follow-up: the gateway tells the runtime whether the key
        // reaches the server, and a retry where it does not is asked as
        // RetryNoKey, whose page warns that the server may act twice.
        let routes = pharos_services::routes(13);
        let once = routes.iter().find(|r| r.name == "once").unwrap();
        assert_eq!(mark_keys(once), KEYED | KEY_SENT);
        let blind = Route {
            key_header: None,
            ..*once
        };
        assert_eq!(mark_keys(&blind), KEYED);
        let plain = Route {
            keyed: false,
            key_header: None,
            ..*once
        };
        assert_eq!(mark_keys(&plain), 0);
        assert_eq!(retry_kind(true), Kind::Retry);
        assert_eq!(retry_kind(false), Kind::RetryNoKey);
    }
}
