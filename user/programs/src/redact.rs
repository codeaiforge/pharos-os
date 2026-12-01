//! Redaction of a prompt before it leaves for a remote model (broker.md,
//! "Redaction", D-041, #368), host-tested.
//!
//! Compiled rules for known shapes, each match replaced by a fixed marker,
//! `[redacted <kind>]`:
//!
//! - **`key`:** a PEM block from `-----BEGIN ` to the matching
//!   `-----END <label>-----`, for any label holding `PRIVATE KEY` (so
//!   `RSA`, `EC`, `OPENSSH`, `ENCRYPTED`, and PGP's `PRIVATE KEY BLOCK`).
//!   A private-key header with no matching end, or a malformed one, is
//!   redacted to the end of the prompt: nothing after it leaves. No other
//!   rule's run goes on into `-----BEGIN `, so a key is found whatever
//!   precedes it (M6.9 review F1).
//! - **`token`:** `sk-` (and so `sk-ant-`) and at least 20 of
//!   `A-Za-z0-9_-`; `ghp_`, `gho_`, `ghs_`, `ghu_`, and `github_pat_` and
//!   at least 20 of them; `AKIA` and at least 16 of `A-Z0-9`; `xoxa-`,
//!   `xoxb-`, `xoxp-`, `xoxr-`, `xoxs-` and at least 10 of `A-Za-z0-9_-`;
//!   `AIza` and at least 35 of `A-Za-z0-9_-`; a JWT, `eyJ` starting a
//!   base64url part of at least 10, a dot, a second part of at least 1, a
//!   dot, and a third part (empty for an unsigned token). A token may start
//!   inside a word (`xsk-…`): a false match costs a word, a missed one a
//!   secret.
//! - **`card`:** 13 to 19 digits, single spaces or dashes allowed between
//!   them, passing the Luhn check, starting at a digit that follows no
//!   letter or digit, and ending at a separator or where no letter or digit
//!   follows. A digit run of 20 or more without separators is no card. Once
//!   a card is found, the rest of its spaced or dashed number is redacted
//!   with it, so a card behind a shorter number is not left in part. A
//!   number that a match ends (`4111…1111sk-…`) is checked again as if it
//!   ended there, since its marker's `[` would end it (M6.9 review F5).
//! - **`email`:** a local part of RFC 5321's atom characters and dots, `@`,
//!   and a domain of letters, digits, hyphens, and dots holding a dot after
//!   its first character (trailing dots and hyphens are not part of it).
//!   Quoted local parts and address literals are not matched.
//!
//! Every rule matches ASCII alone, so a UTF-8 prompt stays UTF-8. The scan
//! is linear: a failed attempt reads a bounded number of bytes or is not
//! repeated in the same run, and a successful one consumes what it read.
//!
//! The whole prompt is redacted first and only then cut to the caller's
//! buffer: the output is always a prefix of the uncut redacted prompt, cut
//! before a marker that does not fit (never inside one) and never inside a
//! UTF-8 character. A cut leaves no part of a match, as every match is
//! already a marker; plain text cut short carries nothing the uncut prompt
//! did not, except that digits cut short may be a card: a number at the
//! cut is left out whole (M6.9 review F5). What is sent holds no match of
//! its own: redacting it again finds nothing.

/// What a match was.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    /// A PEM private key.
    Key,
    /// A known credential shape.
    Token,
    /// A card number passing Luhn.
    Card,
    /// An email address.
    Email,
}

impl Kind {
    /// The fixed text that replaces a match.
    pub fn marker(self) -> &'static [u8] {
        match self {
            Kind::Key => b"[redacted key]",
            Kind::Token => b"[redacted token]",
            Kind::Card => b"[redacted card]",
            Kind::Email => b"[redacted email]",
        }
    }
}

/// The matches of each kind in a whole prompt, cut or not.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Counts {
    pub key: u32,
    pub token: u32,
    pub card: u32,
    pub email: u32,
}

impl Counts {
    /// Every match, of every kind.
    pub fn total(&self) -> u32 {
        self.key
            .saturating_add(self.token)
            .saturating_add(self.card)
            .saturating_add(self.email)
    }

    fn add(&mut self, kind: Kind) {
        let n = match kind {
            Kind::Key => &mut self.key,
            Kind::Token => &mut self.token,
            Kind::Card => &mut self.card,
            Kind::Email => &mut self.email,
        };
        *n = n.saturating_add(1);
    }
}

/// A redacted prompt.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Redacted {
    /// Bytes written to the caller's buffer.
    pub len: usize,
    /// The matches found and replaced.
    pub counts: Counts,
    /// Whether the redacted prompt did not fit and was cut.
    pub cut: bool,
}

/// Redacts `prompt` into `out`, whose length is the bound (the context):
/// every match replaced by its marker, the result cut to `out` if it does
/// not fit (module documentation).
pub fn redact(prompt: &[u8], out: &mut [u8]) -> Redacted {
    let mut out = Out {
        buf: out,
        len: 0,
        cut: false,
    };
    let mut counts = Counts::default();
    // Plain text not yet written runs from `plain` to `i`.
    let mut plain = 0;
    let mut i = 0;
    // A JWT attempt that failed fails for every start before this.
    let mut jwt_skip = 0;
    while i < prompt.len() {
        let found = if prompt[i] == b'@' {
            email(prompt, plain, i).map(|(start, end)| (Kind::Email, start, end))
        } else {
            at(prompt, i, &mut jwt_skip).map(|(kind, end)| (kind, i, end))
        };
        match found {
            Some((kind, start, end)) => {
                // Digits the match ends would end at its marker's `[`: a
                // card there is redacted too (M6.9 review F5).
                if let Some(card) = trailing_card(prompt, plain, start) {
                    out.plain(&prompt[plain..card]);
                    out.marker(Kind::Card);
                    counts.add(Kind::Card);
                } else {
                    out.plain(&prompt[plain..start]);
                }
                out.marker(kind);
                counts.add(kind);
                i = end;
                plain = end;
            }
            None => i += 1,
        }
    }
    out.plain(&prompt[plain..]);
    Redacted {
        len: out.len,
        counts,
        cut: out.cut,
    }
}

/// The caller's buffer, filled until something does not fit.
struct Out<'a> {
    buf: &'a mut [u8],
    len: usize,
    cut: bool,
}

impl Out<'_> {
    fn plain(&mut self, text: &[u8]) {
        if self.cut {
            return;
        }
        let room = self.buf.len() - self.len;
        let mut n = text.len();
        if n > room {
            self.cut = true;
            n = room;
            // Not inside a character: `text` starts at one, as every match
            // ends at an ASCII byte.
            while n > 0 && text[n] & 0xc0 == 0x80 {
                n -= 1;
            }
            // Digits cut short may be a card the whole run was not, so a
            // number at the cut is left out whole (M6.9 review F5).
            if n > 0 && text[n - 1].is_ascii_digit() {
                while n > 0
                    && (text[n - 1].is_ascii_digit()
                        || (matches!(text[n - 1], b' ' | b'-')
                            && n >= 2
                            && text[n - 2].is_ascii_digit()))
                {
                    n -= 1;
                }
            }
        }
        self.buf[self.len..self.len + n].copy_from_slice(&text[..n]);
        self.len += n;
    }

    fn marker(&mut self, kind: Kind) {
        let m = kind.marker();
        if self.cut || self.buf.len() - self.len < m.len() {
            self.cut = true;
            return;
        }
        self.buf[self.len..self.len + m.len()].copy_from_slice(m);
        self.len += m.len();
    }
}

/// A key, token, or card starting at `i`, and where it ends.
fn at(s: &[u8], i: usize, jwt_skip: &mut usize) -> Option<(Kind, usize)> {
    match s[i] {
        b'-' => key(s, i).map(|end| (Kind::Key, end)),
        b'0'..=b'9' => card(s, i).map(|end| (Kind::Card, end)),
        b'e' => jwt(s, i, jwt_skip).map(|end| (Kind::Token, end)),
        _ => token(s, i).map(|end| (Kind::Token, end)),
    }
}

fn base64url(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_' || b == b'-'
}

fn upper_digit(b: u8) -> bool {
    b.is_ascii_uppercase() || b.is_ascii_digit()
}

/// The start of a PEM header, where every run ends.
const BEGIN: &[u8] = b"-----BEGIN ";

/// The end of the run of `class` bytes from `start`. A run stops before
/// `-----BEGIN `, so a token, a JWT, or an email domain never swallows a
/// private key's header and the key rule sees it (M6.9 review F1); one
/// look ahead at a `-`, so the scan stays linear.
fn run(s: &[u8], start: usize, class: fn(u8) -> bool) -> usize {
    let mut end = start;
    while end < s.len() && class(s[end]) && !(s[end] == b'-' && s[end..].starts_with(BEGIN)) {
        end += 1;
    }
    end
}

/// Where `needle` first appears in `s`.
fn find(s: &[u8], needle: &[u8]) -> Option<usize> {
    s.windows(needle.len()).position(|w| w == needle)
}

/// A token shape: its prefix, the least body, and the body's bytes.
type Shape = (&'static [u8], usize, fn(u8) -> bool);

/// The token shapes other than the JWT's.
const TOKENS: [Shape; 13] = [
    (b"sk-", 20, base64url),
    (b"ghp_", 20, base64url),
    (b"gho_", 20, base64url),
    (b"ghs_", 20, base64url),
    (b"ghu_", 20, base64url),
    (b"github_pat_", 20, base64url),
    (b"AKIA", 16, upper_digit),
    (b"xoxa-", 10, base64url),
    (b"xoxb-", 10, base64url),
    (b"xoxp-", 10, base64url),
    (b"xoxr-", 10, base64url),
    (b"xoxs-", 10, base64url),
    (b"AIza", 35, base64url),
];

/// A credential by its prefix. A failed attempt reads less than its least
/// body; a match consumes what it read.
fn token(s: &[u8], i: usize) -> Option<usize> {
    let rest = &s[i..];
    TOKENS.iter().find_map(|&(prefix, least, class)| {
        if !rest.starts_with(prefix) {
            return None;
        }
        let body = i + prefix.len();
        let end = run(s, body, class);
        (end - body >= least).then_some(end)
    })
}

/// A JWT: `eyJ…` `.` `…` `.` `…`, base64url. Every start inside a first
/// part that failed fails the same way, so it is not tried again.
fn jwt(s: &[u8], i: usize, skip: &mut usize) -> Option<usize> {
    if i < *skip || !s[i..].starts_with(b"eyJ") {
        return None;
    }
    let first = run(s, i, base64url);
    if first - i >= 10 && s.get(first) == Some(&b'.') {
        let second = run(s, first + 1, base64url);
        if second > first + 1 && s.get(second) == Some(&b'.') {
            return Some(run(s, second + 1, base64url));
        }
    }
    *skip = first;
    None
}

/// Longest PEM label read.
const MAX_LABEL: usize = 64;

/// A PEM private key: to its matching end, else to the end of the prompt.
/// A failed attempt reads at most the header.
fn key(s: &[u8], i: usize) -> Option<usize> {
    const END: &[u8] = b"-----END ";
    const DASHES: &[u8] = b"-----";
    if !s[i..].starts_with(BEGIN) {
        return None;
    }
    let start = i + BEGIN.len();
    let mut end = start;
    while end < s.len()
        && end - start < MAX_LABEL
        && s[end] != b'\n'
        && !s[end..].starts_with(DASHES)
    {
        end += 1;
    }
    let label = &s[start..end];
    find(label, b"PRIVATE KEY")?;
    if !s[end..].starts_with(DASHES) {
        // A malformed header: what follows may be the key.
        return Some(s.len());
    }
    let mut j = end + DASHES.len();
    while let Some(k) = find(&s[j..], END) {
        let p = j + k + END.len();
        if s[p..].starts_with(label) && s[p + label.len()..].starts_with(DASHES) {
            return Some(p + label.len() + DASHES.len());
        }
        j = j + k + 1;
    }
    Some(s.len())
}

/// Most digits in a card number.
const MAX_CARD: usize = 19;
/// Fewest digits in a card number.
const MIN_CARD: usize = 13;

/// A card number starting at `i`: the longest candidate (ending at a
/// separator or the run's end) that passes Luhn, extended to the end of its
/// spaced or dashed number. A failed attempt reads at most 20 digits and
/// their separators.
fn card(s: &[u8], i: usize) -> Option<usize> {
    if i > 0 && s[i - 1].is_ascii_alphanumeric() {
        return None;
    }
    let mut digits = [0u8; MAX_CARD];
    let mut n = 0;
    let mut j = i;
    let mut found = false;
    // `s[j]` is a digit of the run.
    loop {
        if n == MAX_CARD {
            break;
        }
        digits[n] = s[j] - b'0';
        n += 1;
        j += 1;
        let candidate = (MIN_CARD..=MAX_CARD).contains(&n) && luhn(&digits[..n]);
        match s.get(j) {
            Some(b) if b.is_ascii_digit() => {}
            Some(b' ' | b'-') if s.get(j + 1).is_some_and(u8::is_ascii_digit) => {
                found |= candidate;
                j += 1;
            }
            next => {
                found |= candidate && !next.is_some_and(u8::is_ascii_alphanumeric);
                break;
            }
        }
    }
    if !found {
        return None;
    }
    // The rest of the number goes with the card.
    loop {
        match s.get(j) {
            Some(b) if b.is_ascii_digit() => j += 1,
            Some(b' ' | b'-') if s.get(j + 1).is_some_and(u8::is_ascii_digit) => j += 1,
            _ => return Some(j),
        }
    }
}

/// A card in the number that ends `s[from..end]`, where a match starts
/// (M6.9 review F5): its start. In the prompt the match's first letter or
/// digit ended the number short of a card; once the match is a marker,
/// whose `[` ends a card, it would be one. Only candidates ending at `end`
/// are new (one ending at a separator was tried as the scan passed), and
/// those start within [`MAX_CARD`] digits of it: at most 19 starts, each
/// reading at most 20 digits.
fn trailing_card(s: &[u8], from: usize, end: usize) -> Option<usize> {
    let mut starts = [0usize; MAX_CARD];
    let mut m = 0;
    let mut k = end;
    let mut digits = 0;
    loop {
        let mut g = k;
        while g > from && s[g - 1].is_ascii_digit() {
            g -= 1;
        }
        digits += k - g;
        if g == k || digits > MAX_CARD {
            break;
        }
        starts[m] = g;
        m += 1;
        if g >= from + 2 && matches!(s[g - 1], b' ' | b'-') && s[g - 2].is_ascii_digit() {
            k = g - 1;
        } else {
            break;
        }
    }
    // The longest first, as the scan would have tried them.
    let s = &s[..end];
    starts[..m]
        .iter()
        .rev()
        .copied()
        .find(|&g| card(s, g).is_some())
}

/// The Luhn check over decimal digits, most significant first.
fn luhn(digits: &[u8]) -> bool {
    let sum: u32 = digits
        .iter()
        .rev()
        .enumerate()
        .map(|(k, &d)| {
            let d = u32::from(d);
            if k % 2 == 1 {
                let d = d * 2;
                if d > 9 { d - 9 } else { d }
            } else {
                d
            }
        })
        .sum();
    sum.is_multiple_of(10)
}

/// RFC 5321's atom characters, and the dot.
fn local(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b"!#$%&'*+-/=?^_`{|}~.".contains(&b)
}

fn domain(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'-' || b == b'.'
}

/// An email address around the `@` at `at`, its local part taken back no
/// further than `from` (the plain text not yet written). Each byte is read
/// back by at most one `@` and forward by at most one, as neither part
/// holds an `@`.
fn email(s: &[u8], from: usize, at: usize) -> Option<(usize, usize)> {
    let mut start = at;
    while start > from && local(s[start - 1]) {
        start -= 1;
    }
    if start == at {
        return None;
    }
    let mut end = run(s, at + 1, domain);
    while end > at + 1 && matches!(s[end - 1], b'.' | b'-') {
        end -= 1;
    }
    let d = &s[at + 1..end];
    if d.iter().skip(1).any(|&b| b == b'.') {
        Some((start, end))
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::format;
    use alloc::string::String;
    use alloc::vec;
    use alloc::vec::Vec;
    use std::collections::HashSet;

    /// The whole prompt, redacted with room to spare.
    fn full(prompt: &str) -> (String, Counts) {
        let mut out = vec![0; prompt.len() * 2 + 64];
        let r = redact(prompt.as_bytes(), &mut out);
        assert!(!r.cut);
        (String::from_utf8(out[..r.len].to_vec()).unwrap(), r.counts)
    }

    fn counts(key: u32, token: u32, card: u32, email: u32) -> Counts {
        Counts {
            key,
            token,
            card,
            email,
        }
    }

    /// The text unchanged, nothing counted.
    fn kept(prompt: &str) {
        assert_eq!(
            full(prompt),
            (String::from(prompt), Counts::default()),
            "{prompt:?}"
        );
    }

    fn a(n: usize) -> String {
        "A".repeat(n)
    }

    #[test]
    fn each_kind_is_found_and_replaced() {
        let pem = "-----BEGIN RSA PRIVATE KEY-----\nMIIBOgIBAAJBAKj34GkxFhD9\n-----END RSA PRIVATE KEY-----";
        assert_eq!(
            full(&format!("key:\n{pem}\nend")),
            (
                String::from("key:\n[redacted key]\nend"),
                counts(1, 0, 0, 0)
            )
        );
        for t in [
            format!("sk-{}", a(20)),
            format!("sk-ant-api03-{}", a(40)),
            format!("sk-proj-{}_-x", a(30)),
            format!("ghp_{}", a(36)),
            format!("gho_{}", a(20)),
            format!("ghs_{}", a(20)),
            format!("ghu_{}", a(20)),
            format!("github_pat_{}", a(82)),
            format!("AKIA{}", "Z9".repeat(8)),
            format!("xoxb-{}", "1234-5678-ab"),
            format!("xoxa-{}", a(10)),
            format!("xoxp-{}", a(10)),
            format!("xoxr-{}", a(10)),
            format!("xoxs-{}", a(10)),
            format!("AIza{}", a(35)),
            String::from("eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.AAAA-_AA"),
            String::from("eyJhbGciOiJub25lIn0.eyJzdWIiOiIxIn0."),
        ] {
            assert_eq!(
                full(&format!("use {t} now")),
                (String::from("use [redacted token] now"), counts(0, 1, 0, 0)),
                "{t}"
            );
        }
        for c in [
            "4111111111111111",
            "4111 1111 1111 1111",
            "4111-1111-1111-1111",
            "378282246310005",
            "4222222222222",
            "6011 0009 9013 9424",
            "4000056655665556 ",
        ] {
            assert_eq!(
                full(&format!("card ({c}).")),
                (
                    format!("card ([redacted card]{}).", &c[c.trim_end().len()..]),
                    counts(0, 0, 1, 0)
                ),
                "{c}"
            );
        }
        for e in [
            "user@example.com",
            "first.last+tag@mail.example.co.uk",
            "o'neil_x-y{z}@sub-domain.example",
        ] {
            assert_eq!(
                full(&format!("mail <{e}>, please.")),
                (
                    String::from("mail <[redacted email]>, please."),
                    counts(0, 0, 0, 1)
                ),
                "{e}"
            );
        }
        // Trailing dots and hyphens end a sentence, not a domain.
        assert_eq!(
            full("to a@b.example."),
            (String::from("to [redacted email]."), counts(0, 0, 0, 1))
        );
    }

    #[test]
    fn every_private_key_label_and_its_matching_end() {
        for label in [
            "PRIVATE KEY",
            "EC PRIVATE KEY",
            "OPENSSH PRIVATE KEY",
            "ENCRYPTED PRIVATE KEY",
            "PGP PRIVATE KEY BLOCK",
        ] {
            let pem = format!("-----BEGIN {label}-----\nAAAA\n-----END {label}-----");
            assert_eq!(
                full(&format!("x{pem}y")),
                (String::from("x[redacted key]y"), counts(1, 0, 0, 0))
            );
        }
        // An end with another label does not end the block.
        let p = "-----BEGIN PRIVATE KEY-----\nAA\n-----END PUBLIC KEY-----\nBB\n-----END PRIVATE KEY----- tail";
        assert_eq!(
            full(p),
            (String::from("[redacted key] tail"), counts(1, 0, 0, 0))
        );
    }

    #[test]
    fn an_unterminated_or_malformed_key_is_redacted_to_the_end() {
        for p in [
            "a -----BEGIN PRIVATE KEY-----\nMIIEvQ user@example.com sk-short",
            "a -----BEGIN RSA PRIVATE KEY-----\nAA\n-----END PRIVATE KEY-----\nrest",
            "a -----BEGIN RSA PRIVATE KEY\nAAAA\n-----END RSA PRIVATE KEY-----\nrest",
            "a -----BEGIN PRIVATE KEY",
        ] {
            assert_eq!(
                full(p),
                (String::from("a [redacted key]"), counts(1, 0, 0, 0)),
                "{p:?}"
            );
        }
    }

    #[test]
    fn multiple_and_adjacent_matches_are_each_counted() {
        let t = format!("sk-{}", a(24));
        let p = format!(
            "{t},{t} a@b.co,c@d.io 4111111111111111\n5555555555554444 \
             -----BEGIN PRIVATE KEY-----\nA\n-----END PRIVATE KEY-----{t}(x@y.org)"
        );
        let (text, c) = full(&p);
        assert_eq!(
            text,
            "[redacted token],[redacted token] [redacted email],[redacted email] [redacted card]\n\
             [redacted card] [redacted key][redacted token]([redacted email])"
        );
        assert_eq!(c, counts(1, 3, 2, 3));
        assert_eq!(c.total(), 9);
        // A token's body runs on through what follows it, so two tokens
        // back to back are one match.
        assert_eq!(
            full(&format!("{t}{t}")),
            (String::from("[redacted token]"), counts(0, 1, 0, 0))
        );
    }

    #[test]
    fn near_misses_are_kept() {
        for p in [
            // Luhn fails; 12 digits; 20 digits; a longer word; two separators.
            "4111111111111112",
            "411111111111",
            "41111111111111111111",
            "x4111111111111111",
            "4111111111111111x",
            "4111  1111 1111 1111",
            "4111--1111-1111-1111",
            "version 1.2.3, port 8080, 2026-12-01",
            // Short tokens.
            &format!("sk-{}", a(19)),
            &format!("sk-ant-{}", a(13)),
            &format!("ghp_{}", a(19)),
            &format!("AKIA{}", a(15)),
            &format!("AKIA{}a", a(15)),
            "xoxb-123456789",
            &format!("AIza{}", a(34)),
            "eyJhbGciOiJIUzI1NiJ9",
            "eyJhbGciOiJIUzI1NiJ9.",
            "eyJhbGciOiJIUzI1NiJ9..x",
            "eyJhbGc.eyJzdWIiOiIxIn0.AAAA",
            "a multitask-queue",
            // Addresses without a dotted domain or local part.
            "@ a@ a@b @b.com a@.com a@b. a@b- @@ user@localhost",
            // Public material.
            "-----BEGIN PUBLIC KEY-----\nMFkwEwYH\n-----END PUBLIC KEY-----",
            "-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----",
            "-----BEGIN PRIVATE",
            "unicode: héllo 日本語 ✓",
        ] {
            kept(p);
        }
    }

    #[test]
    fn a_card_behind_another_number_is_not_left_in_part() {
        // 12345 and the card make one spaced number; whichever start finds
        // the card, the rest of the number goes with it.
        let (text, c) = full("pay 12345 4111 1111 1111 1111 12/27");
        assert_eq!(c, counts(0, 0, 1, 0));
        assert!(!text.contains("1111"), "{text}");
        // A card followed by an expiry in the same spaced run.
        let (text, c) = full("4111 1111 1111 1111 12 27");
        assert_eq!((text.as_str(), c), ("[redacted card]", counts(0, 0, 1, 0)));
    }

    #[test]
    fn markers_and_counts_with_room_and_cut() {
        let p = format!("hi sk-{} there", a(20));
        let mut out = [0u8; 64];
        let r = redact(p.as_bytes(), &mut out);
        assert_eq!(&out[..r.len], b"hi [redacted token] there");
        assert_eq!((r.counts, r.cut), (counts(0, 1, 0, 0), false));
        // A marker that does not fit is left out whole; counts are the
        // whole prompt's.
        for bound in 3..19 {
            let r = redact(p.as_bytes(), &mut out[..bound]);
            assert_eq!(&out[..r.len], b"hi ");
            assert_eq!((r.counts, r.cut), (counts(0, 1, 0, 0), true));
        }
        let r = redact(b"", &mut []);
        assert_eq!(
            r,
            Redacted {
                len: 0,
                counts: Counts::default(),
                cut: false
            }
        );
        let r = redact(b"x", &mut []);
        assert_eq!((r.len, r.cut), (0, true));
    }

    #[test]
    fn a_cut_never_splits_a_character() {
        let p = "aé日😀b";
        for bound in 0..=p.len() {
            let mut out = vec![0; bound];
            let r = redact(p.as_bytes(), &mut out);
            let s = core::str::from_utf8(&out[..r.len]).unwrap();
            assert!(p.starts_with(s));
            assert!(bound - r.len < 4);
            assert_eq!(r.cut, bound < p.len());
        }
    }

    /// A seeded xorshift.
    struct Rng(u64);

    impl Rng {
        fn next(&mut self) -> u64 {
            self.0 ^= self.0 << 13;
            self.0 ^= self.0 >> 7;
            self.0 ^= self.0 << 17;
            self.0
        }

        fn below(&mut self, n: usize) -> usize {
            (self.next() >> 11) as usize % n
        }

        fn from(&mut self, set: &[u8], n: usize) -> String {
            (0..n)
                .map(|_| char::from(set[self.below(set.len())]))
                .collect()
        }
    }

    const ALNUM: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";
    const LOWER: &[u8] = b"abcdefghijklmnopqrstuvwxyz";

    /// A planted secret: its text, and the random part no output may hold
    /// any 8 bytes of.
    fn secret(rng: &mut Rng, last: bool) -> (String, String) {
        match rng.below(if last { 9 } else { 8 }) {
            0 => {
                let n = 20 + rng.below(40);
                let body = rng.from(ALNUM, n);
                (format!("sk-ant-api03-{body}"), body)
            }
            1 => {
                let body = rng.from(ALNUM, 36);
                (format!("ghp_{body}"), body)
            }
            2 => {
                let body = rng.from(b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567", 16);
                (format!("AKIA{body}"), body)
            }
            3 => {
                let body = rng.from(ALNUM, 35);
                (format!("AIza{body}"), body)
            }
            4 => {
                let body = format!(
                    "{}.{}.{}",
                    rng.from(ALNUM, 20),
                    rng.from(ALNUM, 30),
                    rng.from(ALNUM, 40)
                );
                (format!("eyJ{body}"), body)
            }
            5 => {
                let mut digits: Vec<u8> = (0..15).map(|_| rng.below(10) as u8).collect();
                let check = (0..10).find(|&d| {
                    digits.push(d);
                    let ok = luhn(&digits);
                    digits.pop();
                    ok
                });
                digits.push(check.unwrap());
                let sep = ["", " ", "-"][rng.below(3)];
                let groups: Vec<String> = digits
                    .chunks(4)
                    .map(|g| g.iter().map(|d| char::from(b'0' + d)).collect())
                    .collect();
                let card = groups.join(sep);
                (card.clone(), card)
            }
            6 => {
                let body = format!(
                    "{}.{}@{}.example",
                    rng.from(LOWER, 6),
                    rng.from(LOWER, 6),
                    rng.from(LOWER, 8)
                );
                (body.clone(), body)
            }
            7 => {
                let body = (0..3)
                    .map(|_| rng.from(ALNUM, 32))
                    .collect::<Vec<_>>()
                    .join("\n");
                (
                    format!("-----BEGIN EC PRIVATE KEY-----\n{body}\n-----END EC PRIVATE KEY-----"),
                    body,
                )
            }
            _ => {
                // Unterminated, so last.
                let body = rng.from(ALNUM, 40);
                (
                    format!("-----BEGIN PRIVATE KEY-----\n{body}\nnot the end"),
                    body,
                )
            }
        }
    }

    /// Filler words, near-misses among them.
    const WORDS: [&str; 16] = [
        "the",
        "model",
        "héllo",
        "日本語",
        "😀",
        "sk-short",
        "AKIA",
        "@",
        "a@b",
        "-----BEGIN PUBLIC KEY-----",
        "eyJ",
        "12345",
        "4111111111111112",
        "eyJx.y",
        "-----END PRIVATE KEY-----",
        "x.y",
    ];
    /// Separators: none joins a letter, digit, or secret character.
    const SEPARATORS: [&str; 8] = [" ", "\n", ", ", "; ", " (", ") ", "\t", " — "];

    /// A mixed prompt and its planted secrets.
    fn planted(rng: &mut Rng, items: usize) -> (String, Vec<String>) {
        let mut text = String::new();
        let mut secrets = Vec::new();
        for k in 0..items {
            if rng.below(3) == 0 {
                let (s, body) = secret(rng, k + 1 == items);
                text.push_str(&s);
                secrets.push(body);
            } else {
                text.push_str(WORDS[rng.below(WORDS.len())]);
            }
            text.push_str(SEPARATORS[rng.below(SEPARATORS.len())]);
        }
        (text, secrets)
    }

    fn windows(secrets: &[String]) -> HashSet<Vec<u8>> {
        secrets
            .iter()
            .flat_map(|s| s.as_bytes().windows(8).map(<[u8]>::to_vec))
            .collect()
    }

    fn leaks(out: &[u8], windows: &HashSet<Vec<u8>>) -> bool {
        out.windows(8).any(|w| windows.contains(w))
    }

    #[test]
    fn nothing_is_left_in_a_cut_prompt() {
        let mut rng = Rng(0x9e37_79b9_7f4a_7c15);
        for _ in 0..20 {
            let (prompt, secrets) = planted(&mut rng, 30);
            assert!(!secrets.is_empty());
            let windows = windows(&secrets);
            let mut whole = vec![0; prompt.len() * 2];
            let r = redact(prompt.as_bytes(), &mut whole);
            let whole = &whole[..r.len];
            assert!(!r.cut && !leaks(whole, &windows), "{prompt:?}");
            // Cards one separator apart are one spaced number, one match.
            let cards = secrets
                .iter()
                .filter(|s| s.bytes().all(|b| b.is_ascii_digit() || b" -".contains(&b)))
                .count();
            assert_eq!(
                (r.counts.total() - r.counts.card) as usize,
                secrets.len() - cards,
                "{prompt:?}"
            );
            assert!(r.counts.card as usize <= cards && (cards == 0) == (r.counts.card == 0));
            for bound in 0..=whole.len() {
                let mut out = vec![0; bound];
                let c = redact(prompt.as_bytes(), &mut out);
                let out = &out[..c.len];
                assert!(core::str::from_utf8(out).is_ok());
                assert!(whole.starts_with(out));
                assert!(!leaks(out, &windows));
                assert_eq!((c.counts, c.cut), (r.counts, bound < whole.len()));
                // What is sent holds no match of its own (M6.9 review F5).
                assert_eq!(rescan(out), Counts::default(), "{prompt:?} at {bound}");
            }
        }
    }

    /// The matches `redact` finds in `out`, which was sent.
    fn rescan(out: &[u8]) -> Counts {
        let mut again = vec![0; out.len() * 2 + 64];
        redact(out, &mut again).counts
    }

    #[test]
    fn a_key_after_a_token_an_email_or_a_jwt_is_still_redacted() {
        // M6.9 review F1: each run went on into `-----BEGIN`, so the key
        // rule never saw the header and the key's body was sent.
        for (p, c) in [
            (
                "sk-AAAAAAAAAAAAAAAAAAAA-----BEGIN RSA PRIVATE KEY-----\nMIIBOgIBAAJBAKj34GkxFhD9\n-----END RSA PRIVATE KEY-----",
                counts(1, 1, 0, 0),
            ),
            (
                "contact: user@example.com-----BEGIN OPENSSH PRIVATE KEY-----\nb3BlbnNzaC1rZXktdjEAAAAA\n-----END OPENSSH PRIVATE KEY-----",
                counts(1, 0, 0, 1),
            ),
            (
                "eyJhbGciOiJub25lIn0.eyJzdWIiOiIxIn0.-----BEGIN EC PRIVATE KEY-----\nMHcCAQEEIBkg4LVWM9nuwNSk\n-----END EC PRIVATE KEY-----",
                counts(1, 1, 0, 0),
            ),
        ] {
            let (text, got) = full(p);
            assert_eq!(got, c, "{p:?}");
            assert!(text.ends_with("[redacted key]"), "{text:?}");
            for body in ["MIIBOg", "b3Blbn", "MHcCAQ", "PRIVATE"] {
                assert!(!text.contains(body), "{text:?}");
            }
        }
        // A public block after a token stays; the token is still one.
        assert_eq!(
            full(&format!("sk-{}-----BEGIN PUBLIC KEY-----", a(20))),
            (
                String::from("[redacted token]-----BEGIN PUBLIC KEY-----"),
                counts(0, 1, 0, 0)
            )
        );
    }

    #[test]
    fn a_cut_or_a_marker_never_makes_a_card() {
        // M6.9 review F5: 17 digits are no card, but their first 16 are.
        let p = b"pay 41111111111111110";
        let mut out = [0u8; 20];
        let r = redact(p, &mut out);
        assert!(r.cut);
        assert_eq!(&out[..r.len], b"pay ");
        assert_eq!(rescan(&out[..r.len]), Counts::default());
        // A letter starting a token ended the card short; its marker's `[`
        // would not.
        let (text, c) = full(&format!("4111111111111111sk-{}", a(20)));
        assert_eq!(
            (text.as_str(), c),
            ("[redacted card][redacted token]", counts(0, 1, 1, 0))
        );
        let (text, c) = full(&format!("pay 12345 4111 1111 1111 1111eyJ{}.e.", a(10)));
        assert_eq!(
            (text.as_str(), c),
            (
                "pay 12345 [redacted card][redacted token]",
                counts(0, 1, 1, 0)
            )
        );
        // Digits that are no card at the marker stay, as before.
        kept("x4111111111111111");
        let (text, c) = full(&format!("x4111111111111111sk-{}", a(20)));
        assert_eq!(
            (text.as_str(), c),
            ("x4111111111111111[redacted token]", counts(0, 1, 0, 0))
        );
        let (text, _) = full(&format!("4111111111111112sk-{}", a(20)));
        assert_eq!(text, "4111111111111112[redacted token]");
        // Wherever the cut, nothing sent is a card.
        let p = format!(
            "n 41111111111111110 4111111111111111sk-{} 5555555555554444x",
            a(20)
        );
        for bound in 0..=p.len() + 40 {
            let mut out = vec![0; bound];
            let r = redact(p.as_bytes(), &mut out);
            assert_eq!(rescan(&out[..r.len]), Counts::default(), "{bound}");
        }
    }

    #[test]
    fn joined_prompts_leave_no_match_in_what_is_sent() {
        // Secrets and near-misses with no separator between them, cut
        // anywhere: what is sent is redacted already (M6.9 review F1, F5).
        let mut rng = Rng(0x5851_f42d_4c95_7f2d);
        for _ in 0..2_000 {
            let mut prompt = String::new();
            for k in 0..1 + rng.below(8) {
                if rng.below(2) == 0 {
                    prompt.push_str(&secret(&mut rng, false).0);
                } else {
                    prompt.push_str(WORDS[rng.below(WORDS.len())]);
                }
                if k % 3 == 2 {
                    prompt.push_str(SEPARATORS[rng.below(SEPARATORS.len())]);
                }
            }
            let mut out = vec![0; prompt.len() * 2 + 64];
            let bound = rng.below(out.len() + 1);
            let r = redact(prompt.as_bytes(), &mut out[..bound]);
            assert_eq!(
                rescan(&out[..r.len]),
                Counts::default(),
                "{prompt:?} at {bound}"
            );
        }
    }

    #[test]
    fn fuzzed_prompts_never_leak_panic_or_overrun() {
        let mut rng = Rng(0x2545_f491_4f6c_dd1d);
        let mut out = vec![0u8; 8192];
        for round in 0..3_000 {
            let items = 1 + rng.below(40);
            let (mut prompt, secrets) = planted(&mut rng, items);
            let bound = rng.below(prompt.len() * 2 + 1).min(out.len());
            let windows = windows(&secrets);
            let r = redact(prompt.as_bytes(), &mut out[..bound]);
            assert!(r.len <= bound);
            let text = &out[..r.len];
            assert!(core::str::from_utf8(text).is_ok());
            assert!(!leaks(text, &windows), "round {round}: {prompt:?}");
            for s in &secrets {
                assert!(!text.windows(s.len()).any(|w| w == s.as_bytes()));
            }
            // Mutated, not necessarily UTF-8: no panic, the bound held.
            let mut bytes = core::mem::take(&mut prompt).into_bytes();
            for _ in 0..1 + rng.below(8) {
                let i = rng.below(bytes.len());
                bytes[i] = rng.next() as u8;
            }
            let r = redact(&bytes, &mut out[..bound]);
            assert!(r.len <= bound);
        }
    }

    #[test]
    fn adversarial_prompts_finish_in_linear_time() {
        let n = 64 * 1024;
        let start = std::time::Instant::now();
        let mut out = vec![0u8; n];
        for unit in [
            "@",
            "a",
            "a@",
            "a.",
            "a@a.",
            "-",
            "-----BEGIN ",
            "-----BEGIN PUBLIC KEY-----",
            "-----BEGIN PRIVATE KEY-----",
            "-----END ",
            "sk-AAAAAAAAAAAAAAAAAAAA-----BEGIN ",
            "a@b.co-----BEGIN ",
            "4111111111111111sk-AAAAAAAAAAAAAAAAAAAA",
            "1 1 1 1 1 1 1 1 1 1 1 1 1 1 1 1 1 1 1 1sk-AAAAAAAAAAAAAAAAAAAA ",
            "eyJ",
            "eyJAAAAAAAAAA.",
            "eyJAAAAAAAAAA.A",
            "1 ",
            "1-",
            "1",
            "12 ",
            "sk-",
            "sk-AAAAAAAAAAAAAAAAAAA ",
            "AKIA",
            "xoxb-",
            "ghp_",
        ] {
            let mut prompt = unit.repeat(n / unit.len());
            if unit == "-----END " {
                prompt.insert_str(0, "-----BEGIN PRIVATE KEY-----");
            }
            if unit == "a" {
                prompt.push_str("@b");
            }
            let one = std::time::Instant::now();
            let r = redact(prompt.as_bytes(), &mut out);
            assert!(r.len <= n);
            assert!(
                one.elapsed().as_millis() < 1_000,
                "{unit:?} took {:?}",
                one.elapsed()
            );
        }
        assert!(start.elapsed().as_secs() < 5, "took {:?}", start.elapsed());
    }
}
