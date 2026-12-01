//! A bounded JSON pull reader for providers' answers (broker.md, "Parsing
//! answers", D-041), and the string escaping that builds their requests.
//!
//! The answer is untrusted: [`Reader::new`] refuses more than [`MAX_INPUT`]
//! bytes and anything that is not UTF-8; the caller then walks the value
//! with [`Reader::object`], [`Reader::key`], [`Reader::array`],
//! [`Reader::item`], [`Reader::string`], [`Reader::number`], and
//! [`Reader::skip`], and ends with [`Reader::end`], which refuses anything
//! but whitespace after the value. Containers nest at most [`MAX_DEPTH`].
//! Strings are unescaped into the caller's buffer (`\uXXXX` included, a
//! surrogate only as a pair) and a control character written raw is
//! refused. A number read is a `u64` or refused (a sign, a fraction, an
//! exponent, a leading zero, an overflow); a skipped one is held to JSON's
//! grammar. A key given twice in an object whose keys are read is refused,
//! and such an object holds at most [`MAX_KEYS`] (so finding a repeated key
//! costs at most [`MAX_KEYS`] passes over the input; a skipped object's
//! keys are not counted).
//! [`Reader::strict`] also refuses, in the strings it reads (not those it
//! skips), an escape that disguises printable ASCII: `\/`, or `\uXXXX` for
//! a character from U+0020 to U+007E other than `<`, `>`, and `&` (which Go's
//! encoder escapes). A provider's answer is read so: the gateway strips the
//! key only as it appears in the raw body, so an escaped copy would come out
//! whole once unescaped (M6.9 review F3).
//! The reader never panics; no allocation.

use crate::Writer;

/// Longest input: the gateway's largest answer (`MAX_ROUTE_BYTES`).
pub const MAX_INPUT: usize = 60 * 1024;
/// Most containers open at once.
pub const MAX_DEPTH: usize = 8;
/// Most keys in one object whose keys are read.
pub const MAX_KEYS: u8 = 64;

/// Why an input was refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Fault {
    /// Longer than [`MAX_INPUT`].
    TooLong,
    /// Not UTF-8.
    Utf8,
    /// Not JSON: a missing, unexpected, or unfinished token.
    Syntax,
    /// A raw control character (below U+0020) in a string.
    Control,
    /// An unknown escape, bad `\u` digits, or a lone surrogate.
    Escape,
    /// A string longer than the caller's buffer once unescaped.
    LongString,
    /// A number read that is not a `u64`, or a skipped one outside JSON's
    /// grammar.
    Number,
    /// More than [`MAX_DEPTH`] containers open.
    Depth,
    /// A key given twice in an object whose keys are read.
    Duplicate,
    /// In a [`Reader::strict`] reader, a string read that escapes
    /// printable ASCII (`\/`, or `\u0041` for `A`).
    Disguised,
    /// More than [`MAX_KEYS`] keys in an object whose keys are read.
    TooMany,
    /// A value of another kind than the one asked for (nothing taken).
    Type,
    /// Anything but whitespace after the value.
    Trailing,
}

/// A refusal: the fault and the byte offset where it was found.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Error {
    pub fault: Fault,
    pub at: usize,
}

/// The kind of the next value.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    Object,
    Array,
    String,
    Number,
    Bool,
    Null,
}

/// A pull reader over one JSON value.
#[derive(Clone)]
pub struct Reader<'a> {
    text: &'a [u8],
    i: usize,
    /// Containers open, at most [`MAX_DEPTH`].
    depth: usize,
    /// Bit `d`: the container at depth `d + 1` is an object.
    objects: u8,
    /// Bit `d`: the container at depth `d + 1` has no member yet.
    first: u8,
    /// Where each open object starts (its `{`), for duplicate keys.
    starts: [usize; MAX_DEPTH],
    /// Keys read in each open object.
    keys: [u8; MAX_DEPTH],
    /// Strings read may not escape printable ASCII ([`Reader::strict`]).
    strict: bool,
}

impl<'a> Reader<'a> {
    /// A reader over `text`, checked for its length and UTF-8.
    pub fn new(text: &'a [u8]) -> Result<Self, Error> {
        if text.len() > MAX_INPUT {
            return Err(Error {
                fault: Fault::TooLong,
                at: MAX_INPUT,
            });
        }
        if let Err(e) = core::str::from_utf8(text) {
            return Err(Error {
                fault: Fault::Utf8,
                at: e.valid_up_to(),
            });
        }
        Ok(Self {
            text,
            i: 0,
            depth: 0,
            objects: 0,
            first: 0,
            starts: [0; MAX_DEPTH],
            keys: [0; MAX_DEPTH],
            strict: false,
        })
    }

    /// This reader, refusing in the strings it reads ([`Reader::string`],
    /// [`Reader::key`]) an escape of printable ASCII other than `<`, `>`,
    /// and `&` ([`Fault::Disguised`], module documentation).
    pub fn strict(mut self) -> Self {
        self.strict = true;
        self
    }

    fn refuse<T>(&self, fault: Fault) -> Result<T, Error> {
        Err(Error { fault, at: self.i })
    }

    fn byte(&self) -> Option<u8> {
        self.text.get(self.i).copied()
    }

    fn space(&mut self) {
        while matches!(self.byte(), Some(b' ' | b'\t' | b'\n' | b'\r')) {
            self.i += 1;
        }
    }

    fn eat(&mut self, c: u8) -> Result<(), Error> {
        self.space();
        if self.byte() != Some(c) {
            return self.refuse(Fault::Syntax);
        }
        self.i += 1;
        Ok(())
    }

    /// The kind of the next value, without taking it.
    pub fn peek(&mut self) -> Result<Kind, Error> {
        self.space();
        Ok(match self.byte() {
            Some(b'{') => Kind::Object,
            Some(b'[') => Kind::Array,
            Some(b'"') => Kind::String,
            Some(b'-' | b'0'..=b'9') => Kind::Number,
            Some(b't' | b'f') => Kind::Bool,
            Some(b'n') => Kind::Null,
            _ => return self.refuse(Fault::Syntax),
        })
    }

    fn expect(&mut self, kind: Kind) -> Result<(), Error> {
        if self.peek()? != kind {
            return self.refuse(Fault::Type);
        }
        Ok(())
    }

    fn open(&mut self, object: bool) -> Result<(), Error> {
        if self.depth == MAX_DEPTH {
            return self.refuse(Fault::Depth);
        }
        let bit = 1u8 << self.depth;
        if object {
            self.objects |= bit;
            self.starts[self.depth] = self.i;
            self.keys[self.depth] = 0;
        } else {
            self.objects &= !bit;
        }
        self.first |= bit;
        self.depth += 1;
        self.i += 1;
        Ok(())
    }

    /// Enters the object that is the next value.
    pub fn object(&mut self) -> Result<(), Error> {
        self.expect(Kind::Object)?;
        self.open(true)
    }

    /// Enters the array that is the next value.
    pub fn array(&mut self) -> Result<(), Error> {
        self.expect(Kind::Array)?;
        self.open(false)
    }

    /// Steps to the next member of the innermost container (an object if
    /// `object`): `true` if one follows, `false` once it closes (and is
    /// left).
    fn next(&mut self, object: bool) -> Result<bool, Error> {
        let Some(d) = self.depth.checked_sub(1) else {
            return self.refuse(Fault::Syntax);
        };
        let bit = 1u8 << d;
        if (self.objects & bit != 0) != object {
            return self.refuse(Fault::Syntax);
        }
        self.space();
        let close = if object { b'}' } else { b']' };
        if self.byte() == Some(close) {
            self.i += 1;
            self.depth = d;
            return Ok(false);
        }
        if self.first & bit != 0 {
            self.first &= !bit;
        } else {
            self.eat(b',')?;
        }
        Ok(true)
    }

    /// The next key of the innermost object, unescaped into `buf`, with its
    /// colon taken (its value is next); `None` once the object closes. A
    /// key given before in this object is [`Fault::Duplicate`].
    pub fn key<'b>(&mut self, buf: &'b mut [u8]) -> Result<Option<&'b [u8]>, Error> {
        if !self.next(true)? {
            return Ok(None);
        }
        self.space();
        let at = self.i;
        let count = &mut self.keys[self.depth - 1];
        if *count == MAX_KEYS {
            return self.refuse(Fault::TooMany);
        }
        *count += 1;
        let n = self.string_into(buf)?;
        let key = &buf[..n];
        // Earlier keys of this object, read again; each was checked as it
        // was first read.
        let mut r = Reader {
            text: self.text,
            i: self.starts[self.depth - 1] + 1,
            depth: self.depth,
            objects: 0,
            first: 0,
            starts: [0; MAX_DEPTH],
            keys: [0; MAX_DEPTH],
            strict: false,
        };
        loop {
            r.space();
            if r.byte() == Some(b',') {
                r.i += 1;
                r.space();
            }
            if r.i >= at {
                break;
            }
            let mut same = true;
            let mut pos = 0;
            r.decode(false, &mut |part: &[u8]| {
                same = same && key.get(pos..pos + part.len()) == Some(part);
                pos += part.len();
                Ok(())
            })?;
            if same && pos == key.len() {
                return Err(Error {
                    fault: Fault::Duplicate,
                    at,
                });
            }
            r.eat(b':')?;
            r.skip()?;
        }
        self.eat(b':')?;
        Ok(Some(key))
    }

    /// Steps to the next item of the innermost array: `true` if one
    /// follows (it is next), `false` once the array closes.
    pub fn item(&mut self) -> Result<bool, Error> {
        self.next(false)
    }

    /// The next value, a string, unescaped into `buf`.
    pub fn string<'b>(&mut self, buf: &'b mut [u8]) -> Result<&'b [u8], Error> {
        self.expect(Kind::String)?;
        let n = self.string_into(buf)?;
        Ok(&buf[..n])
    }

    fn string_into(&mut self, buf: &mut [u8]) -> Result<usize, Error> {
        let at = self.i;
        let mut n = 0;
        let mut over = false;
        self.decode(self.strict, &mut |part: &[u8]| {
            match buf.get_mut(n..n + part.len()) {
                Some(slot) => slot.copy_from_slice(part),
                None => over = true,
            }
            n += part.len();
            Ok(())
        })?;
        if over {
            return Err(Error {
                fault: Fault::LongString,
                at,
            });
        }
        Ok(n)
    }

    /// The string at `i`, its unescaped bytes given to `sink` in parts;
    /// leaves `i` after the closing quote. `strict` refuses an escape of
    /// printable ASCII but `<`, `>`, and `&`.
    fn decode(
        &mut self,
        strict: bool,
        sink: &mut dyn FnMut(&[u8]) -> Result<(), Error>,
    ) -> Result<(), Error> {
        self.eat(b'"')?;
        loop {
            let start = self.i;
            while let Some(b) = self.byte() {
                if b == b'"' || b == b'\\' || b < 0x20 {
                    break;
                }
                self.i += 1;
            }
            sink(&self.text[start..self.i])?;
            match self.byte() {
                Some(b'"') => {
                    self.i += 1;
                    return Ok(());
                }
                Some(b'\\') => {
                    self.i += 1;
                    let e = match self.byte() {
                        Some(b'/') if strict => return self.refuse(Fault::Disguised),
                        Some(e @ (b'"' | b'\\' | b'/')) => e,
                        Some(b'b') => 0x08,
                        Some(b'f') => 0x0c,
                        Some(b'n') => b'\n',
                        Some(b'r') => b'\r',
                        Some(b't') => b'\t',
                        Some(b'u') => {
                            let at = self.i - 1;
                            let c = self.unicode()?;
                            if strict && matches!(c, ' '..='~') && !matches!(c, '<' | '>' | '&') {
                                return Err(Error {
                                    fault: Fault::Disguised,
                                    at,
                                });
                            }
                            let mut utf8 = [0u8; 4];
                            sink(c.encode_utf8(&mut utf8).as_bytes())?;
                            continue;
                        }
                        _ => return self.refuse(Fault::Escape),
                    };
                    sink(&[e])?;
                    self.i += 1;
                }
                Some(_) => return self.refuse(Fault::Control),
                None => return self.refuse(Fault::Syntax),
            }
        }
    }

    /// Four hex digits after `\u` at `i` (on the `u`); leaves `i` after.
    fn hex4(&mut self) -> Result<u32, Error> {
        let code = self.text.get(self.i + 1..self.i + 5).and_then(|d| {
            d.iter()
                .try_fold(0u32, |n, c| Some(n * 16 + char::from(*c).to_digit(16)?))
        });
        let Some(code) = code else {
            return self.refuse(Fault::Escape);
        };
        self.i += 5;
        Ok(code)
    }

    /// `\uXXXX`, or a surrogate pair, with `i` on the `u`.
    fn unicode(&mut self) -> Result<char, Error> {
        let at = self.i;
        let high = self.hex4()?;
        let code = match high {
            0xd800..=0xdbff => {
                if self.text.get(self.i) != Some(&b'\\') {
                    return Err(Error {
                        fault: Fault::Escape,
                        at,
                    });
                }
                self.i += 1;
                if self.byte() != Some(b'u') {
                    return self.refuse(Fault::Escape);
                }
                let low = self.hex4()?;
                if !(0xdc00..=0xdfff).contains(&low) {
                    return Err(Error {
                        fault: Fault::Escape,
                        at,
                    });
                }
                0x10000 + ((high - 0xd800) << 10) + (low - 0xdc00)
            }
            c => c,
        };
        // A lone low surrogate is not a char.
        char::from_u32(code).ok_or(Error {
            fault: Fault::Escape,
            at,
        })
    }

    /// The next value, a number that is a `u64`.
    pub fn number(&mut self) -> Result<u64, Error> {
        self.expect(Kind::Number)?;
        let start = self.i;
        let mut n: u64 = 0;
        while let Some(d @ b'0'..=b'9') = self.byte() {
            if self.i > start && n == 0 {
                return self.refuse(Fault::Number);
            }
            n = match n
                .checked_mul(10)
                .and_then(|n| n.checked_add(u64::from(d - b'0')))
            {
                Some(n) => n,
                None => return self.refuse(Fault::Number),
            };
            self.i += 1;
        }
        if self.i == start || matches!(self.byte(), Some(b'.' | b'e' | b'E' | b'-' | b'+')) {
            return self.refuse(Fault::Number);
        }
        Ok(n)
    }

    /// A number by JSON's grammar, any sign, fraction, or exponent.
    fn any_number(&mut self) -> Result<(), Error> {
        if self.byte() == Some(b'-') {
            self.i += 1;
        }
        match self.byte() {
            Some(b'0') => self.i += 1,
            Some(b'1'..=b'9') => self.digits(),
            _ => return self.refuse(Fault::Number),
        }
        if self.byte() == Some(b'.') {
            self.i += 1;
            self.some_digits()?;
        }
        if matches!(self.byte(), Some(b'e' | b'E')) {
            self.i += 1;
            if matches!(self.byte(), Some(b'+' | b'-')) {
                self.i += 1;
            }
            self.some_digits()?;
        }
        Ok(())
    }

    fn digits(&mut self) {
        while matches!(self.byte(), Some(b'0'..=b'9')) {
            self.i += 1;
        }
    }

    fn some_digits(&mut self) -> Result<(), Error> {
        if !matches!(self.byte(), Some(b'0'..=b'9')) {
            return self.refuse(Fault::Number);
        }
        self.digits();
        Ok(())
    }

    fn literal(&mut self, word: &[u8]) -> Result<(), Error> {
        if self.text.get(self.i..self.i + word.len()) != Some(word) {
            return self.refuse(Fault::Syntax);
        }
        self.i += word.len();
        Ok(())
    }

    /// Takes the next value whole, checking every byte of it.
    pub fn skip(&mut self) -> Result<(), Error> {
        match self.peek()? {
            Kind::Object => {
                self.open(true)?;
                // Keys of a skipped object are not read: no duplicate check.
                while self.next(true)? {
                    self.decode(false, &mut |_| Ok(()))?;
                    self.eat(b':')?;
                    self.skip()?;
                }
            }
            Kind::Array => {
                self.open(false)?;
                while self.next(false)? {
                    self.skip()?;
                }
            }
            Kind::String => self.decode(false, &mut |_| Ok(()))?,
            Kind::Number => self.any_number()?,
            Kind::Bool if self.byte() == Some(b't') => self.literal(b"true")?,
            Kind::Bool => self.literal(b"false")?,
            Kind::Null => self.literal(b"null")?,
        }
        Ok(())
    }

    /// The end: every container closed, nothing but whitespace left.
    pub fn end(mut self) -> Result<(), Error> {
        if self.depth != 0 {
            return self.refuse(Fault::Syntax);
        }
        self.space();
        if self.i != self.text.len() {
            return self.refuse(Fault::Trailing);
        }
        Ok(())
    }
}

/// Writes `s` as a JSON string, quotes included: `"` and `\` escaped,
/// control characters as `\n`, `\r`, `\t`, or `\u00XX`. `None` once `w` is
/// full.
pub fn write_string(w: &mut Writer, s: &str) -> Option<()> {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    w.bytes(b"\"")?;
    let mut start = 0;
    let mut u = *b"\\u0000";
    for (i, &b) in s.as_bytes().iter().enumerate() {
        let esc: &[u8] = match b {
            b'"' => b"\\\"",
            b'\\' => b"\\\\",
            b'\n' => b"\\n",
            b'\r' => b"\\r",
            b'\t' => b"\\t",
            0..=0x1f => {
                u[4] = HEX[usize::from(b >> 4)];
                u[5] = HEX[usize::from(b & 15)];
                &u
            }
            _ => continue,
        };
        w.bytes(&s.as_bytes()[start..i])?;
        w.bytes(esc)?;
        start = i + 1;
    }
    w.bytes(&s.as_bytes()[start..])?;
    w.bytes(b"\"")
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::vec::Vec;

    /// Reads every value, every key, every string, and every number.
    fn walk(r: &mut Reader) -> Result<(), Error> {
        let mut buf = [0u8; 64];
        match r.peek()? {
            Kind::Object => {
                r.object()?;
                while r.key(&mut buf)?.is_some() {
                    walk(r)?;
                }
            }
            Kind::Array => {
                r.array()?;
                while r.item()? {
                    walk(r)?;
                }
            }
            Kind::String => {
                r.string(&mut buf)?;
            }
            // A number that is not a u64 is skipped, as a provider's extra
            // fields are.
            Kind::Number => {
                let mut n = r.clone();
                match n.number() {
                    Ok(_) => *r = n,
                    Err(_) => r.skip()?,
                }
            }
            _ => r.skip()?,
        }
        Ok(())
    }

    fn read_all(text: &[u8]) -> Result<(), Error> {
        let mut r = Reader::new(text)?;
        walk(&mut r)?;
        r.end()
    }

    fn skip_all(text: &[u8]) -> Result<(), Error> {
        let mut r = Reader::new(text)?;
        r.skip()?;
        r.end()
    }

    fn fault(text: &[u8]) -> Fault {
        read_all(text).unwrap_err().fault
    }

    #[test]
    fn reads_a_nested_value() {
        let text = br#" {"a": [1, {"b": "x\ny"}, true, null], "n": 18446744073709551615,
            "f": -1.5e+3, "s": {"k": [false, 0.25, "\u00e9"]}} "#;
        let mut r = Reader::new(text).unwrap();
        let (mut k, mut s) = ([0u8; 8], [0u8; 8]);
        r.object().unwrap();
        assert_eq!(r.key(&mut k).unwrap(), Some(&b"a"[..]));
        r.array().unwrap();
        assert!(r.item().unwrap());
        assert_eq!(r.number(), Ok(1));
        assert!(r.item().unwrap());
        r.object().unwrap();
        assert_eq!(r.key(&mut k).unwrap(), Some(&b"b"[..]));
        assert_eq!(r.string(&mut s).unwrap(), b"x\ny");
        assert_eq!(r.key(&mut k).unwrap(), None);
        assert!(r.item().unwrap());
        assert_eq!(r.peek(), Ok(Kind::Bool));
        r.skip().unwrap();
        assert!(r.item().unwrap());
        assert_eq!(r.peek(), Ok(Kind::Null));
        r.skip().unwrap();
        assert!(!r.item().unwrap());
        assert_eq!(r.key(&mut k).unwrap(), Some(&b"n"[..]));
        assert_eq!(r.number(), Ok(u64::MAX));
        assert_eq!(r.key(&mut k).unwrap(), Some(&b"f"[..]));
        assert_eq!(r.number().unwrap_err().fault, Fault::Number, "negative");
        let mut r = Reader::new(text).unwrap();
        r.skip().unwrap();
        r.end().unwrap();
        let mut r = Reader::new(br#"{"f": -1.5e+3, "s": 1}"#).unwrap();
        r.object().unwrap();
        r.key(&mut k).unwrap();
        r.skip().unwrap();
        assert_eq!(r.key(&mut k).unwrap(), Some(&b"s"[..]));
        assert_eq!(r.number(), Ok(1));
        assert_eq!(r.key(&mut k).unwrap(), None);
        r.end().unwrap();
        for empty in [&b"{}"[..], b"[]", b" { } ", b"[ ]", b"\"\"", b"0", b"null"] {
            read_all(empty).unwrap();
        }
    }

    #[test]
    fn unescapes_strings() {
        let mut buf = [0u8; 32];
        let mut r = Reader::new(br#""a\"\\\/\b\f\n\r\t\u00e9\u20AC\ud83d\ude00\u0000""#).unwrap();
        let s = r.string(&mut buf).unwrap();
        assert_eq!(
            s,
            "a\"\\/\x08\x0c\n\r\t\u{e9}\u{20ac}\u{1f600}\0".as_bytes()
        );
        r.end().unwrap();
        // Raw UTF-8 passes as it is.
        let mut r = Reader::new("\"é€😀\"".as_bytes()).unwrap();
        assert_eq!(r.string(&mut buf).unwrap(), "é€😀".as_bytes());
        // Exactly the buffer, then one byte over.
        let mut r = Reader::new(br#""abcd""#).unwrap();
        assert_eq!(r.string(&mut buf[..4]).unwrap(), b"abcd");
        let mut r = Reader::new(br#""ab\u00e9""#).unwrap();
        assert_eq!(
            r.string(&mut buf[..3]),
            Err(Error {
                fault: Fault::LongString,
                at: 0
            })
        );
        let mut r = Reader::new(br#"{"abcdefghi": 1}"#).unwrap();
        r.object().unwrap();
        assert_eq!(r.key(&mut buf[..8]).unwrap_err().fault, Fault::LongString);
    }

    #[test]
    fn a_strict_reader_refuses_disguised_ascii_in_what_it_reads() {
        // M6.9 review F3: `\u0053` is `S`, `\/` is `/`; the gateway strips
        // a key only as it is in the raw body.
        let strict = |text: &[u8]| {
            let mut buf = [0u8; 32];
            let mut r = Reader::new(text).unwrap().strict();
            r.string(&mut buf).map(<[u8]>::to_vec)
        };
        for (bad, at) in [
            (&br#""\u0053ECRET""#[..], 1),
            (br#""a\u0020b""#, 2),
            (br#""x\u007E""#, 2),
            (br#""a\/b""#, 3),
        ] {
            assert_eq!(
                strict(bad),
                Err(Error {
                    fault: Fault::Disguised,
                    at
                }),
                "{:?}",
                core::str::from_utf8(bad)
            );
            // Not strict, as before.
            let mut buf = [0u8; 32];
            assert!(Reader::new(bad).unwrap().string(&mut buf).is_ok());
        }
        // What JSON must escape, what Go's encoder escapes, and anything
        // beyond ASCII still read.
        assert_eq!(
            strict(br#""\"\\\n\t\u0000\u001f\u007f\u003c\u003E\u0026\u00e9\ud83d\ude00""#),
            Ok("\"\\\n\t\0\x1f\x7f<>&\u{e9}\u{1f600}".as_bytes().to_vec())
        );
        // In a key read too; a skipped string is not checked.
        let mut k = [0u8; 8];
        let mut r = Reader::new(br#"{"\u0061": 1}"#).unwrap().strict();
        r.object().unwrap();
        assert_eq!(r.key(&mut k).unwrap_err().fault, Fault::Disguised);
        let mut r = Reader::new(br#"{"a": "\u0061\/", "b": ["\/"]}"#)
            .unwrap()
            .strict();
        r.object().unwrap();
        assert_eq!(r.key(&mut k).unwrap(), Some(&b"a"[..]));
        r.skip().unwrap();
        assert_eq!(r.key(&mut k).unwrap(), Some(&b"b"[..]));
        r.skip().unwrap();
        assert_eq!(r.key(&mut k).unwrap(), None);
        r.end().unwrap();
    }

    #[test]
    fn refuses_bad_strings() {
        assert_eq!(fault(b"\"a\nb\""), Fault::Control);
        assert_eq!(fault(b"\"a\x00\""), Fault::Control);
        assert_eq!(fault(b"\"a\x1f\""), Fault::Control);
        for bad in [
            &br#""\x""#[..],
            br#""\u12""#,
            br#""\u12g4""#,
            br#""\ud800""#,
            br#""\ud800x""#,
            br#""\ud800\n""#,
            br#""\ud800\u0041""#,
            br#""\ud800\ud800""#,
            br#""\udc00""#,
            br#""\udfff\ud800""#,
            br#""\'""#,
            b"\"\\",
        ] {
            assert_eq!(fault(bad), Fault::Escape, "{:?}", core::str::from_utf8(bad));
            assert_eq!(skip_all(bad).unwrap_err().fault, Fault::Escape);
        }
        assert_eq!(fault(b"\"abc"), Fault::Syntax, "unfinished");
        // Not UTF-8: a stray byte, an overlong form, an encoded surrogate.
        for bad in [&b"\"\xff\""[..], b"\"\xc0\xaf\"", b"\"\xed\xa0\x80\""] {
            assert_eq!(
                Reader::new(bad).err(),
                Some(Error {
                    fault: Fault::Utf8,
                    at: 1
                })
            );
        }
    }

    #[test]
    fn numbers_read_are_u64() {
        let num = |t: &[u8]| {
            let mut r = Reader::new(t)?;
            let n = r.number()?;
            r.end().map(|()| n)
        };
        assert_eq!(num(b"0"), Ok(0));
        assert_eq!(num(b" 42 "), Ok(42));
        assert_eq!(num(b"18446744073709551615"), Ok(u64::MAX));
        for bad in [
            &b"18446744073709551616"[..],
            b"99999999999999999999",
            b"-1",
            b"-0",
            b"1.5",
            b"1.0",
            b"1e3",
            b"1E3",
            b"01",
            b"00",
            b"1+",
        ] {
            assert_eq!(num(bad).unwrap_err().fault, Fault::Number, "{bad:?}");
        }
        // Skipped numbers are held to JSON's grammar.
        for good in [&b"-0"[..], b"-1.5e+3", b"0.25", b"1E-2", b"123", b"-12e5"] {
            skip_all(good).unwrap();
        }
        for bad in [&b"-"[..], b"1.", b"1e", b"1e+", b"-a", b"-.5"] {
            assert_eq!(skip_all(bad).unwrap_err().fault, Fault::Number, "{bad:?}");
        }
        for bad in [&b"01"[..], b"[01]", b"+1", b".5", b"1 2"] {
            assert!(skip_all(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn refuses_bad_syntax_and_trailing_bytes() {
        for bad in [
            &b""[..],
            b"   ",
            b"{",
            b"[",
            b"{\"a\"}",
            b"{\"a\" 1}",
            b"{\"a\":}",
            b"{\"a\":1,}",
            b"{,}",
            b"[1,]",
            b"[,1]",
            b"[1 2]",
            b"{1:2}",
            b"tru",
            b"nul",
            b"True",
            b"]",
            b"}",
        ] {
            assert_eq!(fault(bad), Fault::Syntax, "{:?}", core::str::from_utf8(bad));
            assert!(skip_all(bad).is_err());
        }
        for bad in [&b"{} x"[..], b"{}{}", b"1 1", b"\"a\"\"b\"", b"null,"] {
            assert_eq!(fault(bad), Fault::Trailing, "{bad:?}");
        }
        // `end` with a container still open.
        let mut r = Reader::new(b"[1]").unwrap();
        r.array().unwrap();
        assert_eq!(r.end().unwrap_err().fault, Fault::Syntax);
        // Steps that do not match the container are refused, not panics.
        let mut r = Reader::new(b"[1]").unwrap();
        let mut k = [0u8; 4];
        assert_eq!(r.key(&mut k).unwrap_err().fault, Fault::Syntax);
        assert_eq!(r.item().unwrap_err().fault, Fault::Syntax);
        r.array().unwrap();
        assert_eq!(r.key(&mut k).unwrap_err().fault, Fault::Syntax);
    }

    #[test]
    fn a_value_of_another_kind_is_not_taken() {
        let mut r = Reader::new(br#""7""#).unwrap();
        let mut buf = [0u8; 4];
        assert_eq!(r.number().unwrap_err().fault, Fault::Type);
        assert_eq!(r.object().unwrap_err().fault, Fault::Type);
        assert_eq!(r.array().unwrap_err().fault, Fault::Type);
        assert_eq!(r.string(&mut buf).unwrap(), b"7");
        let mut r = Reader::new(b"null").unwrap();
        assert_eq!(r.string(&mut buf).unwrap_err().fault, Fault::Type);
        r.skip().unwrap();
        r.end().unwrap();
    }

    #[test]
    fn nesting_is_bounded() {
        let nest = |n: usize| {
            let mut t = Vec::new();
            for i in 0..n {
                t.extend_from_slice(if i % 2 == 0 { b"[" } else { b"{\"a\":" });
            }
            t.push(b'0');
            for i in (0..n).rev() {
                t.push(if i % 2 == 0 { b']' } else { b'}' });
            }
            t
        };
        read_all(&nest(MAX_DEPTH)).unwrap();
        skip_all(&nest(MAX_DEPTH)).unwrap();
        assert_eq!(fault(&nest(MAX_DEPTH + 1)), Fault::Depth);
        assert_eq!(
            skip_all(&nest(MAX_DEPTH + 1)).unwrap_err().fault,
            Fault::Depth
        );
        let deep = [b'['; 1000];
        assert_eq!(fault(&deep), Fault::Depth);
        assert_eq!(skip_all(&deep).unwrap_err().fault, Fault::Depth);
    }

    #[test]
    fn input_is_bounded() {
        let mut text = std::vec![b' '; MAX_INPUT];
        text[0] = b'{';
        text[MAX_INPUT - 1] = b'}';
        read_all(&text).unwrap();
        text.push(b' ');
        assert_eq!(
            Reader::new(&text).err(),
            Some(Error {
                fault: Fault::TooLong,
                at: MAX_INPUT
            })
        );
    }

    #[test]
    fn duplicate_keys_are_refused_where_keys_are_read() {
        for dup in [
            &br#"{"a":1,"a":2}"#[..],
            br#"{"a":1,"b":[1,{"a":1}],"a":2}"#,
            br#"{"a":1,"\u0061":2}"#,
            br#"{"\u00e9":1,"\u00E9":2}"#,
            br#"{"x":{"b":{"c":1},"b":2}}"#,
        ] {
            let e = read_all(dup).unwrap_err();
            assert_eq!(e.fault, Fault::Duplicate, "{:?}", core::str::from_utf8(dup));
            // Skipped, its keys are not read.
            skip_all(dup).unwrap();
        }
        let e = read_all(br#"{"a":1, "a":2}"#).unwrap_err();
        assert_eq!(e.at, 8, "at the second key");
        for distinct in [
            &br#"{"a":1,"ab":2,"b":3}"#[..],
            br#"{"ab":1,"a":2}"#,
            br#"{"":1,"a":{"":2}}"#,
            br#"{"a":{"a":{"a":1}}}"#,
        ] {
            read_all(distinct).unwrap();
        }
    }

    #[test]
    fn keys_read_are_bounded() {
        let object = |n: usize, value: &str| {
            let mut t = std::string::String::from("{");
            for k in 0..n {
                if k > 0 {
                    t.push(',');
                }
                t += &std::format!("\"{k}\":{value}");
            }
            t.push('}');
            t.into_bytes()
        };
        let keys = usize::from(MAX_KEYS);
        read_all(&object(keys, "0")).unwrap();
        assert_eq!(fault(&object(keys + 1, "0")), Fault::TooMany);
        // Skipped, an object's keys are not counted.
        skip_all(&object(5000, "0")).unwrap();
        let inner = object(5000, "0");
        let inner = core::str::from_utf8(&inner).unwrap();
        let outer = std::format!("{{\"a\":{inner}}}");
        let mut r = Reader::new(outer.as_bytes()).unwrap();
        let mut k = [0u8; 4];
        r.object().unwrap();
        r.key(&mut k).unwrap();
        r.skip().unwrap();
        assert_eq!(r.key(&mut k).unwrap(), None);
        r.end().unwrap();
        // Each object read counts its own: 64 in each of two.
        let both = std::format!(
            "[{}, {}]",
            core::str::from_utf8(&object(keys, "1")).unwrap(),
            core::str::from_utf8(&object(keys, "[]")).unwrap()
        );
        read_all(both.as_bytes()).unwrap();
        // The worst case: the most keys, each before a long value, and the
        // last repeating the first.
        let value = std::format!("[{}0]", "0,".repeat(450));
        let mut text = object(keys, &value);
        text.truncate(text.len() - 1);
        text.extend_from_slice(b",\"0\":0}");
        assert!(text.len() < MAX_INPUT);
        assert_eq!(fault(&text), Fault::TooMany);
        let mut text = object(keys - 1, &value);
        text.truncate(text.len() - 1);
        text.extend_from_slice(b",\"0\":0}");
        assert_eq!(fault(&text), Fault::Duplicate);
    }

    #[test]
    fn writes_strings_that_read_back() {
        let mut out = [0u8; 128];
        let s = "a\"b\\c\n\r\t\x00\x1f\x7f é/€😀";
        let mut w = Writer::new(&mut out);
        write_string(&mut w, s).unwrap();
        let n = w.len();
        assert_eq!(
            &out[..n],
            "\"a\\\"b\\\\c\\n\\r\\t\\u0000\\u001f\x7f é/€😀\"".as_bytes()
        );
        let mut buf = [0u8; 64];
        let mut r = Reader::new(&out[..n]).unwrap();
        assert_eq!(r.string(&mut buf).unwrap(), s.as_bytes());
        r.end().unwrap();
        // Every byte below 0x80 round-trips.
        let all: std::string::String = (0u8..0x80).map(char::from).collect();
        let mut out = [0u8; 512];
        let mut w = Writer::new(&mut out);
        write_string(&mut w, &all).unwrap();
        let n = w.len();
        let mut buf = [0u8; 128];
        let mut r = Reader::new(&out[..n]).unwrap();
        assert_eq!(r.string(&mut buf).unwrap(), all.as_bytes());
        // Full: `None`, for each part.
        for len in 0..8 {
            let mut out = [0u8; 8];
            let mut w = Writer::new(&mut out[..len]);
            assert_eq!(write_string(&mut w, "ab\ncd"), None, "{len}");
        }
    }

    #[test]
    fn fuzzed() {
        // Bytes from JSON's alphabet, so deep paths are reached; what reads
        // whole also skips whole.
        let alphabet = b"{}[]:,\"\\ \n01239-.eE+abnu\x00tfl\xc3\xa9d8";
        let mut read = 0;
        crate::fuzz(300_000, alphabet.len() as u8, |m| {
            let text: Vec<u8> = m.iter().map(|b| alphabet[usize::from(*b)]).collect();
            if read_all(&text).is_ok() {
                read += 1;
                assert!(skip_all(&text).is_ok(), "{text:?}");
            }
            let _ = skip_all(&text);
            let _ = read_all(m);
        });
        // Mutations of an answer as a provider writes it.
        let seed = br#"{"id":"msg_1","type":"message","content":[{"type":"text","text":"Hi \u00e9\ud83d\ude00\n"}],"usage":{"input_tokens":12,"output_tokens":3,"x":-1.5e3},"stop_sequence":null,"ok":true}"#;
        let mut x = 0x9e37_79b9_7f4a_7c15u64;
        let mut mutated = 0;
        for _ in 0..300_000 {
            let mut text = seed.to_vec();
            for _ in 0..1 + x % 3 {
                x ^= x << 13;
                x ^= x >> 7;
                x ^= x << 17;
                let i = (x as usize >> 8) % text.len();
                match x % 3 {
                    0 => text[i] = alphabet[(x >> 40) as usize % alphabet.len()],
                    1 => text.insert(i, alphabet[(x >> 40) as usize % alphabet.len()]),
                    _ => {
                        text.remove(i);
                    }
                }
            }
            if read_all(&text).is_ok() {
                mutated += 1;
                assert!(skip_all(&text).is_ok());
            }
        }
        assert!(read > 50, "only {read} fuzzed texts read");
        assert!(mutated > 30_000, "only {mutated} mutated texts read");
    }
}
