//! The inference interface, version 1 (inference.md): requests, replies,
//! and status codes. Every request is a `call` except `ATTACH`
//! ([`crate::op::ATTACH`]), a plain `send` carrying the client's buffer,
//! from which `GENERATE` takes the prompt. Tokens are pulled with `NEXT`.
//! Greedy decoding only, so a result can be replayed exactly.

use crate::{Reader, Refused, Writer, op as common, split, status};

pub const NAME: &[u8] = b"inference";
pub const VERSION: u8 = 1;

/// Operation codes.
pub mod op {
    pub const GENERATE: u8 = 1;
    pub const NEXT: u8 = 2;
    pub const CANCEL: u8 = 3;
    pub const RESULT: u8 = 4;
    /// From `init` only (no badge): forget client `badge`, as its process
    /// ended: its buffer, record, and any session (#100).
    pub const RELEASE: u8 = 5;
    /// A client's admission limits (#118), only without a badge.
    pub const LIMIT: u8 = 6;
    /// Where an ended session's text came from (#369, broker.md): the
    /// model broker's, for a remote model. The inference service does not
    /// know it and answers `BAD_REQUEST`.
    pub const ORIGIN: u8 = 7;
}

/// How long a client waits for a `GENERATE` answer: the service may load
/// a model and processes the whole prompt first. `init`'s health window
/// for the agent runtime is set above twice this (M4.5 review F1).
pub const GENERATE_US: u64 = 60_000_000;
/// A session with no `NEXT` for this long is cancelled by the service,
/// and ended by the agent runtime too (#211).
pub const IDLE_US: u64 = 10_000_000;
/// Most new tokens one `GENERATE` asks for.
pub const MAX_NEW: u16 = 2048;
/// Longest prompt (bytes of UTF-8 in the attached buffer).
pub const MAX_PROMPT: u32 = 64 << 10;
/// Largest buffer a client may attach: one prompt.
pub const MAX_BUFFER: u64 = MAX_PROMPT as u64;
/// Most tokens one `NEXT` returns.
pub const NEXT_TOKENS: usize = 16;
/// Most text bytes one `NEXT` returns.
pub const MAX_TEXT: usize = 240;

/// Reply status codes: the common ones this interface uses, then its own.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum Status {
    Ok = status::OK,
    BadRequest = status::BAD_REQUEST,
    Version = status::VERSION,
    NoAccess = status::NO_ACCESS,
    /// Another client's session is running.
    Busy = status::BUSY,
    /// Over [`MAX_NEW`] or [`MAX_PROMPT`].
    TooLarge = status::TOO_LARGE,
    /// No attached buffer, or the prompt is longer than it.
    NoBuffer = status::NO_BUFFER,
    Internal = status::INTERNAL,
    /// The model number is not in the manifest.
    NoModel = status::OWN,
    /// The model failed loading; the reply's second byte is the [`Step`].
    ModelInvalid = status::OWN + 1,
    /// Prompt plus requested tokens exceed the context the service allows.
    Context = status::OWN + 2,
    /// The session number is unknown, or not this client's.
    NoSession = status::OWN + 3,
    /// Past the client's admission limits (#118).
    OverLimit = status::OVER_LIMIT,
    /// `ORIGIN` of a local model's session (#369): it has none.
    NotFound = status::NOT_FOUND,
    /// A remote model's request failed at the gateway (#369, broker.md),
    /// with no fallback: the gateway's own status codes.
    NoSecret = crate::gateway::NO_SECRET,
    Tls = crate::gateway::TLS,
    /// The provider's answer was refused: by the gateway, or by the broker
    /// (an HTTP status other than 200, or a body it cannot parse).
    Answer = crate::gateway::ANSWER,
    NoAudit = crate::gateway::NO_AUDIT,
    Timeout = crate::gateway::TIMEOUT,
}

impl Status {
    pub fn from_code(code: u8) -> Self {
        [
            Self::Ok,
            Self::Version,
            Self::NoAccess,
            Self::Busy,
            Self::TooLarge,
            Self::NoBuffer,
            Self::Internal,
            Self::NoModel,
            Self::ModelInvalid,
            Self::Context,
            Self::NoSession,
            Self::OverLimit,
            Self::NotFound,
            Self::NoSecret,
            Self::Tls,
            Self::Answer,
            Self::NoAudit,
            Self::Timeout,
        ]
        .into_iter()
        .find(|s| *s as u8 == code)
        .unwrap_or(Self::BadRequest)
    }
}

/// The loading step a model failed at (`MODEL_INVALID`, `INFO`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum Step {
    /// The file is missing or could not be read from the store.
    Read = 1,
    /// Its size is not the manifest's.
    Size = 2,
    /// Its SHA-256 is not the manifest's.
    Hash = 3,
    /// The GGUF reader, model loader, or tokenizer refused it.
    Format = 4,
    /// A configuration value is not the manifest's.
    Config = 5,
}

impl Step {
    pub fn from_code(code: u8) -> Option<Self> {
        [
            Self::Read,
            Self::Size,
            Self::Hash,
            Self::Format,
            Self::Config,
        ]
        .into_iter()
        .find(|s| *s as u8 == code)
    }
}

/// Why generation ended (`NEXT`, `RESULT`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum Stop {
    /// The model produced an end-of-text token.
    EndOfText = 1,
    /// The requested number of tokens was generated.
    TokenLimit = 2,
    /// `CANCEL`, or no `NEXT` for the idle time.
    Cancelled = 3,
}

impl Stop {
    pub fn from_code(code: u8) -> Option<Self> {
        [Self::EndOfText, Self::TokenLimit, Self::Cancelled]
            .into_iter()
            .find(|s| *s as u8 == code)
    }
}

/// A parsed request.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Request {
    /// Generate from the first `prompt_len` bytes of the attached buffer.
    Generate {
        model: u8,
        max_new: u16,
        prompt_len: u32,
    },
    Next {
        session: u32,
    },
    Cancel {
        session: u32,
    },
    Result {
        session: u32,
    },
    Release {
        client: u32,
    },
    /// `client`'s admission (#118): prompt and new tokens per minute, and
    /// the longest prompt in tokens; `u32::MAX` for no limit.
    Limit {
        client: u32,
        tokens_per_min: u32,
        prompt_tokens: u32,
    },
    /// The attached capability's size in bytes.
    Attach {
        len: u64,
    },
    Info,
    /// Where `session`'s text came from, after it ended (#369).
    Origin {
        session: u32,
    },
}

/// Parses a request message (trailing bytes refused). Limits are the
/// service's to check, so it can answer `TOO_LARGE`.
pub fn parse(msg: &[u8]) -> Result<Request, Refused> {
    let (code, body) = split(msg, VERSION)?;
    let mut r = Reader::new(body);
    let req = (|| {
        Some(match code {
            op::GENERATE => Request::Generate {
                model: r.u8()?,
                max_new: r.u16()?,
                prompt_len: r.u32()?,
            },
            op::NEXT => Request::Next { session: r.u32()? },
            op::CANCEL => Request::Cancel { session: r.u32()? },
            op::RESULT => Request::Result { session: r.u32()? },
            op::ORIGIN => Request::Origin { session: r.u32()? },
            op::RELEASE => Request::Release { client: r.u32()? },
            op::LIMIT => Request::Limit {
                client: r.u32()?,
                tokens_per_min: r.u32()?,
                prompt_tokens: r.u32()?,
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

/// Writes `req` into `out`; returns its length.
pub fn encode(req: &Request, out: &mut [u8]) -> Option<usize> {
    let mut w = Writer::new(out);
    match *req {
        Request::Generate {
            model,
            max_new,
            prompt_len,
        } => {
            w.bytes(&[VERSION, op::GENERATE, model])?;
            w.u16(max_new)?;
            w.u32(prompt_len)?;
        }
        Request::Next { session } => {
            w.bytes(&[VERSION, op::NEXT])?;
            w.u32(session)?;
        }
        Request::Cancel { session } => {
            w.bytes(&[VERSION, op::CANCEL])?;
            w.u32(session)?;
        }
        Request::Result { session } => {
            w.bytes(&[VERSION, op::RESULT])?;
            w.u32(session)?;
        }
        Request::Origin { session } => {
            w.bytes(&[VERSION, op::ORIGIN])?;
            w.u32(session)?;
        }
        Request::Release { client } => {
            w.bytes(&[VERSION, op::RELEASE])?;
            w.u32(client)?;
        }
        Request::Limit {
            client,
            tokens_per_min,
            prompt_tokens,
        } => {
            w.bytes(&[VERSION, op::LIMIT])?;
            w.u32(client)?;
            w.u32(tokens_per_min)?;
            w.u32(prompt_tokens)?;
        }
        Request::Attach { len } => {
            w.bytes(&[VERSION, common::ATTACH])?;
            w.u64(len)?;
        }
        Request::Info => w.bytes(&[VERSION, common::INFO])?,
    }
    Some(w.len())
}

/// The `GENERATE` reply: `[OK, session u32, prompt tokens u32]`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Started {
    pub session: u32,
    pub prompt_tokens: u32,
}

impl Started {
    pub fn encode(&self, out: &mut [u8]) -> Option<usize> {
        let mut w = Writer::new(out);
        w.bytes(&[status::OK])?;
        w.u32(self.session)?;
        w.u32(self.prompt_tokens)?;
        Some(w.len())
    }
    pub fn parse(reply: &[u8]) -> Option<Self> {
        let mut r = Reader::new(reply);
        let ok = r.u8()? == status::OK;
        let s = Self {
            session: r.u32()?,
            prompt_tokens: r.u32()?,
        };
        (ok && r.is_empty()).then_some(s)
    }
}

/// The `NEXT` reply: `[OK, stop (0: more follows), text length, text]`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Tokens<'a> {
    pub stop: Option<Stop>,
    pub text: &'a [u8],
}

impl<'a> Tokens<'a> {
    pub fn encode(&self, out: &mut [u8]) -> Option<usize> {
        if self.text.len() > MAX_TEXT {
            return None;
        }
        let mut w = Writer::new(out);
        let stop = self.stop.map_or(0, |s| s as u8);
        w.bytes(&[status::OK, stop, self.text.len() as u8])?;
        w.bytes(self.text)?;
        Some(w.len())
    }
    pub fn parse(reply: &'a [u8]) -> Option<Self> {
        let mut r = Reader::new(reply);
        let ok = r.u8()? == status::OK;
        let stop = match r.u8()? {
            0 => None,
            c => Some(Stop::from_code(c)?),
        };
        let n = usize::from(r.u8()?);
        let text = r.take(n)?;
        (ok && n <= MAX_TEXT && r.is_empty()).then_some(Self { stop, text })
    }
}

/// The `RESULT` reply: the record of one generation, for the audit trail.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Record {
    pub model: u8,
    pub sha256: [u8; 32],
    /// `pharos-infer`'s version: major, minor, patch.
    pub engine: [u8; 3],
    /// Settings: greedy decoding (the only one in version 1) and the
    /// requested maximum.
    pub max_new: u16,
    pub prompt_tokens: u32,
    pub generated: u32,
    pub stop: Stop,
    pub prompt_us: u64,
    pub generate_us: u64,
}

/// Sampling setting in a record: greedy.
const GREEDY: u8 = 0;

impl Record {
    pub fn encode(&self, out: &mut [u8]) -> Option<usize> {
        let mut w = Writer::new(out);
        w.bytes(&[status::OK, self.model])?;
        w.bytes(&self.sha256)?;
        w.bytes(&self.engine)?;
        w.bytes(&[GREEDY])?;
        w.u16(self.max_new)?;
        w.u32(self.prompt_tokens)?;
        w.u32(self.generated)?;
        w.bytes(&[self.stop as u8])?;
        w.u64(self.prompt_us)?;
        w.u64(self.generate_us)?;
        Some(w.len())
    }
    pub fn parse(reply: &[u8]) -> Option<Self> {
        let mut r = Reader::new(reply);
        let ok = r.u8()? == status::OK;
        let model = r.u8()?;
        let sha256 = r.take(32)?.try_into().ok()?;
        let engine = r.take(3)?.try_into().ok()?;
        let greedy = r.u8()? == GREEDY;
        let rec = Self {
            model,
            sha256,
            engine,
            max_new: r.u16()?,
            prompt_tokens: r.u32()?,
            generated: r.u32()?,
            stop: Stop::from_code(r.u8()?)?,
            prompt_us: r.u64()?,
            generate_us: r.u64()?,
        };
        (ok && greedy && r.is_empty()).then_some(rec)
    }
}

/// Why a remote model's request fell back to a local model (#369): the
/// gateway's status, and the HTTP status if it answered.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Fallback {
    /// The local model generated on (1 to 31).
    pub model: u8,
    /// The gateway's status: `TLS`, `TIMEOUT`, or `OK` with `http` 429 or
    /// 5xx.
    pub status: u8,
    pub http: u16,
}

/// A remote model's redactions (`pharos_programs::redact::Counts`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Redactions {
    pub key: u32,
    pub token: u32,
    pub card: u32,
    pub email: u32,
}

impl Redactions {
    /// Every match, of every kind: the record's `r<count>`.
    pub fn total(&self) -> u32 {
        self.key
            .saturating_add(self.token)
            .saturating_add(self.card)
            .saturating_add(self.email)
    }
}

/// Longest provider model name in [`Origin`].
pub const MAX_ORIGIN_MODEL: usize = 64;

/// The `ORIGIN` reply (#369, broker.md): `[OK, route length, route, model
/// length, model, input u32, output u32, key u32, token u32, card u32,
/// email u32, sent u32, fallback model (0: none), gateway status, http
/// u16]`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Origin<'a> {
    /// The gateway route the request went on.
    pub route: &'a [u8],
    /// The model the provider says answered; empty when it fell back.
    pub model: &'a [u8],
    /// The provider's token counts; 0 on a fallback, whose counts are the
    /// local model's, in `RESULT`.
    pub input_tokens: u32,
    pub output_tokens: u32,
    pub redactions: Redactions,
    /// Bytes of the redacted prompt, written back into the client's
    /// attached buffer from offset 0.
    pub sent: u32,
    pub fallback: Option<Fallback>,
}

impl<'a> Origin<'a> {
    fn valid_model(m: &[u8], fallback: bool) -> bool {
        if fallback {
            return m.is_empty();
        }
        (1..=MAX_ORIGIN_MODEL).contains(&m.len()) && m.iter().all(u8::is_ascii_graphic)
    }

    pub fn encode(&self, out: &mut [u8]) -> Option<usize> {
        if !crate::vault::valid_name(self.route)
            || !Self::valid_model(self.model, self.fallback.is_some())
            || self.fallback.is_some_and(|f| f.model == 0)
            || self.sent > MAX_PROMPT
        {
            return None;
        }
        let mut w = Writer::new(out);
        w.bytes(&[status::OK, self.route.len() as u8])?;
        w.bytes(self.route)?;
        w.bytes(&[self.model.len() as u8])?;
        w.bytes(self.model)?;
        let r = self.redactions;
        for n in [
            self.input_tokens,
            self.output_tokens,
            r.key,
            r.token,
            r.card,
            r.email,
            self.sent,
        ] {
            w.u32(n)?;
        }
        let f = self.fallback.unwrap_or(Fallback {
            model: 0,
            status: 0,
            http: 0,
        });
        w.bytes(&[f.model, f.status])?;
        w.u16(f.http)?;
        Some(w.len())
    }

    pub fn parse(reply: &'a [u8]) -> Option<Self> {
        let mut r = Reader::new(reply);
        let ok = r.u8()? == status::OK;
        let n = usize::from(r.u8()?);
        let route = r.take(n)?;
        let n = usize::from(r.u8()?);
        let model = r.take(n)?;
        let input_tokens = r.u32()?;
        let output_tokens = r.u32()?;
        let redactions = Redactions {
            key: r.u32()?,
            token: r.u32()?,
            card: r.u32()?,
            email: r.u32()?,
        };
        let sent = r.u32()?;
        let (model_n, gw) = (r.u8()?, r.u8()?);
        let http = r.u16()?;
        let fallback = match model_n {
            0 if gw == 0 && http == 0 => None,
            0 => return None,
            m => Some(Fallback {
                model: m,
                status: gw,
                http,
            }),
        };
        let o = Self {
            route,
            model,
            input_tokens,
            output_tokens,
            redactions,
            sent,
            fallback,
        };
        (ok && r.is_empty()
            && crate::vault::valid_name(route)
            && Self::valid_model(model, fallback.is_some())
            && sent <= MAX_PROMPT)
            .then_some(o)
    }
}

/// The agent runtime's `infer` event for a remote model (#369,
/// broker.md, "The records"): `remote <route> <model> r<count>[ f<n>]
/// s<hex>`, at most 64 bytes, the model name cut first (to `~` at least),
/// then the end. Read by the dashboard and the evidence report; a field
/// cut away is `None`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RemoteEvent<'a> {
    pub route: &'a [u8],
    /// The provider's model, `-` on a fallback; a cut one ends with `~`.
    pub model: &'a [u8],
    pub redactions: Option<u32>,
    /// The local model it fell back to.
    pub fallback: Option<u8>,
    /// The redacted prompt's HMAC, in hex, perhaps cut.
    pub sent: Option<&'a [u8]>,
}

impl<'a> RemoteEvent<'a> {
    pub fn parse(detail: &'a [u8]) -> Option<Self> {
        let mut words = detail.strip_prefix(b"remote ")?.split(|b| *b == b' ');
        let route = words.next().filter(|w| !w.is_empty())?;
        let model = words.next().filter(|w| !w.is_empty())?;
        let number = |w: &[u8]| -> Option<u32> {
            (!w.is_empty() && w.len() <= 10 && w.iter().all(u8::is_ascii_digit))
                .then(|| {
                    w.iter().try_fold(0u32, |n, d| {
                        n.checked_mul(10)?.checked_add(u32::from(d - b'0'))
                    })
                })
                .flatten()
        };
        let mut e = Self {
            route,
            model,
            redactions: None,
            fallback: None,
            sent: None,
        };
        let mut word = words.next();
        if let Some(w) = word.and_then(|w| w.strip_prefix(b"r")) {
            e.redactions = number(w);
            word = words.next();
        }
        if let Some(w) = word.and_then(|w| w.strip_prefix(b"f")) {
            e.fallback = number(w).and_then(|n| u8::try_from(n).ok());
            word = words.next();
        }
        if let Some(w) = word.and_then(|w| w.strip_prefix(b"s")) {
            e.sent = Some(w);
            word = words.next();
        }
        word.is_none().then_some(e)
    }
}

/// A model's state in `INFO`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ModelState {
    NotLoaded,
    Loaded,
    Failed(Step),
}

/// One manifest model in `INFO`'s details: `[number, state, step, context
/// u32, SHA-256, name length, name]` (step 0 unless failed).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Model<'a> {
    pub number: u8,
    pub state: ModelState,
    /// Prompt plus new tokens the service allows.
    pub context: u32,
    pub sha256: [u8; 32],
    pub name: &'a [u8],
}

impl<'a> Model<'a> {
    /// Appends this model to `INFO` details.
    pub fn encode(&self, w: &mut Writer<'_>) -> Option<()> {
        let (state, step) = match self.state {
            ModelState::NotLoaded => (0, 0),
            ModelState::Loaded => (1, 0),
            ModelState::Failed(s) => (2, s as u8),
        };
        w.bytes(&[self.number, state, step])?;
        w.u32(self.context)?;
        w.bytes(&self.sha256)?;
        w.bytes(&[u8::try_from(self.name.len()).ok()?])?;
        w.bytes(self.name)
    }

    fn parse(r: &mut Reader<'a>) -> Option<Self> {
        let number = r.u8()?;
        let state = match (r.u8()?, r.u8()?) {
            (0, 0) => ModelState::NotLoaded,
            (1, 0) => ModelState::Loaded,
            (2, s) => ModelState::Failed(Step::from_code(s)?),
            _ => return None,
        };
        let context = r.u32()?;
        let sha256 = r.take(32)?.try_into().ok()?;
        let n = usize::from(r.u8()?);
        Some(Self {
            number,
            state,
            context,
            sha256,
            name: r.take(n)?,
        })
    }

    /// The models in `INFO` details (a count, then each model); `None` if
    /// malformed.
    pub fn list(details: &'a [u8], out: &mut [Option<Model<'a>>]) -> Option<usize> {
        let mut r = Reader::new(details);
        let count = usize::from(r.u8()?);
        if count > out.len() {
            return None;
        }
        for slot in out.iter_mut().take(count) {
            *slot = Some(Self::parse(&mut r)?);
        }
        r.is_empty().then_some(count)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Info, fuzz};

    #[test]
    fn requests_round_trip() {
        let reqs = [
            Request::Generate {
                model: 2,
                max_new: 300,
                prompt_len: 70_000,
            },
            Request::Next { session: 7 },
            Request::Cancel { session: u32::MAX },
            Request::Result { session: 1 },
            Request::Release { client: 7 },
            Request::Limit {
                client: 3,
                tokens_per_min: 30,
                prompt_tokens: u32::MAX,
            },
            Request::Attach { len: 4096 },
            Request::Info,
            Request::Origin { session: 9 },
        ];
        for req in reqs {
            let mut buf = [0u8; 64];
            let n = encode(&req, &mut buf).unwrap();
            assert_eq!(buf[0], VERSION);
            assert_eq!(parse(&buf[..n]), Ok(req));
            assert!(parse(&buf[..n - 1]).is_err(), "{req:?} truncated");
            assert_eq!(parse(&buf[..n + 1]), Err(Refused::Bad), "{req:?} + byte");
            let mut other = buf;
            other[0] = VERSION + 1;
            assert_eq!(parse(&other[..n]), Err(Refused::Version), "{req:?} v2");
            assert_eq!(encode(&req, &mut buf[..n - 1]), None, "too small");
        }
        assert_eq!(parse(&[VERSION, 0]), Err(Refused::Bad), "unknown op");
        fuzz(100_000, 8, |m| {
            let _ = parse(m);
        });
        fuzz(100_000, 8, |m| {
            let mut v = [0u8; 302];
            v[0] = VERSION;
            v[1..1 + m.len()].copy_from_slice(m);
            let _ = parse(&v[..1 + m.len()]);
        });
    }

    #[test]
    fn replies_round_trip_and_refuse_bad_bytes() {
        let mut out = [0u8; 256];
        let started = Started {
            session: 3,
            prompt_tokens: 233,
        };
        let n = started.encode(&mut out).unwrap();
        assert_eq!(Started::parse(&out[..n]), Some(started));
        assert_eq!(Started::parse(&out[..n - 1]), None);

        let text = [b'x'; MAX_TEXT];
        for stop in [None, Some(Stop::EndOfText), Some(Stop::TokenLimit)] {
            let t = Tokens { stop, text: &text };
            let n = t.encode(&mut out).unwrap();
            assert!(n <= 256, "fits one message");
            assert_eq!(Tokens::parse(&out[..n]), Some(t));
            assert_eq!(Tokens::parse(&out[..n - 1]), None);
        }
        let long = [0u8; MAX_TEXT + 1];
        assert_eq!(
            Tokens {
                stop: None,
                text: &long
            }
            .encode(&mut out),
            None
        );
        assert_eq!(Tokens::parse(&[0, 9, 0]), None, "unknown stop");

        let rec = Record {
            model: 1,
            sha256: [7; 32],
            engine: [0, 2, 0],
            max_new: 64,
            prompt_tokens: 233,
            generated: 64,
            stop: Stop::TokenLimit,
            prompt_us: 8_400_000,
            generate_us: 4_000_000,
        };
        let n = rec.encode(&mut out).unwrap();
        assert_eq!(Record::parse(&out[..n]), Some(rec));
        assert_eq!(Record::parse(&out[..n - 1]), None);
        let mut sampled = out;
        sampled[37] = 1;
        assert_eq!(Record::parse(&sampled[..n]), None, "not greedy");

        let origin = Origin {
            route: b"claude",
            model: b"claude-sonnet-4-5-20250929",
            input_tokens: 2048,
            output_tokens: 17,
            redactions: Redactions {
                key: 1,
                token: 2,
                card: 0,
                email: 3,
            },
            sent: 1500,
            fallback: None,
        };
        let fallen = Origin {
            model: b"",
            fallback: Some(Fallback {
                model: 2,
                status: crate::gateway::OK,
                http: 503,
            }),
            ..origin
        };
        let widest = Origin {
            route: &[b'r'; 32],
            model: &[b'm'; MAX_ORIGIN_MODEL],
            ..origin
        };
        for o in [origin, fallen, widest] {
            let n = o.encode(&mut out).unwrap();
            assert!(n <= 256);
            assert_eq!(Origin::parse(&out[..n]), Some(o));
            for cut in 0..n {
                assert_eq!(Origin::parse(&out[..cut]), None, "cut at {cut}");
            }
            let mut long = out;
            long[n] = 0;
            assert_eq!(Origin::parse(&long[..=n]), None, "a byte more");
            assert_eq!(o.encode(&mut out[..n - 1]), None, "too small");
        }
        assert_eq!(origin.redactions.total(), 6);
        // What it refuses to write, and so to read.
        for bad in [
            Origin {
                route: b"",
                ..origin
            },
            Origin {
                route: b"Upper",
                ..origin
            },
            Origin {
                model: b"",
                ..origin
            },
            Origin {
                model: b"two words",
                ..origin
            },
            Origin {
                model: &[b'm'; MAX_ORIGIN_MODEL + 1],
                ..origin
            },
            Origin {
                model: b"m",
                ..fallen
            },
            Origin {
                sent: MAX_PROMPT + 1,
                ..origin
            },
            Origin {
                fallback: Some(Fallback {
                    model: 0,
                    status: 41,
                    http: 0,
                }),
                model: b"",
                ..origin
            },
        ] {
            assert_eq!(bad.encode(&mut out), None, "{bad:?}");
        }
        // A model byte of 0 with a reason is no fallback and no answer.
        let n = origin.encode(&mut out).unwrap();
        let mut odd = out;
        odd[n - 3] = 41;
        assert_eq!(Origin::parse(&odd[..n]), None);
        let mut odd = out;
        odd[0] = status::NOT_FOUND;
        assert_eq!(Origin::parse(&odd[..n]), None, "not OK");

        let models = [
            Model {
                number: 1,
                state: ModelState::NotLoaded,
                context: 2048,
                sha256: [1; 32],
                name: b"qwen2.5-0.5b-instruct-q8_0",
            },
            Model {
                number: 2,
                state: ModelState::Failed(Step::Hash),
                context: 64,
                sha256: [2; 32],
                name: b"test",
            },
        ];
        let mut details = [0u8; 200];
        let mut w = Writer::new(&mut details);
        w.bytes(&[2]).unwrap();
        for m in &models {
            m.encode(&mut w).unwrap();
        }
        let len = w.len();
        let info = Info {
            name: NAME,
            low: VERSION,
            high: VERSION,
            details: &details[..len],
        };
        let n = info.encode(&mut out).unwrap();
        assert!(n <= 256, "INFO with both models fits one message");
        let parsed = Info::parse(&out[..n]).unwrap();
        let mut list = [None; 4];
        assert_eq!(Model::list(parsed.details, &mut list), Some(2));
        assert_eq!(list[..2], [Some(models[0]), Some(models[1])]);
        assert_eq!(Model::list(&details[..len - 1], &mut list), None);
        assert_eq!(Model::list(&details[..len], &mut [None]), None, "room");
        fuzz(100_000, 8, |m| {
            let _ = (Started::parse(m), Tokens::parse(m), Record::parse(m));
            let _ = (Origin::parse(m), RemoteEvent::parse(m));
            let _ = Model::list(m, &mut [None; 4]);
        });
        // Fuzzed from a valid reply, so parsing goes deep.
        let n = origin.encode(&mut out).unwrap();
        let valid = out;
        fuzz(100_000, 255, |m| {
            // A few bytes replaced: each pair is a position and a value.
            let mut v = valid;
            for p in m.as_chunks::<2>().0.iter().take(3) {
                v[usize::from(p[0]) % n] = p[1];
            }
            if let Some(o) = Origin::parse(&v[..n]) {
                let mut again = [0u8; 256];
                let k = o.encode(&mut again).unwrap();
                assert_eq!(&again[..k], &v[..n], "what parses encodes back");
            }
        });
    }

    #[test]
    fn remote_events_are_read_whole_or_cut() {
        let hex = [b'a'; 32];
        let whole = [&b"remote claude claude-sonnet r3 f2 s"[..], &hex].concat();
        assert_eq!(
            RemoteEvent::parse(&whole),
            Some(RemoteEvent {
                route: b"claude",
                model: b"claude-sonnet",
                redactions: Some(3),
                fallback: Some(2),
                sent: Some(&hex),
            })
        );
        let plain = RemoteEvent::parse(b"remote gpu q~ r0 s0123").unwrap();
        assert_eq!(
            (plain.model, plain.redactions, plain.fallback, plain.sent),
            (&b"q~"[..], Some(0), None, Some(&b"0123"[..]))
        );
        // Cut before the hash, or within the count: what is there is read.
        let cut = RemoteEvent::parse(b"remote gpu ~ r12").unwrap();
        assert_eq!((cut.redactions, cut.sent), (Some(12), None));
        let cut = RemoteEvent::parse(b"remote gpu ~ r").unwrap();
        assert_eq!(cut.redactions, None);
        for bad in [
            &b""[..],
            b"remote",
            b"remote ",
            b"remote claude",
            b"remote claude ",
            b"remote  m r1",
            b"remote claude m r1 s00 extra",
            b"remote claude m s00 r1",
            b"o0123 5 6",
        ] {
            assert_eq!(RemoteEvent::parse(bad), None, "{bad:?}");
        }
        assert_eq!(
            RemoteEvent::parse(b"remote r m r99999999999 f300").map(|e| (e.redactions, e.fallback)),
            Some((None, None)),
            "out of range"
        );
    }

    #[test]
    fn status_and_step_codes() {
        for s in [
            Status::Ok,
            Status::Version,
            Status::NoAccess,
            Status::Busy,
            Status::TooLarge,
            Status::NoBuffer,
            Status::Internal,
            Status::NoModel,
            Status::ModelInvalid,
            Status::Context,
            Status::NoSession,
            Status::OverLimit,
            Status::NotFound,
            Status::NoSecret,
            Status::Tls,
            Status::Answer,
            Status::NoAudit,
            Status::Timeout,
        ] {
            assert_eq!(Status::from_code(s as u8), s);
        }
        // A remote request's failures are the gateway's own codes (#369).
        assert_eq!(Status::Tls as u8, crate::gateway::TLS);
        assert_eq!(Status::Timeout as u8, crate::gateway::TIMEOUT);
        assert_eq!(Status::Answer as u8, crate::gateway::ANSWER);
        // A service that does not know ORIGIN refuses it as any unknown
        // operation: BAD_REQUEST (#369).
        let mut out = [0u8; 4];
        assert_eq!(crate::refusal(Refused::Bad, VERSION, &mut out), 1);
        assert_eq!(out[0], Status::BadRequest as u8);
        assert_eq!(Status::NoModel as u8, 32);
        assert_eq!(Status::NoSession as u8, 35);
        assert_eq!(Status::from_code(200), Status::BadRequest);
        assert_eq!(Step::from_code(3), Some(Step::Hash));
        assert_eq!(Step::from_code(0), None);
    }
}
