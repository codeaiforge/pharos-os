//! Provider adapters (broker.md, "A remote GENERATE" and "Parsing
//! answers", D-041, #367), host-tested: a remote model's request body, and
//! the provider's answer read with [`pharos_proto::json`].
//!
//! Two formats: Anthropic's Messages API ([`Format::Messages`]) and the
//! OpenAI-style chat completions, also a GPU host's server
//! ([`Format::Chat`]). Both take the same body: the model, `max_tokens`,
//! and the prompt as one user message; no streaming, no tools, no system
//! prompt. The answer is untrusted: only the model that answered, the
//! text, the stop reason, and the token counts are read, each bounded;
//! every other field is skipped but must still be well-formed JSON. The
//! strings read may not escape printable ASCII ([`Reader::strict`]): the
//! gateway strips the provider's key only as it appears in the raw body,
//! so `\u0073k-…` would reach the agent whole (M6.9 review F3).

use alloc::vec;
use alloc::vec::Vec;

use pharos_proto::Writer;
use pharos_proto::infer::{MAX_NEW, Stop};
use pharos_proto::json::{self, Fault, Kind, Reader};

/// Longest model name, in printable bytes.
pub const MAX_MODEL: usize = 64;
/// Longest answer text: [`MAX_NEW`] tokens, 8 bytes each.
pub const MAX_ANSWER_TEXT: usize = 16 * 1024;
/// Longest key, block type, or stop reason read.
const MAX_WORD: usize = 64;

/// A provider's answer format.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Format {
    /// Anthropic's Messages API (`POST /v1/messages`).
    Messages,
    /// OpenAI-style chat completions (`POST /v1/chat/completions`).
    Chat,
}

/// Why a request is not built or an answer not taken.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refused {
    /// The body does not fit the route's `max_body` (`TOO_LARGE`).
    TooLarge,
    /// `max_new` is 0 or over [`MAX_NEW`].
    MaxNew,
    /// The prompt is not UTF-8, so not a JSON string.
    Prompt,
    /// The answer is not JSON within the reader's bounds (a text over
    /// [`MAX_ANSWER_TEXT`] is [`Fault::LongString`]).
    Json(json::Error),
    /// A field read is missing or of the wrong kind.
    Shape,
    /// The model name is empty, over [`MAX_MODEL`], or not printable.
    Model,
    /// More output tokens than asked for, more input tokens than the
    /// request's own bound, or a count over `u32`.
    Tokens,
}

impl From<json::Error> for Refused {
    fn from(e: json::Error) -> Self {
        Self::Json(e)
    }
}

/// What a provider answered.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Answer {
    model: [u8; MAX_MODEL],
    model_len: usize,
    /// The text, untrusted (valid UTF-8, at most [`MAX_ANSWER_TEXT`]).
    pub text: Vec<u8>,
    /// `EndOfText` for the provider's normal stop, `TokenLimit` for its
    /// length stop, `Cancelled` for anything else.
    pub stop: Stop,
    pub input_tokens: u32,
    pub output_tokens: u32,
}

impl Answer {
    /// The model the provider says answered.
    pub fn model(&self) -> &[u8] {
        &self.model[..self.model_len]
    }
}

fn check_max_new(max_new: u16) -> Result<(), Refused> {
    if max_new == 0 || max_new > MAX_NEW {
        return Err(Refused::MaxNew);
    }
    Ok(())
}

/// Builds the request body for `model` into `out` (at most the route's
/// `max_body`): returns its length. The same body serves both formats.
pub fn request(
    model: &[u8],
    prompt: &[u8],
    max_new: u16,
    out: &mut [u8],
) -> Result<usize, Refused> {
    check_max_new(max_new)?;
    if !printable(model) {
        return Err(Refused::Model);
    }
    let model = core::str::from_utf8(model).map_err(|_| Refused::Model)?;
    let prompt = core::str::from_utf8(prompt).map_err(|_| Refused::Prompt)?;
    let mut w = Writer::new(out);
    body(&mut w, model, prompt, max_new).ok_or(Refused::TooLarge)?;
    Ok(w.len())
}

fn body(w: &mut Writer, model: &str, prompt: &str, max_new: u16) -> Option<()> {
    let mut digits = [0u8; 5];
    let mut n = max_new;
    let mut at = digits.len();
    while n > 0 {
        at -= 1;
        digits[at] = b'0' + (n % 10) as u8;
        n /= 10;
    }
    w.bytes(b"{\"model\":")?;
    json::write_string(w, model)?;
    w.bytes(b",\"max_tokens\":")?;
    w.bytes(&digits[at..])?;
    w.bytes(b",\"messages\":[{\"role\":\"user\",\"content\":")?;
    json::write_string(w, prompt)?;
    w.bytes(b"}]}")
}

/// A model name: 1 to [`MAX_MODEL`] printable ASCII bytes, no space.
fn printable(name: &[u8]) -> bool {
    (1..=MAX_MODEL).contains(&name.len()) && name.iter().all(u8::is_ascii_graphic)
}

/// Reads `body`, a provider's answer in `format` to a request for
/// `max_new` tokens whose input could count at most `max_input` tokens
/// (the prompt's bytes sent plus the framing, broker.md, "Bounds"): a
/// count over either refuses the answer, so a provider cannot charge an
/// agent's budget past its request (M6.9 review G2).
pub fn parse(format: Format, body: &[u8], max_new: u16, max_input: u32) -> Result<Answer, Refused> {
    check_max_new(max_new)?;
    let mut answer = Answer {
        model: [0; MAX_MODEL],
        model_len: 0,
        text: vec![0; MAX_ANSWER_TEXT],
        stop: Stop::Cancelled,
        input_tokens: 0,
        output_tokens: 0,
    };
    let mut r = Reader::new(body)?.strict();
    let mut key = [0u8; MAX_WORD];
    let (mut model, mut text, mut stop, mut usage) = (false, None, None, None);
    r.object()?;
    while let Some(k) = r.key(&mut key)? {
        match (format, k) {
            (_, b"model") => {
                answer.model_len = model_name(&mut r, &mut answer.model)?;
                model = true;
            }
            (Format::Messages, b"content") => text = Some(blocks(&mut r, &mut answer.text)?),
            (Format::Messages, b"stop_reason") => {
                stop = Some(match word(&mut r)?.as_slice() {
                    b"end_turn" | b"stop_sequence" => Stop::EndOfText,
                    b"max_tokens" => Stop::TokenLimit,
                    _ => Stop::Cancelled,
                });
            }
            (Format::Messages, b"usage") => {
                usage = Some(tokens(&mut r, b"input_tokens", b"output_tokens")?);
            }
            (Format::Chat, b"choices") => {
                let (n, s) = choices(&mut r, &mut answer.text)?;
                text = Some(n);
                stop = Some(s);
            }
            (Format::Chat, b"usage") => {
                usage = Some(tokens(&mut r, b"prompt_tokens", b"completion_tokens")?);
            }
            _ => r.skip()?,
        }
    }
    r.end()?;
    let (true, Some(text), Some(stop), Some((input, output))) = (model, text, stop, usage) else {
        return Err(Refused::Shape);
    };
    if output > u64::from(max_new) || input > u64::from(max_input) {
        return Err(Refused::Tokens);
    }
    answer.text.truncate(text);
    answer.stop = stop;
    answer.input_tokens = u32::try_from(input).map_err(|_| Refused::Tokens)?;
    answer.output_tokens = output as u32;
    Ok(answer)
}

fn model_name(r: &mut Reader, buf: &mut [u8; MAX_MODEL]) -> Result<usize, Refused> {
    let name = r.string(buf).map_err(|e| match e.fault {
        Fault::LongString => Refused::Model,
        Fault::Type => Refused::Shape,
        _ => Refused::Json(e),
    })?;
    if !printable(name) {
        return Err(Refused::Model);
    }
    Ok(name.len())
}

/// A short string (a block type, a stop reason); a string of another kind
/// is [`Refused::Shape`].
fn word(r: &mut Reader) -> Result<Word, Refused> {
    let mut w = Word([0; MAX_WORD], 0);
    w.1 = string(r, &mut w.0)?;
    Ok(w)
}

struct Word([u8; MAX_WORD], usize);

impl Word {
    fn as_slice(&self) -> &[u8] {
        &self.0[..self.1]
    }
}

/// A string into `buf`: its length; another kind of value is
/// [`Refused::Shape`].
fn string(r: &mut Reader, buf: &mut [u8]) -> Result<usize, Refused> {
    if r.peek()? != Kind::String {
        return Err(Refused::Shape);
    }
    Ok(r.string(buf)?.len())
}

/// Messages' `content`: every block of type `text`, joined into `text`;
/// returns the length.
fn blocks(r: &mut Reader, text: &mut [u8]) -> Result<usize, Refused> {
    if r.peek()? != Kind::Array {
        return Err(Refused::Shape);
    }
    r.array()?;
    let mut len = 0;
    let mut key = [0u8; MAX_WORD];
    while r.item()? {
        if r.peek()? != Kind::Object {
            return Err(Refused::Shape);
        }
        r.object()?;
        let (mut is_text, mut got) = (None, None);
        while let Some(k) = r.key(&mut key)? {
            match k {
                b"type" => is_text = Some(word(r)?.as_slice() == b"text"),
                // Read where it would go; kept only if the block is text.
                b"text" => got = Some(string(r, &mut text[len..])?),
                _ => r.skip()?,
            }
        }
        match (is_text, got) {
            (Some(true), Some(n)) => len += n,
            (Some(false), _) => {}
            _ => return Err(Refused::Shape),
        }
    }
    Ok(len)
}

/// Chat's `choices`: the first choice's `message.content` into `text`
/// (`null` is empty) and its `finish_reason`; later choices are skipped.
fn choices(r: &mut Reader, text: &mut [u8]) -> Result<(usize, Stop), Refused> {
    if r.peek()? != Kind::Array {
        return Err(Refused::Shape);
    }
    r.array()?;
    if !r.item()? || r.peek()? != Kind::Object {
        return Err(Refused::Shape);
    }
    r.object()?;
    let mut key = [0u8; MAX_WORD];
    let (mut content, mut stop) = (None, None);
    while let Some(k) = r.key(&mut key)? {
        match k {
            b"message" => {
                if r.peek()? != Kind::Object {
                    return Err(Refused::Shape);
                }
                r.object()?;
                let mut key = [0u8; MAX_WORD];
                while let Some(k) = r.key(&mut key)? {
                    match k {
                        b"content" if r.peek()? == Kind::Null => {
                            r.skip()?;
                            content = Some(0);
                        }
                        b"content" => content = Some(string(r, text)?),
                        _ => r.skip()?,
                    }
                }
            }
            b"finish_reason" => {
                stop = Some(match word(r)?.as_slice() {
                    b"stop" => Stop::EndOfText,
                    b"length" => Stop::TokenLimit,
                    _ => Stop::Cancelled,
                });
            }
            _ => r.skip()?,
        }
    }
    while r.item()? {
        r.skip()?;
    }
    match (content, stop) {
        (Some(n), Some(stop)) => Ok((n, stop)),
        _ => Err(Refused::Shape),
    }
}

/// `usage`: the counts named `input` and `output`.
fn tokens(r: &mut Reader, input: &[u8], output: &[u8]) -> Result<(u64, u64), Refused> {
    if r.peek()? != Kind::Object {
        return Err(Refused::Shape);
    }
    r.object()?;
    let mut key = [0u8; MAX_WORD];
    let (mut i, mut o) = (None, None);
    while let Some(k) = r.key(&mut key)? {
        let slot = if k == input {
            &mut i
        } else if k == output {
            &mut o
        } else {
            r.skip()?;
            continue;
        };
        if r.peek()? != Kind::Number {
            return Err(Refused::Shape);
        }
        *slot = Some(r.number().map_err(|_| Refused::Tokens)?);
    }
    match (i, o) {
        (Some(i), Some(o)) => Ok((i, o)),
        _ => Err(Refused::Shape),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::format;
    use alloc::string::String;

    /// An answer as Anthropic's Messages API writes it.
    const MESSAGES: &str = r#"{
  "id": "msg_01XFDUDYJgAACzvnptvVoYEL",
  "type": "message",
  "role": "assistant",
  "model": "claude-sonnet-4-5-20250929",
  "content": [
    {
      "type": "text",
      "text": "Hello! \"Quoted\"\nLine two."
    }
  ],
  "stop_reason": "end_turn",
  "stop_sequence": null,
  "usage": {
    "input_tokens": 12,
    "cache_creation_input_tokens": 0,
    "cache_read_input_tokens": 0,
    "cache_creation": {"ephemeral_5m_input_tokens": 0, "ephemeral_1h_input_tokens": 0},
    "output_tokens": 9,
    "service_tier": "standard"
  }
}"#;

    /// An answer as OpenAI's chat completions write it.
    const CHAT: &str = r#"{
  "id": "chatcmpl-B9MBs8CjcvOU2jLn4n570S5qMJKcT",
  "object": "chat.completion",
  "created": 1741569952,
  "model": "gpt-4.1-2025-04-14",
  "choices": [
    {
      "index": 0,
      "message": {
        "role": "assistant",
        "content": "Hello! How can I help?",
        "refusal": null,
        "annotations": []
      },
      "logprobs": null,
      "finish_reason": "stop"
    }
  ],
  "usage": {
    "prompt_tokens": 19,
    "completion_tokens": 10,
    "total_tokens": 29,
    "prompt_tokens_details": {"cached_tokens": 0, "audio_tokens": 0},
    "completion_tokens_details": {
      "reasoning_tokens": 0,
      "audio_tokens": 0,
      "accepted_prediction_tokens": 0,
      "rejected_prediction_tokens": 0
    }
  },
  "service_tier": "default",
  "system_fingerprint": "fp_3f58d112f7"
}"#;

    /// An answer as a GPU host's server (llama.cpp) writes it: keys in
    /// another order, and fractions among the extra fields.
    const LLAMA: &str = r#"{"choices":[{"finish_reason":"length","index":0,"message":{"role":"assistant","content":"Once upon"}}],"created":1730000000,"model":"llama-3.1-8b-instruct","system_fingerprint":"b4000-a1b2c3d","object":"chat.completion","usage":{"completion_tokens":2,"prompt_tokens":5,"total_tokens":7},"id":"chatcmpl-x","timings":{"prompt_n":5,"prompt_ms":12.5,"predicted_per_second":45.25,"delta":-1e-3}}"#;

    /// [`super::parse`] with the input count bounded only by `u32`.
    fn parse(format: Format, body: &[u8], max_new: u16) -> Result<Answer, Refused> {
        super::parse(format, body, max_new, u32::MAX)
    }

    fn messages(model: &str, content: &str, stop: &str, usage: &str) -> String {
        format!(
            r#"{{"id":"m","model":{model},"content":{content},"stop_reason":{stop},"usage":{usage}}}"#
        )
    }

    fn chat(model: &str, choices: &str, usage: &str) -> String {
        format!(r#"{{"id":"c","model":{model},"choices":{choices},"usage":{usage}}}"#)
    }

    fn text_block(t: &str) -> String {
        format!(r#"{{"type":"text","text":"{t}"}}"#)
    }

    fn choice(content: &str, finish: &str) -> String {
        format!(
            r#"[{{"index":0,"message":{{"role":"assistant","content":{content}}},"finish_reason":{finish}}}]"#
        )
    }

    const M_USAGE: &str = r#"{"input_tokens":3,"output_tokens":4}"#;
    const C_USAGE: &str = r#"{"prompt_tokens":3,"completion_tokens":4}"#;

    fn ok_m(model: &str, content: &str, stop: &str, usage: &str) -> Answer {
        parse(
            Format::Messages,
            messages(model, content, stop, usage).as_bytes(),
            100,
        )
        .unwrap()
    }

    fn err_m(model: &str, content: &str, stop: &str, usage: &str) -> Refused {
        parse(
            Format::Messages,
            messages(model, content, stop, usage).as_bytes(),
            100,
        )
        .unwrap_err()
    }

    fn ok_c(model: &str, choices: &str, usage: &str) -> Answer {
        parse(Format::Chat, chat(model, choices, usage).as_bytes(), 100).unwrap()
    }

    fn err_c(model: &str, choices: &str, usage: &str) -> Refused {
        parse(Format::Chat, chat(model, choices, usage).as_bytes(), 100).unwrap_err()
    }

    fn fault(r: Refused) -> Fault {
        match r {
            Refused::Json(e) => e.fault,
            other => panic!("not a JSON refusal: {other:?}"),
        }
    }

    #[test]
    fn builds_the_request_body() {
        let mut out = [0u8; 256];
        let n = request(
            b"claude-x",
            b"Say \"hi\"\n\tthen\x01 stop \\ \xc3\xa9",
            2048,
            &mut out,
        )
        .unwrap();
        let want = concat!(
            r#"{"model":"claude-x","max_tokens":2048,"messages":[{"role":"user","content":"#,
            r#""Say \"hi\"\n\tthen"#,
            "\\",
            r#"u0001 stop \\ é"}]}"#
        );
        assert_eq!(core::str::from_utf8(&out[..n]).unwrap(), want);
        // It reads back as JSON, the prompt unescaped as it was.
        let mut r = Reader::new(&out[..n]).unwrap();
        let (mut k, mut v) = ([0u8; 16], [0u8; 64]);
        r.object().unwrap();
        assert_eq!(r.key(&mut k).unwrap(), Some(&b"model"[..]));
        assert_eq!(r.string(&mut v).unwrap(), b"claude-x");
        assert_eq!(r.key(&mut k).unwrap(), Some(&b"max_tokens"[..]));
        assert_eq!(r.number(), Ok(2048));
        assert_eq!(r.key(&mut k).unwrap(), Some(&b"messages"[..]));
        r.array().unwrap();
        assert!(r.item().unwrap());
        r.object().unwrap();
        assert_eq!(r.key(&mut k).unwrap(), Some(&b"role"[..]));
        assert_eq!(r.string(&mut v).unwrap(), b"user");
        assert_eq!(r.key(&mut k).unwrap(), Some(&b"content"[..]));
        assert_eq!(
            r.string(&mut v).unwrap(),
            b"Say \"hi\"\n\tthen\x01 stop \\ \xc3\xa9"
        );
        assert_eq!(r.key(&mut k).unwrap(), None);
        assert!(!r.item().unwrap());
        assert_eq!(r.key(&mut k).unwrap(), None);
        r.end().unwrap();
        for (max_new, digits) in [(1, "1"), (10, "10"), (999, "999")] {
            let n = request(b"m", b"p", max_new, &mut out).unwrap();
            let s = core::str::from_utf8(&out[..n]).unwrap();
            assert!(s.contains(&format!(r#""max_tokens":{digits},"#)), "{s}");
        }
    }

    #[test]
    fn a_body_that_does_not_fit_is_refused() {
        let mut out = std::vec![0u8; 61 * 1024];
        let n = request(b"m", b"a\"b", 7, &mut out).unwrap();
        for len in 0..n {
            assert_eq!(
                request(b"m", b"a\"b", 7, &mut out[..len]),
                Err(Refused::TooLarge),
                "{len}"
            );
        }
        assert_eq!(request(b"m", b"a\"b", 7, &mut out[..n]), Ok(n));
        // A 64 KiB prompt over a route's 60 KiB.
        let prompt = std::vec![b'x'; 64 * 1024];
        assert_eq!(
            request(b"m", &prompt, 7, &mut out[..60 * 1024]),
            Err(Refused::TooLarge)
        );
        // Escaping counts: 20,000 quotes are 40,000 bytes.
        let prompt = std::vec![b'"'; 20_000];
        assert_eq!(
            request(b"m", &prompt, 7, &mut out[..40_000]),
            Err(Refused::TooLarge)
        );
        assert!(request(b"m", &prompt, 7, &mut out[..40_100]).is_ok());
    }

    #[test]
    fn a_bad_request_is_refused() {
        let mut out = [0u8; 256];
        assert_eq!(request(b"m", b"p", 0, &mut out), Err(Refused::MaxNew));
        assert_eq!(
            request(b"m", b"p", MAX_NEW + 1, &mut out),
            Err(Refused::MaxNew)
        );
        assert!(request(b"m", b"p", MAX_NEW, &mut out).is_ok());
        assert_eq!(request(b"m", b"\xff", 1, &mut out), Err(Refused::Prompt));
        assert_eq!(
            request(b"m", b"\xed\xa0\x80", 1, &mut out),
            Err(Refused::Prompt)
        );
        for bad in [&b""[..], b"a b", b"\xc3\xa9", b"a\n", b"a\x7f"] {
            assert_eq!(
                request(bad, b"p", 1, &mut out),
                Err(Refused::Model),
                "{bad:?}"
            );
        }
        assert!(request(&[b'm'; MAX_MODEL], b"p", 1, &mut out).is_ok());
        assert_eq!(
            request(&[b'm'; MAX_MODEL + 1], b"p", 1, &mut out),
            Err(Refused::Model)
        );
    }

    #[test]
    fn reads_a_messages_answer() {
        let a = parse(Format::Messages, MESSAGES.as_bytes(), 100).unwrap();
        assert_eq!(a.model(), b"claude-sonnet-4-5-20250929");
        assert_eq!(a.text, b"Hello! \"Quoted\"\nLine two.");
        assert_eq!(a.stop, Stop::EndOfText);
        assert_eq!((a.input_tokens, a.output_tokens), (12, 9));
        // The same answer is not a chat answer.
        assert_eq!(
            parse(Format::Chat, MESSAGES.as_bytes(), 100),
            Err(Refused::Shape)
        );
    }

    #[test]
    fn joins_text_blocks_and_skips_the_others() {
        let content = format!(
            r#"[{},{{"type":"thinking","thinking":"hmm","signature":"x"}},{{"text":"two","type":"text"}},{{"type":"tool_use","id":"t","name":"n","input":{{"a":[1,{{"b":null}}]}}}},{{"type":"image","text":"not kept"}},{}]"#,
            text_block("one "),
            text_block(" three")
        );
        let a = ok_m(r#""m""#, &content, r#""end_turn""#, M_USAGE);
        assert_eq!(a.text, b"one two three");
        let a = ok_m(r#""m""#, "[]", r#""end_turn""#, M_USAGE);
        assert_eq!(a.text, b"");
        // Unescaped, surrogate pairs included.
        let t = concat!("a", "\\", "ud83d", "\\", "ude00", "\\", "n");
        let a = ok_m(
            r#""m""#,
            &format!("[{}]", text_block(t)),
            r#""end_turn""#,
            M_USAGE,
        );
        assert_eq!(a.text, "a\u{1f600}\n".as_bytes());
    }

    #[test]
    fn maps_messages_stop_reasons() {
        for (reason, stop) in [
            ("end_turn", Stop::EndOfText),
            ("stop_sequence", Stop::EndOfText),
            ("max_tokens", Stop::TokenLimit),
            ("tool_use", Stop::Cancelled),
            ("pause_turn", Stop::Cancelled),
            ("refusal", Stop::Cancelled),
            ("", Stop::Cancelled),
            ("END_TURN", Stop::Cancelled),
        ] {
            let a = ok_m(r#""m""#, "[]", &format!("\"{reason}\""), M_USAGE);
            assert_eq!(a.stop, stop, "{reason}");
        }
    }

    #[test]
    fn reads_chat_answers() {
        let a = parse(Format::Chat, CHAT.as_bytes(), 100).unwrap();
        assert_eq!(a.model(), b"gpt-4.1-2025-04-14");
        assert_eq!(a.text, b"Hello! How can I help?");
        assert_eq!(a.stop, Stop::EndOfText);
        assert_eq!((a.input_tokens, a.output_tokens), (19, 10));
        let a = parse(Format::Chat, LLAMA.as_bytes(), 2).unwrap();
        assert_eq!(a.model(), b"llama-3.1-8b-instruct");
        assert_eq!(a.text, b"Once upon");
        assert_eq!(a.stop, Stop::TokenLimit);
        assert_eq!((a.input_tokens, a.output_tokens), (5, 2));
        assert_eq!(
            parse(Format::Messages, CHAT.as_bytes(), 100),
            Err(Refused::Shape)
        );
        // `null` content is empty; later choices are skipped.
        let a = ok_c(r#""m""#, &choice("null", r#""stop""#), C_USAGE);
        assert_eq!(a.text, b"");
        let two = r#"[{"message":{"content":"first"},"finish_reason":"stop"},{"message":{"content":"second"},"finish_reason":"length"}]"#;
        let a = ok_c(r#""m""#, two, C_USAGE);
        assert_eq!(
            (a.text.as_slice(), a.stop),
            (&b"first"[..], Stop::EndOfText)
        );
        for (reason, stop) in [
            ("stop", Stop::EndOfText),
            ("length", Stop::TokenLimit),
            ("content_filter", Stop::Cancelled),
            ("tool_calls", Stop::Cancelled),
            ("eos", Stop::Cancelled),
        ] {
            let a = ok_c(
                r#""m""#,
                &choice(r#""t""#, &format!("\"{reason}\"")),
                C_USAGE,
            );
            assert_eq!(a.stop, stop, "{reason}");
        }
    }

    #[test]
    fn a_missing_or_misshapen_field_is_refused() {
        let text = format!("[{}]", text_block("t"));
        let (end, m) = (r#""end_turn""#, r#""m""#);
        // Each field left out.
        for (k, drop) in ["model", "content", "stop_reason", "usage"]
            .iter()
            .enumerate()
        {
            let fields = [
                format!(r#""model":{m}"#),
                format!(r#""content":{text}"#),
                format!(r#""stop_reason":{end}"#),
                format!(r#""usage":{M_USAGE}"#),
            ];
            let body: std::vec::Vec<_> = fields
                .iter()
                .enumerate()
                .filter(|(i, _)| *i != k)
                .map(|(_, f)| f.as_str())
                .collect();
            let body = format!("{{{}}}", body.join(","));
            assert_eq!(
                parse(Format::Messages, body.as_bytes(), 100),
                Err(Refused::Shape),
                "{drop}"
            );
        }
        assert_eq!(
            err_m(m, &text, end, r#"{"input_tokens":3}"#),
            Refused::Shape
        );
        assert_eq!(
            err_m(m, &text, end, r#"{"output_tokens":3}"#),
            Refused::Shape
        );
        assert_eq!(err_m("7", &text, end, M_USAGE), Refused::Shape);
        assert_eq!(err_m("null", &text, end, M_USAGE), Refused::Shape);
        assert_eq!(err_m(m, r#""text""#, end, M_USAGE), Refused::Shape);
        assert_eq!(err_m(m, r#"["text"]"#, end, M_USAGE), Refused::Shape);
        assert_eq!(err_m(m, r#"[{"text":"t"}]"#, end, M_USAGE), Refused::Shape);
        assert_eq!(
            err_m(m, r#"[{"type":"text"}]"#, end, M_USAGE),
            Refused::Shape
        );
        assert_eq!(
            err_m(m, r#"[{"type":1,"text":"t"}]"#, end, M_USAGE),
            Refused::Shape
        );
        assert_eq!(
            err_m(m, r#"[{"type":"text","text":1}]"#, end, M_USAGE),
            Refused::Shape
        );
        assert_eq!(err_m(m, &text, "null", M_USAGE), Refused::Shape);
        assert_eq!(err_m(m, &text, end, "[]"), Refused::Shape);
        assert_eq!(
            err_m(m, &text, end, r#"{"input_tokens":"3","output_tokens":4}"#),
            Refused::Shape
        );
        let c = choice(r#""t""#, r#""stop""#);
        assert_eq!(err_c(m, "[]", C_USAGE), Refused::Shape);
        assert_eq!(err_c(m, "{}", C_USAGE), Refused::Shape);
        assert_eq!(err_c(m, "[1]", C_USAGE), Refused::Shape);
        assert_eq!(
            err_c(m, r#"[{"finish_reason":"stop"}]"#, C_USAGE),
            Refused::Shape
        );
        assert_eq!(
            err_c(m, r#"[{"message":{"content":"t"}}]"#, C_USAGE),
            Refused::Shape
        );
        assert_eq!(
            err_c(m, r#"[{"message":{},"finish_reason":"stop"}]"#, C_USAGE),
            Refused::Shape
        );
        assert_eq!(
            err_c(m, r#"[{"message":"t","finish_reason":"stop"}]"#, C_USAGE),
            Refused::Shape
        );
        assert_eq!(
            err_c(m, &choice("[]", r#""stop""#), C_USAGE),
            Refused::Shape
        );
        assert_eq!(err_c(m, &choice(r#""t""#, "null"), C_USAGE), Refused::Shape);
        assert_eq!(err_c(m, &c, r#"{"prompt_tokens":3}"#), Refused::Shape);
        assert_eq!(err_c(m, &c, r#"{"completion_tokens":3}"#), Refused::Shape);
        assert_eq!(err_c(m, &c, M_USAGE), Refused::Shape, "Messages' names");
        assert_eq!(
            parse(
                Format::Chat,
                format!(r#"{{"model":{m},"usage":{C_USAGE}}}"#).as_bytes(),
                9
            ),
            Err(Refused::Shape)
        );
        // Not an object at all.
        for body in [&b"[]"[..], b"\"m\"", b"null", b"7"] {
            assert_eq!(
                fault(parse(Format::Chat, body, 9).unwrap_err()),
                Fault::Type
            );
        }
    }

    #[test]
    fn the_text_is_bounded() {
        let m = r#""m""#;
        let fit = "x".repeat(MAX_ANSWER_TEXT);
        let a = ok_m(
            m,
            &format!("[{}]", text_block(&fit)),
            r#""end_turn""#,
            M_USAGE,
        );
        assert_eq!(a.text.len(), MAX_ANSWER_TEXT);
        let over = "x".repeat(MAX_ANSWER_TEXT + 1);
        let e = err_m(
            m,
            &format!("[{}]", text_block(&over)),
            r#""end_turn""#,
            M_USAGE,
        );
        assert_eq!(fault(e), Fault::LongString);
        // Joined blocks are held to the bound together.
        let half = "x".repeat(MAX_ANSWER_TEXT / 2);
        let both = format!("[{},{}]", text_block(&half), text_block(&half));
        assert_eq!(
            ok_m(m, &both, r#""end_turn""#, M_USAGE).text.len(),
            MAX_ANSWER_TEXT
        );
        let both = format!("[{},{}x]", text_block(&half), text_block(&half));
        let both = both.replacen("x\"}x]", "xx\"}]", 1);
        assert_eq!(
            fault(err_m(m, &both, r#""end_turn""#, M_USAGE)),
            Fault::LongString
        );
        // Escapes count once unescaped: 16 KiB of `\n` fits.
        let nl = "\\n".repeat(MAX_ANSWER_TEXT);
        let a = ok_c(m, &choice(&format!("\"{nl}\""), r#""stop""#), C_USAGE);
        assert_eq!(a.text, std::vec![b'\n'; MAX_ANSWER_TEXT]);
        let e = err_c(m, &choice(&format!("\"{nl}a\""), r#""stop""#), C_USAGE);
        assert_eq!(fault(e), Fault::LongString);
    }

    #[test]
    fn the_model_name_is_bounded() {
        let long = format!("\"{}\"", "m".repeat(MAX_MODEL));
        assert_eq!(
            ok_m(&long, "[]", r#""end_turn""#, M_USAGE).model().len(),
            MAX_MODEL
        );
        let over = format!("\"{}\"", "m".repeat(MAX_MODEL + 1));
        let blank = concat!("\"a", "\\", "u0020b\"");
        let nul = concat!("\"a", "\\", "u0000\"");
        for bad in [
            over.as_str(),
            r#""""#,
            r#""a b""#,
            r#""a\nb""#,
            "\"é\"",
            nul,
        ] {
            assert_eq!(
                err_m(bad, "[]", r#""end_turn""#, M_USAGE),
                Refused::Model,
                "{bad}"
            );
            assert_eq!(
                err_c(bad, &choice("null", r#""stop""#), C_USAGE),
                Refused::Model
            );
        }
        // An escaped space is refused before the name is checked (M6.9
        // review F3).
        assert_eq!(
            fault(err_m(blank, "[]", r#""end_turn""#, M_USAGE)),
            Fault::Disguised
        );
    }

    #[test]
    fn token_counts_are_bounded() {
        let body = |out: u64, inp: u64| {
            messages(
                r#""m""#,
                "[]",
                r#""max_tokens""#,
                &format!(r#"{{"input_tokens":{inp},"output_tokens":{out}}}"#),
            )
        };
        let a = parse(Format::Messages, body(100, 7).as_bytes(), 100).unwrap();
        assert_eq!(a.output_tokens, 100);
        assert_eq!(
            parse(Format::Messages, body(101, 7).as_bytes(), 100),
            Err(Refused::Tokens)
        );
        let a = parse(
            Format::Messages,
            body(0, u64::from(u32::MAX)).as_bytes(),
            100,
        )
        .unwrap();
        assert_eq!(a.input_tokens, u32::MAX);
        assert_eq!(
            parse(
                Format::Messages,
                body(0, u64::from(u32::MAX) + 1).as_bytes(),
                100
            ),
            Err(Refused::Tokens)
        );
        for bad in ["-1", "1.0", "1e2", "18446744073709551616", "01"] {
            let b = messages(
                r#""m""#,
                "[]",
                r#""end_turn""#,
                &format!(r#"{{"input_tokens":{bad},"output_tokens":1}}"#),
            );
            assert_eq!(
                parse(Format::Messages, b.as_bytes(), 100),
                Err(Refused::Tokens),
                "{bad}"
            );
        }
        let c = choice(r#""t""#, r#""stop""#);
        let usage = |out: u32| format!(r#"{{"prompt_tokens":1,"completion_tokens":{out}}}"#);
        assert_eq!(
            parse(
                Format::Chat,
                chat(r#""m""#, &c, &usage(2048)).as_bytes(),
                MAX_NEW
            )
            .unwrap()
            .output_tokens,
            2048
        );
        assert_eq!(
            parse(Format::Chat, chat(r#""m""#, &c, &usage(3)).as_bytes(), 2),
            Err(Refused::Tokens)
        );
        // The input count within the request's own bound (M6.9 review
        // G2): the prompt's bytes sent and the framing.
        let a = super::parse(Format::Messages, body(1, 164).as_bytes(), 100, 164).unwrap();
        assert_eq!(a.input_tokens, 164);
        assert_eq!(
            super::parse(Format::Messages, body(1, 165).as_bytes(), 100, 164),
            Err(Refused::Tokens)
        );
        assert_eq!(
            super::parse(
                Format::Chat,
                chat(r#""m""#, &c, r#"{"prompt_tokens":4,"completion_tokens":1}"#).as_bytes(),
                9,
                3
            ),
            Err(Refused::Tokens)
        );
        // `max_new` itself is checked.
        assert_eq!(
            parse(Format::Chat, CHAT.as_bytes(), 0),
            Err(Refused::MaxNew)
        );
        assert_eq!(
            parse(Format::Chat, CHAT.as_bytes(), MAX_NEW + 1),
            Err(Refused::MaxNew)
        );
    }

    #[test]
    fn an_escaped_copy_of_printable_ascii_is_refused() {
        // M6.9 review F3: the gateway strips `sk-ant-…` from the raw body;
        // `\u0073k-ant-…` or `sk-ant\/…` would unescape to it past the strip.
        let key = r#""\u0073k-ant-api03-SECRETSECRET""#;
        let slash = r#""sk-ant\/api03-SECRET""#;
        for t in [key, slash] {
            let content = format!(r#"[{{"type":"text","text":{t}}}]"#);
            assert_eq!(
                fault(err_m(r#""m""#, &content, r#""end_turn""#, M_USAGE)),
                Fault::Disguised,
                "{t}"
            );
            assert_eq!(
                fault(err_c(r#""m""#, &choice(t, r#""stop""#), C_USAGE)),
                Fault::Disguised
            );
            // The model name, which goes into ORIGIN and the record.
            assert_eq!(
                fault(err_m(t, "[]", r#""end_turn""#, M_USAGE)),
                Fault::Disguised
            );
            // A skipped field is not read, and so not checked.
            let body = format!(
                r#"{{"id":{t},"model":"m","choices":{},"usage":{C_USAGE}}}"#,
                choice(r#""x""#, r#""stop""#)
            );
            assert!(parse(Format::Chat, body.as_bytes(), 9).is_ok());
        }
        // Escapes JSON needs, and Go's of `<`, `>`, and `&`, are read.
        let a = ok_m(
            r#""m""#,
            r#"[{"type":"text","text":"a\"b\\c\n\u003cd\u003e\u0026\u00e9"}]"#,
            r#""end_turn""#,
            M_USAGE,
        );
        assert_eq!(a.text, "a\"b\\c\n<d>&é".as_bytes());
    }

    #[test]
    fn extra_fields_are_skipped_but_checked() {
        let m = r#""m""#;
        let c = choice(r#""t""#, r#""stop""#);
        // Well-formed extras anywhere are skipped.
        let body = format!(
            r#"{{"x":{{"y":[1.5,-2,true,false,null,{{"z":"w"}}]}},"model":{m},"choices":{c},"usage":{C_USAGE},"extra":"{}"}}"#,
            "e".repeat(1000)
        );
        assert!(parse(Format::Chat, body.as_bytes(), 9).is_ok());
        // Not well-formed, too deep, or repeated where keys are read.
        let bad = |extra: &str| {
            let body = format!(r#"{{"model":{m},"choices":{c},"usage":{C_USAGE},{extra}}}"#);
            fault(parse(Format::Chat, body.as_bytes(), 9).unwrap_err())
        };
        assert_eq!(bad(r#""id":tru"#), Fault::Syntax);
        assert_eq!(bad(r#""id":"a\qb""#), Fault::Escape);
        assert_eq!(bad("\"id\":\"a\tb\""), Fault::Control);
        assert_eq!(bad(r#""id":01"#), Fault::Syntax);
        assert_eq!(bad(r#""id":[[[[[[[[1]]]]]]]]"#), Fault::Depth);
        assert_eq!(bad(r#""model":"n""#), Fault::Duplicate);
        assert_eq!(bad(r#""id":1,"id":2"#), Fault::Duplicate);
        let usage = r#"{"prompt_tokens":3,"completion_tokens":4,"prompt_tokens":5}"#;
        assert_eq!(fault(err_c(m, &c, usage)), Fault::Duplicate);
        // Repeated keys inside a skipped value are not read.
        assert!(
            parse(
                Format::Chat,
                format!(r#"{{"model":{m},"choices":{c},"usage":{C_USAGE},"x":{{"a":1,"a":2}}}}"#)
                    .as_bytes(),
                9
            )
            .is_ok()
        );
        // Bytes after the answer, or not UTF-8.
        let body = format!("{CHAT} x");
        assert_eq!(
            fault(parse(Format::Chat, body.as_bytes(), 100).unwrap_err()),
            Fault::Trailing
        );
        let mut body = CHAT.as_bytes().to_vec();
        body[10] = 0xff;
        assert_eq!(
            fault(parse(Format::Chat, &body, 100).unwrap_err()),
            Fault::Utf8
        );
        // Over the gateway's 60 KiB.
        let pad = " ".repeat(json::MAX_INPUT - CHAT.len());
        let body = format!("{CHAT}{pad}");
        assert!(parse(Format::Chat, body.as_bytes(), 100).is_ok());
        let body = format!("{body} ");
        assert_eq!(
            fault(parse(Format::Chat, body.as_bytes(), 100).unwrap_err()),
            Fault::TooLong
        );
    }

    #[test]
    fn fuzzed_answers_never_panic_and_hold_their_bounds() {
        let alphabet = b"{}[]:,\"\\ 019-.etxnul";
        let seeds = [MESSAGES.as_bytes(), CHAT.as_bytes(), LLAMA.as_bytes()];
        let mut x = 0x2545_f491_4f6c_dd1du64;
        let mut taken = 0;
        for round in 0..60_000 {
            let mut text = seeds[round % 3].to_vec();
            for _ in 0..1 + x % 3 {
                x ^= x << 13;
                x ^= x >> 7;
                x ^= x << 17;
                let i = (x as usize >> 8) % text.len();
                let b = alphabet[(x >> 40) as usize % alphabet.len()];
                match x % 4 {
                    0 => text[i] = b,
                    1 => text.insert(i, b),
                    2 => text[i] = x as u8,
                    _ => {
                        text.remove(i);
                    }
                }
            }
            for format in [Format::Messages, Format::Chat] {
                if let Ok(a) = parse(format, &text, 100) {
                    taken += 1;
                    assert!(a.text.len() <= MAX_ANSWER_TEXT);
                    assert!(core::str::from_utf8(&a.text).is_ok());
                    assert!(printable(a.model()));
                    assert!(a.output_tokens <= 100);
                }
            }
        }
        assert!(taken > 10_000, "only {taken} mutated answers taken");
    }
}
