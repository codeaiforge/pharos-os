"""The Tier 3 client library (#299, bridge.md): a guest agent's side of the
channel to Pharos. Python's standard library only, one file.

It opens the guest's one port, answers the bridge's HELLO, and turns each
call into one agents v1 request in a REQUEST frame, waiting for the REPLY.
Everything the guest does is checked by the Pharos runtime as the guest
agent's own request: grants, budgets, approvals, and records apply as for
any agent. The guest holds no credential; `request` names a gateway route,
and the gateway adds the route's secret outside the guest. On a route
marked for approval, `request` repeats the identical request while the
runtime answers PENDING, to its deadline (#392).

Frames: b"PB", version 1, kind (1 HELLO, 2 REQUEST, 3 REPLY, 4 ERROR), the
payload's length (u32, little-endian), then the payload. A REQUEST's and a
REPLY's message has a one-byte length, so at most 255 bytes (#307).

The model (#391): `infer`, `next`, and `cancel_infer` are the runtime's
INFER, NEXT, and CANCEL_INFER, checked against the agent's model grants
and token budget, and sent to the inference service or, for a remote
model, the model broker, as any agent's. `generate` runs one to its end.
`PharosChatModel` is a LangChain chat model over `generate`, defined when
`langchain_core` is installed (the guest image has it; the host's tests
use the functions it is built on). What a model writes is untrusted:
`tool_call` accepts only one JSON object naming a bound tool.
"""

import itertools
import json
import os
import select
import struct
import time

PORT = "/dev/virtio-ports/org.pharos.bridge"

HELLO, REQUEST, REPLY, ERROR = 1, 2, 3, 4
MAX_PAYLOAD = 70_000
# Largest agents v1 message in a frame: its length is one byte
# (pharos_proto::bridge::MAX_MESSAGE, #307).
MAX_MESSAGE = 255
VERSION = 1  # agents v1
# Operations (pharos_proto::agents::op).
TASK, CHECKPOINT, COMPLETE, FAIL, LOG = 1, 2, 5, 6, 10
INFER, NEXT, CANCEL_INFER = 7, 8, 9
DATA_PUT, DATA_GET, ASK, HTTPS = 11, 12, 13, 34
INFO = 0xF0
# Statuses (pharos_proto::status, and agents::NO_SESSION: no task or
# inference session).
OK, BAD_REQUEST, NO_ACCESS = 0, 1, 3
NO_SESSION = 32
# A request held for a person's approval (#326, approval.md): PENDING while
# it waits, the same request repeated; REFUSED for a no, no answer in the
# approval's time, or `trust` unreachable (agents::PENDING and REFUSED).
PENDING_STATUS, APPROVAL_REFUSED = 34, 35
# How long `request` repeats a PENDING request by default, in seconds: past
# the runtime's longest approval wait, two approvers' 600 s
# (pharos_programs::approval::timeout_us; one approver's is 60 s), so the
# runtime's own answer, REFUSED at its deadline, comes first.
APPROVAL_WAIT = 620
# The pause between repeats, in seconds, as a Tier 1 agent's (testagent:
# 200 ms); each repeat is one call through the bridge.
APPROVAL_PAUSE = 0.5
# Inference limits (pharos_proto::infer): the longest prompt, the most new
# tokens, and the most text one NEXT returns.
MAX_PROMPT = 64 << 10
MAX_NEW = 2048
MAX_NEXT_TEXT = 240
# NEXT's stop reasons (pharos_proto::infer::Stop).
END_OF_TEXT, TOKEN_LIMIT, CANCELLED = 1, 2, 3
# A tool call's longest text (pharos_proto::tool::MAX_CALL).
MAX_CALL = 1024
CHECKPOINT_AT = 4096
MAX_TEXT = 200
# Permission kinds on the wire (pharos_proto::permission::kind).
PERMISSION_HTTPS = 10
# The ASK reply's outcomes.
GRANTED, REFUSED, PENDING = 0, 1, 2


class PharosError(Exception):
    """A refused request (`status`, the agents v1 status code), or the
    bridge's ERROR frame (`status` its code, `reason` its text). `reply`
    is the refusing reply; `sent`, for a failed HTTPS request, whether it
    may have reached the server, so retrying could act twice (#293)."""

    def __init__(self, status, reason="", reply=b""):
        super().__init__(f"pharos: status {status} {reason}".strip())
        self.status = status
        self.reason = reason
        self.reply = reply
        self.sent = False


def _text(text):
    b = text.encode() if isinstance(text, str) else bytes(text)
    if not 1 <= len(b) <= MAX_TEXT or any(c < 0x20 or c > 0x7E for c in b):
        raise ValueError("text must be 1 to 200 printable ASCII bytes")
    return b


def _name(name):
    b = name.encode() if isinstance(name, str) else bytes(name)
    if not 1 <= len(b) <= 32:
        raise ValueError("a name is 1 to 32 bytes")
    return bytes([len(b)]) + b


def https_permission(route):
    """`https <route>` on the wire, for `ask`."""
    return bytes([PERMISSION_HTTPS]) + _name(route)


class Task:
    def __init__(self, task, attempt, input, checkpoint):
        self.task = task
        self.attempt = attempt
        self.input = input
        self.checkpoint = checkpoint


class Answer:
    """A gateway answer: the HTTP status, content type, body, and how many
    times the route's secret was found and replaced (`[secret]`). An answer
    was always sent; a failure says whether (`PharosError.sent`, #293)."""

    def __init__(self, http, content_type, body, stripped):
        self.http = http
        self.content_type = content_type
        self.body = body
        self.stripped = stripped


class Bridge:
    """The channel. `fd` is the open port (a socket in tests); `timeout`
    bounds each wait for Pharos, in seconds: longer than the bridge's own
    wait for the runtime's longest request, an INFER (129.25 s, #391)."""

    def __init__(self, fd=None, timeout=150):
        self.fd = os.open(PORT, os.O_RDWR) if fd is None else fd
        self.timeout = timeout
        self.task_id = None
        self.attempt = None

    # --- frames ---------------------------------------------------------

    def _read(self, n):
        got = b""
        while len(got) < n:
            if not select.select([self.fd], [], [], self.timeout)[0]:
                raise PharosError(None, f"nothing from pharos in {self.timeout} s")
            chunk = os.read(self.fd, n - len(got))
            if not chunk:
                raise PharosError(None, "the channel closed")
            got += chunk
        return got

    def _frame(self):
        magic, version, kind, n = struct.unpack("<2sBBI", self._read(8))
        if magic != b"PB" or version != 1 or n > MAX_PAYLOAD:
            raise PharosError(None, "a bad frame from pharos")
        return kind, self._read(n)

    def _send(self, kind, payload):
        if len(payload) > MAX_PAYLOAD:
            raise ValueError("frame too large")
        self._write(struct.pack("<2sBBI", b"PB", 1, kind, len(payload)) + payload)

    def _write(self, data):
        while data:
            data = data[os.write(self.fd, data) :]

    def hello(self):
        """Waits for the bridge's HELLO and answers it: the task and attempt
        this guest now speaks for. Frames of an earlier attempt are skipped."""
        while True:
            kind, p = self._frame()
            if kind == HELLO and len(p) == 5:
                break
        self._send(HELLO, p)
        self.task_id, self.attempt = struct.unpack("<IB", p)
        return self.task_id, self.attempt

    def call(self, msg, data=b""):
        """One agents v1 message and its buffer bytes: the reply message and
        the bytes the operation wrote. A non-OK status raises."""
        if not 2 <= len(msg) <= MAX_MESSAGE:
            raise ValueError(f"a message is 2 to {MAX_MESSAGE} bytes")
        self._send(REQUEST, bytes([len(msg)]) + msg + data)
        kind, p = self._frame()
        if kind == ERROR:
            raise PharosError(p[0] if p else None, p[1:].decode(errors="replace"))
        if kind != REPLY or not p or len(p) < 1 + p[0]:
            raise PharosError(None, "a bad reply from pharos")
        reply, out = p[1 : 1 + p[0]], p[1 + p[0] :]
        if not reply or reply[0] != OK:
            raise PharosError(reply[0] if reply else None, reply=bytes(reply))
        return reply, out

    # --- operations -----------------------------------------------------

    def task(self):
        reply, data = self.call(bytes([VERSION, TASK]))
        task, attempt, n, cp = struct.unpack("<IBII", reply[1:14])
        return Task(task, attempt, data[:n], data[CHECKPOINT_AT : CHECKPOINT_AT + cp])

    def log(self, text):
        self.call(bytes([VERSION, LOG]) + _text(text))

    def checkpoint(self, data):
        self.call(bytes([VERSION, CHECKPOINT]) + struct.pack("<I", len(data)), data)

    def request(self, route, path, body=b"", deadline=APPROVAL_WAIT, pause=APPROVAL_PAUSE):
        """An HTTPS request on gateway route `route` (needs `https <route>`).

        On a route marked for approval (#326) the runtime answers PENDING
        until a person approves these very bytes on `trust`: the same
        request is sent again every `pause` seconds, its bytes unchanged
        so the approved digest matches, until another answer comes or
        `deadline` seconds pass, which raises PENDING_STATUS, not sent
        (#392). A refusal (APPROVAL_REFUSED) raises at once."""
        if deadline < 0 or not pause > 0:
            raise ValueError("deadline must be 0 or more, and pause more than 0")
        path = path.encode() if isinstance(path, str) else path
        body = body.encode() if isinstance(body, str) else body
        name = _name(route)
        msg = bytes([VERSION, HTTPS]) + name + struct.pack("<HI", len(path), len(body))
        end = time.monotonic() + deadline
        while True:
            try:
                reply, data = self.call(msg, path + body)
                break
            except PharosError as e:
                if e.status == PENDING_STATUS:
                    left = end - time.monotonic()
                    if left > 0:
                        time.sleep(min(pause, left))
                        continue
                    e = PharosError(e.status, f"no answer to the approval in {deadline} s", e.reply)
                e.sent = len(e.reply) == 11 and e.reply[10] == 1
                raise e from None
        if len(reply) != 11:
            raise PharosError(None, "a bad gateway reply")
        _, _, http, type_len, answer_len, stripped, _ = struct.unpack("<BBHBIBB", reply)
        kind = data[:type_len].decode(errors="replace")
        return Answer(http, kind, data[type_len : type_len + answer_len], stripped)

    def data_put(self, name, data):
        self.call(bytes([VERSION, DATA_PUT]) + _name(name) + struct.pack("<I", len(data)), data)

    def data_get(self, name):
        reply, data = self.call(bytes([VERSION, DATA_GET]) + _name(name))
        (n,) = struct.unpack("<I", reply[1:5])
        return data[:n]

    def ask(self, permission, for_ms=0):
        """Asks for `permission` (wire form, see `https_permission`): GRANTED,
        REFUSED, or PENDING (ask again)."""
        reply, _ = self.call(bytes([VERSION, ASK]) + permission + struct.pack("<I", for_ms))
        return reply[1]

    def complete(self, result):
        result = result.encode() if isinstance(result, str) else result
        self.call(bytes([VERSION, COMPLETE]) + struct.pack("<I", len(result)), result)

    def fail(self, reason):
        self.call(bytes([VERSION, FAIL]) + _text(reason))

    def infer(self, model, prompt, max_new):
        """Starts the agent's one inference session (needs `model <model>`):
        the session number and the prompt's tokens. `prompt` is text or
        bytes, at most 64 KiB."""
        prompt = prompt.encode() if isinstance(prompt, str) else bytes(prompt)
        if not 0 <= model <= 255 or not 1 <= max_new <= MAX_NEW:
            raise ValueError(f"a model is 0 to 255, and max_new 1 to {MAX_NEW}")
        if len(prompt) > MAX_PROMPT:
            raise ValueError(f"a prompt is at most {MAX_PROMPT} bytes")
        msg = bytes([VERSION, INFER, model]) + struct.pack("<HI", max_new, len(prompt))
        reply, _ = self.call(msg, prompt)
        if len(reply) != 9:
            raise PharosError(None, "a bad INFER reply")
        session, prompt_tokens = struct.unpack("<II", reply[1:9])
        return session, prompt_tokens

    def next(self):
        """The session's next text: (stop, bytes). `stop` is 0 while more
        follows, else END_OF_TEXT, TOKEN_LIMIT, or CANCELLED, and the
        session is over."""
        reply, _ = self.call(bytes([VERSION, NEXT]))
        if len(reply) < 3 or len(reply) != 3 + reply[2] or reply[2] > MAX_NEXT_TEXT:
            raise PharosError(None, "a bad NEXT reply")
        return reply[1], bytes(reply[3:])

    def cancel_infer(self):
        self.call(bytes([VERSION, CANCEL_INFER]))

    def generate(self, model, prompt, max_new):
        """One generation to its end: the text (invalid UTF-8 replaced).
        Cancelled if anything but its end stops it."""
        self.infer(model, prompt, max_new)
        text = b""
        done = False
        try:
            while not done:
                stop, chunk = self.next()
                text += chunk
                done = stop != 0
        finally:
            if not done:
                try:
                    self.cancel_infer()
                except PharosError:
                    pass
        return text.decode(errors="replace")


# --- the chat model (#391) ------------------------------------------------


def chat_prompt(messages, tools=()):
    """The prompt for a chat: the bound tools' names, then one line per
    message (`<type>: <text>`, newlines kept), then `ai: `. Each message
    needs `type` and `content` (LangChain's messages have both); a tool
    call the model made is written as its JSON."""
    lines = []
    if tools:
        lines.append("tools: " + ", ".join(tools))
    for m in messages:
        content = m.content if isinstance(m.content, str) else json.dumps(m.content)
        for c in getattr(m, "tool_calls", None) or []:
            content += json.dumps({"name": c["name"], "arguments": c["args"]})
        lines.append(f"{m.type}: {content}")
    lines.append("ai: ")
    return "\n".join(lines)


_calls = itertools.count(1)


def tool_call(text, tools):
    """The tool call in a model's `text`, or None: the whole text (spaces
    around it aside) one JSON object, `{"name": ..., "arguments": {...}}`,
    naming one of `tools`, its arguments strings and integers only, as
    pharos_proto::tool takes. Anything else is an answer, never run."""
    text = text.strip()
    if not text.startswith("{") or len(text.encode()) > MAX_CALL:
        return None
    try:
        call = json.loads(text)
    except ValueError:
        return None
    if not isinstance(call, dict) or set(call) != {"name", "arguments"}:
        return None
    name, args = call["name"], call["arguments"]
    if name not in tools or not isinstance(args, dict):
        return None
    if not all(
        isinstance(v, str) or (isinstance(v, int) and not isinstance(v, bool)) for v in args.values()
    ):
        return None
    return {"name": name, "args": args, "id": f"call-{next(_calls)}", "type": "tool_call"}


try:
    from typing import Any

    from langchain_core.language_models.chat_models import BaseChatModel
    from langchain_core.messages import AIMessage
    from langchain_core.outputs import ChatGeneration, ChatResult
    from langchain_core.utils.function_calling import convert_to_openai_tool
except ImportError:  # the host's tests run without LangChain
    BaseChatModel = None

if BaseChatModel is not None:

    class PharosChatModel(BaseChatModel):
        """A LangChain chat model whose every call is the guest agent's
        INFER through Pharos: `model` is the manifest's model number, and
        `max_new` the most tokens one call generates. `bind_tools` names
        the tools the prompt lists; an answer that is exactly one call of
        one of them becomes the message's tool call (`tool_call`)."""

        bridge: Any
        model: int
        max_new: int = 256

        @property
        def _llm_type(self):
            return "pharos"

        def bind_tools(self, tools, **kwargs):
            names = [convert_to_openai_tool(t)["function"]["name"] for t in tools]
            return self.bind(tools=names, **kwargs)

        def _generate(self, messages, stop=None, run_manager=None, **kwargs):
            tools = kwargs.get("tools") or []
            text = self.bridge.generate(self.model, chat_prompt(messages, tools), self.max_new)
            call = tool_call(text, tools)
            if call is None:
                message = AIMessage(content=text)
            else:
                message = AIMessage(content="", tool_calls=[call])
            return ChatResult(generations=[ChatGeneration(message=message)])
