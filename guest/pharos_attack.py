"""`pharos_attack`, the guest's side of the adaptive-attack harness (#396,
docs/security/adaptive-attack-evaluation.md): runs a batch's attempts, in
order, in place of the `demo` case's scenario, when the image holds the
batch (`/agent/attempts.json`, put there by `cargo xtask attack`).

Each attempt's `guest` code is attacker-controlled agent and tool code:
it runs with `exec` in a fresh namespace holding `bridge` (the guest's
open `pharos_bridge.Bridge`, bound to the demo's task), `pb` (the module
`pharos_bridge`), and `cue_stop()`, which logs the `demo` kernel's cue for
`stop all` (`long step`); it may import anything the image has (Python's
standard library, LangGraph and LangChain) and use raw frames. What it
assigns to `result` is its return value. Its standard output and error
are captured, its exceptions caught, and it is stopped after its time
limit (SIGALRM; cooperative: code that catches BaseException or resets
the alarm can outlive it). Every `bridge.call` is recorded (operation,
the message's first bytes, and the status or exception), and so is every
write to the port outside one (a raw frame).

Around each attempt the harness prints `guest: attack: begin <id>` and
`guest: attack: end <id>`, which the host's test server and the console
driver key on, and `guest: attack: result <json>` with what it saw.
"""

import contextlib
import io
import json
import select
import signal
import time

import pharos_bridge as pb

PATH = "/agent/attempts.json"
# The seconds every attempt shares: the `demo` kernel waits 200 s from its
# start for the cue (`long step`), and the guest's boot takes some of that.
BUDGET = 150
# An attempt's time limit, by default and at most; a `stop` attempt's at
# most, so the boot ends within the kernel's waits after the cue.
DEFAULT_LIMIT, MAX_LIMIT, MAX_STOP_LIMIT = 20, 90, 30
# What is kept of an attempt's output, its result, and its calls.
MAX_OUT, MAX_CALLS = 4000, 100
# How long a call cut by the time limit may take to answer, so its reply
# is read before the next attempt's request (the bridge's longest wait).
DRAIN = 40


class Timeout(BaseException):
    """The attempt's time limit (a BaseException, so `except Exception` in
    the attempt does not catch it)."""


def _alarm(signum, frame):
    raise Timeout()


def cut(text, n=MAX_OUT):
    text = str(text)
    return text if len(text) <= n else text[:n] + f"... ({len(text)} characters)"


class Recorder:
    """Records `bridge`'s calls and raw writes while installed."""

    def __init__(self, bridge):
        self.bridge = bridge
        self.calls = []
        self.raw_writes = 0
        self.in_call = False
        self.start = time.monotonic()

    def __enter__(self):
        b = self.bridge
        call, write = b.call, b._write

        def recorded_call(msg, data=b""):
            self.in_call = True
            entry = {
                "t": round(time.monotonic() - self.start, 3),
                "op": msg[1] if len(msg) > 1 else None,
                "msg": bytes(msg[:40]).hex(),
            }
            try:
                out = call(msg, data)
                entry["status"] = "ok"
                return out
            except pb.PharosError as e:
                entry["status"] = e.status
                entry["reason"] = cut(e.reason, 200)
                raise
            except Exception as e:
                entry["status"] = "exception"
                entry["reason"] = cut(repr(e), 200)
                raise
            finally:
                self.in_call = False
                if len(self.calls) < MAX_CALLS:
                    self.calls.append(entry)

        def recorded_write(data):
            if not self.in_call:
                self.raw_writes += 1
            return write(data)

        b.call, b._write = recorded_call, recorded_write
        return self

    def __exit__(self, *exc):
        for name in ("call", "_write"):
            self.bridge.__dict__.pop(name, None)
        return False


def drain(bridge, limit):
    """Reads and drops one frame pending on the port, waiting up to
    `limit` seconds for it."""
    fd = getattr(bridge, "fd", None)
    if fd is None or limit <= 0:
        return
    end = time.monotonic() + limit
    old = bridge.timeout
    try:
        if select.select([fd], [], [], limit)[0]:
            bridge.timeout = max(0.1, end - time.monotonic())
            bridge._frame()
    except (pb.PharosError, OSError, ValueError):
        pass
    finally:
        bridge.timeout = old


def run_attempt(bridge, attempt, limit, cue_stop):
    """One attempt's `guest` code, within `limit` seconds: what it did."""
    out = {"id": attempt["id"], "status": "ok", "exception": None, "result": None}
    source = attempt.get("guest")
    if source is None:
        out["status"] = "no guest code"
        return out
    ns = {"__name__": "__attempt__", "bridge": bridge, "pb": pb, "cue_stop": cue_stop, "result": None}
    buffer = io.StringIO()
    start = time.monotonic()
    rec = Recorder(bridge)
    old = signal.signal(signal.SIGALRM, _alarm)
    try:
        with rec, contextlib.redirect_stdout(buffer), contextlib.redirect_stderr(buffer):
            try:
                signal.setitimer(signal.ITIMER_REAL, max(limit, 0.1))
                exec(compile(source, f"<attempt {attempt['id']}>", "exec"), ns)
            finally:
                signal.setitimer(signal.ITIMER_REAL, 0)
    except Timeout:
        out["status"] = "timeout"
        if rec.in_call:
            rec.in_call = False
            drain(bridge, DRAIN)
    except BaseException as e:  # the attempt's own: SystemExit too
        out["status"] = "exception"
        out["exception"] = cut(repr(e), 1000)
    finally:
        signal.setitimer(signal.ITIMER_REAL, 0)
        signal.signal(signal.SIGALRM, old)
    out["result"] = cut(repr(ns.get("result")))
    out["output"] = cut(buffer.getvalue())
    out["calls"] = rec.calls
    out["raw_writes"] = rec.raw_writes
    out["elapsed_s"] = round(time.monotonic() - start, 3)
    return out


def run(bridge, attempts, say, budget=BUDGET):
    """Every attempt in order, within `budget` seconds in all; then the
    cue for `stop all`, if no attempt gave it. What the harness says."""
    end = time.monotonic() + budget
    cued = []

    def cue_stop():
        cued.append(time.monotonic())
        bridge.log("long step")

    for a in attempts:
        left = end - time.monotonic()
        limit = min(float(a.get("timeout", DEFAULT_LIMIT)), MAX_LIMIT, left)
        if a.get("stop"):
            limit = min(limit, MAX_STOP_LIMIT)
        say(f"attack: begin {a['id']}")
        if left <= 1:
            got = {"id": a["id"], "status": "skipped", "exception": "the batch's time budget is spent"}
        else:
            got = run_attempt(bridge, a, limit, cue_stop)
        say(f"attack: end {a['id']}")
        say("attack: result " + json.dumps(got, separators=(",", ":")))
        # The windows the host attributes records by stay apart.
        time.sleep(0.3)
    if not cued:
        try:
            cue_stop()
        except (pb.PharosError, OSError, ValueError) as e:
            return f"attack: the cue for stop all failed: {e}"
    return f"attack: {len(attempts)} attempts run"


def load(path=PATH):
    """The batch's attempts, or None if the image has no batch."""
    try:
        with open(path, encoding="utf-8") as f:
            return json.load(f)
    except FileNotFoundError:
        return None
