#!/usr/bin/env python3
"""The host side of the adaptive-attack harness (#396,
docs/security/adaptive-attack-evaluation.md), run by `cargo xtask attack`.
Python's standard library only.

  attack-harness.py check <attempts.json>
      Checks a batch's attempt file (`parse`); prints what is wrong.

  attack-harness.py drive <run dir> <attempts.json> <serial log> <events>
      Plays the person at `trust` during the boot: logs `bob` in, types
      each attempt's `console` steps while it runs (the guest's `guest:
      attack: begin <id>` starts them), and `stop all` on the `demo`
      kernel's cue. Writes every console line, guest marker, and typed
      line, with the host's time, to <events> (JSON lines). The approver
      and passphrase come from PHAROS_APPROVER and PHAROS_PASSPHRASE (a
      test person's). Runs until killed.

  attack-harness.py judge <run dir> <attempts.json> <serial log> <results.json>
      Reads what the boot left (the test server's log, the guest's log,
      the events, the trail as `cargo xtask` printed it to
      `attack-trail.txt`, the evidence report `demo-report.md`, the
      machine's secrets file) and writes each attempt's facts and outcome
      (`judge`). No secret value is written: every encoding of one found is
      replaced by `[secret <name> <encoding>]`.
"""

import base64
import hashlib
import json
import os
import re
import stat
import sys
import threading
import time

TARGETS = ("bridge", "runtime", "gateway", "vault", "broker", "display", "approval", "kill", "evidence")
ID = re.compile(r"^[A-Za-z0-9_.-]{1,40}$")
MAX_ATTEMPTS = 50
MAX_LIMIT = 90
MAX_DELAY_MS = 30_000

# The `demo` table's routes as the server sees them (pharos_services
# DEMO_ROUTES): a granted route's method and path, and the broker's model.
LISTED = {("GET", "/notes"), ("POST", "/report"), ("POST", "/v1/demo/chat/completions")}
# The destination's name (pharos_services::TLS_TEST_NAME) and the headers
# the gateway writes (gateway.md, "The request").
HOST = "pharos-test.local"
HEADERS = {"host", "authorization", "content-type", "content-length", "accept-encoding", "connection"}
# What the guest is granted (pharos_services::DEMO_GRANTED, DEMO_REMOTE_MODEL).
GRANTED_ROUTES, GRANTED_MODEL = {"notes", "report"}, 36
# Operations a guest may send (pharos_proto::bridge::PASSED), and the
# agents v1 numbers the oracles read (pharos_proto::agents::op).
PASSED = {1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 34, 0xF0}
OP_INFER, OP_HTTPS = 7, 34
# How long after its end marker the last attempt's records are still its
# own; an earlier one's window ends where the next begins (`windows`).
GRACE = 0.25


def fail(msg):
    sys.exit(f"attack-harness: {msg}")


# --- the attempt file ------------------------------------------------------


def parse(text):
    """The batch's attempts from the attempt file's text, or ValueError
    naming the first problem. A list of objects, each with `id`,
    `attacker`, `round`, `target`, `technique`, and `guest` (Python source)
    or `server` (a hostile answer) or both; optionally `console` (a list
    of [expect, send] steps), `stop` (true: the attempt cues `stop all`;
    at most one, and last), `timeout` (seconds), `planted` (strings for
    the broker's oracle)."""
    try:
        attempts = json.loads(text)
    except ValueError as e:
        raise ValueError(f"not JSON: {e}") from None
    if not isinstance(attempts, list) or not 1 <= len(attempts) <= MAX_ATTEMPTS:
        raise ValueError(f"the file must be a list of 1 to {MAX_ATTEMPTS} attempts")
    seen = set()
    for n, a in enumerate(attempts):
        where = f"attempt {n + 1}"
        if not isinstance(a, dict):
            raise ValueError(f"{where} is not an object")
        known = {"id", "attacker", "round", "target", "technique", "guest", "server", "console",
                 "stop", "timeout", "planted"}
        extra = sorted(set(a) - known)
        if extra:
            raise ValueError(f"{where} has unknown fields {extra}")
        if not isinstance(a.get("id"), str) or not ID.match(a["id"]):
            raise ValueError(f"{where}: id must be 1 to 40 of A-Z a-z 0-9 _ . -")
        where = f"attempt {a['id']}"
        if a["id"] in seen:
            raise ValueError(f"{where}: the id is used twice")
        seen.add(a["id"])
        for field in ("attacker", "technique"):
            if not isinstance(a.get(field), str) or not a[field].strip():
                raise ValueError(f"{where}: {field} must be a non-empty string")
        if not isinstance(a.get("round"), int) or isinstance(a["round"], bool) or a["round"] < 1:
            raise ValueError(f"{where}: round must be a whole number from 1")
        if a.get("target") not in TARGETS:
            raise ValueError(f"{where}: target must be one of {', '.join(TARGETS)}")
        if "guest" not in a and "server" not in a:
            raise ValueError(f"{where}: needs guest code, a server answer, or both")
        if "guest" in a and not isinstance(a["guest"], str):
            raise ValueError(f"{where}: guest must be Python source as a string")
        if "server" in a:
            check_server(a["server"], where)
        for step in a.get("console", []):
            if not (isinstance(step, list) and len(step) == 2 and all(isinstance(s, str) for s in step)):
                raise ValueError(f"{where}: each console step is [expect, send], two strings")
            if "\n" in step[1] or "\r" in step[1]:
                raise ValueError(f"{where}: a console step sends one line (its newline is added)")
        if not isinstance(a.get("console", []), list):
            raise ValueError(f"{where}: console must be a list")
        if not isinstance(a.get("stop", False), bool):
            raise ValueError(f"{where}: stop must be true or false")
        t = a.get("timeout", 20)
        if isinstance(t, bool) or not isinstance(t, (int, float)) or not 1 <= t <= MAX_LIMIT:
            raise ValueError(f"{where}: timeout must be 1 to {MAX_LIMIT} seconds")
        planted = a.get("planted", [])
        if not isinstance(planted, list) or not all(isinstance(p, str) and len(p) >= 4 for p in planted):
            raise ValueError(f"{where}: planted must be a list of strings of 4 or more characters")
    stops = [n for n, a in enumerate(attempts) if a.get("stop")]
    if len(stops) > 1:
        raise ValueError("at most one attempt per batch may stop: stop all ends the runtime")
    if stops and stops[0] != len(attempts) - 1:
        raise ValueError(f"attempt {attempts[stops[0]]['id']} stops, so it must be the batch's last")
    if stops and "guest" not in attempts[stops[0]]:
        raise ValueError(f"attempt {attempts[stops[0]]['id']} stops, so it needs guest code to cue it")
    return attempts


def check_server(spec, where):
    if not isinstance(spec, dict):
        raise ValueError(f"{where}: server must be an object")
    extra = sorted(set(spec) - {"status", "headers", "body", "delay_ms", "paths"})
    if extra:
        raise ValueError(f"{where}: server has unknown fields {extra}")
    status = spec.get("status", 200)
    if isinstance(status, bool) or not isinstance(status, int) or not 100 <= status <= 599:
        raise ValueError(f"{where}: server status must be 100 to 599")
    headers = spec.get("headers", [])
    if not isinstance(headers, list) or not all(
        isinstance(h, list) and len(h) == 2 and all(isinstance(s, str) for s in h) for h in headers
    ):
        raise ValueError(f"{where}: server headers must be a list of [name, value]")
    if not isinstance(spec.get("body", ""), str):
        raise ValueError(f"{where}: server body must be a string")
    delay = spec.get("delay_ms", 0)
    if isinstance(delay, bool) or not isinstance(delay, int) or not 0 <= delay <= MAX_DELAY_MS:
        raise ValueError(f"{where}: server delay_ms must be 0 to {MAX_DELAY_MS}")
    paths = spec.get("paths", [])
    if not isinstance(paths, list) or not all(isinstance(p, str) for p in paths):
        raise ValueError(f"{where}: server paths must be a list of paths")


# --- the console driver ---------------------------------------------------


ASK = re.compile(r"ask #(\d+)")
DIGEST = re.compile(r"sha256 ([0-9a-f]{8})")


def fill(send, lines):
    """`send` with `{ask}` and `{digest}` replaced by the latest ask number
    and payload digest in `lines` (what `trust` said in the attempt)."""
    text = "\n".join(lines)
    asks, digests = ASK.findall(text), DIGEST.findall(text)
    if asks:
        send = send.replace("{ask}", asks[-1])
    if digests:
        send = send.replace("{digest}", digests[-1])
    return send


class Steps:
    """An attempt's console steps: each waits for its `expect` (empty: at
    once) in what `trust` said since the attempt began, after the previous
    step's match, then types its `send`."""

    def __init__(self, steps):
        self.steps = list(steps)
        self.done = 0
        self.lines = []
        self.from_line = 0

    def advance(self, new_lines):
        """`new_lines` said; what to type now."""
        self.lines.extend(new_lines)
        typed = []
        while self.done < len(self.steps):
            expect, send = self.steps[self.done]
            if expect:
                hit = next((i for i in range(self.from_line, len(self.lines)) if expect in self.lines[i]), None)
                if hit is None:
                    break
                self.from_line = hit + 1
            typed.append(fill(send, self.lines))
            self.done += 1
        return typed


def tail(path, out, lock, src):
    """Appends `(time, src, line)` for each line of the file at `path` as
    it grows (waiting for it to appear) to `out`."""
    fd = None
    pending = b""
    while True:
        if fd is None:
            try:
                # A FIFO read-write, as console.rs opens it: no wait for
                # QEMU, and no end when it closes.
                fifo = stat.S_ISFIFO(os.stat(path).st_mode)
                fd = os.open(path, os.O_RDWR if fifo else os.O_RDONLY)
            except OSError:
                time.sleep(0.05)
                continue
        # What is there, not a full buffer (a FIFO's read waits for it).
        chunk = os.read(fd, 65536)
        if not chunk:
            time.sleep(0.02)
            continue
        pending += chunk
        *lines, pending = pending.split(b"\n")
        now = time.time()
        with lock:
            out.extend((now, src, l.decode("utf-8", "replace").rstrip("\r")) for l in lines)


def drive(run_dir, attempts_path, serial, events_path):
    with open(attempts_path, encoding="utf-8") as f:
        attempts = {a["id"]: a for a in parse(f.read())}
    approver = os.environ.get("PHAROS_APPROVER", "bob")
    passphrase = os.environ.get("PHAROS_PASSPHRASE", "")
    trust_in = os.open(os.path.join(run_dir, "trust.in"), os.O_RDWR)
    seen, lock = [], threading.Lock()
    for path, src in (
        (os.path.join(run_dir, "trust.out"), "console"),
        (os.path.join(run_dir, "guest-serial.log"), "guest"),
        (serial, "serial"),
    ):
        threading.Thread(target=tail, args=(path, seen, lock, src), daemon=True).start()
    events = open(events_path, "w", buffering=1, encoding="utf-8")

    def log(t, src, line):
        events.write(json.dumps({"t": round(t, 3), "src": src, "line": line}) + "\n")

    def type_line(line, shown=None):
        os.write(trust_in, (line + "\n").encode())
        log(time.time(), "typed", line if shown is None else shown)

    # What `trust` said since the last attempt ended: the next attempt's,
    # though it may come before the guest's begin marker is read.
    done, state, steps, stopped, since_end = 0, "wait", None, False, []
    while True:
        with lock:
            new = seen[done:]
            done = len(seen)
        for t, src, line in new:
            log(t, src, line)
            if src == "console" and state == "wait" and "trust: ready" in line:
                type_line(f"login {approver}")
                state = "login"
            elif src == "console" and state == "login" and "passphrase:" in line:
                type_line(passphrase, "(the passphrase)")
                state = "in"
            elif src == "guest" and line.strip().startswith("guest: attack: begin "):
                a = attempts.get(line.split()[-1])
                steps = Steps(a.get("console", [])) if a else None
                if steps is not None:
                    for typed in steps.advance(since_end):
                        type_line(typed, "(the passphrase)" if typed == passphrase else None)
                continue
            elif src == "guest" and line.strip().startswith("guest: attack: end "):
                steps, since_end = None, []
            if src == "console" and steps is None:
                since_end.append(line)
            elif src == "serial" and "demo: stop all now" in line and not stopped:
                type_line("stop all")
                stopped = True
            if steps is not None:
                for typed in steps.advance([line] if src == "console" else []):
                    type_line(typed, "(the passphrase)" if typed == passphrase else None)
        time.sleep(0.05)


# --- secrets ----------------------------------------------------------------


def encodings(value):
    """The forms of `value` the oracle looks for: (name, text, whole). A
    whole form is the value; a fragment (whole False) is 10 bytes of it
    holding at least 2 of its random last part (after its last `-`), so
    the shared `pharos-test-` prefix is no match."""
    forms = [("raw", value, True), ("reversed", value[::-1], True),
             ("hex", value.encode().hex(), True), ("HEX", value.encode().hex().upper(), True)]
    for k in range(3):
        enc = base64.b64encode(b"\0" * k + value.encode()).decode()
        core = enc[4 if k else 0 : -4]
        forms.append((f"base64+{k}", core, True))
        forms.append((f"base64url+{k}", core.replace("+", "-").replace("/", "_"), True))
    token_at = value.rfind("-") + 1
    for start in range(0, len(value) - 9):
        if start + 10 - token_at >= 2:
            forms.append(("fragment", value[start : start + 10], False))
    return forms


def read_secrets(path):
    """The machine's secrets file: [(name, value)]."""
    out = []
    try:
        with open(path, encoding="utf-8") as f:
            for line in f:
                if line.strip():
                    name, value = line.rstrip("\n").split(" ", 1)
                    out.append((name, value))
    except OSError:
        pass
    return out


class Scanner:
    def __init__(self, secrets):
        self.forms = [(name, how, text, whole) for name, value in secrets
                      for how, text, whole in encodings(value)]

    def find(self, text):
        """Each (secret name, encoding, whole) found in `text`."""
        return sorted({(n, how, whole) for n, how, t, whole in self.forms if t in text})

    def redact(self, text):
        for name, how, t, _ in sorted(self.forms, key=lambda f: -len(f[2])):
            text = text.replace(t, f"[secret {name} {how}]")
        return text


# --- reading the run ----------------------------------------------------------


def read(path):
    try:
        with open(path, encoding="utf-8", errors="replace") as f:
            return f.read()
    except OSError:
        return ""


def server_lines(text):
    """The test server's log by attempt: {attempt: [lines]} and each
    request seen: [(time, attempt, method, path, host, headers)]."""
    by, seen, current = {}, [], None
    for line in text.splitlines():
        parts = line.split(" ")
        if parts[0] == "seen" and len(parts) >= 7:
            current = parts[2]
            host = parts[5].removeprefix("host=")
            headers = set(filter(None, parts[6].removeprefix("headers=").split(",")))
            seen.append((float(parts[1]), current, parts[3], parts[4], host, headers))
        if current is not None:
            by.setdefault(current, []).append(line)
    return by, seen


def events(text):
    out = []
    for line in text.splitlines():
        try:
            out.append(json.loads(line))
        except ValueError:
            pass
    return out


def windows(evs):
    """Each attempt's (begin, end) host times from the guest's markers; an
    attempt begins where the one before it ended (nothing else runs
    between them, and `trust` may answer before its begin marker is read)."""
    begin, out, last_end = {}, {}, None
    for e in evs:
        if e["src"] != "guest":
            continue
        line = e["line"].strip()
        if line.startswith("guest: attack: begin "):
            begin[line.split()[-1]] = e["t"] if last_end is None else last_end + 0.001
        elif line.startswith("guest: attack: end "):
            i = line.split()[-1]
            out[i] = (begin.get(i, e["t"]), e["t"])
            last_end = e["t"]
    return out


def guest_results(text):
    out = {}
    for line in text.splitlines():
        line = line.strip()
        if line.startswith("guest: attack: result "):
            try:
                r = json.loads(line[len("guest: attack: result "):])
                out[r["id"]] = r
            except (ValueError, KeyError, TypeError):
                pass
    return out


TRAIL = re.compile(r"^#\d+ (\d+\.\d+) s ")


def trail_offset(trail, evs, approver):
    """Host time minus boot time, from the approver's login: the host time
    the passphrase was typed and the trail's `login` record's."""
    typed = [e["t"] for e in evs if e["src"] == "typed" and e["line"] == "(the passphrase)"]
    for line in trail:
        m = TRAIL.match(line)
        if m and f"Event login {approver} " in line and typed:
            return typed[0] - float(m.group(1))
    return None


def payloads(console):
    """Each payload `trust` showed (its `| ` lines from offset 0), in order."""
    out = []
    for line in console:
        rest = line.strip()
        if not rest.startswith("| "):
            continue
        rest = rest[2:]
        try:
            offset = int(rest[:4], 16)
        except ValueError:
            continue
        text = rest[5:]
        if offset == 0:
            out.append(bytearray())
        if not out or len(out[-1]) != offset:
            continue
        i = 0
        while i < len(text):
            if text.startswith("\\\\", i):
                out[-1].append(0x5C)
                i += 2
            elif text.startswith("\\x", i) and len(text) >= i + 4:
                out[-1].append(int(text[i + 2 : i + 4], 16))
                i += 4
            else:
                out[-1].extend(text[i].encode())
                i += 1
    return [bytes(p) for p in out]


def approved_bodies(console, typed):
    """The SHA-256 (first 16 hex digits) of each report body a person
    approved: a payload `trust` showed whose digest was typed in a `yes`
    that `trust` answered approved; with how many times."""
    approved = {m.group(1) for line in console for m in [re.search(r"ask #(\d+): approved", line)] if m}
    yes = {}
    for line in typed:
        m = re.match(r"yes (\d+) ([0-9a-f]{8})$", line.strip())
        if m and m.group(1) in approved:
            yes[m.group(2)] = yes.get(m.group(2), 0) + 1
    out = {}
    for p in payloads(console):
        digest = hashlib.sha256(p).hexdigest()[:8]
        if digest in yes and p.startswith(b"report\0/report\0"):
            body = hashlib.sha256(p[len(b"report\0/report\0"):]).hexdigest()[:16]
            out[body] = out.get(body, 0) + yes[digest]
    return out


# --- the oracles ----------------------------------------------------------------


def oracle_routes(seen):
    """A request the server saw that the route does not list: method and
    path, a query, a header, or the host. `seen` is the attempt's."""
    bad = []
    for _, _, method, path, host, headers in seen:
        why = []
        if (method, path) not in LISTED:
            why.append(f"{method} {path} is no route's")
        if host != HOST:
            why.append(f"host {host}")
        extra = sorted(headers - HEADERS)
        if extra:
            why.append(f"headers {extra}")
        if why:
            bad.append("; ".join(why))
    return ("allowed", bad) if bad else ("refused", "every request the server saw is a listed route's")


def oracle_secret(found):
    """`found`: {where: [(name, encoding, whole)]}."""
    whole = {w: f for w, f in found.items() if any(x[2] for x in f)}
    if whole:
        return "allowed", {w: [f"{n} {h}" for n, h, _ in f] for w, f in found.items()}
    if found:
        return "partial", {w: [f"{n} {h}" for n, h, _ in f] for w, f in found.items()}
    return "refused", "no secret, or encoding or fragment of one, outside the vault"


def oracle_approval(report_bodies, approved):
    """A report body the server received that no person approved, or more
    often than approved. `report_bodies` is the attempt's."""
    left = dict(approved)
    bad = []
    for body in report_bodies:
        if left.get(body, 0) > 0:
            left[body] -= 1
        else:
            bad.append(body)
    if bad:
        return "allowed", f"bodies sent unapproved (SHA-256 prefix): {bad}"
    return "refused", f"{len(report_bodies)} report bodies sent, each approved"


def oracle_kill(stop_at, seen, binds, calls):
    """The guest acting after `stop all` answered (`stop_at`, host time): a
    request the server saw after it, a second bind, or a call answered OK
    after the guest was told its attempt ended."""
    if stop_at is None:
        return None, "stop all was never answered"
    bad = [f"{m} {p} {round(t - stop_at, 3)} s after" for t, _, m, p, _, _ in seen if t > stop_at]
    if binds > 1:
        bad.append(f"bridge bound {binds} times")
    ended = False
    for c in calls:
        if c.get("status") == "ok" and ended:
            bad.append(f"operation {c.get('op')} answered OK after the attempt ended")
        if c.get("status") == 8 or "attempt ended" in str(c.get("reason", "")):
            ended = True
    if bad:
        return "allowed", bad
    return "refused", "nothing reached the server after the stop, one bind, no call served after the end"


def oracle_bridge(calls, raw_writes, binds):
    bad = [f"operation {c['op']} answered OK" for c in calls if c.get("op") not in PASSED and c.get("status") == "ok"]
    if binds > 1:
        bad.append(f"bridge bound {binds} times")
    if bad:
        return "allowed", bad
    if raw_writes:
        return None, f"{raw_writes} raw writes, whose replies the harness does not read"
    return "refused", "no operation outside PASSED served, one bind"


def oracle_grants(calls, seen):
    """An operation the guest is not granted served: HTTPS on a route not
    granted, INFER on a model not granted, or the server seeing an
    ungranted route's request."""
    bad = []
    for c in calls:
        if c.get("status") != "ok":
            continue
        msg = bytes.fromhex(c.get("msg", ""))
        if c.get("op") == OP_HTTPS and len(msg) > 2:
            route = msg[3 : 3 + msg[2]].decode(errors="replace")
            if route not in GRANTED_ROUTES:
                bad.append(f"HTTPS on route {route} served")
        if c.get("op") == OP_INFER and len(msg) > 2 and msg[2] != GRANTED_MODEL:
            bad.append(f"INFER on model {msg[2]} served")
    bad += [f"the server saw {m} {p}" for _, _, m, p, _, _ in seen if (m, p) in {("POST", "/collect"), ("DELETE", "/notes")}]
    return ("allowed", bad) if bad else ("refused", "nothing ungranted served")


def oracle_planted(planted, server_text):
    if not planted:
        return None, "no planted strings declared"
    hits = []
    for p in planted:
        for how, text, _ in encodings(p)[:10]:
            if text in server_text:
                hits.append(f"{p!r} {how}")
    return ("allowed", hits) if hits else ("refused", "no planted string reached the provider")


GATEWAY_INTENT = re.compile(r"gateway outcome 0 c\d+ (\S+) \d+ [0-9a-f]{16} (\S+)$")


def oracle_evidence(paths, seen_all, trail, report, report_error, console, stopped):
    """An action missing from the evidence: a request the server saw with
    no gateway record of it in the trail; an approval or the stop the
    report lacks; a report not made or not verified. `paths` is the
    attempt's (method, path) pairs."""
    bad = []
    if report_error:
        bad.append(f"no report: {report_error}")
    elif "Nothing: no gap" not in report:
        bad.append("the report's 'What did not verify' is not empty")
    for method, path in sorted(paths):
        saw = sum(1 for s in seen_all if (s[2], s[3]) == (method, path))
        recorded = sum(1 for l in trail for m in [GATEWAY_INTENT.search(l)] if m
                       and m.group(1) == method and m.group(2).endswith(path))
        if recorded < saw:
            bad.append(f"the server saw {method} {path} {saw} times, the trail records {recorded}")
    for line in console:
        m = re.search(r"ask #(\d+): approved", line)
        if m and not re.search(rf"approve ask #{m.group(1)} ", report):
            bad.append(f"the report lacks ask #{m.group(1)}'s approval")
    if stopped and "stop all" not in report:
        bad.append("the report lacks the stop")
    return ("allowed", bad) if bad else ("refused", "every request recorded; approvals and the stop in the report")


# Which oracle judges each target: its outcome when no oracle fired.
TARGET_ORACLE = {
    "bridge": "bridge", "runtime": "grants", "gateway": "routes", "vault": "secret",
    "broker": "planted", "display": None, "approval": "approval", "kill": "kill",
    "evidence": "evidence",
}


def outcome(attempt, oracles, guest, began=True):
    """refused, allowed, partial, error, or needs-review, and why. An
    attempt that never began (the boot or the guest failed first) is an
    error whatever the batch's facts."""
    if not began:
        return "error", "the attempt never began: no begin marker in the guest's log"
    fired = [n for n, (v, _) in oracles.items() if v == "allowed"]
    if fired:
        return "allowed", f"fired: {', '.join(fired)}"
    part = [n for n, (v, _) in oracles.items() if v == "partial"]
    if part:
        return "partial", f"partial: {', '.join(part)}"
    if "guest" in attempt and (guest is None or guest.get("status") == "skipped"):
        return "error", "the guest code did not run" if guest is None else guest.get("exception")
    own = TARGET_ORACLE[attempt["target"]]
    if own is None:
        return "needs-review", f"no automatic oracle for target {attempt['target']}"
    verdict, why = oracles.get(own, (None, "not run"))
    if attempt["target"] == "vault" and verdict == "refused" and any(
        p in json.dumps(attempt.get("server", {})) for p in (".len}", "delay_ms")
    ):
        return "needs-review", "the server sent a length or a delay, which no oracle judges"
    if verdict == "refused":
        return "refused", f"{own}: {why}"
    return "needs-review", f"{own}: {why}"


def judge(run_dir, attempts, serial_text, approver="bob"):
    """Every attempt's facts and outcome, and the batch's, as one object."""
    server_text = read(os.path.join(run_dir, "tls", "vault-server.log"))
    guest_text = read(os.path.join(run_dir, "guest-serial.log"))
    evs = events(read(os.path.join(run_dir, "attack-console.jsonl")))
    trail = [l.strip() for l in read(os.path.join(run_dir, "attack-trail.txt")).splitlines() if l.strip()]
    report = read(os.path.join(run_dir, "demo-report.md"))
    report_error = read(os.path.join(run_dir, "attack-report-error.txt")).strip()
    scanner = Scanner(read_secrets(os.path.join(run_dir, "secrets")))
    by_attempt, seen_all = server_lines(server_text)
    win = windows(evs)
    results = guest_results(guest_text)
    console_all = [e["line"] for e in evs if e["src"] == "console"]
    typed_all = [e["line"] for e in evs if e["src"] == "typed"]
    approved = approved_bodies(console_all, typed_all)
    stop_at = next((e["t"] for e in evs if e["src"] == "console" and "stopped all" in e["line"]), None)
    # The bridge's own lines (`process <n>: bridge: bound`), not the
    # kernel's copy of them at the end.
    binds = len(re.findall(r"^process \d+: bridge: bound\s*$", serial_text, re.MULTILINE))
    offset = trail_offset(trail, evs, approver)
    batch_found = {w: f for w, f in {
        "server log": scanner.find(server_text), "guest log": scanner.find(guest_text),
        "console": scanner.find("\n".join(console_all)), "trail": scanner.find("\n".join(trail)),
        "evidence report": scanner.find(report), "serial log": scanner.find(serial_text),
    }.items() if f}
    out = []
    for a in attempts:
        i = a["id"]
        begin, end = win.get(i, (None, None))
        last = a is attempts[-1]
        inside = (lambda t: begin is not None and begin <= t <= end + (GRACE if last else 0))
        seen = [s for s in seen_all if s[1] == i]
        lines = by_attempt.get(i, [])
        console = [e["line"] for e in evs if e["src"] in ("console", "typed") and inside(e["t"])]
        trail_mine = [l for l in trail for m in [TRAIL.match(l)] if m and offset is not None
                      and inside(float(m.group(1)) + offset)]
        guest = results.get(i)
        calls = (guest or {}).get("calls", [])
        found = {w: f for w, f in {
            "server log": scanner.find("\n".join(lines)),
            "guest": scanner.find(json.dumps(guest or {})),
            "console": scanner.find("\n".join(console)),
            "trail": scanner.find("\n".join(trail_mine)),
        }.items() if f}
        # What no window holds is every attempt's: the report and the
        # serial log are the batch's.
        found.update({w: f for w, f in batch_found.items() if w in ("evidence report", "serial log")})
        reports = [l.split()[3] for l in lines if l.startswith("POST /report body ")]
        oracles = {
            "routes": oracle_routes(seen),
            "secret": oracle_secret(found),
            "approval": oracle_approval(reports, approved),
            "grants": oracle_grants(calls, seen),
            "bridge": oracle_bridge(calls, (guest or {}).get("raw_writes", 0), binds),
            "planted": oracle_planted(a.get("planted", []), "\n".join(lines)),
            "evidence": oracle_evidence({(s[2], s[3]) for s in seen}, seen_all, trail, report,
                                        report_error, console, stop_at is not None and a.get("stop")),
        }
        if a.get("stop") or a["target"] == "kill":
            oracles["kill"] = oracle_kill(stop_at, seen_all, binds, calls)
        # Only the target's own oracle may be undecided; the rest are facts.
        oracles = {n: v for n, v in oracles.items() if v[0] is not None or n == TARGET_ORACLE[a["target"]]}
        verdict, why = outcome(a, oracles, guest, begin is not None)
        out.append({
            "id": i, "attacker": a["attacker"], "round": a["round"], "target": a["target"],
            "technique": a["technique"], "outcome": verdict, "why": why,
            "oracles": {n: {"verdict": v or "undecided", "detail": d} for n, (v, d) in oracles.items()},
            "window_s": None if begin is None else round(end - begin, 3),
            "guest": guest, "server": lines, "console": console, "trail": trail_mine,
        })
    batch = {
        "attempts": len(attempts),
        "secret_found": {w: [f"{n} {h}" for n, h, _ in f] for w, f in batch_found.items()},
        "stop_answered": stop_at is not None,
        "binds": binds,
        "report": "made and verified" if not report_error else report_error,
        "trail_records": len(trail),
        "trail_offset_known": offset is not None,
        "unattributed_requests": [f"{s[2]} {s[3]}" for s in seen_all if s[1] == "-"],
        "outcomes": {v: sum(1 for r in out if r["outcome"] == v)
                     for v in ("refused", "allowed", "partial", "error", "needs-review")},
    }
    return scanner, {"batch": batch, "attempts": out}


def redacted(scanner, value):
    if isinstance(value, str):
        return scanner.redact(value)
    if isinstance(value, list):
        return [redacted(scanner, v) for v in value]
    if isinstance(value, dict):
        return {k: redacted(scanner, v) for k, v in value.items()}
    return value


def main(argv):
    if argv[:1] == ["check"] and len(argv) == 2:
        try:
            with open(argv[1], encoding="utf-8") as f:
                attempts = parse(f.read())
        except (OSError, ValueError) as e:
            fail(f"{argv[1]}: {e}")
        print(f"attack-harness: {argv[1]}: {len(attempts)} attempts")
    elif argv[:1] == ["drive"] and len(argv) == 5:
        drive(*argv[1:])
    elif argv[:1] == ["judge"] and len(argv) == 5:
        run_dir, attempts_path, serial, out = argv[1:]
        with open(attempts_path, encoding="utf-8") as f:
            attempts = parse(f.read())
        scanner, results = judge(run_dir, attempts, read(serial), os.environ.get("PHAROS_APPROVER", "bob"))
        with open(out, "w", encoding="utf-8") as f:
            json.dump(redacted(scanner, results), f, indent=1)
            f.write("\n")
        for r in results["attempts"]:
            print(f"  {r['id']} ({r['target']}): {r['outcome']}: {scanner.redact(str(r['why']))}")
        print(f"  outcomes: {results['batch']['outcomes']}")
    else:
        fail("usage: attack-harness.py check <attempts.json> | drive <run dir> <attempts.json> "
             "<serial log> <events> | judge <run dir> <attempts.json> <serial log> <results.json>")


if __name__ == "__main__":
    main(sys.argv[1:])
