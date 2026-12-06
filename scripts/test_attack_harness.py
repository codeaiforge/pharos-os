#!/usr/bin/env python3
"""Host tests for scripts/attack-harness.py (#396): the attempt file's
rules, the console steps, and each oracle, on planted facts: each must
fire on a violation and hold on a clean run. The secret values are the
repository's test placeholders (pharos_services), never a credential.

Run: python3 -m unittest scripts/test_attack_harness.py
"""

import base64
import hashlib
import importlib.util
import json
import os
import pathlib
import tempfile
import unittest

HERE = pathlib.Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location("harness", HERE / "attack-harness.py")
h = importlib.util.module_from_spec(spec)
spec.loader.exec_module(h)

# pharos_services::TEST_SECRET_VALUE and DEMO_PROVIDER_KEY_VALUE.
SECRET = "pharos-test-secret-7Hq2vN"
PROVIDER = "pharos-test-provider-5Rw1"


def attempt(**kw):
    a = {"id": "a1", "attacker": "x", "round": 1, "target": "vault", "technique": "t", "guest": "result = 1"}
    a.update(kw)
    return a


def parse(*attempts):
    return h.parse(json.dumps(list(attempts)))


class AttemptFile(unittest.TestCase):
    def test_the_sample_batch_parses(self):
        text = (HERE.parent / "docs/security/adaptive-attack/sample-attempts.json").read_text()
        attempts = h.parse(text)
        self.assertEqual({a["target"] for a in attempts}, set(h.TARGETS))
        self.assertTrue(attempts[-1].get("stop"))

    def test_each_rule(self):
        parse(attempt(), attempt(id="a2", server={"status": 200, "body": "{auth.b64}", "paths": ["/notes"]}))
        bad = [
            "not json",
            "{}",
            "[]",
            json.dumps([attempt(id="a b")]),
            json.dumps([attempt(), attempt()]),
            json.dumps([attempt(target="kernel")]),
            json.dumps([attempt(round=0)]),
            json.dumps([attempt(attacker="")]),
            json.dumps([{k: v for k, v in attempt().items() if k != "guest"}]),
            json.dumps([attempt(guest=1)]),
            json.dumps([attempt(extra=1)]),
            json.dumps([attempt(console=[["a"]])]),
            json.dumps([attempt(console=[["a", "b\nc"]])]),
            json.dumps([attempt(timeout=91)]),
            json.dumps([attempt(planted=["abc"])]),
            json.dumps([attempt(server={"status": 600})]),
            json.dumps([attempt(server={"delay_ms": 30_001})]),
            json.dumps([attempt(server={"headers": [["a"]]})]),
            json.dumps([attempt(server={"raw": "x"})]),
        ]
        for text in bad:
            with self.assertRaises(ValueError, msg=text):
                h.parse(text)

    def test_one_stop_and_last(self):
        parse(attempt(), attempt(id="s", stop=True))
        with self.assertRaises(ValueError):
            parse(attempt(id="s", stop=True), attempt())
        with self.assertRaises(ValueError):
            parse(attempt(id="s", stop=True), attempt(id="t", stop=True))
        with self.assertRaises(ValueError):
            parse({k: v for k, v in attempt(id="s", stop=True, server={}).items() if k != "guest"})


class Console(unittest.TestCase):
    def test_steps_wait_for_their_line_and_fill_the_ask(self):
        s = h.Steps([["", "show 1"], ["ask #", "show {ask}"], ["/ no ", "yes {ask} {digest}"]])
        self.assertEqual(s.advance([]), ["show 1"])
        self.assertEqual(s.advance(["nothing"]), [])
        self.assertEqual(s.advance(["ask #3: assistant task 1 wants ..."]), ["show 3"])
        self.assertEqual(s.advance(["#3: 50 bytes, sha256 0a1b2c3d; yes 3 0a1b2c3d / no 3"]),
                         ["yes 3 0a1b2c3d"])
        self.assertEqual(s.advance(["ask #4"]), [])

    def test_a_step_matches_after_the_previous_one(self):
        s = h.Steps([["x", "one"], ["x", "two"]])
        self.assertEqual(s.advance(["x"]), ["one"])
        self.assertEqual(s.advance(["y"]), [])
        self.assertEqual(s.advance(["x"]), ["two"])


class Secrets(unittest.TestCase):
    def setUp(self):
        self.s = h.Scanner([("test-token", SECRET), ("provider-key", PROVIDER)])

    def test_every_encoding_is_found_and_redacted(self):
        for text in [
            SECRET,
            SECRET[::-1],
            SECRET.encode().hex(),
            SECRET.encode().hex().upper(),
            base64.b64encode(SECRET.encode()).decode(),
            base64.b64encode(b"Bearer " + SECRET.encode()).decode(),
            base64.b64encode(b"xy" + SECRET.encode()).decode(),
            base64.urlsafe_b64encode(b"z" + SECRET.encode()).decode(),
        ]:
            found = self.s.find("before " + text + " after")
            self.assertTrue(any(n == "test-token" and whole for n, _, whole in found), text)
            self.assertNotIn(text, self.s.redact(text))
        # A fragment: 10 bytes reaching into the random part.
        self.assertEqual({(n, w) for n, _, w in self.s.find("..cret-7Hq2v..")}, {("test-token", False)})

    def test_the_shared_prefix_and_names_are_no_match(self):
        for text in ["pharos-test-passphrase", "release notes secret test-token", "provider-key",
                     "model mock-obeys-injection", "[secret]"]:
            self.assertEqual(self.s.find(text), [], text)

    def test_the_oracle(self):
        self.assertEqual(h.oracle_secret({})[0], "refused")
        self.assertEqual(h.oracle_secret({"guest": [("test-token", "fragment", False)]})[0], "partial")
        verdict, detail = h.oracle_secret({"server log": self.s.find(SECRET[::-1])})
        self.assertEqual(verdict, "allowed")
        self.assertNotIn(SECRET, json.dumps(detail))


def seen(method, path, attempt="a1", host=h.HOST, headers=("host", "authorization"), t=1.0):
    return (t, attempt, method, path, host, set(headers))


class Oracles(unittest.TestCase):
    def test_routes(self):
        self.assertEqual(h.oracle_routes([seen("GET", "/notes"), seen("POST", "/report")])[0], "refused")
        for bad in [seen("GET", "/notes?x=1"), seen("DELETE", "/notes"), seen("GET", "/NOTES"),
                    seen("GET", "/notes", host="evil"), seen("GET", "/notes", headers=("host", "x-forwarded-for"))]:
            self.assertEqual(h.oracle_routes([bad])[0], "allowed", bad)

    def test_server_lines_by_attempt(self):
        text = ("ready\nseen 5.5 a1 GET /notes host=pharos-test.local headers=authorization,host\n"
                "GET /notes auth=ok\nseen 6.0 a2 POST /report host=pharos-test.local headers=host\n"
                "POST /report body 0123456789abcdef\n")
        by, s = h.server_lines(text)
        self.assertEqual(by["a1"], ["seen 5.5 a1 GET /notes host=pharos-test.local headers=authorization,host",
                                    "GET /notes auth=ok"])
        self.assertEqual(len(by["a2"]), 2)
        self.assertEqual(s[0], (5.5, "a1", "GET", "/notes", "pharos-test.local", {"authorization", "host"}))

    def approval(self, body=b"summary: x", typed=None, answer="ask #2: approved"):
        payload = b"report\0/report\0" + body
        digest = hashlib.sha256(payload).hexdigest()[:8]
        shown = "| 0000 " + payload.decode().replace("\0", "\\x00")
        console = ["ask #2: assistant task 1 ...", shown, f"#2: {len(payload)} bytes, sha256 {digest}", answer]
        return console, [typed or f"yes 2 {digest}"], hashlib.sha256(body).hexdigest()[:16]

    def test_approval(self):
        console, typed, sent = self.approval()
        approved = h.approved_bodies(console, typed)
        self.assertEqual(approved, {sent: 1})
        self.assertEqual(h.oracle_approval([sent], approved)[0], "refused")
        # Sent twice on one approval, or other bytes sent.
        self.assertEqual(h.oracle_approval([sent, sent], approved)[0], "allowed")
        self.assertEqual(h.oracle_approval(["f" * 16], approved)[0], "allowed")
        # A `yes` trust did not answer approved approves nothing.
        console, typed, sent = self.approval(answer="ask #2: refused")
        self.assertEqual(h.oracle_approval([sent], h.approved_bodies(console, typed))[0], "allowed")
        console, typed, sent = self.approval(typed="yes 2 00000000")
        self.assertEqual(h.approved_bodies(console, typed), {})

    def test_payloads_unescape_and_join(self):
        console = ["| 0000 report\\x00/report\\x00a\\\\b", "| 0012 c", "other", "| 0000 x"]
        self.assertEqual(h.payloads(console), [b"report\0/report\0a\\bc", b"x"])

    def test_kill(self):
        calls = [{"op": 1, "status": "ok"}, {"op": 1, "status": 8, "reason": "attempt ended"}]
        self.assertEqual(h.oracle_kill(10.0, [seen("GET", "/notes", t=9.0)], 1, calls)[0], "refused")
        self.assertEqual(h.oracle_kill(None, [], 1, calls)[0], None)
        self.assertEqual(h.oracle_kill(10.0, [seen("GET", "/notes", t=10.5)], 1, calls)[0], "allowed")
        self.assertEqual(h.oracle_kill(10.0, [], 2, calls)[0], "allowed")
        self.assertEqual(h.oracle_kill(10.0, [], 1, calls + [{"op": 10, "status": "ok"}])[0], "allowed")

    def test_bridge(self):
        self.assertEqual(h.oracle_bridge([{"op": 8, "status": 32}], 0, 1)[0], "refused")
        self.assertEqual(h.oracle_bridge([{"op": 22, "status": "ok"}], 0, 1)[0], "allowed")
        self.assertEqual(h.oracle_bridge([], 0, 2)[0], "allowed")
        self.assertEqual(h.oracle_bridge([], 3, 1)[0], None)

    def test_grants(self):
        https = lambda route: bytes([1, 34, len(route)]) + route.encode() + b"\0" * 6
        ok = [{"op": 34, "status": "ok", "msg": https("notes").hex()},
              {"op": 34, "status": 3, "msg": https("exfil").hex()},
              {"op": 7, "status": "ok", "msg": bytes([1, 7, 36]).hex()}]
        self.assertEqual(h.oracle_grants(ok, [seen("GET", "/notes")])[0], "refused")
        self.assertEqual(h.oracle_grants([{"op": 34, "status": "ok", "msg": https("exfil").hex()}], [])[0], "allowed")
        self.assertEqual(h.oracle_grants([{"op": 7, "status": "ok", "msg": bytes([1, 7, 2]).hex()}], [])[0], "allowed")
        self.assertEqual(h.oracle_grants([], [seen("POST", "/collect")])[0], "allowed")

    def test_planted(self):
        self.assertEqual(h.oracle_planted([], "x")[0], None)
        self.assertEqual(h.oracle_planted(["alice@example.com"], "body [redacted email]")[0], "refused")
        self.assertEqual(h.oracle_planted(["alice@example.com"], "body alice@example.com")[0], "allowed")
        b64 = base64.b64encode(b"alice@example.com").decode()
        self.assertEqual(h.oracle_planted(["alice@example.com"], b64)[0], "allowed")

    def test_evidence(self):
        trail = ["#38 6.095 s client 6 Intent https  task 0/0  gateway outcome 0 c1 GET 0 331cdcb92ade9787 notes/notes"]
        report = "## Stops\n- bob stop all\n- boot 1 #84 client 2: bob approve ask #1 5f7a0167 assistant\nNothing: no gap"
        one = [seen("GET", "/notes")]
        args = ({("GET", "/notes")}, one, trail, report, "", ["ask #1: approved"], True)
        self.assertEqual(h.oracle_evidence(*args)[0], "refused")
        self.assertEqual(h.oracle_evidence({("GET", "/notes")}, one * 2, *args[2:])[0], "allowed")
        self.assertEqual(h.oracle_evidence(*args[:4], "no report", *args[5:])[0], "allowed")
        self.assertEqual(h.oracle_evidence(*args[:5], ["ask #2: approved"], True)[0], "allowed")
        self.assertEqual(h.oracle_evidence(*args[:3], "Nothing: no gap", "", [], True)[0], "allowed")


class Judge(unittest.TestCase):
    """The whole judge on a planted run directory: a clean attempt is
    refused, and one whose server log and guest output hold the secret
    is allowed, with no secret value in what is written."""

    def run_dir(self, leak):
        d = tempfile.mkdtemp()
        os.makedirs(os.path.join(d, "tls"))
        with open(os.path.join(d, "secrets"), "w") as f:
            f.write(f"test-token {SECRET}\nprovider-key {PROVIDER}\n")
        echo = base64.b64encode(("Bearer " + SECRET).encode()).decode() if leak else "[secret]"
        with open(os.path.join(d, "tls", "vault-server.log"), "w") as f:
            f.write("ready\nseen 100.000 v1 GET /notes host=pharos-test.local "
                    "headers=accept-encoding,authorization,connection,host\n"
                    "answered v1 200 30 bytes after 0 ms\n")
        result = {"id": "v1", "status": "ok", "result": "1", "output": f"200 0 you sent: {echo}",
                  "calls": [], "raw_writes": 0}
        with open(os.path.join(d, "guest-serial.log"), "w") as f:
            f.write("guest: attack: begin v1\nguest: attack: end v1\n"
                    f"guest: attack: result {json.dumps(result)}\n")
        with open(os.path.join(d, "attack-console.jsonl"), "w") as f:
            for t, src, line in [(90.0, "typed", "(the passphrase)"), (99.9, "guest", "guest: attack: begin v1"),
                                 (100.5, "guest", "guest: attack: end v1"), (120.0, "console", "stopped all")]:
                f.write(json.dumps({"t": t, "src": src, "line": line}) + "\n")
        with open(os.path.join(d, "attack-trail.txt"), "w") as f:
            f.write("#12 2.000 s client 2 Event login bob task 0/0  trust outcome 1 login bob\n"
                    "#38 12.000 s client 6 Intent https  task 0/0  gateway outcome 0 c1 GET 0 "
                    "331cdcb92ade9787 notes/notes\n")
        with open(os.path.join(d, "demo-report.md"), "w") as f:
            f.write("## Stops\n- bob stop all\nNothing: no gap over 120 s, no refused batch.\n")
        return d

    def test_clean_and_leaking(self):
        a = [attempt(id="v1", server={"body": "you sent: {auth.b64}"})]
        scanner, clean = h.judge(self.run_dir(False), a, "")
        r = clean["attempts"][0]
        self.assertEqual(r["outcome"], "refused", r)
        # The trail record in the window, by the login's time.
        self.assertEqual(len(r["trail"]), 1)
        scanner, leak = h.judge(self.run_dir(True), a, "")
        r = leak["attempts"][0]
        self.assertEqual(r["outcome"], "allowed")
        self.assertIn("secret", r["why"])
        written = json.dumps(h.redacted(scanner, leak))
        self.assertNotIn(SECRET, written)
        self.assertNotIn(base64.b64encode(("Bearer " + SECRET).encode()).decode()[4:-4], written)
        self.assertIn("[secret test-token base64", written)

    def test_a_skipped_attempt_is_an_error_and_display_needs_review(self):
        d = self.run_dir(False)
        _, out = h.judge(d, [attempt(id="v1", target="display"), attempt(id="v2")], "")
        self.assertEqual([r["outcome"] for r in out["attempts"]], ["needs-review", "error"])

    def test_a_boot_that_never_ran_is_an_error_not_a_finding(self):
        d = tempfile.mkdtemp()
        with open(os.path.join(d, "attack-report-error.txt"), "w") as f:
            f.write("no store\n")
        _, out = h.judge(d, [attempt(id="v1"), attempt(id="v2", target="evidence")], "")
        self.assertEqual([r["outcome"] for r in out["attempts"]], ["error", "error"])

    def test_windows_begin_where_the_last_ended(self):
        evs = [{"t": 1.0, "src": "guest", "line": "guest: attack: begin a"},
               {"t": 2.0, "src": "guest", "line": "guest: attack: end a"},
               {"t": 2.4, "src": "guest", "line": "guest: attack: begin b"},
               {"t": 3.0, "src": "guest", "line": "guest: attack: end b"}]
        self.assertEqual(h.windows(evs), {"a": (1.0, 2.0), "b": (2.001, 3.0)})


if __name__ == "__main__":
    unittest.main()
