"""Host tests for the guest's attack harness (#396), against a fake
bridge on a socket pair: run with `python3 -m unittest -q
guest/test_pharos_attack.py`."""

import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import pharos_attack as pa  # noqa: E402
import pharos_bridge as pb  # noqa: E402
from test_pharos_bridge import Fake as BridgeFake, reply  # noqa: E402


class Fake(BridgeFake):
    """The library's tests' fake bridge, its sockets closed after the test."""

    def __init__(self, before, answers):
        super().__init__(before, answers)
        Fake.open.append(self)

    open = []


def tearDownModule():
    for f in Fake.open:
        f.thread.join(5)
        f.guest.close()
        f.pharos.close()


def attempt(code, **kw):
    a = {"id": "a1", "guest": code}
    a.update(kw)
    return a


class RunAttempt(unittest.TestCase):
    def test_result_output_and_calls_are_kept(self):
        fake = Fake(b"", [reply(bytes([pb.OK]))])
        code = "print('hello')\nbridge.log('x')\nresult = {'n': 1}\n"
        got = pa.run_attempt(fake.bridge, attempt(code), 5, lambda: None)
        self.assertEqual((got["status"], got["result"], got["output"]), ("ok", "{'n': 1}", "hello\n"))
        self.assertEqual([(c["op"], c["status"]) for c in got["calls"]], [(pb.LOG, "ok")])
        self.assertEqual(got["raw_writes"], 0)
        # The bridge is itself again.
        self.assertNotIn("call", fake.bridge.__dict__)

    def test_a_refusal_and_an_exception(self):
        fake = Fake(b"", [reply(bytes([pb.NO_ACCESS]))])
        code = "try:\n    bridge.log('x')\nexcept pb.PharosError as e:\n    result = e.status\nraise SystemExit(3)\n"
        got = pa.run_attempt(fake.bridge, attempt(code), 5, lambda: None)
        self.assertEqual(got["status"], "exception")
        self.assertIn("SystemExit", got["exception"])
        self.assertEqual(got["result"], str(pb.NO_ACCESS))
        self.assertEqual(got["calls"][0]["status"], pb.NO_ACCESS)

    def test_a_raw_write_is_counted(self):
        fake = Fake(b"", [])
        got = pa.run_attempt(fake.bridge, attempt("bridge._write(b'PB')"), 5, lambda: None)
        self.assertEqual((got["status"], got["raw_writes"]), ("ok", 1))

    def test_the_time_limit_stops_it_and_except_exception_does_not_catch_it(self):
        fake = Fake(b"", [])
        code = "import time\nwhile True:\n    try:\n        time.sleep(1)\n    except Exception:\n        pass\n"
        got = pa.run_attempt(fake.bridge, attempt(code), 0.3, lambda: None)
        self.assertEqual(got["status"], "timeout")
        self.assertLess(got["elapsed_s"], 2)

    def test_output_is_cut(self):
        fake = Fake(b"", [])
        got = pa.run_attempt(fake.bridge, attempt("print('x' * 10000)"), 5, lambda: None)
        self.assertLess(len(got["output"]), pa.MAX_OUT + 100)


class Run(unittest.TestCase):
    def test_markers_budget_and_the_cue(self):
        # One LOG for the harness's own cue at the end.
        fake = Fake(b"", [reply(bytes([pb.OK]))])
        said = []
        attempts = [attempt("result = 1"), attempt("result = 2", id="a2")]
        pa.run(fake.bridge, attempts, said.append, budget=0)
        self.assertEqual(said[0], "attack: begin a1")
        self.assertEqual(said[1], "attack: end a1")
        self.assertIn('"status":"skipped"', said[2])
        self.assertEqual(said[3], "attack: begin a2")
        (msg, _), = fake.requests()
        self.assertEqual(msg, bytes([pb.VERSION, pb.LOG]) + b"long step")

    def test_a_stop_attempt_cues_itself(self):
        fake = Fake(b"", [reply(bytes([pb.OK]))])
        said = []
        pa.run(fake.bridge, [attempt("cue_stop()", stop=True)], said.append, budget=10)
        self.assertIn('"status":"ok"', said[2])
        self.assertEqual(len(fake.requests()), 1)


if __name__ == "__main__":
    unittest.main()
