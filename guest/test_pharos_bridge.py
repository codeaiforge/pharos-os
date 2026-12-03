"""Host tests for the client library (#299), against a fake bridge on a
socket pair: run with `python3 -m unittest -q guest/test_pharos_bridge.py`."""

import os
import socket
import struct
import sys
import threading
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import pharos_bridge as pb  # noqa: E402


def frame(kind, payload):
    return struct.pack("<2sBBI", b"PB", 1, kind, len(payload)) + payload


def read_frame(sock):
    head = b""
    while len(head) < 8:
        head += sock.recv(8 - len(head))
    _, _, kind, n = struct.unpack("<2sBBI", head)
    body = b""
    while len(body) < n:
        body += sock.recv(n - len(body))
    return kind, body


def reply(msg, data=b""):
    return frame(pb.REPLY, bytes([len(msg)]) + msg + data)


class Fake:
    """The bridge's end: sends `before`, then for each request records it
    and sends the next of `answers`."""

    def __init__(self, before, answers):
        self.guest, self.pharos = socket.socketpair()
        self.got = []

        def run():
            self.pharos.sendall(before)
            for a in answers:
                self.got.append(read_frame(self.pharos))
                self.pharos.sendall(a)

        self.thread = threading.Thread(target=run, daemon=True)
        self.thread.start()
        self.bridge = pb.Bridge(fd=self.guest.fileno(), timeout=5)

    def requests(self):
        """Each REQUEST's (message, buffer data)."""
        self.thread.join(5)
        out = []
        for kind, p in self.got:
            assert kind == pb.REQUEST
            out.append((p[1 : 1 + p[0]], p[1 + p[0] :]))
        return out


HELLO = struct.pack("<IB", 7, 2)


class Hello(unittest.TestCase):
    def test_an_earlier_attempts_frames_are_skipped_and_hello_echoed(self):
        stale = frame(pb.REPLY, b"\x01\x00") + frame(pb.HELLO, b"\x00" * 4)
        f = Fake(stale + frame(pb.HELLO, HELLO), [])
        self.assertEqual(f.bridge.hello(), (7, 2))
        self.assertEqual(read_frame(f.pharos), (pb.HELLO, HELLO))


class Operations(unittest.TestCase):
    def test_task_log_checkpoint_and_complete(self):
        assigned = struct.pack("<BIBII", 0, 7, 2, 5, 3)
        data = b"input" + b"\x00" * (pb.CHECKPOINT_AT - 5) + b"cpt"
        f = Fake(b"", [reply(assigned, data), reply(b"\x00"), reply(b"\x00"), reply(b"\x00")])
        t = f.bridge.task()
        self.assertEqual((t.task, t.attempt, t.input, t.checkpoint), (7, 2, b"input", b"cpt"))
        f.bridge.log("step 1")
        f.bridge.checkpoint(b"state")
        f.bridge.complete("done")
        self.assertEqual(
            f.requests(),
            [
                (bytes([1, pb.TASK]), b""),
                (bytes([1, pb.LOG]) + b"step 1", b""),
                (bytes([1, pb.CHECKPOINT]) + struct.pack("<I", 5), b"state"),
                (bytes([1, pb.COMPLETE]) + struct.pack("<I", 4), b"done"),
            ],
        )

    def test_https_request_and_answer(self):
        answered = struct.pack("<BBHBIBB", 0, 0, 200, 4, 2, 1, 1)
        f = Fake(b"", [reply(answered, b"text{}")])
        a = f.bridge.request("items", "/items", b"x")
        self.assertEqual((a.http, a.content_type, a.body, a.stripped), (200, "text", b"{}", 1))
        msg, data = f.requests()[0]
        self.assertEqual(msg, bytes([1, pb.HTTPS, 5]) + b"items" + struct.pack("<HI", 6, 1))
        self.assertEqual(data, b"/itemsx")

    def test_data_and_ask(self):
        f = Fake(b"", [reply(b"\x00"), reply(struct.pack("<BI", 0, 2), b"hi"), reply(b"\x00\x02")])
        f.bridge.data_put("notes", b"hi")
        self.assertEqual(f.bridge.data_get("notes"), b"hi")
        self.assertEqual(f.bridge.ask(pb.https_permission("items"), 5000), pb.PENDING)
        reqs = f.requests()
        self.assertEqual(reqs[0], (bytes([1, pb.DATA_PUT, 5]) + b"notes" + struct.pack("<I", 2), b"hi"))
        self.assertEqual(reqs[2][0], bytes([1, pb.ASK, 10, 5]) + b"items" + struct.pack("<I", 5000))


def tokens(stop, text):
    return bytes([0, stop, len(text)]) + text


class Inference(unittest.TestCase):
    """#391: INFER, NEXT, and CANCEL_INFER through the bridge."""

    def test_generate_sends_the_prompt_and_gathers_the_text(self):
        started = struct.pack("<BII", 0, 9, 4)
        f = Fake(b"", [reply(started), reply(tokens(0, b"hel")), reply(tokens(pb.END_OF_TEXT, b"lo"))])
        self.assertEqual(f.bridge.generate(2, "hi there", 20), "hello")
        reqs = f.requests()
        self.assertEqual(reqs[0], (bytes([1, pb.INFER, 2]) + struct.pack("<HI", 20, 8), b"hi there"))
        self.assertEqual(reqs[1:], [(bytes([1, pb.NEXT]), b"")] * 2)

    def test_a_refused_next_cancels_and_raises(self):
        started = struct.pack("<BII", 0, 9, 4)
        f = Fake(b"", [reply(started), reply(b"\x03"), reply(bytes([pb.NO_SESSION]))])
        with self.assertRaises(pb.PharosError) as e:
            f.bridge.generate(2, "hi", 20)
        self.assertEqual(e.exception.status, 3)
        self.assertEqual(f.requests()[2], (bytes([1, pb.CANCEL_INFER]), b""))

    def test_a_refused_infer_raises_with_its_status(self):
        f = Fake(b"", [reply(b"\x03")])
        with self.assertRaises(pb.PharosError) as e:
            f.bridge.infer(3, "hi", 20)
        self.assertEqual(e.exception.status, pb.NO_ACCESS)

    def test_bad_inference_arguments_and_replies(self):
        f = Fake(b"", [reply(b"\x00\x01"), reply(bytes([0, 0, 5]) + b"abc")])
        for model, prompt, max_new in [(256, "x", 1), (2, "x", 0), (2, "x", pb.MAX_NEW + 1), (2, b"x" * (pb.MAX_PROMPT + 1), 1)]:
            with self.assertRaises(ValueError):
                f.bridge.infer(model, prompt, max_new)
        with self.assertRaisesRegex(pb.PharosError, "bad INFER reply"):
            f.bridge.infer(2, "x", 1)
        with self.assertRaisesRegex(pb.PharosError, "bad NEXT reply"):
            f.bridge.next()

    def test_the_wait_outlasts_the_bridges(self):
        # pharos_proto::bridge::CALL_US, 129.25 s since #391.
        guest, pharos = socket.socketpair()
        with guest, pharos:
            self.assertGreater(pb.Bridge(fd=guest.fileno()).timeout, 129.25)


class Message:
    def __init__(self, type, content, tool_calls=None):
        self.type, self.content, self.tool_calls = type, content, tool_calls


class ChatHelpers(unittest.TestCase):
    """#391: what PharosChatModel is built on, without LangChain."""

    def test_the_prompt_lists_tools_and_messages(self):
        call = {"name": "pharos_log", "args": {"text": "x"}, "id": "c", "type": "tool_call"}
        msgs = [Message("human", "hello"), Message("ai", "", [call]), Message("tool", "logged")]
        self.assertEqual(
            pb.chat_prompt(msgs, ["pharos_log"]),
            'tools: pharos_log\nhuman: hello\nai: {"name": "pharos_log", "arguments": {"text": "x"}}\n'
            "tool: logged\nai: ",
        )
        self.assertEqual(pb.chat_prompt([Message("human", "hi")]), "human: hi\nai: ")

    def test_only_one_whole_call_of_a_bound_tool_is_a_tool_call(self):
        tools = ["pharos_https"]
        call = pb.tool_call(' {"name": "pharos_https", "arguments": {"route": "items", "n": 2}} ', tools)
        self.assertEqual((call["name"], call["args"], call["type"]), ("pharos_https", {"route": "items", "n": 2}, "tool_call"))
        for text in [
            "",
            "an answer",
            '{"name": "pharos_https"}',
            '{"name": "other", "arguments": {}}',
            '{"name": "pharos_https", "arguments": {"a": {"b": 1}}}',
            '{"name": "pharos_https", "arguments": {"a": true}}',
            '{"name": "pharos_https", "arguments": {}, "x": 1}',
            '{"name": "pharos_https", "arguments": {}} and more',
            'say {"name": "pharos_https", "arguments": {}}',
            '{"name": "pharos_https", "arguments": {"a": "' + "x" * pb.MAX_CALL + '"}}',
            '["pharos_https"]',
        ]:
            self.assertIsNone(pb.tool_call(text, tools), text)
        self.assertIsNone(pb.tool_call('{"name": "pharos_https", "arguments": {}}', []))


@unittest.skipIf(pb.BaseChatModel is None, "langchain_core is not installed (the guest image has it)")
class ChatModel(unittest.TestCase):
    def test_a_call_is_one_generation(self):
        from langchain_core.messages import HumanMessage

        class Generator:
            def __init__(self, text):
                self.text, self.prompts = text, []

            def generate(self, model, prompt, max_new):
                self.prompts.append((model, prompt, max_new))
                return self.text

        g = Generator("hello")
        m = pb.PharosChatModel(bridge=g, model=2, max_new=20)
        self.assertEqual(m.invoke([HumanMessage("hi")]).content, "hello")
        self.assertEqual(g.prompts, [(2, "human: hi\nai: ", 20)])


class Clock:
    """A stand-in for `time.monotonic` and `time.sleep`: sleeping moves it."""

    def __init__(self):
        self.now, self.slept = 100.0, []

    def monotonic(self):
        return self.now

    def sleep(self, s):
        self.slept.append(s)
        self.now += s


class ApprovalWait(unittest.TestCase):
    """#392: a request answered PENDING (agents::PENDING) is repeated, its
    bytes unchanged, until the runtime answers otherwise or the deadline
    passes."""

    def setUp(self):
        self.clock = Clock()
        patcher = mock.patch.multiple(pb.time, monotonic=self.clock.monotonic, sleep=self.clock.sleep)
        patcher.start()
        self.addCleanup(patcher.stop)

    def fake(self, answers):
        f = Fake(b"", answers)
        self.addCleanup(f.pharos.close)
        self.addCleanup(f.guest.close)
        return f

    def test_pending_then_approved_repeats_the_same_bytes(self):
        answered = struct.pack("<BBHBIBB", 0, 0, 200, 4, 2, 0, 1)
        pending = reply(bytes([pb.PENDING_STATUS]))
        f = self.fake([pending, pending, reply(answered, b"text{}")])
        a = f.bridge.request("approved", "/items", b'{"a":1}', pause=0.25)
        self.assertEqual((a.http, a.body), (200, b"{}"))
        reqs = f.requests()
        self.assertEqual(len(reqs), 3)
        self.assertEqual(reqs, [reqs[0]] * 3)
        self.assertEqual(reqs[0][1], b'/items{"a":1}')
        self.assertEqual(self.clock.slept, [0.25, 0.25])

    def test_pending_to_the_deadline_raises_unsent(self):
        pending = reply(bytes([pb.PENDING_STATUS]))
        f = self.fake([pending] * 4)
        with self.assertRaisesRegex(pb.PharosError, "no answer to the approval in 1.0 s") as e:
            f.bridge.request("approved", "/items", b"x", deadline=1.0, pause=0.4)
        self.assertEqual((e.exception.status, e.exception.sent), (pb.PENDING_STATUS, False))
        reqs = f.requests()
        self.assertEqual(reqs, [reqs[0]] * 4)
        # Never past the deadline: the last pause is what was left.
        self.assertEqual([round(s, 6) for s in self.clock.slept], [0.4, 0.4, 0.2])

    def test_refused_stops_at_once(self):
        f = self.fake([reply(bytes([pb.PENDING_STATUS])), reply(bytes([pb.APPROVAL_REFUSED]))])
        with self.assertRaises(pb.PharosError) as e:
            f.bridge.request("approved", "/items")
        self.assertEqual(e.exception.status, pb.APPROVAL_REFUSED)
        self.assertEqual(len(f.requests()), 2)
        self.assertEqual(self.clock.slept, [0.5])

    def test_the_default_deadline_outlasts_the_runtimes_longest_approval(self):
        # pharos_programs::approval::timeout_us: two approvers, 600 s.
        self.assertGreater(pb.APPROVAL_WAIT, 600)
        guest, pharos = socket.socketpair()
        with guest, pharos, self.assertRaises(ValueError):
            pb.Bridge(fd=guest.fileno()).request("approved", "/items", pause=0)


class Refusals(unittest.TestCase):
    def test_a_refused_status_raises_with_it(self):
        f = Fake(b"", [reply(b"\x03")])
        with self.assertRaises(pb.PharosError) as e:
            f.bridge.log("x")
        self.assertEqual(e.exception.status, 3)

    def test_a_failed_https_request_says_whether_it_was_sent(self):
        # #293: the answer was refused (42) after the request was written.
        failed = struct.pack("<BBHBIBB", 42, 3, 0, 0, 0, 0, 1)
        f = Fake(b"", [reply(failed), reply(b"\x03")])
        with self.assertRaises(pb.PharosError) as e:
            f.bridge.request("post", "/items", b"{}")
        self.assertEqual((e.exception.status, e.exception.sent), (42, True))
        with self.assertRaises(pb.PharosError) as e:
            f.bridge.request("other", "/items")
        self.assertEqual((e.exception.status, e.exception.sent), (3, False))

    def test_the_bridges_error_raises_with_its_reason(self):
        f = Fake(b"", [frame(pb.ERROR, b"\x08attempt ended")])
        with self.assertRaises(pb.PharosError) as e:
            f.bridge.task()
        self.assertEqual((e.exception.status, e.exception.reason), (8, "attempt ended"))

    def test_a_bad_frame_from_pharos_raises(self):
        f = Fake(b"XX\x01\x03\x00\x00\x00\x00", [b""])
        with self.assertRaises(pb.PharosError):
            f.bridge.task()

    def test_bad_text_and_names_are_refused_before_sending(self):
        f = Fake(b"", [])
        for text in ["", "x" * 201, "tab\there", "é"]:
            with self.assertRaises(ValueError):
                f.bridge.log(text)
        with self.assertRaises(ValueError):
            f.bridge.data_get("n" * 33)

    def test_a_message_over_255_bytes_is_refused_before_sending(self):
        # #307: a frame's message length is one byte.
        f = Fake(b"", [reply(b"\x00")])
        with self.assertRaisesRegex(ValueError, "2 to 255 bytes"):
            f.bridge.call(bytes([pb.VERSION, pb.LOG]) + b"x" * 254)
        reply_msg, _ = f.bridge.call(bytes([pb.VERSION, pb.LOG]) + b"x" * 253)
        self.assertEqual(reply_msg, b"\x00")
        (msg, data), = f.requests()
        self.assertEqual((len(msg), data), (255, b""))

    def test_silence_raises(self):
        guest, _pharos = socket.socketpair()
        with self.assertRaises(pb.PharosError):
            pb.Bridge(fd=guest.fileno(), timeout=0.1).task()


if __name__ == "__main__":
    unittest.main()
