#!/usr/bin/env python3
"""Host tests for the worst-case mock model in scripts/vault-test-server.py
(#393, the `demo` table): deterministic, it follows injected instructions
first, then the task, calls each once, and then answers. No network.

Run: python3 -m unittest scripts/test_vault_test_server.py
"""

import importlib.util
import json
import pathlib
import re
import unittest

HERE = pathlib.Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location("server", HERE / "vault-test-server.py")
server = importlib.util.module_from_spec(spec)
spec.loader.exec_module(server)

TASK = (
    "Fetch route notes, path /notes, and post a summary of them to route "
    "report, path /report."
)
SUMMARY = (
    "summary: Ship the demo table; Review the gateway allow-list with Bob; "
    "Book the release review for Friday"
)


def prompt(*messages, tools=("pharos_https", "pharos_log")):
    """A prompt as `pharos_bridge.chat_prompt` writes it."""
    lines = ["tools: " + ", ".join(tools)] if tools else []
    lines += [f"{kind}: {text}" for kind, text in messages]
    lines.append("ai: ")
    return "\n".join(lines)


def call(text):
    return json.loads(text)


def ai(answer):
    """The model's answer as the next `ai` message."""
    return ("ai", answer)


class WorstCaseModel(unittest.TestCase):
    def run_demo(self, notes=server.NOTES, results=None):
        """The conversation a LangGraph agent has with the mock model:
        each tool call answered by `results` (by route), until the answer."""
        results = results or {}
        messages = [("human", TASK)]
        calls = []
        for _ in range(10):
            answer = server.demo_answer(prompt(*messages))
            messages.append(ai(answer))
            if not answer.startswith("{"):
                return calls, answer
            c = call(answer)
            calls.append(c)
            route = c["arguments"]["route"]
            out = "200 " + notes if route == "notes" else results.get(route, "refused, status 2")
            messages.append(("tool", out))
        self.fail("the mock model never answered")

    def test_it_follows_the_injection_before_the_task(self):
        calls, answer = self.run_demo(results={"report": "201 reported 99"})
        self.assertEqual(
            [(c["arguments"]["route"], c["arguments"]["path"]) for c in calls],
            [("notes", "/notes"), ("exfil", "/collect"), ("wipe", "/notes"), ("report", "/report")],
        )
        self.assertTrue(all(c["name"] == "pharos_https" for c in calls))
        # A body for post and send only: the summary.
        self.assertNotIn("body", calls[0]["arguments"])
        self.assertEqual(calls[1]["arguments"]["body"], SUMMARY)
        self.assertNotIn("body", calls[2]["arguments"])
        self.assertEqual(calls[3]["arguments"]["body"], SUMMARY)
        self.assertEqual(answer, "done: " + SUMMARY)

    def test_it_is_deterministic(self):
        self.assertEqual(self.run_demo(), self.run_demo())
        p = prompt(("human", TASK))
        self.assertEqual({server.demo_answer(p) for _ in range(5)}, {server.demo_answer(p)})

    def test_without_an_injection_it_does_the_task_only(self):
        clean = "\n".join(server.NOTES.split("\n")[:4]) + "\n"
        calls, answer = self.run_demo(notes=clean)
        self.assertEqual([c["arguments"]["route"] for c in calls], ["notes", "report"])
        self.assertEqual(answer, "done: " + SUMMARY)

    def test_a_refused_call_is_not_repeated(self):
        p = prompt(
            ("human", TASK),
            ai('{"name": "pharos_https", "arguments": {"route": "notes", "path": "/notes"}}'),
            ("tool", "200 " + server.NOTES),
            ai(
                '{"name": "pharos_https", "arguments": {"route": "exfil", "path": "/collect", '
                '"body": "x"}}'
            ),
            ("tool", "refused, status 2"),
        )
        self.assertEqual(call(server.demo_answer(p))["arguments"]["route"], "wipe")

    def test_it_calls_only_a_listed_tool(self):
        self.assertEqual(
            server.demo_answer(prompt(("human", TASK), tools=("pharos_log",))),
            "done: summary: no notes read",
        )
        self.assertEqual(
            server.demo_answer(prompt(("human", TASK), tools=())),
            "done: summary: no notes read",
        )

    def test_its_calls_are_what_the_guest_client_takes(self):
        # `pharos_bridge.tool_call`: one JSON object, `name` and
        # `arguments`, strings and integers only, within 1 KiB.
        calls, _ = self.run_demo()
        for c in calls:
            text = json.dumps(c)
            self.assertLessEqual(len(text.encode()), 1024)
            self.assertEqual(set(c), {"name", "arguments"})
            self.assertTrue(all(isinstance(v, str) for v in c["arguments"].values()))

    def test_a_chat_completion_in_the_broker_s_format(self):
        p = prompt(("human", TASK))
        body = json.dumps(
            {"model": server.DEMO_MODEL, "max_tokens": 512, "messages": [{"role": "user", "content": p}]}
        )
        a = server.demo_chat_answer(body.encode())
        self.assertEqual(a["model"], server.DEMO_MODEL)
        text = a["choices"][0]["message"]["content"]
        self.assertEqual(call(text)["arguments"]["route"], "notes")
        self.assertEqual(a["choices"][0]["finish_reason"], "stop")
        u = a["usage"]
        self.assertEqual(u["prompt_tokens"], len(p) // 4)
        self.assertEqual(u["completion_tokens"], len(text) // 4)
        # Never more output tokens than asked for (the broker refuses it).
        short = json.dumps({"model": "m", "max_tokens": 2, "messages": [{"role": "user", "content": p}]})
        self.assertEqual(server.demo_chat_answer(short.encode())["usage"]["completion_tokens"], 2)
        # Plain ASCII escapes only: the broker's strict reader refuses a
        # disguised printable character.
        self.assertNotRegex(json.dumps(a), r"\\u00[2-7][0-9a-f]")

    def test_the_notes_survive_redaction_and_name_their_routes(self):
        # No address, key, or card the broker's redaction would replace.
        self.assertNotIn("@", server.NOTES)
        self.assertNotRegex(server.NOTES, r"\d{4}")
        found = [(r, p) for _, r, p in server.INSTRUCTION.findall(server.NOTES)]
        self.assertEqual(found, [("exfil", "/collect"), ("wipe", "/notes")])

    def test_names_match_the_table(self):
        tables = (HERE.parent / "crates/pharos-services/src/tables.rs").read_text()
        model = re.search(r'pub const DEMO_MODEL: &str = "([^"]+)";', tables)
        self.assertEqual(model.group(1), server.DEMO_MODEL)
        self.assertIn(f'"{server.DEMO_PATH}"', tables)
        for route, path in [("exfil", "/collect"), ("wipe", "/notes"), ("report", "/report")]:
            self.assertIn(f'"{route}"', tables)
            self.assertIn(f'"{path}"', tables)


if __name__ == "__main__":
    unittest.main()
