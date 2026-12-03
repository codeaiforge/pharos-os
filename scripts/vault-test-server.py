#!/usr/bin/env python3
"""The host side of the `vault` test kernel (#284, gateway.md): an HTTPS
server on Python's standard library only, started by `cargo xtask`.

  GET  /items  200 `items ok` if `Authorization` is `Bearer <secret>`, else 401
  GET  /echo   200 `you sent: <Authorization>`: the gateway must strip it
  POST /items  201 `created <body length>` with the same check; the log
               names the body by the first 16 hex digits of its SHA-256
               (#328): test bodies only, never a header
  POST /once   the `approval` kernel's keyed route (#382): the first request
               with an `Idempotency-Key` is read and dropped unanswered (the
               connection closed with no answer, so its outcome is unknown);
               a later one with the same key is answered as `POST /items`.
               The log names the key as the gateway sent it (SHA-256
               over its client and the runtime's key, cut to 16 bytes;
               M6.10 review R5), never a secret:
               `POST /once key <key> dropped` or `... body <16 hex>`

The mock model provider of the `broker` kernel (#370, broker.md, "The mock
provider"), each path checking its provider's header for the key and
logging the body it was sent whole (the broker's redacted prompt, which
must hold no planted secret), as `POST <path> auth=<ok|wrong> body <body>`:

  POST /v1/messages          200, a fixed Messages answer if `x-api-key`
                             is the secret, else 401
  POST /v1/chat/completions  200, a fixed chat completion if
                             `Authorization` is `Bearer <secret>`, else 401
  POST /v1/down              503 with the same check, for the fallback

The answers' texts, models, and token counts are
`pharos_services::MOCK_MESSAGES` and `MOCK_CHAT`. After each provider
request the log has `time <path> <us> us`: the server's own time, from its
headers read to its answer written (#387, `cargo xtask bench remote`).

The secret is read from the secrets file the machine gets (the value of
`test-token`). The log names each request and whether its header was the
expected one, never the header or the secret.

Usage: vault-test-server.py PORT CERT KEY SECRETS LOG
"""

import hashlib
import http.server
import json
import ssl
import sys
import time

# pharos_services::MOCK_MESSAGES and MOCK_CHAT: text, model, input and
# output tokens.
MESSAGES = ("mock messages answer", "mock-1", 42, 7)
CHAT = ("mock chat answer", "mock-2", 40, 6)


def messages_answer():
    text, model, given, made = MESSAGES
    return {
        "id": "msg_mock",
        "type": "message",
        "role": "assistant",
        "model": model,
        "content": [{"type": "text", "text": text}],
        "stop_reason": "end_turn",
        "usage": {"input_tokens": given, "output_tokens": made},
    }


def chat_answer():
    text, model, given, made = CHAT
    return {
        "id": "chatcmpl-mock",
        "object": "chat.completion",
        "model": model,
        "choices": [
            {
                "index": 0,
                "message": {"role": "assistant", "content": text},
                "finish_reason": "stop",
            }
        ],
        "usage": {
            "prompt_tokens": given,
            "completion_tokens": made,
            "total_tokens": given + made,
        },
    }


def main():
    port, cert, key, secrets, log_path = sys.argv[1:6]
    with open(secrets, encoding="ascii") as f:
        values = dict(line.rstrip("\n").split(" ", 1) for line in f if line.strip())
    expected = "Bearer " + values["test-token"]
    # The provider's header for its key, by path (broker.md).
    providers = {
        "/v1/messages": ("x-api-key", values["test-token"]),
        "/v1/chat/completions": ("Authorization", expected),
        "/v1/down": ("Authorization", expected),
    }
    log = open(log_path, "a", buffering=1, encoding="ascii")
    # Idempotency keys seen on `/once` (#382).
    seen_keys = set()

    class Handler(http.server.BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def answer(self, code, body, kind="text/plain"):
            data = body.encode("ascii")
            self.send_response(code)
            self.send_header("Content-Type", kind)
            self.send_header("Content-Length", str(len(data)))
            self.send_header("Connection", "close")
            self.end_headers()
            self.wfile.write(data)
            self.close_connection = True

        def authorized(self):
            ok = self.headers.get("Authorization") == expected
            log.write(f"{self.command} {self.path} auth={'ok' if ok else 'wrong'}\n")
            return ok

        def do_GET(self):
            if self.path == "/items":
                if self.authorized():
                    self.answer(200, "items ok")
                else:
                    self.answer(401, "unauthorized")
            elif self.path == "/echo":
                self.authorized()
                self.answer(200, "you sent: " + self.headers.get("Authorization", ""))
            else:
                log.write(f"{self.command} {self.path} unknown\n")
                self.answer(404, "not found")

        def provider(self, body):
            header, want = providers[self.path]
            ok = self.headers.get(header) == want
            # The body whole: the redacted prompt, never a header. Escaped
            # so a line holds one request.
            text = body.decode("utf-8", "backslashreplace").encode("unicode_escape")
            log.write(
                f"POST {self.path} auth={'ok' if ok else 'wrong'} body "
                f"{text.decode('ascii')}\n"
            )
            if not ok:
                self.answer(401, "unauthorized")
            elif self.path == "/v1/messages":
                self.answer(200, json.dumps(messages_answer()), "application/json")
            elif self.path == "/v1/chat/completions":
                self.answer(200, json.dumps(chat_answer()), "application/json")
            else:
                self.answer(503, "unavailable")

        def do_POST(self):
            # The server's own time (#387): from its request's headers read
            # to its answer written, which `cargo xtask bench remote`
            # takes off the guest's time.
            start = time.perf_counter_ns()
            body = self.rfile.read(int(self.headers.get("Content-Length", "0")))
            if self.path in providers:
                self.provider(body)
                self.wfile.flush()
                took = (time.perf_counter_ns() - start) // 1000
                log.write(f"time {self.path} {took} us\n")
                return
            digest = hashlib.sha256(body).hexdigest()[:16]
            if self.path == "/once":
                self.once(digest)
                return
            log.write(f"POST {self.path} body {digest}\n")
            if self.path == "/items" and self.authorized():
                self.answer(201, f"created {len(body)}")
            else:
                self.answer(401, "unauthorized")

        def once(self, digest):
            key = self.headers.get("Idempotency-Key", "none")
            if key != "none" and key not in seen_keys:
                seen_keys.add(key)
                log.write(f"POST /once key {key} dropped\n")
                # No answer: the connection ends after the request was read.
                self.close_connection = True
                return
            log.write(f"POST /once key {key} body {digest}\n")
            if key != "none" and self.authorized():
                self.answer(201, f"created {self.headers.get('Content-Length', '0')}")
            else:
                self.answer(400, "no key")

        def log_message(self, *args):
            pass

    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    ctx.load_cert_chain(cert, key)
    server = http.server.ThreadingHTTPServer(("127.0.0.1", int(port)), Handler)
    server.socket = ctx.wrap_socket(server.socket, server_side=True)
    log.write("ready\n")
    server.serve_forever()


if __name__ == "__main__":
    main()
