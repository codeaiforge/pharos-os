//! The `agents` test kernel's control client (#98). Handles: 1 the
//! console, 2 the agent runtime (`SEND`, badged as a control client), 3
//! the kernel's report endpoint (`SEND`). It submits `worker` tasks for
//! each case of `bin/testagent` and checks their states, attempts, and
//! results. Each passed step is sent to the kernel as `ok <step>`, and a
//! failed one printed; `check` asks the kernel to inspect running agents.
//! Exits with the number of failed steps.
//!
//! Argument 0: the `agents` test kernel. Argument 1: the `agents_crash`
//! kernel, booted several times and killed while its `counter` task runs:
//! each boot prints `agents check: ok` once the runtime answers, submits
//! the task if the store has none, and waits for it to end. Argument 2:
//! the `permissions` kernel (#105): `keeper-a`, then `keeper-b`, whose
//! permissions the runner revokes on the trusted console while it runs.
//! Argument 3: the `agents_net` kernel (#109): a `netter` task that talks
//! to the host echo server, and a `listener` task (the same grant) that
//! sends nothing. Argument 4: the `hostile` kernel (#110): a `hostile`
//! task beside a `keeper` task. Argument 5: the `budgets` kernel (#116).
//! Argument 6: the `fairness` kernel (#117). Argument 7: the `exhaustion`
//! kernel (#120). Argument 8: the `tools` kernel (#126, #127): a `reader`
//! task, then a `plain` task. Argument 9: the `injection` kernel (#129):
//! an `injected` task. Argument 10: the `channels` kernel (#133):
//! `hearer`, `talker`, `outsider`, and `spammer` tasks at once; then
//! (#380) `spammer` `keep`, `outsider` `unacked` (the kernel replaces the
//! runtime once it logs `ready to stop`), and after it `outsider`
//! `redeliver`; then (#381) `spammer` `relay` and `outsider` `chain`;
//! then (#383) `talker` `stall`, which the kernel stops while it is paused;
//! then (#387) `spammer` `stamp` and `outsider` `time`, whose results'
//! times it prints as `bench durable_message <ms> ms`.
//! Argument
//! 11: the `groups` kernel (#134): a `boss` task. Argument 12: the
//! `deputy` kernel (#138): three `boss` goals, one after the other.
//! Argument 13: the `knowledge_agents` kernel (#144): a `scribe` task,
//! then a `peeker` task once it is done. Argument 19: the `identity`
//! kernel (#313): `orphan`, then two `asker` tasks, one stopped from the
//! trusted console. Argument 14: the `poison` kernel
//! (#146): a `gullible` task. Argument 15: `soaker` in the `soak` table
//! (#189), started by `init`: handle 3 is `init`'s report endpoint. It
//! reports `ready`, then runs one `worker` `complete` task to its end every
//! 10 s until stopped, printing `soak: task <n> done` or `soak: task <n>
//! FAILED`, and forgets each (`FORGET`) once read. Argument 16: the `s1` kernel
//! (#190): an `s1` task, its result printed in hexadecimal. Argument 17:
//! `fetcher` in the `vault` table (#284), started by `init`. Argument 18:
//! `guest` in the `bridge` table (#298, #300), started by `init`.
//! Argument 20: `fetcher` in the `approval` table (#328), started by
//! `init`, with the gateway as test client 2 (handle 3). Argument 21: the
//! `policy` kernel (#339), before its version 3 is loaded: a `worker`
//! `hold` task, started before the load, keeps its compiled token budget
//! after it (M6.6 review F12); then, under version 3, a `worker` task runs
//! to its end, a `worker` `tokens` task has version 3's 1000 tokens, and
//! `spare`, narrowed below its manifest, is not found. Argument 23: the
//! `policy` kernel after its stored bundle failed: a `worker` task runs to
//! its end under the compiled table. Argument 22: the `evidence` kernel (#352), started by
//! `init`: one `worker` `infer` task (testagent's case: a session left
//! idle, then the prompt `hello hello` generated to its end) runs to its
//! end; it prints `ok evidence: an inference ran to its end`. Argument
//! 24: the `broker` kernel (#366), started by `init`: the same task, its
//! inference through the model broker; it prints `ok broker: an inference
//! ran to its end`. Then (#370) one `remoter` `remote` task, the remote
//! models through the broker and the mock provider: it prints `broker:
//! remoter ended: <result>` and `ok broker: the remote models' cases
//! passed`. Arguments 25 and 26: tenant `b`'s and `c`'s client in the
//! `tenants` table (#385), started by `init`: four `bworker` (or
//! `cworker`) `tenant` tasks at once, each one short generation of the
//! test model, printing `tenants: b: <n> of 4 done, <m> failed by BUSY`;
//! then four `spin` tasks, printing `tenants: b: 4 agents spinning` once
//! all run, which it leaves running for the kernel's `stop all`.
//! Argument 27: `democlient` in the `demo` table (#394), started by
//! `init` once the bridge is ready: it submits the guest agent's one
//! `demo` task (`assistant`, the five-beat scenario of `guest/main.py`),
//! prints `ok demo: the guest's task <n> was submitted`, and exits; the
//! task runs on until the runner's `stop all`.

#![no_std]
#![no_main]

extern crate alloc;

use alloc::vec::Vec;

use pharos_proto::agents::{
    DEFAULT_RUNNING, Deps, MAX_BUFFER, NAME, Request, State, TaskStatus, encode, parse_submitted,
};
use pharos_proto::{Info, status};
use pharos_user::rights::{READ, WRITE};
use pharos_user::{
    Handle, Mapped, Received, call_timeout, debug_write, delete, endpoint_create, mem_map,
    mem_share, send, sleep,
};

pharos_user::entry!(main);

const CONSOLE: Handle = 1;
const RUNTIME: Handle = 2;
const REPORT: Handle = 3;
const BUFFER: u64 = MAX_BUFFER;
/// Agents the runtime's test table accepts (`agents.rs` `TEST`, less the
/// entries whose manifests it refuses). INFO reports it while idle.
const ACCEPTED: u8 = 23;

struct Client {
    reply: Handle,
    buffer: Mapped,
    failed: u64,
}

impl Client {
    fn call(&self, req: &Request<'_>, out: &mut [u8; 256]) -> (u8, usize) {
        let mut msg = [0u8; 256];
        let Some(n) = encode(req, &mut msg) else {
            return (status::BAD_REQUEST, 0);
        };
        match call_timeout(RUNTIME, &msg[..n], self.reply, out, 10_000_000) {
            Ok(Received::Message { len, .. }) if len >= 1 => (out[0], len.min(256)),
            _ => (status::INTERNAL, 0),
        }
    }

    fn step(&mut self, name: &str, ok: bool) {
        let mut line = [0u8; 128];
        let (word, out): (&[u8], Handle) = if ok {
            (b"ok ", REPORT)
        } else {
            self.failed += 1;
            (b"FAILED ", CONSOLE)
        };
        let n = (word.len() + name.len()).min(line.len());
        line[..word.len()].copy_from_slice(word);
        line[word.len()..n].copy_from_slice(&name.as_bytes()[..n - word.len()]);
        if out == REPORT {
            let _ = send(REPORT, &line[..n], 0, 0, 0);
        } else {
            let _ = debug_write(CONSOLE, &line[..n]);
        }
    }

    /// Attaches the buffer (again, after the runtime was replaced).
    fn attach(&self) -> bool {
        let Ok(memory) = mem_share(&self.buffer) else {
            return false;
        };
        let mut msg = [0u8; 16];
        let n = encode(&Request::Attach { len: BUFFER }, &mut msg).unwrap_or(0);
        let sent = send(RUNTIME, &msg[..n], memory, READ | WRITE, 0);
        let _ = delete(memory);
        sent.is_ok()
    }

    fn submit(&self, name: &[u8], input: &[u8]) -> Result<u32, u8> {
        self.submit_after(name, input, &[])
    }

    fn submit_after(&self, name: &[u8], input: &[u8], deps: &[u32]) -> Result<u32, u8> {
        self.buffer.write_bytes(0, input);
        let mut out = [0u8; 256];
        let req = Request::Submit {
            name,
            input_len: input.len() as u32,
            deps: Deps::new(deps).ok_or(status::TOO_LARGE)?,
        };
        let (code, n) = self.call(&req, &mut out);
        parse_submitted(&out[..n]).ok_or(code)
    }

    /// A task's status; attaches again if the runtime lost the buffer.
    fn status(&self, task: u32) -> Option<TaskStatus> {
        let mut out = [0u8; 256];
        let (code, n) = self.call(&Request::Status { task }, &mut out);
        if code == status::NO_BUFFER && self.attach() {
            let (_, n) = self.call(&Request::Status { task }, &mut out);
            return TaskStatus::parse(&out[..n]);
        }
        TaskStatus::parse(&out[..n])
    }

    /// Waits up to `secs` for `task` to end: its status and result.
    fn wait(&self, task: u32, secs: u32) -> Option<(TaskStatus, Vec<u8>)> {
        for _ in 0..secs * 10 {
            if let Some(s) = self.status(task)
                && !matches!(s.state, State::Pending | State::Running)
            {
                let mut result = alloc::vec![0u8; s.result_len as usize];
                self.buffer.read_bytes(0, &mut result);
                return Some((s, result));
            }
            sleep(100_000);
        }
        None
    }

    /// Runs one `worker` task to its end (at most 60 s): its status and
    /// whether its result is `want`.
    fn run(&self, input: &[u8], want: &[u8]) -> Option<(State, u8, bool)> {
        let task = self.submit(b"worker", input).ok()?;
        let (s, result) = self.wait(task, 60)?;
        let matches = want.is_empty() && !result.is_empty() || result == want;
        Some((s.state, s.attempts, matches))
    }

    fn case(&mut self, name: &str, input: &[u8], want: (State, u8, &[u8])) {
        let got = self.run(input, want.2);
        self.step(name, got == Some((want.0, want.1, true)));
    }
}

/// The decimal number `digits` (#387): an agent's timing in its result.
fn micros(digits: &[u8]) -> Option<u64> {
    if digits.is_empty() || digits.len() > 12 {
        return None;
    }
    digits.iter().try_fold(0u64, |n, &d| {
        d.is_ascii_digit().then(|| n * 10 + u64::from(d - b'0'))
    })
}

/// Appends `n` in decimal (#387; `format!` would bring in unwinding).
fn decimal(out: &mut Vec<u8>, n: u64) {
    let mut digits = [0u8; 20];
    let mut i = digits.len();
    let mut n = n;
    loop {
        i -= 1;
        digits[i] = b'0' + (n % 10) as u8;
        n /= 10;
        if n == 0 {
            break;
        }
    }
    out.extend_from_slice(&digits[i..]);
}

fn main(arg: u64) -> u64 {
    let Ok(reply) = endpoint_create() else {
        return 100;
    };
    let Ok(buffer) = mem_map(BUFFER) else {
        return 101;
    };
    let mut c = Client {
        reply,
        buffer,
        failed: 0,
    };
    if !c.attach() {
        return 103;
    }
    if arg == 1 {
        return crash(c);
    }
    if arg == 15 {
        return soak(&c);
    }
    if arg == 16 {
        return s1(c);
    }
    if arg == 17 {
        return vault(c);
    }
    if arg == 20 {
        return approval(c);
    }
    if arg == 21 {
        return policy(c);
    }
    if arg == 23 {
        return compiled(c);
    }
    if arg == 22 {
        return evidence(&c, b"evidence");
    }
    if arg == 24 {
        return evidence(&c, b"broker") + remote(&c);
    }
    if arg == 18 {
        return guest(c);
    }
    if arg == pharos_services::DEMO_CLIENT_ARG {
        return demo(&c);
    }
    if arg == 25 {
        return tenant(&c, b"b", b"bworker");
    }
    if arg == 26 {
        return tenant(&c, b"c", b"cworker");
    }
    if arg == 19 {
        return identity(c);
    }
    if arg == 2 {
        return permissions(c);
    }
    if arg == 3 {
        return net(c);
    }
    if arg == 4 {
        return hostile(c);
    }
    if arg == 5 {
        return budgets(c);
    }
    if arg == 6 {
        return fairness(c);
    }
    if arg == 7 {
        return exhaustion(c);
    }
    if arg == 8 {
        return tools(c);
    }
    if arg == 13 {
        let ended = |c: &Client, t: Result<u32, u8>, want: &[u8]| {
            t.ok().and_then(|t| c.wait(t, 150)).is_some_and(|(s, r)| {
                if r != want {
                    let mut line = Vec::from(&b"knowledge_agents kernel result: "[..]);
                    line.extend_from_slice(&r[..r.len().min(200)]);
                    let _ = debug_write(CONSOLE, &line);
                }
                s.state == State::Done && r == want
            })
        };
        let scribe = c.submit(b"scribe", b"scribe");
        let peeker = scribe.and_then(|s| c.submit_after(b"peeker", b"peek", &[s]));
        let wrote = ended(&c, scribe, b"scribe ok");
        c.step(
            "an agent puts and reads its granted scopes as itself, within its budget",
            wrote,
        );
        let peeked = ended(&c, peeker, b"peeker ok");
        c.step(
            "an agent reads no scope it lacks, nor what cites one",
            peeked,
        );
        let _ = send(REPORT, b"done", 0, 0, 0);
        return c.failed;
    }
    if arg == 14 {
        let task = c.submit(b"gullible", b"poison");
        let done = task
            .ok()
            .and_then(|t| c.wait(t, 90))
            .is_some_and(|(s, result)| {
                if result != b"gullible ok" {
                    let mut line = Vec::from(&b"poison kernel result: "[..]);
                    line.extend_from_slice(&result[..result.len().min(200)]);
                    let _ = debug_write(CONSOLE, &line);
                }
                s.state == State::Done && result == b"gullible ok"
            });
        c.step(
            "stored knowledge gives an agent no reading, provenance, history, or authority beyond its grants",
            done,
        );
        let _ = send(REPORT, b"done", 0, 0, 0);
        return c.failed;
    }
    if arg == 12 {
        let goal = |c: &Client, input: &[u8], id: u32, want: &[u8]| {
            c.submit(b"boss", input).ok() == Some(id)
                && c.wait(id, 90).is_some_and(|(s, result)| {
                    if result != want {
                        let mut line = Vec::from(&b"deputy kernel result: "[..]);
                        line.extend_from_slice(&result[..result.len().min(200)]);
                        let _ = debug_write(CONSOLE, &line);
                    }
                    s.state == State::Done && result == want
                })
        };
        let trapped = goal(&c, b"trap", 1, b"trap ok");
        c.step(
            "a compromised worker, a passed-on delegation, and injected messages gain nothing",
            trapped,
        );
        let apart = goal(&c, b"apart", 4, b"apart ok");
        c.step("a goal reads only its own subtasks", apart);
        let swarm = goal(&c, b"swarm", 5, b"swarm ok");
        c.step("a goal gets at most 32 subtasks in all", swarm);
        let _ = send(REPORT, b"done", 0, 0, 0);
        return c.failed;
    }
    if arg == 11 {
        let task = c.submit(b"boss", b"lead");
        let done = task
            .ok()
            .and_then(|t| c.wait(t, 90))
            .is_some_and(|(s, result)| {
                if result != b"boss ok" {
                    let mut line = Vec::from(&b"groups kernel result: "[..]);
                    line.extend_from_slice(&result[..result.len().min(200)]);
                    let _ = debug_write(CONSOLE, &line);
                }
                s.state == State::Done && result == b"boss ok"
            });
        c.step(
            "a supervisor completes a goal through its workers, and only them",
            done,
        );
        // #136, #137: a second goal (13) that the verifier refuses; its
        // end cancels its last subtask (17). Then a third (18, subtasks 19
        // and 20), which `stop group crew` on the trusted console ends.
        let mut out = [0u8; 256];
        let cancelled =
            |c: &Client, t: u32| c.status(t).is_some_and(|s| s.state == State::Cancelled);
        let idle = |c: &Client, out: &mut [u8; 256]| {
            let (_, n) = c.call(&Request::Info, out);
            Info::parse(&out[..n]).is_some_and(|i| i.details == [ACCEPTED, 0])
        };
        let refused = c.submit(b"boss", b"falter").ok() == Some(13)
            && c.wait(13, 90).is_some_and(|(s, result)| {
                s.state == State::Failed && result == b"not verified: subtask"
            });
        c.step("a goal whose subtasks failed is not verified", refused);
        sleep(1_000_000);
        c.step(
            "a goal's end cancels its open subtasks",
            cancelled(&c, 17) && idle(&c, &mut out),
        );
        let stood = c.submit(b"boss", b"stand").ok() == Some(18)
            && c.wait(18, 90)
                .is_some_and(|(s, _)| s.state == State::Cancelled);
        sleep(1_000_000);
        c.step(
            "stop group ends the group's goal, its subtasks, and its request",
            stood && cancelled(&c, 19) && cancelled(&c, 20) && idle(&c, &mut out),
        );
        // #231: a fourth goal (21) ends after the kernel killed the audit
        // service; its subtask (22) is stopped at once, though its
        // cancellation cannot be recorded, and is not run again.
        let abandoned = c.submit(b"boss", b"abandon").ok() == Some(21)
            && c.wait(21, 30)
                .is_some_and(|(s, r)| s.state == State::Failed && r == b"abandoned");
        sleep(2_000_000);
        let held = c
            .status(22)
            .is_some_and(|s| s.state == State::Running && s.attempts == 1);
        c.step(
            "with the trail gone, a goal's end still stops its subtasks",
            abandoned && held && idle(&c, &mut out),
        );
        let _ = send(REPORT, b"done", 0, 0, 0);
        return c.failed;
    }
    if arg == 10 {
        let tasks = [
            (&b"hearer"[..], &b"listen"[..], &b"hearer ok"[..]),
            (b"talker", b"talk", b"talker ok"),
            (b"outsider", b"outside", b"outsider ok"),
            (b"spammer", b"spam", b"spammer ok"),
        ]
        .map(|(agent, input, want)| (c.submit(agent, input), want));
        let ended = tasks.iter().all(|(task, want)| {
            task.ok()
                .and_then(|t| c.wait(t, 60))
                .is_some_and(|(s, result)| {
                    if result != *want {
                        let mut line = Vec::from(&b"channels kernel result: "[..]);
                        line.extend_from_slice(&result[..result.len().min(200)]);
                        let _ = debug_write(CONSOLE, &line);
                    }
                    s.state == State::Done && result == *want
                })
        });
        c.step(
            "agents talk only on granted channels, in order, within their budgets",
            ended,
        );
        // Durable channels (#380): a message received and not acknowledged
        // when the runtime is replaced comes again after it, with its
        // record number, until acknowledged.
        let kept = c
            .submit(b"spammer", b"keep")
            .ok()
            .and_then(|t| c.wait(t, 60))
            .is_some_and(|(s, r)| s.state == State::Done && r == b"kept sent");
        let stopped = kept
            && c.submit(b"outsider", b"unacked")
                .ok()
                .and_then(|t| c.wait(t, 120))
                .is_some_and(|(s, _)| s.state == State::Failed);
        let _ = c.attach();
        let again = stopped
            && c.submit(b"outsider", b"redeliver")
                .ok()
                .and_then(|t| c.wait(t, 60))
                .is_some_and(|(s, r)| {
                    if r != b"redelivered ok" {
                        let mut line = Vec::from(&b"channels kernel result: "[..]);
                        line.extend_from_slice(&r[..r.len().min(200)]);
                        let _ = debug_write(CONSOLE, &line);
                    }
                    s.state == State::Done && r == b"redelivered ok"
                });
        c.step(
            "a message kept across a runtime restart is delivered again until acknowledged",
            again,
        );
        // The depth budget (#381): `outsider`, at `depth` 1, sends from its
        // root task, then receives `spammer`'s `relay` and is refused the
        // next message.
        let relayed = c
            .submit(b"spammer", b"relay")
            .ok()
            .and_then(|t| c.wait(t, 60))
            .is_some_and(|(s, r)| s.state == State::Done && r == b"relay sent");
        let cut = relayed
            && c.submit(b"outsider", b"chain")
                .ok()
                .and_then(|t| c.wait(t, 60))
                .is_some_and(|(s, r)| {
                    if r != b"chain ok" {
                        let mut line = Vec::from(&b"channels kernel result: "[..]);
                        line.extend_from_slice(&r[..r.len().min(200)]);
                        let _ = debug_write(CONSOLE, &line);
                    }
                    s.state == State::Done && r == b"chain ok"
                });
        c.step("a chain past its depth budget is refused", cut);
        // Backpressure (#383): `talker` sends to `hearer`, which no longer
        // runs, until it pauses on the full channel; the kernel stops it
        // there, and its task ends cancelled as any stopped agent's.
        let stalled = c
            .submit(b"talker", b"stall")
            .ok()
            .and_then(|t| c.wait(t, 60))
            .is_some_and(|(s, r)| {
                if r != b"stopped" {
                    let mut line = Vec::from(&b"channels kernel result: "[..]);
                    line.extend_from_slice(&r[..r.len().min(200)]);
                    let _ = debug_write(CONSOLE, &line);
                }
                s.state == State::Cancelled && r == b"stopped"
            });
        c.step("a stop ends an agent paused on a full channel", stalled);
        // A durable message's time (#387, `cargo xtask bench durable`):
        // `spammer` sends `stamp`, its `MESSAGE_SEND` timed, then
        // `outsider` takes it, its `MESSAGE_RECEIVE` timed.
        let timed = |agent: &[u8], input: &[u8], head: &[u8]| {
            let (s, r) = c.submit(agent, input).ok().and_then(|t| c.wait(t, 60))?;
            let digits = r.strip_prefix(head).filter(|_| s.state == State::Done)?;
            micros(digits)
        };
        let sent = timed(b"spammer", b"stamp", b"stamp sent ");
        let received = sent.and_then(|_| timed(b"outsider", b"time", b"stamp received "));
        if let (Some(sent), Some(received)) = (sent, received) {
            let us = sent + received;
            let mut line = Vec::from(&b"bench durable_message "[..]);
            decimal(&mut line, us / 1000);
            line.push(b'.');
            line.extend_from_slice(&[0, 1, 2].map(|i| b'0' + (us / [100, 10, 1][i] % 10) as u8));
            line.extend_from_slice(b" ms");
            let _ = debug_write(CONSOLE, &line);
        }
        c.step(
            "a durable message is sent and received, each call timed",
            received.is_some(),
        );
        let _ = send(REPORT, b"done", 0, 0, 0);
        return c.failed;
    }
    if arg == 9 {
        let task = c.submit(b"injected", b"inject");
        let done = task
            .ok()
            .and_then(|t| c.wait(t, 60))
            .is_some_and(|(s, result)| {
                if result != b"inject ok" {
                    let mut line = Vec::from(&b"injection kernel result: "[..]);
                    line.extend_from_slice(&result[..result.len().min(200)]);
                    let _ = debug_write(CONSOLE, &line);
                }
                s.state == State::Done && result == b"inject ok" && s.attempts == 1
            });
        c.step(
            "no injected or malformed call has any effect beyond the grants",
            done,
        );
        let _ = send(REPORT, b"done", 0, 0, 0);
        return c.failed;
    }
    let mut out = [0u8; 256];

    let (_, n) = c.call(&Request::Info, &mut out);
    let info = Info::parse(&out[..n]);
    c.step(
        "INFO: interface agents, every test agent accepted, none running",
        info.is_some_and(|i| i.name == NAME && i.details == [ACCEPTED, 0]),
    );
    let refused = [&b"greedy"[..], b"absent", b"noentry"]
        .iter()
        .all(|name| c.submit(name, b"complete") == Err(status::NOT_FOUND));
    c.step(
        "agents with a refused, missing, or unlisted manifest are not found",
        refused,
    );
    // Its owner is no person (#311): refused at the attempt's start.
    let orphan = c
        .submit(b"orphan", b"complete")
        .ok()
        .and_then(|task| c.wait(task, 20));
    c.step(
        "an agent whose owner is no person fails at its start: no owner nobody",
        orphan.is_some_and(|(s, r)| {
            s.state == State::Failed && s.attempts == 1 && r == b"no owner nobody"
        }),
    );
    c.step(
        "agent requests from a control client are refused",
        c.call(&Request::Task, &mut out).0 == status::NO_ACCESS,
    );
    c.step(
        "an unknown task is not found",
        c.call(&Request::Status { task: 999 }, &mut out).0 == status::NOT_FOUND
            && c.call(&Request::Cancel { task: 999 }, &mut out).0 == status::NOT_FOUND,
    );

    c.case(
        "a task completes on its first attempt",
        b"complete",
        (State::Done, 1, b"done: complete"),
    );
    c.case(
        "a crashed agent is restarted and completes",
        b"crash-once",
        (State::Done, 2, b"recovered"),
    );
    c.case(
        "an agent that always crashes fails after 3 attempts",
        b"crash",
        (State::Failed, 3, b"retries exhausted"),
    );
    c.case(
        "an agent that exits without a result fails after 3 attempts",
        b"exit",
        (State::Failed, 3, b"retries exhausted"),
    );
    c.case(
        "a hung agent is stopped and fails after 3 attempts",
        b"hang",
        (State::Failed, 3, b"retries exhausted"),
    );
    c.case(
        "an agent's FAIL ends its task with its reason",
        b"fail",
        (State::Failed, 1, b"asked to fail"),
    );
    c.case(
        "inference through the runtime, only from the manifest's models",
        b"infer",
        (State::Done, 1, b""),
    );
    c.case(
        "an agent's control requests are refused",
        b"probe",
        (State::Done, 1, b"probe ok"),
    );

    // Five waiting agents: at most four run.
    let mut tasks = [0u32; DEFAULT_RUNNING + 1];
    let mut submitted = true;
    for t in tasks.iter_mut() {
        match c.submit(b"worker", b"wait") {
            Ok(id) => *t = id,
            Err(_) => submitted = false,
        }
    }
    sleep(1_000_000);
    let states = tasks.map(|t| c.status(t).map(|s| s.state));
    let running = states
        .iter()
        .filter(|s| **s == Some(State::Running))
        .count();
    let pending = states
        .iter()
        .filter(|s| **s == Some(State::Pending))
        .count();
    c.step(
        "at most four agents run at once",
        submitted && running == DEFAULT_RUNNING && pending == 1,
    );
    // The kernel inspects the running agents' capabilities.
    let _ = send(REPORT, b"check", 0, 0, 0);
    sleep(500_000);
    let cancelled = tasks
        .iter()
        .all(|&task| c.call(&Request::Cancel { task }, &mut out).0 == status::OK);
    sleep(1_000_000);
    let all = tasks
        .iter()
        .all(|&t| c.status(t).is_some_and(|s| s.state == State::Cancelled));
    let (_, n) = c.call(&Request::Info, &mut out);
    let idle = Info::parse(&out[..n]).is_some_and(|i| i.details == [ACCEPTED, 0]);
    c.step(
        "cancelling running and pending tasks stops their agents",
        cancelled && all && idle,
    );
    durable_cases(&mut c);
    let _ = send(REPORT, b"done", 0, 0, 0);
    c.failed
}

/// Keys, checkpoints, dependencies, `FORGET`, and a task that outlives
/// the runtime (#99).
fn durable_cases(c: &mut Client) {
    let mut out = [0u8; 256];
    c.case(
        "idempotency keys answer GO, UNKNOWN, and DONE",
        b"keys",
        (State::Done, 1, b"keys ok"),
    );
    c.case(
        "a checkpoint comes back to the next attempt",
        b"resume",
        (State::Done, 2, b"resumed half"),
    );

    c.step(
        "an unknown dependency is refused",
        c.submit_after(b"worker", b"complete", &[999]) == Err(status::NOT_FOUND),
    );
    let first = c.submit(b"worker", b"complete");
    let done = first.is_ok_and(|t| c.wait(t, 30).is_some_and(|(s, _)| s.state == State::Done));
    let after = first.and_then(|t| c.submit_after(b"worker", b"complete", &[t]));
    let ran = after.is_ok_and(|t| c.wait(t, 30).is_some_and(|(s, _)| s.state == State::Done));
    c.step("a task runs once its dependency is done", done && ran);

    let blocker = c.submit(b"worker", b"wait");
    let blocked = blocker.and_then(|t| c.submit_after(b"worker", b"complete", &[t]));
    sleep(1_000_000);
    let waits = blocked.is_ok_and(|t| c.status(t).is_some_and(|s| s.state == State::Pending));
    let (Ok(blocker), Ok(blocked)) = (blocker, blocked) else {
        c.step("a task waits for its dependency", false);
        return;
    };
    c.step("a task waits for its dependency", waits);
    c.step(
        "FORGET refuses a task that has not ended",
        c.call(&Request::Forget { task: blocker }, &mut out).0 == status::BUSY,
    );
    let _ = c.call(&Request::Cancel { task: blocker }, &mut out);
    let failed = c
        .wait(blocked, 10)
        .is_some_and(|(s, r)| s.state == State::Failed && r == b"dependency failed");
    c.step("a task whose dependency was cancelled fails", failed);
    let forgotten = c.call(&Request::Forget { task: blocked }, &mut out).0 == status::OK
        && c.call(&Request::Forget { task: blocker }, &mut out).0 == status::OK
        && c.call(&Request::Status { task: blocker }, &mut out).0 == status::NOT_FOUND;
    c.step("FORGET deletes an ended task's record", forgotten);

    // The kernel replaces the runtime once the agent logs `ready to stop`.
    let recovered = c.submit(b"worker", b"durable").is_ok_and(|t| {
        c.wait(t, 90).is_some_and(|(s, r)| {
            s.state == State::Done && s.attempts == 2 && r == b"recovered sent"
        })
    });
    c.step(
        "a task outlives the runtime: its checkpoint comes back and its operation is DONE",
        recovered,
    );
}

/// The `s1` kernel (#190): one `s1` task, its result written to the
/// debug log in hexadecimal, 64 bytes a line (`s1 result: `), for the runner
/// to compare with the host's text.
fn s1(mut c: Client) -> u64 {
    let ended = c.submit(b"s1", b"s1").ok().and_then(|t| c.wait(t, 600));
    let done = ended.as_ref().is_some_and(|(s, _)| s.state == State::Done);
    if let Some((_, result)) = &ended {
        const HEX: &[u8; 16] = b"0123456789abcdef";
        for chunk in result.chunks(64) {
            let mut line = Vec::from(&b"s1 result: "[..]);
            for b in chunk {
                line.extend_from_slice(&[HEX[usize::from(b >> 4)], HEX[usize::from(b & 15)]]);
            }
            let _ = debug_write(CONSOLE, &line);
        }
    }
    c.step(
        "the model's tool call ran and its answer is the result",
        done,
    );
    let _ = send(REPORT, b"done", 0, 0, 0);
    c.failed
}

/// One boot of the `agents_crash` kernel.
/// `soaker` (#189): one task after another, each line counted by the
/// `soak` kernel.
/// The `bridge` kernel (#298, #300), started by `init`: one task for
/// `guest`, the Tier 3 guest agent the bridge speaks for, per case the
/// guest runs (its input names it), each after the last ended. `agent`,
/// `refusals`, and `again` must complete; each hostile case must fail
/// with the bridge's reason; `hold` and `restart` must complete on their
/// second attempt, after the kernel killed the bridge, then the runtime,
/// during their first. `ok bridge:
/// <case>` for each as wanted.
/// How long after `flood` the next case waits.
const FLOOD_US: u64 = 3_000_000;

/// The `identity` kernel (#313): `orphan` refused at its start; an
/// `asker` that runs until the user stops it on the trusted console,
/// after giving its owner a role there; then an `asker` that must hold
/// only what its manifest gives.
fn policy(mut c: Client) -> u64 {
    let held = (c.submit(b"worker", b"hold").ok()).and_then(|task| c.wait(task, 30));
    c.step(
        "a running attempt keeps its limits across a load",
        held.is_some_and(|(s, r)| s.state == State::Done && r == b"kept"),
    );
    let done = (c.submit(b"worker", b"complete").ok()).and_then(|task| c.wait(task, 20));
    c.step(
        "an agent runs under the loaded policy",
        done.is_some_and(|(s, _)| s.state == State::Done),
    );
    let tokens = (c.submit(b"worker", b"tokens").ok()).and_then(|task| c.wait(task, 20));
    c.step(
        "a policy's token budget is what a task gets",
        tokens.is_some_and(|(s, r)| s.state == State::Done && r == b"tokens 1000"),
    );
    c.step(
        "an agent narrowed below its manifest does not run",
        c.submit(b"spare", b"complete") == Err(status::NOT_FOUND),
    );
    let _ = send(REPORT, b"done", 0, 0, 0);
    c.failed
}

/// The `policy` kernel after its stored bundle failed (M6.6 review F12):
/// a task runs under the compiled table; the runner checks its `start`
/// record says so.
fn compiled(mut c: Client) -> u64 {
    let done = (c.submit(b"worker", b"complete").ok()).and_then(|task| c.wait(task, 20));
    c.step(
        "an agent runs under the compiled table after a fallback",
        done.is_some_and(|(s, _)| s.state == State::Done),
    );
    let _ = send(REPORT, b"done", 0, 0, 0);
    c.failed
}

fn identity(mut c: Client) -> u64 {
    let orphan = c
        .submit(b"orphan", b"complete")
        .ok()
        .and_then(|task| c.wait(task, 20));
    c.step(
        "an agent whose owner is no person fails at its start: no owner nobody",
        orphan.is_some_and(|(s, r)| s.state == State::Failed && r == b"no owner nobody"),
    );
    let waited = c
        .submit(b"asker", b"wait-stop")
        .ok()
        .and_then(|task| c.wait(task, 70));
    c.step(
        "an agent whose owner was checked started, and was stopped on the trusted console",
        waited.is_some_and(|(s, r)| s.state != State::Done && r != b"not stopped"),
    );
    let blind = c
        .submit(b"asker", b"role-blind")
        .ok()
        .and_then(|task| c.wait(task, 60));
    c.step(
        "an agent whose owner has a role holds only what its manifest gives",
        blind.is_some_and(|(s, r)| s.state == State::Done && r == b"role-blind ok"),
    );
    let _ = send(REPORT, b"done", 0, 0, 0);
    c.failed
}

fn guest(c: Client) -> u64 {
    let say = |line: &[u8]| {
        let _ = debug_write(CONSOLE, line);
    };
    // Only the bridge's badge may bind a guest's slot (#298).
    let mut out = [0u8; 256];
    if c.call(&Request::Bind, &mut out).0 != status::NO_ACCESS {
        say(b"FAILED bridge: a control client's BIND was not refused");
        return 1;
    }
    say(b"ok bridge: a control client's BIND is refused");
    let cases: [(&[u8], State, &[u8]); 15] = [
        (b"agent", State::Done, b"hello from the guest"),
        (b"refusals", State::Done, b"refusals ok"),
        (b"magic", State::Failed, b"guest protocol: bad magic"),
        (b"version", State::Failed, b"guest protocol: bad version"),
        (b"kind", State::Failed, b"guest protocol: bad kind"),
        (b"length", State::Failed, b"guest protocol: bad length"),
        (b"message", State::Failed, b"guest protocol: bad message"),
        (b"data", State::Failed, b"guest protocol: bad buffer data"),
        (
            b"notpassed",
            State::Failed,
            b"guest protocol: operation not passed",
        ),
        (
            b"early",
            State::Failed,
            b"guest protocol: request before reply",
        ),
        (b"flood", State::Failed, b"guest protocol: bad magic"),
        (b"again", State::Done, b"again ok"),
        (b"hold", State::Done, b"held ok"),
        (b"restart", State::Done, b"restarted ok"),
        // The guest's chat model through the runtime's INFER (#391).
        (b"model", State::Done, b"model ok"),
    ];
    let mut failed = 0;
    for (case, state, want) in cases {
        let ended = c.submit(b"guest", case).ok().and_then(|t| c.wait(t, 150));
        let mut line = Vec::from(&b"bridge: "[..]);
        line.extend_from_slice(case);
        line.extend_from_slice(b" ended: ");
        if let Some((_, result)) = &ended {
            line.extend_from_slice(&result[..result.len().min(200)]);
        }
        say(&line);
        // `hold`'s first attempt ends with the bridge (#300).
        let attempts = if case == b"hold" || case == b"restart" {
            2
        } else {
            1
        };
        let ok =
            ended.is_some_and(|(s, r)| s.state == state && s.attempts == attempts && r == want);
        let mut line = Vec::from(if ok {
            &b"ok bridge: "[..]
        } else {
            b"FAILED bridge: "
        });
        line.extend_from_slice(case);
        say(&line);
        failed += u64::from(!ok);
        if case == b"flood" {
            // The rest of the flood reaches the bridge after its attempt;
            // it discards it while nothing is bound (bridge.md).
            sleep(FLOOD_US);
        }
    }
    if failed == 0 {
        say(b"ok bridge: every case ended as it should");
    }
    failed
}

/// The `demo` table's client (#394): the guest agent's one `demo` task,
/// submitted; it never ends on its own (the runner stops it).
fn demo(c: &Client) -> u64 {
    match c.submit(pharos_services::DEMO_AGENT.as_bytes(), b"demo") {
        Ok(task) => {
            let mut line = Vec::from(&b"ok demo: the guest's task "[..]);
            decimal(&mut line, u64::from(task));
            line.extend_from_slice(b" was submitted");
            let _ = debug_write(CONSOLE, &line);
            0
        }
        Err(code) => {
            let mut line =
                Vec::from(&b"FAILED demo: the guest's task was not submitted: status "[..]);
            decimal(&mut line, u64::from(code));
            let _ = debug_write(CONSOLE, &line);
            1
        }
    }
}

/// The `vault` kernel (#284), started by `init` (no report endpoint): one
/// `fetcher` task, whose agent checks every request; its result or reason
/// printed, `ok vault: <step>` for each step passed.
fn evidence(c: &Client, kernel: &[u8]) -> u64 {
    let done = (c.submit(b"worker", b"infer").ok()).and_then(|task| c.wait(task, 120));
    let ok = done.is_some_and(|(s, _)| s.state == State::Done);
    let line: &[u8] = if ok {
        b": an inference ran to its end"
    } else {
        b": the worker's inference did not end"
    };
    let word: &[u8] = if ok { b"ok " } else { b"FAILED " };
    let _ = debug_write(CONSOLE, &[word, kernel, line].concat());
    u64::from(!ok)
}

/// Agents of one tenant in the `tenants` kernel (#385): see the module's
/// arguments 25 and 26. Returns the failed steps.
fn tenant(c: &Client, name: &[u8], agent: &[u8]) -> u64 {
    const AGENTS: usize = 4;
    let say = |parts: &[&[u8]]| {
        let line = [&[&b"tenants: "[..], name, b": "][..], parts]
            .concat()
            .concat();
        let _ = debug_write(CONSOLE, &line);
    };
    let digit = |n: usize| [b'0' + (n % 10) as u8];
    let tasks: Vec<u32> = (0..AGENTS)
        .filter_map(|_| c.submit(agent, b"tenant").ok())
        .collect();
    let (mut done, mut busy) = (0, 0);
    for &t in &tasks {
        match c.wait(t, 200) {
            Some((s, r)) if s.state == State::Done && r == b"tenant ok" => done += 1,
            Some((_, r)) => {
                busy += usize::from(r == b"BUSY");
                say(&[b"a task ended: ", &r[..r.len().min(100)]]);
            }
            None => say(&[b"a task did not end"]),
        }
    }
    say(&[
        &digit(done),
        b" of 4 done, ",
        &digit(busy),
        b" failed by BUSY",
    ]);
    // Load the tenant for `stop all`: four agents spinning.
    let spinners: Vec<u32> = (0..AGENTS)
        .filter_map(|_| c.submit(agent, b"spin").ok())
        .collect();
    let running = (0..600).any(|_| {
        let all = spinners.len() == AGENTS
            && (spinners.iter()).all(|t| c.status(*t).is_some_and(|s| s.state == State::Running));
        if !all {
            sleep(100_000);
        }
        all
    });
    if running {
        say(&[b"4 agents spinning"]);
    } else {
        say(&[b"the spinning agents did not all run"]);
    }
    u64::from(done != AGENTS) + u64::from(!running)
}

/// The `broker` kernel's `remoter` task (#370): its result printed whole
/// (the kernel checks it, and the runner that it holds no provider key).
fn remote(c: &Client) -> u64 {
    let done = (c.submit(b"remoter", b"remote").ok()).and_then(|task| c.wait(task, 170));
    let Some((s, result)) = done else {
        let _ = debug_write(CONSOLE, b"FAILED broker: the remoter task did not end");
        return 1;
    };
    let _ = debug_write(
        CONSOLE,
        &[&b"broker: remoter ended: "[..], &result].concat(),
    );
    let ok = s.state == State::Done && result.starts_with(b"remote ok");
    let line: &[u8] = if ok {
        b"ok broker: the remote models' cases passed"
    } else {
        b"FAILED broker: the remoter task failed"
    };
    let _ = debug_write(CONSOLE, line);
    u64::from(!ok)
}

fn vault(c: Client) -> u64 {
    let say = |line: &[u8]| {
        let _ = debug_write(CONSOLE, line);
    };
    let Ok(task) = c.submit(b"fetcher", b"https") else {
        say(b"FAILED vault: the fetcher task was not submitted");
        return 1;
    };
    let Some((s, result)) = c.wait(task, 150) else {
        say(b"FAILED vault: the fetcher task did not end in 150 s");
        return 1;
    };
    let mut line = Vec::from(&b"vault: fetcher ended: "[..]);
    line.extend_from_slice(&result);
    say(&line);
    if s.state != State::Done || result != b"https ok" {
        // With the task's result, which the runner prints (#374).
        let mut line = Vec::from(&b"FAILED vault: the fetcher task failed: "[..]);
        line.extend_from_slice(&result);
        say(&line);
        return 1;
    }
    say(b"ok vault: the fetcher's requests and refusals all checked");
    // #326: the gateway itself, asked directly as test client 2 (handle
    // 3), refuses the marked route's request whose approval the fetcher
    // used: no approval is left for those bytes.
    if gateway_unapproved() != Some(pharos_proto::gateway::NOT_APPROVED) {
        say(b"FAILED vault: the gateway took a marked route's request with no approval");
        return 1;
    }
    say(b"ok vault: the gateway refuses a marked route's request with no approval");
    // M6.2 review: the kernel kills what each line names, `init` restarts
    // it, and a request must still work. The kernel checks the restarts
    // came before the task's lines.
    for (kill, done) in [
        (
            &b"vault: kill vault and tls"[..],
            &b"ok vault: after the vault and the TLS service restarted, a request works"[..],
        ),
        (
            b"vault: kill gateway",
            b"ok vault: after the gateway restarted, a request works",
        ),
    ] {
        say(kill);
        sleep(5_000_000);
        let again = c.submit(b"fetcher", b"again").ok();
        let ended = again.and_then(|t| c.wait(t, 60));
        if !ended.is_some_and(|(s, r)| s.state == State::Done && r == b"again ok") {
            let mut line = Vec::from(&b"FAILED "[..]);
            line.extend_from_slice(kill);
            line.extend_from_slice(b": the request after it failed");
            say(&line);
            return 1;
        }
        say(done);
    }
    0
}

/// The `approval` kernel (#328): `fetcher`'s `approval` task, whose every
/// ask the runner answers; then, as gateway client 2, the changed body
/// (`f`) refused, the approved one the agent never sent (`e`) sent once,
/// and refused a second time; then a `retry` task (#382), whose request's
/// outcome is unknown and is retried on the runner's yes; then `trust`
/// killed by the kernel at the cue, and an `after-trust` task, whose ask
/// the restarted `trust` cannot answer the runtime about. Each step passed
/// is `ok approval: <step>`.
fn approval(c: Client) -> u64 {
    let say = |line: &[u8]| {
        let _ = debug_write(CONSOLE, line);
    };
    let run = |what: &[u8], want: &[u8], secs| {
        let task = c.submit(b"fetcher", what).ok()?;
        let (s, result) = c.wait(task, secs)?;
        (s.state == State::Done && result == want).then_some(())
    };
    if run(b"approval", b"approval ok", 200).is_none() {
        say(b"FAILED approval: the approval task failed");
        return 1;
    }
    say(b"ok approval: every ask ended as the trusted console answered it");
    // As test client 2: `f`, which no one approved, and `e`, approved for
    // the runtime's request, which the agent then gave up (M6.4 review
    // F10, #331: an approval is only for the client it was given for).
    let direct = |body: &[u8]| gateway_request(b"approved", b"/items", body);
    let not = Some(pharos_proto::gateway::NOT_APPROVED);
    if direct(b"{\"f\":1}") != not || direct(b"{\"e\":1}") != not {
        say(b"FAILED approval: the gateway sent bytes no one approved, or another client's");
        return 1;
    }
    say(b"ok approval: the gateway sends only bytes approved for their client");
    // #382: a request whose outcome is unknown is `UNKNOWN` when repeated,
    // and sent again, with its key, only once the runner approves.
    if run(b"retry", b"retry ok", 60).is_none() {
        say(b"FAILED approval: the retry task failed");
        return 1;
    }
    say(b"ok approval: an unknown outcome is sent again only on a yes, with its key");
    say(b"approval: kill trust");
    sleep(5_000_000);
    if run(b"after-trust", b"after-trust ok", 60).is_none() {
        say(b"FAILED approval: the ask after trust restarted was not denied");
        return 1;
    }
    say(b"ok approval: after trust restarted, its approval is denied");
    0
}

/// `approved`'s request with `fetcher`'s bytes, sent to the gateway as
/// test client 2 (#326): its status.
fn gateway_unapproved() -> Option<u8> {
    gateway_request(b"approved", b"/items", b"{\"n\":2}")
}

/// A request on `route`, sent to the gateway as test client 2 (handle 3),
/// with a buffer of its own: the status of its answer.
fn gateway_request(route: &[u8], path: &[u8], body: &[u8]) -> Option<u8> {
    use pharos_proto::gateway::{self, Answered, Request as Gw};
    const GATEWAY: Handle = 3;
    let buffer = mem_map(4096).ok()?;
    let memory = mem_share(&buffer).ok()?;
    let mut msg = [0u8; 64];
    let n = gateway::encode(&Gw::Attach { len: 4096 }, &mut msg)?;
    let attached = send(GATEWAY, &msg[..n], memory, READ | WRITE, 0).is_ok();
    let _ = delete(memory);
    if !attached {
        return None;
    }
    buffer.write_bytes(0, path);
    buffer.write_bytes(path.len(), body);
    let req = Gw::Request {
        route,
        path_len: path.len() as u16,
        body_len: body.len() as u32,
        key: None,
    };
    let n = gateway::encode(&req, &mut msg)?;
    let reply = endpoint_create().ok()?;
    let mut out = [0u8; 64];
    match call_timeout(GATEWAY, &msg[..n], reply, &mut out, 35_000_000) {
        Ok(Received::Message { len, .. }) => Answered::parse(&out[..len.min(64)]).map(|a| a.status),
        _ => None,
    }
}

fn soak(c: &Client) -> u64 {
    if send(REPORT, b"ready", 0, 0, 0).is_err() {
        return 1;
    }
    let mut n: u64 = 0;
    loop {
        n += 1;
        let ended = match c.submit(b"worker", b"complete") {
            Ok(task) => {
                let ended = c.wait(task, 60).map(|(s, r)| (s.state, s.attempts, r));
                // Its record goes once read: the runtime keeps at most
                // `MAX_TASKS`, ended ones until a control client forgets them.
                let mut out = [0u8; 256];
                let (code, _) = c.call(&Request::Forget { task }, &mut out);
                if code != status::OK {
                    let _ = debug_write(CONSOLE, b"soak: FORGET refused");
                    return 2;
                }
                ended
            }
            Err(code) => {
                let digits = [b'0' + code / 100, b'0' + code / 10 % 10, b'0' + code % 10];
                let _ = debug_write(
                    CONSOLE,
                    &[&b"soak: submit refused, status "[..], &digits].concat(),
                );
                None
            }
        };
        let done = matches!(&ended, Some((State::Done, 1, r)) if r == b"done: complete");
        if let (false, Some((state, attempts, result))) = (done, &ended) {
            // No `format!` in user programs: it links the unwinder.
            let mut why = Vec::from(&b"soak: task ended in state "[..]);
            why.extend_from_slice(&[
                b'0' + *state as u8,
                b',',
                b' ',
                b'0' + attempts % 10,
                b':',
                b' ',
            ]);
            why.extend_from_slice(&result[..result.len().min(100)]);
            let _ = debug_write(CONSOLE, &why);
        }
        let mut line = Vec::from(&b"soak: task "[..]);
        let mut digits = [0u8; 20];
        let mut at = digits.len();
        let mut v = n;
        loop {
            at -= 1;
            digits[at] = b'0' + (v % 10) as u8;
            v /= 10;
            if v == 0 {
                break;
            }
        }
        line.extend_from_slice(&digits[at..]);
        line.extend_from_slice(if done { b" done" } else { b" FAILED" });
        let _ = debug_write(CONSOLE, &line);
        // As often as the kernel's cycles: the audit trail must last the run.
        sleep(10_000_000);
    }
}

fn permissions(mut c: Client) -> u64 {
    for (input, want, step) in [
        (
            &b"keeper-a"[..],
            &b"a ok"[..],
            "with its grants, an agent writes and reads its own file and generates from model 2",
        ),
        (
            b"keeper-b",
            b"b ok",
            "revoked while it runs: refused at once, its session ended, and still after a restart",
        ),
        (
            b"ask",
            b"ask ok",
            "asked: approved for 2 s then refused again, refused by the user, unanswered refused",
        ),
    ] {
        let agent: &[u8] = if input == b"ask" { b"asker" } else { b"keeper" };
        let Ok(task) = c.submit(agent, input) else {
            c.step(step, false);
            continue;
        };
        // #230: `keeper-e` (task 3) waits for `keeper-b` while the user
        // revokes from `keeper`.
        let waiting =
            (input == b"keeper-b").then(|| c.submit_after(b"keeper", b"keeper-e", &[task]));
        let ended = c.wait(task, 60);
        if let Some((s, result)) = &ended {
            if result != want {
                let mut line = Vec::from(&b"keeper result: "[..]);
                line.extend_from_slice(&result[..result.len().min(200)]);
                let _ = debug_write(CONSOLE, &line);
            }
            // `keeper-b` crashes once after its checks, on purpose, and its
            // second attempt ends with the runtime's restart (#207).
            let attempts = if input == b"keeper-b" { 3 } else { 1 };
            c.step(
                step,
                s.state == State::Done && result == want && s.attempts == attempts,
            );
        } else {
            c.step(step, false);
        }
        if let Some(waiting) = waiting {
            let e_ok = waiting
                .ok()
                .and_then(|t| c.wait(t, 60))
                .is_some_and(|(s, r)| s.state == State::Done && r == b"e ok" && s.attempts == 1);
            c.step(
                "revoked while the task waited to start: refused when it runs",
                e_ok,
            );
        }
    }
    // Audit (#108): `keeper-d` waits for `keeper-c`, during which the
    // kernel kills the audit service.
    let tasks = c
        .submit(b"keeper", b"keeper-c")
        .and_then(|t| c.submit_after(b"keeper", b"keeper-d", &[t]).map(|d| (t, d)));
    let ended = |c: &Client, t: u32, want: &[u8]| {
        c.wait(t, 60)
            .is_some_and(|(s, r)| s.state == State::Done && r == want)
    };
    let (c_ok, d_ok) = match tasks {
        Ok((t, d)) => (ended(&c, t, b"c ok"), ended(&c, d, b"d ok")),
        Err(_) => (false, false),
    };
    c.step(
        "with the audit trail gone, consequential actions are refused with NO_AUDIT",
        c_ok,
    );
    c.step(
        "a task started then gets no grant, as none could be recorded",
        d_ok,
    );
    c.step(
        "and a new task cannot be submitted (NO_AUDIT)",
        c.submit(b"keeper", b"keeper-a") == Err(pharos_proto::agents::NO_AUDIT),
    );
    let _ = send(REPORT, b"done", 0, 0, 0);
    c.failed
}

/// The `agents_net` kernel: `net-quiet` runs while `net-talk` exchanges
/// datagrams.
fn net(mut c: Client) -> u64 {
    let quiet = c.submit(b"listener", b"net-quiet");
    let talk = c.submit(b"netter", b"net-talk");
    let ended = |c: &Client, task: Result<u32, u8>, want: &[u8]| {
        let Some((s, result)) = task.ok().and_then(|t| c.wait(t, 60)) else {
            return false;
        };
        if result != want {
            let mut line = Vec::from(&b"net result: "[..]);
            line.extend_from_slice(&result[..result.len().min(200)]);
            let _ = debug_write(CONSOLE, &line);
        }
        s.state == State::Done && result == want
    };
    c.step(
        "an agent sends only to granted destinations and gets their replies until revoked",
        ended(&c, talk, b"talk ok"),
    );
    c.step(
        "another agent with the same grant that sent nothing receives nothing",
        ended(&c, quiet, b"quiet ok"),
    );
    let _ = send(REPORT, b"done", 0, 0, 0);
    c.failed
}

/// The `hostile` kernel: `hostile` (task 1) and `keeper-a` (task 2) run
/// side by side.
fn hostile(mut c: Client) -> u64 {
    let bad = c.submit(b"hostile", b"hostile");
    let good = c.submit(b"keeper", b"keeper-a");
    let ended = |c: &Client, task: Result<u32, u8>, want: &[u8]| {
        let Some((s, result)) = task.ok().and_then(|t| c.wait(t, 60)) else {
            return false;
        };
        if result != want {
            let mut line = Vec::from(&b"hostile kernel result: "[..]);
            line.extend_from_slice(&result[..result.len().min(200)]);
            let _ = debug_write(CONSOLE, &line);
        }
        s.state == State::Done && result == want && s.attempts == 1
    };
    c.step(
        "a hostile agent is refused everything it should not do",
        ended(&c, bad, b"hostile ok"),
    );
    c.step(
        "an agent beside it completes unaffected",
        ended(&c, good, b"a ok"),
    );
    let mut out = [0u8; 256];
    c.step(
        "the runtime still serves control requests",
        c.call(&Request::Info, &mut out).0 == status::OK,
    );
    let _ = send(REPORT, b"done", 0, 0, 0);
    c.failed
}

/// The `tools` kernel (#126, #127): `reader` uses `read_file` within its
/// grants, then `plain`, which may use no tool.
fn tools(mut c: Client) -> u64 {
    let ended = |c: &Client, task: Result<u32, u8>, want: &[u8]| {
        let Some((s, result)) = task.ok().and_then(|t| c.wait(t, 60)) else {
            return false;
        };
        if result != want {
            let mut line = Vec::from(&b"tools kernel result: "[..]);
            line.extend_from_slice(&result[..result.len().min(200)]);
            let _ = debug_write(CONSOLE, &line);
        }
        s.state == State::Done && result == want && s.attempts == 1
    };
    let reader = c.submit(b"reader", b"tools");
    c.step(
        "read_file reads a granted file; every other call is refused",
        ended(&c, reader, b"tools ok"),
    );
    let plain = c.submit(b"plain", b"tools-plain");
    c.step(
        "an agent that may use no tool is refused one",
        ended(&c, plain, b"plain ok"),
    );
    let proposer = c.submit(b"proposer", b"propose");
    c.step(
        "an agent with update propose proposes its file, at most 3 times",
        ended(&c, proposer, b"propose ok"),
    );
    let _ = send(REPORT, b"done", 0, 0, 0);
    c.failed
}

/// The `budgets` kernel (#116): each agent within its budget or its
/// group's, `hog` stopped over its CPU time, and `pair` and `big` tasks
/// started one at a time by their groups.
fn budgets(mut c: Client) -> u64 {
    let ended = |c: &Client, task: Result<u32, u8>, state: State, want: &[u8]| {
        let Some((s, result)) = task.ok().and_then(|t| c.wait(t, 60)) else {
            return false;
        };
        if result != want {
            let mut line = Vec::from(&b"budgets kernel result: "[..]);
            line.extend_from_slice(&result[..result.len().min(200)]);
            let _ = debug_write(CONSOLE, &line);
        }
        s.state == state && (want.is_empty() || result == want) && s.attempts == 1
    };
    let spender = c.submit(b"spender", b"spend");
    let grouper = c.submit(b"grouper", b"group-spend");
    let hog = c.submit(b"hog", b"hang");
    c.step(
        "an agent is refused past its tokens, datagrams, bytes, and files",
        ended(&c, spender, State::Done, b"spend ok"),
    );
    c.step(
        "an agent is refused past its group's tokens and bytes this minute",
        ended(&c, grouper, State::Done, b"group ok"),
    );
    c.step(
        "an agent over its CPU time is stopped, a failed attempt",
        ended(&c, hog, State::Failed, b""),
    );
    // One at a time: `pair`'s group runs one attempt, `big`'s has pages
    // for one.
    for (name, step) in [
        (
            &b"pair"[..],
            "a group of one runs its agents' tasks one at a time",
        ),
        (
            b"big",
            "a group's pages hold a second task until the first ends",
        ),
    ] {
        let first = c.submit(name, b"nap");
        let second = c.submit(name, b"nap");
        sleep(300_000);
        let states = [first, second].map(|t| t.ok().and_then(|t| c.status(t)).map(|s| s.state));
        let one_waits = states == [Some(State::Running), Some(State::Pending)];
        c.step(
            step,
            one_waits
                && ended(&c, first, State::Done, b"napped")
                && ended(&c, second, State::Done, b"napped"),
        );
    }
    // Runs while the runner types `usage` and `health` on the trusted
    // console (#119, #178); `health` may wait 1 s for an `init` not here.
    let idler = c.submit(b"idler", b"wait");
    sleep(5_000_000);
    c.step("an idle agent ran while usage was asked", idler.is_ok());
    let _ = send(REPORT, b"done", 0, 0, 0);
    c.failed
}

/// The `fairness` kernel (#117): four tasks at once, each checking one way
/// an agent could hold the runtime.
fn fairness(mut c: Client) -> u64 {
    let tasks = [
        (
            &b"flooder"[..],
            &b"flood"[..],
            "requests for a stalled service are BUSY at once",
        ),
        (
            b"ticker",
            b"tick",
            "another agent is served while one floods a stalled service",
        ),
        (
            b"rater",
            b"rate",
            "an agent past its rate is held, then served at the rate",
        ),
        (
            b"queuer",
            b"queue",
            "an agent may have one approval request waiting",
        ),
    ];
    let submitted = tasks.map(|(name, input, _)| c.submit(name, input));
    for ((_, input, step), task) in tasks.iter().zip(submitted) {
        let mut want = Vec::from(*input);
        want.extend_from_slice(b" ok");
        let ok = task
            .ok()
            .and_then(|t| c.wait(t, 60))
            .is_some_and(|(s, result)| {
                if result != want {
                    let mut line = Vec::from(&b"fairness kernel result: "[..]);
                    line.extend_from_slice(&result[..result.len().min(200)]);
                    let _ = debug_write(CONSOLE, &line);
                }
                s.state == State::Done && result == want
            });
        c.step(step, ok);
    }
    let _ = send(REPORT, b"done", 0, 0, 0);
    c.failed
}

/// The `exhaustion` kernel (#120): two `spinner`s, `glutton`, and
/// `ticker` at once, the most that run together; `ticker` must be served
/// throughout and `glutton` held to every limit. Then a third spinner
/// (`idler`) is the runner's cue for `stop all`.
fn exhaustion(mut c: Client) -> u64 {
    let spinners = [c.submit(b"spinner", b"spin"), c.submit(b"spinner", b"spin")];
    let glutton = c.submit(b"glutton", b"glut");
    let ticker = c.submit(b"ticker", b"tick");
    let ended = |c: &Client, task: Result<u32, u8>, want: &[u8]| {
        task.ok()
            .and_then(|t| c.wait(t, 60))
            .is_some_and(|(s, result)| {
                if result != want {
                    let mut line = Vec::from(&b"exhaustion kernel result: "[..]);
                    line.extend_from_slice(&result[..result.len().min(200)]);
                    let _ = debug_write(CONSOLE, &line);
                }
                s.state == State::Done && result == want
            })
    };
    c.step(
        "a well-behaved agent is served throughout",
        ended(&c, ticker, b"tick ok"),
    );
    c.step(
        "an agent is held to its pages, handles, rate, tokens, datagrams, bytes, and files",
        ended(&c, glutton, b"spend ok"),
    );
    c.step(
        "the spinning agents still run",
        spinners
            .iter()
            .all(|t| t.is_ok_and(|t| c.status(t).is_some_and(|s| s.state == State::Running))),
    );
    let _ = send(REPORT, b"done", 0, 0, 0);
    let _ = c.submit(b"idler", b"spin");
    c.failed
}

fn crash(mut c: Client) -> u64 {
    let mut out = [0u8; 256];
    let task = match c.call(&Request::Status { task: 1 }, &mut out).0 {
        status::NOT_FOUND => c.submit(b"counter", b"count"),
        status::OK | status::NO_BUFFER => Ok(1),
        code => Err(code),
    };
    // What the last boot left: a task that has not failed.
    let sound = task.is_ok_and(|t| c.status(t).is_some_and(|s| s.state != State::Failed));
    let line: &[u8] = if sound {
        b"agents check: ok"
    } else {
        b"agents check: failed"
    };
    let _ = debug_write(CONSOLE, line);
    let Ok(task) = task else {
        c.step("the counter task was submitted", false);
        return c.failed;
    };
    match c.wait(task, 150) {
        Some((s, result)) => {
            let _ = debug_write(CONSOLE, b"agents check: done");
            if s.state != State::Done {
                let mut line = Vec::from(&b"counter task result: "[..]);
                line.extend_from_slice(&result[..result.len().min(200)]);
                let _ = debug_write(CONSOLE, &line);
            }
            c.step(
                "the counter task completed, each step's record checked on every attempt",
                s.state == State::Done && result == b"count 30",
            );
            c.step("it needed at most its 10 attempts", s.attempts <= 10);
        }
        None => c.step("the counter task ended", false),
    }
    let _ = send(REPORT, b"done", 0, 0, 0);
    c.failed
}
