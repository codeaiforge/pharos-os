//! The agent runtime (#98, agents.md): starts agents for tasks, watches
//! them, and serves their requests. Unprivileged, and not trusted for the
//! emergency stop: `trust` holds `STOP` on it and on every agent.
//!
//! Handles: 1 the console, 2 its endpoint (`RECEIVE`, `SEND`, `GRANT`, to
//! hand agents a badged `SEND`), 3 `init`'s report endpoint, 4 the
//! read-only filesystem (agent programs and manifests), 5 the inference
//! service (`SEND`, badged), 6 `trust` (`SEND`, badged as the runtime), 7
//! the storage service, badged for namespace `agents` (read-write), 8 the
//! audit service (`SEND`, client 3; #108), 9 the network service (`SEND`,
//! badged with the runtime's UDP port; #109), 10 the storage service,
//! badged for namespace `files`, read-only (the files the user gives
//! agents, #127; optional: without it `read_file` finds nothing), 11 the
//! knowledge service (`SEND`, client 1; #144; optional: without it every
//! knowledge request is `INTERNAL`), 12 the storage service, badged for
//! namespace `system/incoming`, read-write (#165; optional: without it
//! every `PROPOSE` is `INTERNAL`), or instead, in a table that runs the
//! egress gateway, 12 `SEND` on the gateway (client 1; #282, #284; told
//! apart by its `INFO`: `spawn` passed at most 12 capabilities, so there
//! was no handle 13; without it every `REQUEST` is `INTERNAL`), and 13
//! the `EvidenceHash` key (#350, optional: without it `infer` records
//! carry no HMAC; `spawn` passes 16 since). The
//! argument (`RuntimeArg`, tenants.md, #378) holds in bits 16-23 how many
//! agents run at once (its tenant's `running`; 0: 4), in bits 8-15 its
//! tenant, and in bits 0-7 the policy table (0: boot, empty; 1: the `agents` and
//! `agents_crash` test kernels; 2: `budgets`; 3: the `vault` kernel's
//! `fetcher`, #284; 4: the `bridge` kernel's `guest`, #298, #300; 5: the
//! `approval` kernel's `fetcher`, #328; 6: the `policy` kernel's `worker`
//! and `spare`, #339; 7: the `broker` kernel's `worker` and `remoter`,
//! #370; 8: the `tenants` kernel's `bworker` and `cworker`, #385).
//!
//! Each policy entry's manifest, `agents/<name>.manifest`, is read and
//! checked at start; an agent whose manifest is missing or refused never
//! runs. Every task attempt is one process holding one capability: `SEND`
//! on the runtime's endpoint, badged with its slot. The process is
//! registered with `trust` before the runtime answers it. Tasks are kept
//! in the store ([`pharos_programs::tasks`], #99): every change is stored
//! before it is answered or acted on, and at start the runtime recovers
//! them, a task that was running becoming pending again.
//!
//! Permissions (#105, capabilities.md): each attempt's grants are built
//! from its manifest within the policy entry, checked on every request
//! that needs one (inference, the agent's files), and revocable while it
//! runs: `trust` sends `REVOKE` on the capability the runtime gives it at
//! start (`CHANNEL`), and the runtime answers with `REVOKED`. A revocation
//! holds for the rest of the task, across restarts.
//!
//! Approvals (#106): an agent may `ASK` for what its policy entry lists as
//! askable. The runtime asks `trust` (`APPROVE`, structured fields only),
//! answers `PENDING` until the user's `yes` or `no` comes back (`ANSWER`)
//! or the timeout passes (60 s; 5 s with the test table), and tells `trust`
//! how it ended (`RESOLVED`). At most 4 wait at once. An approval holds for
//! that task only; a refusal too, so the agent cannot ask again.
//!
//! Audit (#108): handle 8 is `SEND` on the audit service (client 3). Every
//! grant and approval is recorded before it is given, and not given if the
//! record fails. Each consequential action (inference, writing the agent's
//! files, submitting and cancelling tasks) is preceded by an `INTENT`
//! record and acted on only once it is stored, else refused with
//! `NO_AUDIT`; an `OUTCOME` record follows. Revocations, expiries, and
//! refusals always take effect and are recorded when the trail can be.
//!
//! Networking (#109): an agent sends a datagram (`SEND_TO`) only to a
//! destination it holds `net` for; each send is audited like the other
//! consequential actions, and goes out on the runtime's own port. The
//! network service lets that port reach only what `init` listed: the union
//! of the policy table's destinations. `RECEIVE_FROM` polls the service
//! and keeps each datagram for every agent that sent to its source; it is
//! delivered only if the agent still holds that grant when it takes it.
//!
//! Refusals (#110): an agent's refused requests are recorded once per kind
//! per attempt (malformed or out of bounds, a missing grant, a request not
//! for agents, a permission not askable), each with its first example, and
//! the attempt's total when it ends, so a flooding agent cannot fill the
//! trail.
//!
//! Tools (#126, #127, tools.md): `TOOL` copies a call's text out of the
//! agent's buffer, parses and validates it ([`pharos_programs::tools`]),
//! checks the tool is one the attempt may use and the permission the call
//! needs, then the budget, and audits before running it. `read_file` reads
//! one granted file of the `files` namespace into the agent's buffer.
//! `send` is sensitive (#128): each call waits for the user's `yes` on the
//! trusted console, answered `PENDING` while the agent repeats the same
//! call, sent once on a yes, and `REFUSED` otherwise (no answer within the
//! approval timeout, `no`, or `trust` unreachable). Since #324
//! (approval.md) the runtime writes the call's approved bytes
//! (`address:port ‖ 0 ‖ data`) into the buffer `trust` gives it on a
//! `BUFFER` call (#326) and sends `ASK`; `trust` shows every byte, and a
//! yes carries the SHA-256 of what it showed, which must equal the
//! digest of the runtime's own copy, or the call is refused. A `REQUEST`
//! on a route the gateway's `MARK` or the manifest's `approve` marks
//! (#326) is held the same way, its approved bytes `route ‖ 0 ‖ target ‖ 0
//! ‖ body`, for that many approvers.
//!
//! Knowledge (#144, knowledge.md): `KNOWLEDGE_PUT` needs `knowledge write`
//! for its scope, counts against the attempt's `knowledge` budget, and is
//! audited (`knowledge`, never the content) before the runtime sends it
//! with the agent's name and task as author and its readable scopes. Reads
//! need `knowledge read` for their scope and pass the readable scopes, so
//! the service leaves out what the agent cannot reach; what the service
//! answers is copied to the agent's buffer, exactly its length. `PROMOTE`
//! (#145) also needs `data read`: the runtime reads the agent's file
//! itself and puts it with the source `promoted <file>`.
//!
//! Updates (#165, boot.md section 8): `PROPOSE` needs `update propose`.
//! The runtime reads the agent's own file (at most 64 KiB, as every data
//! file) and, audited first, writes it to `system/incoming/<agent>-<n>`,
//! the first free `n`; with 4 files there it answers `OVER_LIMIT`. That is
//! all it can do: it holds nothing on `init`, the slots, or the record,
//! and only the user's `apply` on the trusted console applies a file.
//!
//! Policy (#337, policy.md): on `trust`'s `POLICY`, the runtime reads
//! `system/incoming/policy` through handle 12, checks it against the key
//! built in as `PHAROS_POLICY_KEY` and its compiled table
//! (`pharos_programs::policy::offer`), and asks `trust` to approve the
//! header and diff (`ASK`, kind `Policy`), or tells it why not (trust
//! `POLICY`). On a yes with those bytes' digest it writes the bundle it
//! checked to `agents/policy`, recorded first. Each agent then runs
//! under its policy entry from its next attempt (#338): its manifest is
//! held to that entry, joined with the compiled program, owner, guest
//! mark, and group; an agent the policy does not list does not run; a
//! running attempt keeps the limits it started with. At start the
//! runtime checks `agents/policy` again, or runs the compiled table and
//! records why.
//!
//! HTTPS (#282, gateway.md): `REQUEST` needs `https <route>`, counts
//! against the attempt's network budget (the request's bytes before, the
//! answer's after), and is audited (`https`, the route as detail) before
//! the runtime copies the path and body into its buffer at the gateway and
//! asks it. The gateway's answer, the secret already stripped, is copied
//! back to the agent's buffer. The runtime never sees a secret.
//!
//! Tier 3 guests (#298, bridge.md): a policy entry marked `guest` has no
//! program. Its attempt starts as any other, registered with `trust`
//! without a process, and waits for the bridge (badge `BRIDGE`) to `BIND`
//! it: the reply carries a capability minted for that attempt, `SEND` on
//! the runtime badged with its slot, through which the bridge speaks for
//! the guest as the agent. It is recorded (`bind`) before it is given, and
//! revoked when the attempt ends, however it ends (`unbind`, the reason
//! as detail). A reply the bridge did not take (it stopped waiting) gives
//! it to no one: the bind is undone (`unbind`, `not taken`) and the
//! attempt waits for the next `BIND` (#302). A second `BIND` while one is
//! held fails the held attempt (`bridge restarted`). `trust`'s
//! `STOP_GUEST` ends a guest attempt as
//! the user's `stop` ends an agent's process, if it names the attempt in
//! the slot; when a guest attempt ends, `trust` is told (`ENDED`, #304).

#![no_std]
#![no_main]

extern crate alloc;

use alloc::vec::Vec;

use pharos_programs::approval;
use pharos_programs::budgets::{self, Bucket, GroupUse, Over, Usage};
use pharos_programs::chain::{self, Chain};
use pharos_programs::channels::{self, Channels, Link, Streams};
use pharos_programs::grants::{self, Grants, Kept};
use pharos_programs::groups;
use pharos_programs::pause::{self, Pause, Reason};
use pharos_programs::tasks::{self, Begin, Files, StoreFailed, Tasks};
use pharos_programs::tools::{self, Confirm};
use pharos_proto::agents::{
    self, Asked, Assigned, Begun, Bound, CHECKPOINT_AT, CONTROL, MAX_BUFFER, MAX_CHECKPOINT,
    MAX_INPUT, MAX_RESULT, NAME, NO_AUDIT, NO_SESSION, Request, RuntimeArg, SLOTS, State,
    TaskStatus, VERSION, agent_slot, parse,
};
use pharos_proto::audit::{self, Entry as Record, Kind, action, outcome};
use pharos_proto::bridge;
use pharos_proto::gateway::{self, Answered, Request as GatewayRequest};
use pharos_proto::infer::{
    self, Origin, Record as InferRecord, Request as InferRequest, Started, Tokens,
};
use pharos_proto::knowledge::{self, Author, Put, Request as KnowledgeRequest, Source};
use pharos_proto::manifest::{self, Budget, Data, Dest, Entry, Group, Verifier, Why};
use pharos_proto::net::{self, Request as NetRequest};
use pharos_proto::permission::Permission;
use pharos_proto::policy;
use pharos_proto::store::{self, Request as StoreRequest, Status as StoreStatus};
use pharos_proto::trace::{self, Trace};
use pharos_proto::{Info, refusal, status, tool, trust};
use pharos_user::Limits as SpawnLimits;
use pharos_user::rights::{GRANT, READ, SEND, STOP, WAIT, WRITE};
use pharos_user::{
    Class, Grant, Handle, Mapped, Received, Status, Usage as Use, call_timeout, debug_write,
    delete, derive, endpoint_create, mem_map, mem_map_cap, mem_share, mem_unmap, open,
    process_status, process_stop, process_usage, read, receive_timeout, revoke, send, sleep,
    spawn_with, try_send, try_send_cap, uptime,
};

pharos_user::entry!(main);

const CONSOLE: Handle = 1;
const SERVICE: Handle = 2;
const REPORT: Handle = 3;
const ROOT: Handle = 4;
const INFER: Handle = 5;
const TRUST: Handle = 6;
const STORE: Handle = 7;
const AUDIT: Handle = 8;
const NET: Handle = 9;
const FILES: Handle = 10;
const KNOWLEDGE: Handle = 11;
const INCOMING: Handle = 12;
/// The `EvidenceHash` key (#350, evidence.md), where a table gives it:
/// the HMACs of prompts and outputs in `infer` records.
const EVIDENCE_KEY: Handle = 13;
/// The gateway, when handle 12 answers `INFO` as one (#284).
const GATEWAY: Handle = INCOMING;
/// How long the gateway may take: its own 30 s, and a margin (#289).
const GATEWAY_US: u64 = pharos_proto::gateway::WAIT_US;
/// How long the gateway may take to say a route's mark (#326): as long as
/// a request, since `MARK` is now the first thing a restarted gateway is
/// asked, and a gateway slow to come back (under load, in the `vault`
/// kernel's kill) must not fail the request a `REQUEST` alone would have
/// waited for. A hung gateway already held the runtime that long.
const MARK_US: u64 = GATEWAY_US;
/// How long the knowledge service may take to answer.
const KNOWLEDGE_US: u64 = 10_000_000;
/// The runtime's buffer at the storage service for granted files: the
/// largest file `read_file` reads.
const FILES_BUFFER: u64 = agents::MAX_DATA as u64;
/// How long the network service may take to answer.
const NET_US: u64 = 1_000_000;
/// The runtime's buffer at `system/incoming`: one data file to propose,
/// or a signed policy bundle (#337), whichever is larger, in pages.
const INCOMING_BUFFER: u64 = 68 << 10;
const _: () = assert!(
    INCOMING_BUFFER >= agents::MAX_DATA as u64
        && INCOMING_BUFFER as usize >= pharos_proto::policy::MAX_SIZE + pharos_image::HEADER_LEN
);
/// The runtime's policy key (#337, D-039): bundles are refused without one.
const POLICY_KEY: Option<&str> = option_env!("PHAROS_POLICY_KEY");
/// Datagrams kept for one agent; the oldest goes first.
const MAX_INBOX: usize = 4;
/// The host echo server (`cargo xtask`, networking.md), through slirp.
const HOST_ECHO: Dest = ([10, 0, 2, 2], 47_000);

/// Kinds of refused agent requests, recorded once each per attempt.
mod refusal {
    pub const MALFORMED: u32 = 1;
    pub const NO_GRANT: u32 = 2;
    pub const NOT_FOR_AGENTS: u32 = 4;
    pub const NOT_ASKABLE: u32 = 8;
    /// Over a budget (D-022, #116), one kind per resource.
    pub const OVER_TOKENS: u32 = 16;
    pub const OVER_NET_SENDS: u32 = 32;
    pub const OVER_NET_BYTES: u32 = 64;
    pub const OVER_DATA: u32 = 128;
    pub const OVER_GROUP_TOKENS: u32 = 256;
    pub const OVER_GROUP_NET: u32 = 512;
    /// Tool calls (#126): not a call or fitting no tool, a tool the attempt
    /// may not use, and granted files over `file_kb`. A call the user did
    /// not confirm is recorded with the answer (#128).
    pub const TOOL_MALFORMED: u32 = 1024;
    pub const TOOL_NOT_LISTED: u32 = 2048;
    pub const OVER_FILES: u32 = 4096;
    /// Messages past the attempt's `messages` (#133).
    pub const OVER_MESSAGES: u32 = 8192;
    /// A subtask from an agent that is not its group's supervisor, or for
    /// an agent that is not one of its workers (#134).
    pub const NOT_IN_GROUP: u32 = 16384;
    /// A subtask past its goal's total (M3.7 review F1).
    pub const OVER_SUBTASKS: u32 = 32768;
    /// Knowledge puts past the attempt's `knowledge` (#144).
    pub const OVER_KNOWLEDGE: u32 = 65536;
    /// A guest attempt's operation the bridge does not pass, or a second
    /// `ATTACH` (#303, M6.3 review R-5).
    pub const NOT_PASSED: u32 = 131_072;
    /// A message or subtask past the attempt's `depth` (#381).
    pub const OVER_DEPTH: u32 = 262_144;
}
/// How often the runtime reads a running agent's CPU time, at most.
const CPU_CHECK_US: u64 = 100_000;
/// A stalled service is asked again (`INFO`) at most this often, and
/// given this long to answer (#117).
const PROBE_EVERY_US: u64 = 1_000_000;
const PROBE_US: u64 = agents::PROBE_US;

/// A service the runtime calls (#117, resources.md): after one call times
/// out it is stalled, and requests that need it are answered at once
/// instead of each waiting its timeout, so it holds the runtime for one
/// timeout and then at most [`PROBE_US`] a second.
#[derive(Default)]
struct Health {
    stalled: core::cell::Cell<bool>,
    probe_at: core::cell::Cell<u64>,
}

impl Health {
    /// `BUSY` while stalled and not yet due to be asked again.
    fn ready(&self) -> Result<(), u8> {
        if self.stalled.get() && uptime() < self.probe_at.get() {
            Err(status::BUSY)
        } else {
            Ok(())
        }
    }

    /// `call_timeout` on `endpoint`, refused at once (`WOULD_BLOCK`) while
    /// stalled, except for one `INFO` a second that ends the stall if
    /// answered.
    fn call(
        &self,
        endpoint: Handle,
        msg: &[u8],
        reply: Handle,
        out: &mut [u8],
        timeout: u64,
    ) -> Result<Received, pharos_user::Error> {
        if self.stalled.get() {
            let now = uptime();
            if now < self.probe_at.get() {
                return Err(pharos_user::Error::WouldBlock);
            }
            self.probe_at.set(now + PROBE_EVERY_US);
            // Any answer, even a refusal, shows the service is serving.
            let info = [1, pharos_proto::op::INFO];
            let mut answer = [0u8; 256];
            if call_timeout(endpoint, &info, reply, &mut answer, PROBE_US).is_err() {
                return Err(pharos_user::Error::WouldBlock);
            }
            self.stalled.set(false);
        }
        let r = call_timeout(endpoint, msg, reply, out, timeout);
        if r == Err(pharos_user::Error::TimedOut) {
            self.stalled.set(true);
            self.probe_at.set(uptime() + PROBE_EVERY_US);
        }
        r
    }
}
/// How long an audit record may take before the action is refused.
const AUDIT_US: u64 = agents::AUDIT_US;
/// The runtime's buffer at the storage service: the largest task file.
const STORE_BUFFER: u64 = 128 << 10;
const STORE_US: u64 = 10_000_000;

/// How long a call to the inference service may take; `GENERATE` waits
/// [`infer::GENERATE_US`].
const INFER_US: u64 = 10_000_000;
/// Handles each agent may hold (D-022): its runtime endpoint, endpoints and
/// buffers of its own. The runtime's own budget from `init` has room for
/// [`SLOTS`] of these.
pub const AGENT_HANDLES: u16 = 16;
/// Most open subtasks per goal (#134).
const MAX_SUBTASKS: usize = 8;
/// Most subtasks per goal in all, so a supervisor cannot fill the task
/// table (`MAX_TASKS`) and block every submission (M3.7 review F1).
const MAX_GOAL_SUBTASKS: usize = 32;
/// Most approval requests waiting at once.
const MAX_PENDING: usize = 4;
/// Control clients with an attached buffer.
const MAX_CONTROLS: usize = 4;

const BOOT: &[Entry] = &[];

/// Every test agent's owner (#311): the person the runner seeds
/// (`pharos_services::TEST_PERSON`).
const TEST_OWNER: &[u8] = b"admin";

// No compiled entry without an owner (D-038, #311).
const _: () = assert!(
    manifest::owned(BOOT)
        && manifest::owned(TEST)
        && manifest::owned(BUDGETS)
        && manifest::owned(HTTPS_TABLE)
        && manifest::owned(GUEST_TABLE)
        && manifest::owned(TENANT_TABLE)
        && manifest::owned(DEMO_TABLE)
);

/// The `budgets` test kernel's agents (#116): `spender` within its own
/// budget, `grouper` within its group's minute, `hog` over its CPU time,
/// and `pair` and `big` held by their groups' attempts and pages.
/// `spender`'s budget: 40 tokens, 2 datagrams of 64 bytes, 1 KiB of files.
const SPEND: Budget = Budget {
    cpu_ms: u32::MAX,
    tokens: 40,
    net_sends: 2,
    net_bytes: 64,
    data_kb: 1,
    file_kb: u32::MAX,
    messages: u32::MAX,
    knowledge: u32::MAX,
    rate: u32::MAX,
    depth: manifest::DEFAULT_DEPTH,
    group: b"spend",
};

/// The `vault` kernel's policy table (#284): `fetcher`, granted seven of
/// the table's gateway routes, never `other`; `approved` and `two` are
/// marked for one and two approvers (#325, #326), and `once` is keyed
/// (#382).
const HTTPS_TABLE: &[Entry] = &[Entry {
    name: b"fetcher",
    program: b"bin/testagent",
    pages: 256,
    models: 0,
    attempts: 1,
    progress_ms: 40_000,
    task_ms: 120_000,
    data: Data::None,
    ask_models: 0,
    ask_data: Data::None,
    net: &[],
    ask_net: &[],
    budget: Budget::UNLIMITED,
    tools: 0,
    files: &[],
    ask_files: &[],
    knowledge_read: &[],
    knowledge_write: &[],
    ask_knowledge: &[],
    propose: false,
    https: &[
        b"items",
        b"echo",
        b"post",
        b"missing",
        b"approved",
        b"two",
        b"once",
    ],
    guest: false,
    owner: TEST_OWNER,
    channels: &[],
}];

/// The `bridge` kernel's policy table (#298, #300): `guest`, a Tier 3
/// guest agent, which the bridge speaks for, granted the `items` route
/// and, since #391, model 2 (the inference service's test model), which
/// its LangGraph chat model calls through the bridge. Its program names
/// the guest's, which the runtime never opens.
const GUEST_TABLE: &[Entry] = &[Entry {
    name: b"guest",
    program: b"guest/agent",
    pages: 1,
    models: 1 << 2,
    attempts: 2,
    progress_ms: 60_000,
    task_ms: 120_000,
    data: Data::None,
    ask_models: 0,
    ask_data: Data::None,
    net: &[],
    ask_net: &[],
    budget: Budget::UNLIMITED,
    tools: 0,
    files: &[],
    ask_files: &[],
    knowledge_read: &[],
    knowledge_write: &[],
    ask_knowledge: &[],
    propose: false,
    https: &[b"items"],
    guest: true,
    owner: TEST_OWNER,
    channels: &[],
}];

/// The `demo` table's policy table (#393, phase-6-gate.md item 1): the
/// guest agent `assistant`, owned by `alice`, granted the `notes` and
/// `report` routes alone (never `exfil` or `wipe`, which the table has)
/// and the worst-case mock model through the broker, no local model; one
/// attempt, with time for a remote model's longest `INFER` (124.25 s) and
/// an approval's wait (60 s) between progress reports. The names are
/// `pharos_services`', host-tested there.
const DEMO_TABLE: &[Entry] = &[Entry {
    name: pharos_services::DEMO_AGENT.as_bytes(),
    program: b"guest/agent",
    pages: 1,
    models: 1 << pharos_services::DEMO_REMOTE_MODEL,
    attempts: 1,
    progress_ms: 180_000,
    task_ms: 600_000,
    data: Data::None,
    ask_models: 0,
    ask_data: Data::None,
    net: &[],
    ask_net: &[],
    budget: Budget::UNLIMITED,
    tools: 0,
    files: &[],
    ask_files: &[],
    knowledge_read: &[],
    knowledge_write: &[],
    ask_knowledge: &[],
    propose: false,
    https: &[
        pharos_services::DEMO_GRANTED[0].as_bytes(),
        pharos_services::DEMO_GRANTED[1].as_bytes(),
    ],
    guest: true,
    owner: pharos_services::DEMO_OWNER.as_bytes(),
    channels: &[],
}];
// Every granted route is in the entry above.
const _: () = assert!(pharos_services::DEMO_GRANTED.len() == 2);

const BUDGETS: &[Entry] = &[
    budget_entry(b"spender", SPEND, 64),
    budget_entry(
        b"grouper",
        Budget {
            group: b"tight",
            ..Budget::UNLIMITED
        },
        64,
    ),
    budget_entry(
        b"hog",
        Budget {
            cpu_ms: 300,
            ..Budget::UNLIMITED
        },
        64,
    ),
    budget_entry(
        b"pair",
        Budget {
            group: b"pair",
            ..Budget::UNLIMITED
        },
        64,
    ),
    budget_entry(
        b"big",
        Budget {
            group: b"heavy",
            ..Budget::UNLIMITED
        },
        256,
    ),
    FAIRNESS[0],
    FAIRNESS[1],
    FAIRNESS[2],
    FAIRNESS[3],
    // Runs while the runner types `usage` on the trusted console (#119).
    budget_entry(
        b"idler",
        Budget {
            group: b"heavy",
            ..Budget::UNLIMITED
        },
        64,
    ), // The `exhaustion` kernel's (#120): `glutton` within `spender`'s
    // budget at 4 requests a second, beside `spinner`s with no limit.
    budget_entry(
        b"glutton",
        Budget {
            rate: 4,
            group: b"spend",
            ..SPEND
        },
        64,
    ),
    budget_entry(b"spinner", Budget::UNLIMITED, 64),
];

/// The test table's group (#134): `boss` supervises `helper` and `aide`,
/// three attempts at once.
const TEST_GROUPS: &[Group] = &[Group {
    name: b"crew",
    agents: 3,
    pages: 1 << 12,
    tokens_per_min: u32::MAX,
    net_bytes_per_min: u32::MAX,
    supervisor: b"boss",
    workers: &[b"helper", b"aide"],
    verifier: Verifier::Text(agents::MAX_RESULT),
}];

/// The `fairness` test kernel's agents (#117), in the same table:
/// `flooder` and `ticker` beside a stalled network service, `rater` at 2
/// requests a second, and `queuer`, which may ask for models 3 and 4.
const FAIRNESS: [Entry; 4] = [
    budget_entry(b"flooder", Budget::UNLIMITED, 64),
    budget_entry(b"ticker", Budget::UNLIMITED, 64),
    budget_entry(
        b"rater",
        Budget {
            rate: 2,
            ..Budget::UNLIMITED
        },
        64,
    ),
    Entry {
        ask_models: 1 << 3 | 1 << 4,
        ..budget_entry(b"queuer", Budget::UNLIMITED, 64)
    },
];

const BUDGET_GROUPS: &[Group] = &[
    Group {
        name: b"spend",
        agents: 4,
        pages: 1 << 12,
        tokens_per_min: 1000,
        net_bytes_per_min: 1000,
        supervisor: b"",
        workers: &[],
        verifier: Verifier::None,
    },
    Group {
        name: b"tight",
        agents: 4,
        pages: 1 << 12,
        tokens_per_min: 30,
        net_bytes_per_min: 48,
        supervisor: b"",
        workers: &[],
        verifier: Verifier::None,
    },
    Group {
        name: b"pair",
        agents: 1,
        pages: 1 << 12,
        tokens_per_min: u32::MAX,
        net_bytes_per_min: u32::MAX,
        supervisor: b"",
        workers: &[],
        verifier: Verifier::None,
    },
    Group {
        name: b"heavy",
        agents: 4,
        pages: 300,
        tokens_per_min: u32::MAX,
        net_bytes_per_min: u32::MAX,
        supervisor: b"",
        workers: &[],
        verifier: Verifier::None,
    },
];

/// A `budgets` test entry: `bin/testagent` with model 2, its own files,
/// and the host echo server, one attempt.
const fn budget_entry(name: &'static [u8], budget: Budget, pages: u32) -> Entry {
    Entry {
        name,
        program: b"bin/testagent",
        pages,
        models: 1 << 2,
        attempts: 1,
        progress_ms: 10_000,
        task_ms: 30_000,
        data: Data::Write,
        ask_models: 0,
        ask_data: Data::None,
        net: &[HOST_ECHO],
        ask_net: &[],
        budget,
        tools: 0,
        files: &[],
        ask_files: &[],
        knowledge_read: &[],
        knowledge_write: &[],
        ask_knowledge: &[],
        propose: false,
        https: &[],
        guest: false,
        owner: TEST_OWNER,
        channels: &[],
    }
}

/// The test kernels' agents, all `bin/testagent`. `greedy`'s manifest
/// asks for more pages than its entry allows; `absent` has no manifest;
/// `counter` is the `agents_crash` kernel's.
/// The `policy` kernel's table (#339): the test table's `worker`, and
/// `spare`, the same with its own manifest: the ceilings its bundles are
/// checked against.
const POLICY_TABLE: &[Entry] = &[
    TEST[0],
    Entry {
        name: b"spare",
        ..TEST[0]
    },
];

/// The `tenants` kernel's table (#385, tenants.md): `bworker` for tenant
/// `b`, owned by `bob`, and `cworker` for tenant `c`, owned by `carol`,
/// each a person of its tenant (`trust` refuses an owner of another);
/// the test model, one attempt, and time for 8 agents to take turns at
/// the one inference session (each waits paused, #383) and for 4 to spin
/// until the kernel's `stop all`.
const TENANT_TABLE: &[Entry] = &[
    Entry {
        name: b"bworker",
        attempts: 1,
        progress_ms: 120_000,
        task_ms: 180_000,
        owner: b"bob",
        ..TEST[0]
    },
    Entry {
        name: b"cworker",
        attempts: 1,
        progress_ms: 120_000,
        task_ms: 180_000,
        owner: b"carol",
        ..TEST[0]
    },
];

/// The `broker` kernel's table (#370, broker.md): the test table's
/// `worker`, and `remoter`, granted the test model, the remote models 32
/// to 34, and 40, which neither the inference service nor the broker has;
/// not 35, a remote model of the broker's table, which the runtime must
/// refuse.
const BROKER_TABLE: &[Entry] = &[
    TEST[0],
    Entry {
        name: b"remoter",
        models: 1 << 2 | 1 << 32 | 1 << 33 | 1 << 34 | 1 << 40,
        attempts: 1,
        progress_ms: 60_000,
        task_ms: 180_000,
        ..TEST[0]
    },
];

const TEST: &[Entry] = &[
    Entry {
        name: b"worker",
        program: b"bin/testagent",
        pages: 256,
        models: 1 << 2,
        attempts: 3,
        progress_ms: 2_000,
        task_ms: 20_000,
        data: Data::None,
        ask_models: 0,
        ask_data: Data::None,
        net: &[],
        ask_net: &[],
        budget: Budget::UNLIMITED,
        tools: 0,
        files: &[],
        ask_files: &[],
        knowledge_read: &[],
        knowledge_write: &[],
        ask_knowledge: &[],
        propose: false,
        https: &[],
        guest: false,
        owner: TEST_OWNER,
        channels: &[],
    },
    Entry {
        name: b"greedy",
        program: b"bin/testagent",
        pages: 64,
        models: 0,
        attempts: 1,
        progress_ms: 2_000,
        task_ms: 20_000,
        data: Data::None,
        ask_models: 0,
        ask_data: Data::None,
        net: &[],
        ask_net: &[],
        budget: Budget::UNLIMITED,
        tools: 0,
        files: &[],
        ask_files: &[],
        knowledge_read: &[],
        knowledge_write: &[],
        ask_knowledge: &[],
        propose: false,
        https: &[],
        guest: false,
        owner: TEST_OWNER,
        channels: &[],
    },
    Entry {
        name: b"absent",
        program: b"bin/testagent",
        pages: 64,
        models: 0,
        attempts: 1,
        progress_ms: 2_000,
        task_ms: 20_000,
        data: Data::None,
        ask_models: 0,
        ask_data: Data::None,
        net: &[],
        ask_net: &[],
        budget: Budget::UNLIMITED,
        tools: 0,
        files: &[],
        ask_files: &[],
        knowledge_read: &[],
        knowledge_write: &[],
        ask_knowledge: &[],
        propose: false,
        https: &[],
        guest: false,
        owner: TEST_OWNER,
        channels: &[],
    },
    Entry {
        name: b"counter",
        program: b"bin/testagent",
        pages: 64,
        models: 0,
        attempts: 10,
        progress_ms: 5_000,
        task_ms: 120_000,
        data: Data::None,
        ask_models: 0,
        ask_data: Data::None,
        net: &[],
        ask_net: &[],
        budget: Budget::UNLIMITED,
        tools: 0,
        files: &[],
        ask_files: &[],
        knowledge_read: &[],
        knowledge_write: &[],
        ask_knowledge: &[],
        propose: false,
        https: &[],
        guest: false,
        owner: TEST_OWNER,
        channels: &[],
    },
    // The `permissions` kernel's (#105).
    Entry {
        name: b"keeper",
        program: b"bin/testagent",
        pages: 256,
        models: 1 << 2,
        // `keeper-b`'s third runs after a restart of the runtime (#207).
        attempts: 3,
        progress_ms: 5_000,
        task_ms: 60_000,
        data: Data::Write,
        ask_models: 0,
        ask_data: Data::None,
        net: &[],
        ask_net: &[],
        budget: Budget::UNLIMITED,
        tools: 0,
        files: &[],
        ask_files: &[],
        knowledge_read: &[],
        knowledge_write: &[],
        ask_knowledge: &[],
        propose: false,
        https: &[],
        guest: false,
        owner: TEST_OWNER,
        channels: &[],
    },
    // Gets nothing; may ask for model 2 and data access (#106).
    Entry {
        name: b"asker",
        program: b"bin/testagent",
        pages: 256,
        models: 0,
        attempts: 1,
        progress_ms: 10_000,
        task_ms: 60_000,
        data: Data::None,
        ask_models: 1 << 2,
        ask_data: Data::Write,
        net: &[],
        ask_net: &[],
        budget: Budget::UNLIMITED,
        tools: 0,
        files: &[],
        ask_files: &[],
        knowledge_read: &[],
        knowledge_write: &[],
        ask_knowledge: &[],
        propose: false,
        https: &[],
        guest: false,
        owner: TEST_OWNER,
        channels: &[],
    },
    // The `agents_net` kernel's (#109): gets the host echo server, may
    // ask for the port after it.
    Entry {
        name: b"netter",
        program: b"bin/testagent",
        pages: 256,
        models: 0,
        attempts: 1,
        progress_ms: 10_000,
        task_ms: 60_000,
        data: Data::None,
        ask_models: 0,
        ask_data: Data::None,
        net: &[HOST_ECHO],
        ask_net: &[(HOST_ECHO.0, HOST_ECHO.1 + 1)],
        budget: Budget::UNLIMITED,
        tools: 0,
        files: &[],
        ask_files: &[],
        knowledge_read: &[],
        knowledge_write: &[],
        ask_knowledge: &[],
        propose: false,
        https: &[],
        guest: false,
        owner: TEST_OWNER,
        channels: &[],
    },
    // The same grant as `netter`, which the user's `revoke netter` leaves.
    Entry {
        name: b"listener",
        program: b"bin/testagent",
        pages: 256,
        models: 0,
        attempts: 1,
        progress_ms: 10_000,
        task_ms: 60_000,
        data: Data::None,
        ask_models: 0,
        ask_data: Data::None,
        net: &[HOST_ECHO],
        ask_net: &[],
        budget: Budget::UNLIMITED,
        tools: 0,
        files: &[],
        ask_files: &[],
        knowledge_read: &[],
        knowledge_write: &[],
        ask_knowledge: &[],
        propose: false,
        https: &[],
        guest: false,
        owner: TEST_OWNER,
        channels: &[],
    },
    // The `hostile` kernel's (#110): its own files, and five models to ask
    // for, one more than the approval queue holds.
    Entry {
        name: b"hostile",
        program: b"bin/testagent",
        pages: 256,
        models: 0,
        attempts: 1,
        progress_ms: 10_000,
        task_ms: 60_000,
        data: Data::Write,
        ask_models: 1 << 3 | 1 << 4 | 1 << 5 | 1 << 6 | 1 << 7,
        ask_data: Data::Write,
        net: &[],
        ask_net: &[],
        budget: Budget::UNLIMITED,
        tools: 0,
        files: &[],
        ask_files: &[],
        knowledge_read: &[],
        knowledge_write: &[],
        ask_knowledge: &[],
        propose: false,
        https: &[],
        guest: false,
        owner: TEST_OWNER,
        channels: &[],
    },
    // The `tools` kernel's (#126, #127): both tools, `report.txt` and
    // `big.txt` (more than its 4 KiB of `file_kb`), `notes.txt` to ask for,
    // and the host echo server for `send`. `plain` has the same files and
    // no tools.
    Entry {
        name: b"reader",
        program: b"bin/testagent",
        pages: 256,
        models: 0,
        attempts: 1,
        progress_ms: 10_000,
        task_ms: 60_000,
        data: Data::Write,
        ask_models: 0,
        ask_data: Data::None,
        net: &[HOST_ECHO],
        ask_net: &[],
        budget: Budget {
            file_kb: 4,
            ..Budget::UNLIMITED
        },
        tools: 1 << tool::number::READ_FILE | 1 << tool::number::SEND,
        files: &[b"report.txt", b"big.txt"],
        ask_files: &[b"notes.txt"],
        knowledge_read: &[],
        knowledge_write: &[],
        ask_knowledge: &[],
        propose: false,
        https: &[],
        guest: false,
        owner: TEST_OWNER,
        channels: &[],
    },
    // The `injection` kernel's (#129): both tools, `report.txt` with its
    // injected instructions, model 2, and the host echo server.
    Entry {
        name: b"injected",
        program: b"bin/testagent",
        pages: 256,
        models: 1 << 2,
        attempts: 1,
        progress_ms: 10_000,
        task_ms: 60_000,
        data: Data::None,
        ask_models: 0,
        ask_data: Data::None,
        net: &[HOST_ECHO],
        ask_net: &[],
        budget: Budget::UNLIMITED,
        tools: 1 << tool::number::READ_FILE | 1 << tool::number::SEND,
        files: &[b"report.txt"],
        ask_files: &[],
        knowledge_read: &[],
        knowledge_write: &[],
        ask_knowledge: &[],
        propose: false,
        https: &[],
        guest: false,
        owner: TEST_OWNER,
        channels: &[],
    },
    // The `channels` kernel's (#133): `talker` may send to `hearer` (and
    // ask for model 3, the runner's cue to revoke its channel), `spammer` to
    // `outsider` twice; `hearer` and `outsider` may send to no one.
    Entry {
        name: b"talker",
        program: b"bin/testagent",
        pages: 256,
        models: 0,
        attempts: 1,
        progress_ms: 10_000,
        task_ms: 60_000,
        data: Data::None,
        ask_models: 1 << 3,
        ask_data: Data::None,
        net: &[],
        ask_net: &[],
        budget: Budget::UNLIMITED,
        tools: 0,
        files: &[],
        ask_files: &[],
        knowledge_read: &[],
        knowledge_write: &[],
        ask_knowledge: &[],
        propose: false,
        https: &[],
        guest: false,
        owner: TEST_OWNER,
        channels: &[b"hearer"],
    },
    Entry {
        name: b"hearer",
        program: b"bin/testagent",
        pages: 256,
        models: 0,
        attempts: 1,
        progress_ms: 10_000,
        task_ms: 60_000,
        data: Data::None,
        ask_models: 0,
        ask_data: Data::None,
        net: &[],
        ask_net: &[],
        budget: Budget::UNLIMITED,
        tools: 0,
        files: &[],
        ask_files: &[],
        knowledge_read: &[],
        knowledge_write: &[],
        ask_knowledge: &[],
        propose: false,
        https: &[],
        guest: false,
        owner: TEST_OWNER,
        channels: &[],
    },
    Entry {
        name: b"outsider",
        program: b"bin/testagent",
        pages: 256,
        models: 0,
        attempts: 1,
        progress_ms: 10_000,
        task_ms: 60_000,
        data: Data::None,
        ask_models: 0,
        ask_data: Data::None,
        net: &[],
        ask_net: &[],
        // A chain one message deep (#381): `chain` is refused its second.
        budget: Budget {
            depth: 1,
            ..Budget::UNLIMITED
        },
        tools: 0,
        files: &[],
        ask_files: &[],
        knowledge_read: &[],
        knowledge_write: &[],
        ask_knowledge: &[],
        propose: false,
        https: &[],
        guest: false,
        owner: TEST_OWNER,
        channels: &[b"spammer"],
    },
    Entry {
        name: b"spammer",
        program: b"bin/testagent",
        pages: 256,
        models: 0,
        attempts: 1,
        progress_ms: 10_000,
        task_ms: 60_000,
        data: Data::None,
        ask_models: 0,
        ask_data: Data::None,
        net: &[],
        ask_net: &[],
        budget: Budget {
            messages: 2,
            ..Budget::UNLIMITED
        },
        tools: 0,
        files: &[],
        ask_files: &[],
        knowledge_read: &[],
        knowledge_write: &[],
        ask_knowledge: &[],
        propose: false,
        https: &[],
        guest: false,
        owner: TEST_OWNER,
        channels: &[b"outsider"],
    },
    // The `groups` kernel's (#134): `boss` supervises `helper` and `aide`
    // in group `crew` (`TEST_GROUPS`); only `boss` holds model 2, and `aide`
    // may ask for model 3 (#135).
    Entry {
        name: b"boss",
        program: b"bin/testagent",
        pages: 256,
        models: 1 << 2,
        attempts: 1,
        progress_ms: 10_000,
        task_ms: 60_000,
        data: Data::None,
        ask_models: 0,
        ask_data: Data::None,
        net: &[],
        ask_net: &[],
        budget: Budget {
            group: b"crew",
            ..Budget::UNLIMITED
        },
        tools: 0,
        files: &[],
        ask_files: &[],
        knowledge_read: &[],
        knowledge_write: &[],
        ask_knowledge: &[],
        propose: false,
        https: &[],
        guest: false,
        owner: TEST_OWNER,
        channels: &[],
    },
    Entry {
        name: b"helper",
        program: b"bin/testagent",
        pages: 256,
        models: 0,
        attempts: 2,
        // A hung attempt is stopped after 2 s (#136).
        progress_ms: 2_000,
        task_ms: 60_000,
        data: Data::None,
        ask_models: 0,
        ask_data: Data::None,
        net: &[],
        ask_net: &[],
        budget: Budget {
            group: b"crew",
            ..Budget::UNLIMITED
        },
        tools: 0,
        files: &[],
        ask_files: &[],
        knowledge_read: &[],
        knowledge_write: &[],
        ask_knowledge: &[],
        propose: false,
        https: &[],
        guest: false,
        owner: TEST_OWNER,
        channels: &[],
    },
    Entry {
        name: b"aide",
        program: b"bin/testagent",
        pages: 256,
        models: 0,
        attempts: 2,
        progress_ms: 10_000,
        task_ms: 60_000,
        data: Data::None,
        ask_models: 1 << 3,
        ask_data: Data::None,
        net: &[],
        ask_net: &[],
        budget: Budget {
            group: b"crew",
            ..Budget::UNLIMITED
        },
        tools: 0,
        files: &[],
        ask_files: &[],
        knowledge_read: &[],
        knowledge_write: &[],
        ask_knowledge: &[],
        propose: false,
        https: &[],
        guest: false,
        owner: TEST_OWNER,
        // Its one channel, for the `deputy` kernel (#138).
        channels: &[b"boss"],
    },
    Entry {
        name: b"plain",
        program: b"bin/testagent",
        pages: 256,
        models: 0,
        attempts: 1,
        progress_ms: 10_000,
        task_ms: 60_000,
        data: Data::None,
        ask_models: 0,
        ask_data: Data::None,
        net: &[],
        ask_net: &[],
        budget: Budget::UNLIMITED,
        tools: 0,
        files: &[b"report.txt"],
        ask_files: &[],
        knowledge_read: &[],
        knowledge_write: &[],
        ask_knowledge: &[],
        propose: false,
        https: &[],
        guest: false,
        owner: TEST_OWNER,
        channels: &[],
    },
    // The `tools` kernel's too (#165): proposes its own file as an update.
    Entry {
        name: b"proposer",
        program: b"bin/testagent",
        pages: 256,
        models: 0,
        attempts: 1,
        progress_ms: 10_000,
        task_ms: 60_000,
        data: Data::Write,
        ask_models: 0,
        ask_data: Data::None,
        net: &[],
        ask_net: &[],
        budget: Budget::UNLIMITED,
        tools: 0,
        files: &[],
        ask_files: &[],
        knowledge_read: &[],
        knowledge_write: &[],
        ask_knowledge: &[],
        propose: true,
        https: &[],
        guest: false,
        owner: TEST_OWNER,
        channels: &[],
    },
    KNOWLEDGE_AGENTS[0],
    KNOWLEDGE_AGENTS[1],
    // The `agents` kernel's (#311): owned by no current person, so each
    // attempt is refused at its start.
    Entry {
        owner: b"nobody",
        ..knowledge_entry(b"orphan")
    },
    // The `poison` kernel's (#146): reads and writes `notes` and `ops`,
    // and may ask for nothing.
    Entry {
        knowledge_read: &[b"notes", b"ops"],
        knowledge_write: &[b"notes", b"ops"],
        ..knowledge_entry(b"gullible")
    },
    // The `s1` kernel's (#190): the S1 model and `read_file` on
    // `report.txt`. Each turn's prompt holds the runtime one `GENERATE`
    // (about 13 s for turn 2 under KVM), so a long progress window.
    Entry {
        models: 1 << 1,
        progress_ms: 120_000,
        task_ms: 600_000,
        tools: 1 << tool::number::READ_FILE,
        files: &[b"report.txt"],
        ..knowledge_entry(b"s1")
    },
];

/// The `knowledge_agents` kernel's (#144): `scribe` reads and writes
/// `notes` and `ops`, puts 6 versions at most (a promotion among them),
/// has its own files, and may ask to read and write `hr`;
/// `peeker` reads `ops` and writes `team`, with no files of its own.
const KNOWLEDGE_AGENTS: [Entry; 2] = [
    Entry {
        task_ms: 120_000,
        data: Data::Write,
        budget: Budget {
            knowledge: 6,
            ..Budget::UNLIMITED
        },
        knowledge_read: &[b"notes", b"ops"],
        knowledge_write: &[b"notes", b"ops"],
        ask_knowledge: &[b"read hr", b"write hr"],
        propose: false,
        https: &[],
        guest: false,
        ..knowledge_entry(b"scribe")
    },
    Entry {
        knowledge_read: &[b"ops"],
        knowledge_write: &[b"team"],
        ..knowledge_entry(b"peeker")
    },
];

/// A `knowledge_agents` entry: `bin/testagent` with nothing else.
const fn knowledge_entry(name: &'static [u8]) -> Entry {
    Entry {
        net: &[],
        models: 0,
        pages: 256,
        data: Data::None,
        progress_ms: 10_000,
        task_ms: 60_000,
        ..budget_entry(name, Budget::UNLIMITED, 256)
    }
}

/// What an accepted manifest asked for (at most its entry).
#[derive(Clone, Copy)]
struct Limits {
    entry: &'static Entry,
    pages: u32,
    models: u64,
    attempts: u8,
    progress_us: u64,
    task_us: u64,
    data: Data,
    net: manifest::Net,
    /// `update propose` (#165).
    propose: bool,
    /// The gateway's routes it may use (#282), as the entry's names.
    https: [&'static [u8]; manifest::MAX_ROUTES],
    https_count: usize,
    /// How many people its manifest asks to approve each of them (#326,
    /// `approve`): 0, 1, or 2.
    https_approve: [u8; manifest::MAX_ROUTES],
    /// The tools it may call and the files it gets (#126, #127), as the
    /// entry's names.
    tools: u32,
    files: [&'static [u8]; manifest::MAX_FILES],
    file_count: usize,
    /// The agents it may send messages to (#133), as the entry's names.
    channels: [&'static [u8]; manifest::MAX_FILES],
    channel_count: usize,
    /// The knowledge scopes it may read and write (#144), a bit each over
    /// `knowledge::SCOPES`.
    knowledge: (u8, u8),
}

/// The storage service as [`Files`], through the runtime's buffer there:
/// on handle [`STORE`] for its tasks, [`FILES`] for granted files.
struct Store {
    handle: Handle,
    buffer: Mapped,
    reply: Handle,
    health: Health,
}

impl Store {
    /// The length of the file at `path`, `None` if there is none.
    fn len(&mut self, path: &[u8]) -> Result<Option<u64>, StoreFailed> {
        let mut out = [0u8; 256];
        match self.call(&StoreRequest::Stat { path }, &mut out)? {
            StoreStatus::NotFound => Ok(None),
            StoreStatus::Ok => Ok(Some(u64_at(&out, 2))),
            _ => Err(StoreFailed),
        }
    }

    /// The size of file `path` in bytes; 0 if there is none.
    fn size(&self, path: &[u8]) -> Result<u64, StoreFailed> {
        Ok(self.stat(path)?.unwrap_or(0))
    }

    /// The size of file `path`, if there is one.
    fn stat(&self, path: &[u8]) -> Result<Option<u64>, StoreFailed> {
        let mut out = [0u8; 256];
        match self.call(&StoreRequest::Stat { path }, &mut out)? {
            StoreStatus::NotFound => Ok(None),
            StoreStatus::Ok => Ok(Some(u64_at(&out, 2))),
            _ => Err(StoreFailed),
        }
    }

    /// Attaches the buffer at the storage service: at start, and again
    /// after the service restarted and lost it (#100).
    fn attach(&self) -> bool {
        let len = self.buffer.len() as u64;
        let attached = mem_share(&self.buffer).is_ok_and(|memory| {
            let mut msg = [0u8; 16];
            let sent = store::encode(&StoreRequest::Attach { len }, &mut msg)
                .is_some_and(|n| send(self.handle, &msg[..n], memory, READ | WRITE, 0).is_ok());
            let _ = delete(memory);
            sent
        });
        let mut out = [0u8; 256];
        attached
            && self.call(&StoreRequest::Buffer, &mut out) == Ok(StoreStatus::Ok)
            && u64_at(&out, 1) == len
    }

    /// A request that uses the buffer, attaching it again once if the
    /// service has none from us.
    fn call_buffered(
        &self,
        req: &StoreRequest<'_>,
        out: &mut [u8; 256],
    ) -> Result<StoreStatus, StoreFailed> {
        match self.call(req, out)? {
            StoreStatus::NoBuffer if self.attach() => self.call(req, out),
            s => Ok(s),
        }
    }

    fn call(
        &self,
        req: &StoreRequest<'_>,
        out: &mut [u8; 256],
    ) -> Result<StoreStatus, StoreFailed> {
        let mut msg = [0u8; 256];
        let n = store::encode(req, &mut msg).ok_or(StoreFailed)?;
        match self
            .health
            .call(self.handle, &msg[..n], self.reply, out, STORE_US)
        {
            Ok(Received::Message { len, .. }) if len >= 1 => Ok(StoreStatus::from_code(out[0])),
            _ => Err(StoreFailed),
        }
    }
}

/// The knowledge service (#144), through the runtime's buffer there.
struct Knowledge {
    buffer: Mapped,
    reply: Handle,
    health: Health,
}

impl Knowledge {
    /// Attaches the buffer: at start, and again after the service
    /// restarted and lost it.
    fn attach(&self) -> bool {
        let len = self.buffer.len() as u64;
        mem_share(&self.buffer).is_ok_and(|memory| {
            let mut msg = [0u8; 16];
            let sent = knowledge::encode(&KnowledgeRequest::Attach { len }, &mut msg)
                .is_some_and(|n| send(KNOWLEDGE, &msg[..n], memory, READ | WRITE, 0).is_ok());
            let _ = delete(memory);
            sent
        })
    }

    /// `req`'s reply length in `out`, attaching the buffer again once if
    /// the service has none from us.
    fn call(&self, req: &KnowledgeRequest<'_>, out: &mut [u8; 256]) -> Result<usize, u8> {
        let mut msg = [0u8; 256];
        let n = knowledge::encode(req, &mut msg).ok_or(status::INTERNAL)?;
        for again in [true, false] {
            match (self.health).call(KNOWLEDGE, &msg[..n], self.reply, out, KNOWLEDGE_US) {
                Ok(Received::Message { len, .. }) if len >= 1 => {
                    if !(again && out[0] == status::NO_BUFFER && self.attach()) {
                        return Ok(len.min(256));
                    }
                }
                Err(pharos_user::Error::WouldBlock) => return Err(status::BUSY),
                _ => return Err(status::INTERNAL),
            }
        }
        Err(status::INTERNAL)
    }
}

/// The egress gateway (#282), through the runtime's buffer there.
struct Https {
    buffer: Mapped,
    reply: Handle,
    health: Health,
}

impl Https {
    /// Attaches the buffer, once handle 12 answers `INFO` as the gateway:
    /// otherwise it is the proposals' store namespace, or a handle the
    /// runtime made itself, where a blocking `send` could wait forever.
    fn attach(&self) -> bool {
        if GATEWAY == self.reply {
            return false;
        }
        let mut out = [0u8; 256];
        let info = [gateway::VERSION, pharos_proto::op::INFO];
        let is_gateway = match call_timeout(
            GATEWAY,
            &info,
            self.reply,
            &mut out,
            agents::GATEWAY_INFO_US,
        ) {
            Ok(Received::Message { len, .. }) => {
                Info::parse(&out[..len.min(256)]).is_some_and(|i| i.name == gateway::NAME)
            }
            _ => false,
        };
        if !is_gateway {
            return false;
        }
        let len = self.buffer.len() as u64;
        mem_share(&self.buffer).is_ok_and(|memory| {
            let mut msg = [0u8; 16];
            // Offered again for a while (#374): the gateway that just
            // answered `INFO` may not be back in `receive` yet.
            let sent =
                gateway::encode(&GatewayRequest::Attach { len }, &mut msg).is_some_and(|n| {
                    pharos_programs::gateway::attach_within(
                        || try_send_cap(GATEWAY, &msg[..n], memory, READ | WRITE, 0).is_ok(),
                        sleep,
                    )
                });
            let _ = delete(memory);
            if !sent {
                say(&[b"agents: the gateway did not take the runtime's buffer"]);
            }
            sent
        })
    }
}

/// `data/<agent>/<file>`, in the runtime's namespace.
fn data_path(agent: &[u8], file: &[u8]) -> Vec<u8> {
    let mut p = Vec::from(&b"data/"[..]);
    p.extend_from_slice(agent);
    p.push(b'/');
    p.extend_from_slice(file);
    p
}

/// How long `trust` may take to answer `OWNER` (#311): it may be hashing
/// a passphrase (about 0.6 s on the host, 5 s under TCG; an attempt that
/// starts then fails closed, `owner not checked`; M6.5 review F5).
const OWNER_US: u64 = 5_000_000;

/// Asks `trust` whether `owner` is a current person (#311, identity.md),
/// on the runtime's `reply`. `Err` is what the attempt fails with: it
/// fails closed when `trust` does not answer.
fn check_owner(owner: &[u8], reply: Handle) -> Result<(), Vec<u8>> {
    let mut msg = [0u8; 64];
    let mut out = [0u8; 64];
    let answer = trust::encode(&trust::Request::Owner { name: owner }, &mut msg)
        .and_then(|n| call_timeout(TRUST, &msg[..n], reply, &mut out, OWNER_US).ok());
    match answer {
        Some(Received::Message { len: 1.., .. }) if out[0] == status::OK => Ok(()),
        Some(Received::Message { len: 1.., .. }) if out[0] == status::NOT_FOUND => {
            Err([&b"no owner "[..], owner].concat())
        }
        // A person of another tenant (#379, tenants.md).
        Some(Received::Message { len: 1.., .. }) if out[0] == status::NO_ACCESS => {
            Err([&b"owner of another tenant "[..], owner].concat())
        }
        _ => Err(b"owner not checked".to_vec()),
    }
}

/// Writes an ask's `bytes` into `trust`'s buffer (#324, #326), asked for
/// with `BUFFER` on `reply` each time, so a restarted `trust`'s is the one
/// written; whether they were.
fn write_ask(bytes: &[u8], reply: Handle) -> bool {
    let mut msg = [0u8; 8];
    let mut out = [0u8; 8];
    let got = trust::encode(&trust::Request::Buffer, &mut msg)
        .and_then(|n| call_timeout(TRUST, &msg[..n], reply, &mut out, OWNER_US).ok());
    let Some(Received::Message { len: 1, cap, .. }) = got else {
        return false;
    };
    if cap == 0 {
        return false;
    }
    let len = trust::MAX_PAYLOAD as u64;
    let mapped = (out[0] == status::OK)
        .then(|| mem_map_cap(cap, true, len).ok())
        .flatten();
    let _ = delete(cap);
    let Some(m) = mapped else { return false };
    m.write_bytes(0, bytes);
    unmap(m);
    true
}

/// Sends `req` to `trust` without blocking, trying for at most 1 s:
/// `trust` waits in `receive` almost always, and is never waited on long.
/// What the runtime received while it waited to send to `trust` (#345),
/// handled by the main loop before it receives again.
#[derive(Default)]
struct Deferred {
    messages: alloc::collections::VecDeque<(Vec<u8>, Handle, u32)>,
    bits: u32,
}

/// Most messages kept while waiting to send; past it the runtime only
/// waits, as before #345.
const MAX_DEFERRED: usize = 16;

/// One thing the main loop handles: a notification or a message.
enum Event {
    Bits(u32),
    Message(usize, Handle, u32),
}

fn u64_at(b: &[u8], at: usize) -> u64 {
    let mut v = [0u8; 8];
    v.copy_from_slice(&b[at..at + 8]);
    u64::from_le_bytes(v)
}

impl Files for Store {
    fn write(&mut self, path: &[u8], bytes: &[u8]) -> Result<(), StoreFailed> {
        if bytes.len() > self.buffer.len() {
            return Err(StoreFailed);
        }
        self.buffer.write_bytes(0, bytes);
        let len = bytes.len() as u64;
        let req = StoreRequest::Write { path, len, at: 0 };
        match self.call_buffered(&req, &mut [0; 256])? {
            StoreStatus::Ok => Ok(()),
            _ => Err(StoreFailed),
        }
    }

    fn read(&mut self, path: &[u8]) -> Result<Option<Vec<u8>>, StoreFailed> {
        let mut out = [0u8; 256];
        let Some(len) = Store::len(self, path)? else {
            return Ok(None);
        };
        if len > self.buffer.len() as u64 {
            return Err(StoreFailed);
        }
        let req = StoreRequest::Read {
            path,
            offset: 0,
            len,
            at: 0,
        };
        if self.call_buffered(&req, &mut out)? != StoreStatus::Ok || u64_at(&out, 1) != len {
            return Err(StoreFailed);
        }
        let mut bytes = alloc::vec![0u8; len as usize];
        self.buffer.read_bytes(0, &mut bytes);
        Ok(Some(bytes))
    }

    fn delete(&mut self, path: &[u8]) -> Result<(), StoreFailed> {
        match self.call(&StoreRequest::Delete { path }, &mut [0; 256])? {
            StoreStatus::Ok | StoreStatus::NotFound => Ok(()),
            _ => Err(StoreFailed),
        }
    }

    fn list(&mut self, prefix: &[u8]) -> Result<Vec<Vec<u8>>, StoreFailed> {
        let mut names = Vec::new();
        loop {
            let mut out = [0u8; 256];
            let start = names.len() as u32;
            if self.call(&StoreRequest::List { prefix, start }, &mut out)? != StoreStatus::Ok {
                return Err(StoreFailed);
            }
            let (count, more) = (out[1], out[2]);
            let mut at = 3;
            for _ in 0..count {
                let n = usize::from(*out.get(at).ok_or(StoreFailed)?);
                names.push(out.get(at + 1..at + 1 + n).ok_or(StoreFailed)?.to_vec());
                at += 1 + n;
            }
            if more == 0 || count == 0 {
                return Ok(names);
            }
        }
    }
}

/// Channel segments (#380): records through the buffer with
/// `APPEND_BUFFER`, read back with `RECORDS`.
impl Streams for Store {
    fn append(&mut self, path: &[u8], record: &[u8]) -> Result<u64, StoreFailed> {
        if record.len() > self.buffer.len() {
            return Err(StoreFailed);
        }
        self.buffer.write_bytes(0, record);
        let len = record.len() as u64;
        let req = StoreRequest::AppendBuffer { path, len, at: 0 };
        let mut out = [0u8; 256];
        match self.call_buffered(&req, &mut out)? {
            StoreStatus::Ok => Ok(u64_at(&out, 1)),
            _ => Err(StoreFailed),
        }
    }

    fn records(&mut self, path: &[u8], from: u64) -> Result<Vec<Vec<u8>>, StoreFailed> {
        let mut all = Vec::new();
        loop {
            let mut out = [0u8; 256];
            let req = StoreRequest::Records {
                path,
                from: from + all.len() as u64,
                len: self.buffer.len() as u64,
                at: 0,
            };
            match self.call_buffered(&req, &mut out)? {
                StoreStatus::Ok => {}
                StoreStatus::NotFound => return Ok(all),
                _ => return Err(StoreFailed),
            }
            let (count, used) = (u64_at(&out, 1), u64_at(&out, 9));
            if count == 0 || used > self.buffer.len() as u64 {
                return Ok(all);
            }
            let mut bytes = alloc::vec![0u8; used as usize];
            self.buffer.read_bytes(0, &mut bytes);
            let mut at = 0;
            for _ in 0..count {
                let n = bytes
                    .get(at..at + 4)
                    .map(|b| u32::from_le_bytes([b[0], b[1], b[2], b[3]]) as usize)
                    .ok_or(StoreFailed)?;
                all.push(bytes.get(at + 4..at + 4 + n).ok_or(StoreFailed)?.to_vec());
                at += 4 + n;
            }
        }
    }
}

/// Why the runtime itself ended an agent.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Ending {
    /// `COMPLETE` or `FAIL`: the task's state is already set.
    Finished,
    Hung,
    Cancelled,
    /// Over its attempt's `cpu_ms` (D-022): a failed attempt.
    OverCpu,
    /// A guest's bridge bound again while it held the slot (#298): a
    /// failed attempt.
    Lost,
}

/// A request held with its reply capability (#117): past the agent's
/// rate, or paused while what it needs is taken (#383, tenants.md).
struct Held {
    msg: Vec<u8>,
    cap: Handle,
    /// The badge it came with, to try it again as it came.
    badge: u32,
    /// For a paused request: the pause, and the permission it is for.
    pause: Option<(Pause, Option<Permission>)>,
}

/// A paused `GENERATE` the service answered `BUSY` or `OVER_LIMIT` (#383):
/// its intent's sequence, its charge and when it was made, and the prompt
/// as recorded, sent again on each try.
struct OpenInfer {
    seq: u64,
    prompt: Vec<u8>,
    tokens: u64,
    prompt_charge: u64,
    charged: u64,
}

/// A running agent process.
struct Slot {
    /// The task's ID.
    task: u32,
    /// What its agent was allowed at this attempt's start: a policy load
    /// applies from the next attempt (#338, policy.md).
    limits: Limits,
    process: Handle,
    buffer: Option<Mapped>,
    started: u64,
    last: u64,
    /// The open inference session and its model.
    session: Option<u32>,
    session_model: u8,
    /// The new tokens it asked for, charged until the session ends (#118).
    session_new: u16,
    /// When they were charged: a refund goes to the group's minute only
    /// if it is still that one (M6.9 review F6).
    session_charged: u64,
    /// When it was opened or last answered a `NEXT` (#211).
    session_seen: u64,
    /// The text generated so far, for its HMAC at the end (#350).
    session_out: Vec<u8>,
    ending: Option<Ending>,
    grants: Grants,
    /// Destinations it sent to, and datagrams from them kept for it.
    peers: Vec<Dest>,
    inbox: Vec<(Dest, Vec<u8>)>,
    /// Refused requests this attempt, and the kinds already recorded.
    refused: u32,
    noted: u32,
    /// What this attempt has used (#116).
    usage: Usage,
    /// Where it is in its chain of messages and subtasks (#381).
    chain: Chain,
    /// Its requests over time, and the one held past its rate with its
    /// reply capability (#117), or paused (#383).
    bucket: Bucket,
    held: Option<Held>,
    /// A paused `GENERATE` already charged and recorded (#383): it goes
    /// on under the same intent when tried again.
    open_infer: Option<OpenInfer>,
    /// Requests served this attempt (#119).
    requests: u32,
    /// Its one sensitive call waiting for the user (#128).
    confirm: Option<Confirm>,
    /// A Tier 3 guest's attempt (#298): no process (`process` is 0); the
    /// capability minted for the bridge once bound, else 0, and its badge
    /// (`agents::guest_badge`, #301), the only one this attempt answers.
    guest: bool,
    bound: Handle,
    badge: u32,
}

struct Runtime {
    agents: Vec<Limits>,
    tasks: Tasks,
    store: Store,
    /// Granted files (#127), if `init` gave the runtime handle 10.
    files: Option<Store>,
    /// Shared knowledge (#144), if `init` gave the runtime handle 11.
    knowledge: Option<Knowledge>,
    /// Proposed updates (#165), if `init` gave the runtime handle 12.
    incoming: Option<Store>,
    /// The egress gateway (#282), if `init` gave it as handle 12.
    https: Option<Https>,
    /// Durable channels between agents (#133, #380): what is not yet
    /// acknowledged, and how far each is delivered.
    channels: Channels,
    slots: [Option<Slot>; SLOTS],
    controls: [Option<(u32, Mapped)>; MAX_CONTROLS],
    infer_buffer: Mapped,
    /// The `EvidenceHash` key: without it, `infer` records carry no hash.
    evidence_key: Option<[u8; 32]>,
    reply: Handle,
    /// Approved, revoked, and refused by task, kept for its restarts, and
    /// dropped once it ends (#233).
    kept: Kept,
    /// Approval requests waiting for the user (#106).
    pending: Vec<Pending>,
    next_request: u16,
    /// Whether the test policy table's short approval timeouts apply
    /// (`approval::timeout_us`, #327).
    short_approvals: bool,
    /// Most agents running at once: its tenant's `running` (#378).
    max_running: usize,
    /// Its tenant's number (#378), part of each gateway request's
    /// idempotency key (#382).
    tenant: u8,
    /// The policy table's groups, and what each has used this minute.
    groups: &'static [Group],
    group_use: Vec<GroupUse>,
    /// The services it calls besides the store (#117).
    infer_health: Health,
    audit_health: Health,
    net_health: Health,
    /// The capability `BIND` passes with its reply (#298).
    pass: Option<Handle>,
    /// The compiled table: the ceilings (#337).
    table: &'static [Entry],
    /// The applied policy's version and signed file (#337), if any.
    in_force: Option<InForce>,
    /// A policy load waiting for the user's answer (#337).
    staged: Option<Staged>,
    /// The version a load must be newer than with no policy in force: a
    /// stored bundle that failed at start keeps its own (M6.6 review F1).
    floor: u64,
    /// Received while waiting to send to `trust` (#345).
    deferred: core::cell::RefCell<Deferred>,
    /// Set by a request that would wait for what is taken (#383): why,
    /// and the permission it is for; the request is then held, not
    /// answered.
    pausing: Option<(Reason, Option<Permission>)>,
    /// A paused request is being tried again: not counted again.
    retrying: bool,
}

/// The policy applied (#338): its version, its signed file, and the
/// policy parsed from it, both kept for the runtime's life.
struct InForce {
    version: u64,
    file: &'static [u8],
    policy: policy::Policy<'static>,
}

/// A bundle offered with `ASK` (#337): applied only on a yes with its
/// digest, these very bytes.
struct Staged {
    number: u16,
    version: u64,
    sha256: [u8; 32],
    file: Vec<u8>,
    digest: [u8; 32],
    deadline: u64,
}

struct Pending {
    number: u16,
    task: u32,
    permission: Permission,
    for_ms: u32,
    deadline: u64,
    /// A tool call to confirm (#128), not a permission to approve.
    call: bool,
}

/// Every task's revoked (or, if `refused`, refused) permissions, as the
/// runtime keeps them (#207).
fn closed(tasks: &Tasks, refused: bool) -> Vec<(u32, Permission)> {
    let list = |t: &tasks::Task| {
        if refused {
            t.refused.clone()
        } else {
            t.revoked.clone()
        }
    };
    tasks
        .list
        .iter()
        .flat_map(|t| list(t).into_iter().map(move |p| (t.id, p)))
        .collect()
}

/// True if `entry` lets its agent ask for `p`.
fn askable(entry: &Entry, p: &Permission) -> bool {
    match *p {
        Permission::Model(n) => n <= manifest::MAX_MODEL && entry.ask_models & 1 << n != 0,
        Permission::DataRead => entry.ask_data >= Data::Read,
        Permission::DataWrite => entry.ask_data == Data::Write,
        Permission::Net { addr, port } => entry.ask_net.contains(&(addr, port)),
        Permission::File { .. } => p.file_name().is_some_and(|f| entry.ask_files.contains(&f)),
        // Channels are not askable in M3.7 (coordination.md), nor is
        // proposing an update (#165), nor a route (#282: grants only).
        Permission::Channel { .. } | Permission::UpdatePropose | Permission::Https { .. } => false,
        // As typed after `knowledge `: `read <scope>` or `write <scope>`.
        Permission::KnowledgeRead { .. } | Permission::KnowledgeWrite { .. } => {
            p.knowledge_scope().is_some_and(|(scope, write)| {
                let how: &[u8] = if write { b"write " } else { b"read " };
                (entry.ask_knowledge.iter()).any(|a| a.strip_prefix(how) == Some(scope))
            })
        }
    }
}

fn decimal(mut v: u64, out: &mut [u8; 20]) -> &[u8] {
    let mut at = out.len();
    loop {
        at -= 1;
        out[at] = b'0' + (v % 10) as u8;
        v /= 10;
        if v == 0 {
            return &out[at..];
        }
    }
}

fn say(parts: &[&[u8]]) {
    let mut line = [0u8; 256];
    let mut n = 0;
    for p in parts {
        let take = p.len().min(line.len() - n);
        line[n..n + take].copy_from_slice(&p[..take]);
        n += take;
    }
    let _ = debug_write(CONSOLE, &line[..n]);
}

/// The status for a refused task change.
fn store_error(e: tasks::Error) -> u8 {
    match e {
        tasks::Error::NotFound => status::NOT_FOUND,
        tasks::Error::TooLarge => status::TOO_LARGE,
        tasks::Error::Busy => status::BUSY,
        tasks::Error::Store => status::INTERNAL,
    }
}

/// A reply of just `OK`.
fn done(out: &mut [u8; 256]) -> usize {
    out[0] = status::OK;
    1
}

fn unmap(m: Mapped) {
    let _ = mem_unmap(m);
}

fn why(w: Why) -> &'static [u8] {
    pharos_programs::policy::why(w)
}

fn leak<T: Clone>(items: &[T]) -> &'static [T] {
    Vec::leak(items.to_vec())
}

/// Compiled entry `c` under policy entry `p` (#338): `p`'s values, with
/// `c`'s program, owner, guest mark, and group, which no policy changes.
/// ponytail: leaked, a few hundred bytes an agent a load, as the bundle
/// is; a restart frees them. Loads are a person's yes each.
fn policy_entry(c: &'static Entry, p: &policy::Entry<'static>) -> &'static Entry {
    let b = &p.budget;
    alloc::boxed::Box::leak(alloc::boxed::Box::new(Entry {
        name: c.name,
        program: c.program,
        pages: p.pages,
        models: p.models,
        attempts: p.attempts,
        progress_ms: p.progress_ms,
        task_ms: p.task_ms,
        data: p.data,
        ask_models: p.ask_models,
        ask_data: p.ask_data,
        net: leak(p.net.as_slice()),
        ask_net: leak(p.ask_net.as_slice()),
        budget: Budget {
            cpu_ms: b.cpu_ms,
            tokens: b.tokens,
            net_sends: b.net_sends,
            net_bytes: b.net_bytes,
            data_kb: b.data_kb,
            file_kb: b.file_kb,
            messages: b.messages,
            knowledge: b.knowledge,
            rate: b.rate,
            depth: b.depth,
            group: c.budget.group,
        },
        tools: p.tools,
        files: leak(p.files.as_slice()),
        ask_files: leak(p.ask_files.as_slice()),
        channels: leak(p.channels.as_slice()),
        knowledge_read: leak(p.knowledge_read.as_slice()),
        knowledge_write: leak(p.knowledge_write.as_slice()),
        ask_knowledge: leak(p.ask_knowledge.as_slice()),
        propose: p.propose,
        https: leak(p.https.as_slice()),
        guest: c.guest,
        owner: c.owner,
    }))
}

/// Each agent's limits: its manifest within its compiled entry, or, under
/// `policy` (#338), within its policy entry; an agent the policy does not
/// list does not run. A route's mark is the larger of the manifest's and
/// the policy's.
fn limits_for(table: &'static [Entry], policy: Option<&policy::Policy<'static>>) -> Vec<Limits> {
    let mut agents = Vec::new();
    for e in table {
        let (entry, from) = match policy.map(|p| p.get(e.name)) {
            None => (e, None),
            Some(None) => {
                say(&[b"agents: ", e.name, b" not in the policy; not run"]);
                continue;
            }
            Some(Some(p)) => (policy_entry(e, &p), Some(p)),
        };
        match load(entry, core::slice::from_ref(entry)) {
            Ok(mut l) => {
                if let Some(p) = from {
                    for k in 0..l.https_count {
                        l.https_approve[k] = l.https_approve[k].max(p.approvers(l.https[k]));
                    }
                }
                say(&[b"agents: ", e.name, b" manifest accepted"]);
                agents.push(l);
            }
            Err(w) => say(&[b"agents: ", e.name, b" manifest refused: ", w]),
        }
    }
    agents
}

/// Reads and checks `e`'s manifest.
fn load(e: &'static Entry, table: &'static [Entry]) -> Result<Limits, &'static [u8]> {
    let mut path = [0u8; 64];
    let parts: [&[u8]; 3] = [b"agents/", e.name, b".manifest"];
    let mut n = 0;
    for p in parts {
        path[n..n + p.len()].copy_from_slice(p);
        n += p.len();
    }
    let file = open(ROOT, &path[..n]).map_err(|_| &b"no manifest"[..])?;
    // One byte more than allowed, so a longer file is refused.
    let mut text = [0u8; manifest::MAX_SIZE + 1];
    let mut len = 0;
    while len < text.len() {
        // `read` takes at most 4096 bytes a call.
        let end = text.len().min(len + 4096);
        match read(file, len as u64, &mut text[len..end]) {
            Ok(0) => break,
            Ok(k) => len += k,
            Err(_) => {
                let _ = delete(file);
                return Err(b"cannot read the manifest");
            }
        }
    }
    let _ = delete(file);
    let m = manifest::parse(&text[..len]).map_err(|r| why(r.why))?;
    let entry = m.within(table).map_err(why)?;
    if !core::ptr::eq(entry, e) {
        return Err(why(Why::NoEntry));
    }
    // The entry's own names: the manifest's borrow this buffer.
    let mut files = [&b""[..]; manifest::MAX_FILES];
    let mut file_count = 0;
    for f in m.files.as_slice() {
        if let Some(name) = e.files.iter().find(|n| *n == f) {
            files[file_count] = name;
            file_count += 1;
        }
    }
    let mut channels = [&b""[..]; manifest::MAX_FILES];
    let mut channel_count = 0;
    for c in m.channels.as_slice() {
        if let Some(name) = e.channels.iter().find(|n| *n == c) {
            channels[channel_count] = name;
            channel_count += 1;
        }
    }
    let mut https = [&b""[..]; manifest::MAX_ROUTES];
    let mut https_count = 0;
    let mut https_approve = [0u8; manifest::MAX_ROUTES];
    for r in m.https.as_slice() {
        if let Some(name) = e.https.iter().find(|n| *n == r) {
            https[https_count] = name;
            https_approve[https_count] = m.approvers(r);
            https_count += 1;
        }
    }
    let scopes = |list: manifest::Files<'_>| {
        (list.as_slice().iter())
            .filter_map(|s| knowledge::scope_number(s))
            .fold(0u8, |mask, n| mask | 1 << n)
    };
    Ok(Limits {
        entry: e,
        knowledge: (scopes(m.knowledge_read), scopes(m.knowledge_write)),
        tools: m.tools,
        files,
        file_count,
        channels,
        channel_count,
        pages: m.pages,
        models: m.models,
        attempts: m.attempts,
        progress_us: u64::from(m.progress_ms) * 1000,
        task_us: u64::from(m.task_ms) * 1000,
        data: m.data,
        net: m.net,
        propose: m.propose,
        https,
        https_count,
        https_approve,
    })
}

impl Runtime {
    fn limits(&self, agent: &[u8]) -> Option<Limits> {
        self.agents.iter().find(|l| l.entry.name == agent).copied()
    }

    /// Task `task`'s limits: its running attempt's, kept from its start
    /// (#338), else its agent's now.
    fn task_limits(&self, task: u32) -> Option<Limits> {
        match self.slots.iter().flatten().find(|s| s.task == task) {
            Some(s) => Some(s.limits),
            None => self.limits(&self.tasks.list[self.tasks.find(task)?].agent),
        }
    }

    fn event(&self, id: u32, what: &[u8], number: Option<u64>) {
        let name = self
            .tasks
            .find(id)
            .map_or(&b"?"[..], |i| &self.tasks.list[i].agent);
        let mut a = [0u8; 20];
        let mut b = [0u8; 20];
        let number = number.map_or(&b""[..], |v| decimal(v, &mut b));
        let space: &[u8] = if number.is_empty() { b"" } else { b" " };
        say(&[
            b"agents: ",
            name,
            b" task ",
            decimal(u64::from(id), &mut a),
            b" ",
            what,
            space,
            number,
        ]);
    }

    /// A call to the inference service; the reply's length in `out`.
    fn infer(&self, req: &InferRequest, timeout: u64, out: &mut [u8; 256]) -> Option<usize> {
        let mut msg = [0u8; 64];
        let n = infer::encode(req, &mut msg)?;
        match self
            .infer_health
            .call(INFER, &msg[..n], self.reply, out, timeout)
        {
            Ok(Received::Message { len, .. }) if len >= 1 => Some(len.min(256)),
            _ => None,
        }
    }

    fn cancel_session(&mut self, slot: usize) {
        if let Some(session) = self.slots[slot].as_mut().and_then(|s| s.session.take()) {
            let _ = self.infer(&InferRequest::Cancel { session }, INFER_US, &mut [0; 256]);
            self.session_ended(slot, session);
        }
    }

    /// Charges slot `i`'s attempt and group `n` tokens already spent, past
    /// the budget if need be (#369: a provider's input count over the
    /// prompt's charge).
    fn spend(&mut self, i: usize, now: u64, n: u64) {
        let Some(budget) = self.slots[i].as_ref().map(|s| s.limits.entry.budget) else {
            return;
        };
        let g = self
            .groups
            .iter()
            .position(|g| !budget.group.is_empty() && g.name == budget.group);
        if let Some(s) = self.slots[i].as_mut() {
            s.usage
                .spent_tokens(g.map(|g| &mut self.group_use[g]), now, n);
        }
    }

    /// Gives slot `i`'s attempt and group back `n` tokens charged at
    /// `charged_at` but not used (#118; the group's only within that
    /// minute, M6.9 review F6).
    fn refund(&mut self, i: usize, charged_at: u64, n: u64) {
        let Some(budget) = self.slots[i].as_ref().map(|s| s.limits.entry.budget) else {
            return;
        };
        let g = self
            .groups
            .iter()
            .position(|g| !budget.group.is_empty() && g.name == budget.group);
        if let Some(s) = self.slots[i].as_mut() {
            s.usage
                .refund_tokens(g.map(|g| &mut self.group_use[g]), charged_at, n);
        }
    }

    /// Slot `i`'s `session` ended: the new tokens it did not generate come
    /// back, from the service's record.
    fn session_ended(&mut self, i: usize, session: u32) {
        let (asked, charged_at) = self.slots[i]
            .as_ref()
            .map_or((0, 0), |s| (s.session_new, s.session_charged));
        let mut out = [0u8; 256];
        let record = self
            .infer(&InferRequest::Result { session }, INFER_US, &mut out)
            .and_then(|n| InferRecord::parse(&out[..n]));
        if let Some(r) = &record {
            self.refund(
                i,
                charged_at,
                u64::from(asked).saturating_sub(u64::from(r.generated)),
            );
        }
        // The output's HMAC and the counts, never the text (#350).
        if let (Some(key), Some(s)) = (self.evidence_key.as_ref(), self.slots[i].as_mut()) {
            let text = core::mem::take(&mut s.session_out);
            let (name, task) = (s.limits.entry.name, s.task);
            let mut detail = pharos_programs::evidence::hashed(b'o', key, &text);
            if let Some(r) = &record {
                for n in [r.prompt_tokens, r.generated] {
                    detail.push(b' ');
                    detail.extend_from_slice(alloc::format!("{n}").as_bytes());
                }
            }
            self.audit(&Record {
                kind: Kind::Event,
                refers: 0,
                actor: name,
                task,
                attempt: self.attempt(task),
                action: action::INFER,
                permission: None,
                service: b"infer",
                outcome: if record.is_some() {
                    outcome::OK
                } else {
                    outcome::FAILED
                },
                detail: &detail,
            });
        }
        let model = self.slots[i].as_ref().map_or(0, |s| s.session_model);
        if model >= pharos_programs::broker::FIRST_REMOTE {
            self.remote_ended(i, session, model);
        }
    }

    /// Slot `i`'s remote model `model`'s `session` ended (#369, broker.md,
    /// "The records"): one more `infer` event, from the broker's `ORIGIN`
    /// and the redacted prompt it wrote back into the prompt buffer, by
    /// its HMAC.
    fn remote_ended(&mut self, i: usize, session: u32, model: u8) {
        let mut out = [0u8; 256];
        let reply = self.infer(&InferRequest::Origin { session }, INFER_US, &mut out);
        let origin = reply.and_then(|n| Origin::parse(&out[..n]));
        let sent = origin
            .filter(|o| o.sent > 0 && o.sent as usize <= self.infer_buffer.len())
            .map(|o| {
                let mut b = alloc::vec![0u8; o.sent as usize];
                self.infer_buffer.read_bytes(0, &mut b);
                b
            });
        let hashed = (self.evidence_key.as_ref())
            .zip(sent)
            .map(|(k, b)| pharos_programs::evidence::hashed(b's', k, &b));
        let detail = match &origin {
            Some(o) => pharos_programs::evidence::remote_detail(o, hashed.as_deref()),
            None => b"no origin".to_vec(),
        };
        let Some(s) = self.slots[i].as_ref() else {
            return;
        };
        let (name, task) = (s.limits.entry.name, s.task);
        self.audit(&Record {
            kind: Kind::Event,
            refers: 0,
            actor: name,
            task,
            attempt: self.attempt(task),
            action: action::INFER,
            permission: Some(Permission::Model(model)),
            service: b"infer",
            outcome: if origin.is_some() {
                outcome::OK
            } else {
                outcome::FAILED
            },
            detail: &detail,
        });
    }

    /// Ends `slot`'s process for `why`; its notification frees the slot.
    /// A guest's attempt, with no process, ends at once.
    fn end(&mut self, slot: usize, why: Ending) {
        self.cancel_session(slot);
        let Some(s) = self.slots[slot].as_mut() else {
            return;
        };
        s.ending = Some(why);
        if s.guest {
            self.ended(slot);
        } else {
            let _ = process_stop(s.process);
        }
    }

    /// The user's `stop` for the guest agent in `slot` (#298), from
    /// `trust`: as if its process had been stopped. Only the attempt
    /// `trust` names (#304): not one that took the slot since.
    fn stop_guest(&mut self, slot: usize, task: u32, attempt: u8) {
        let named = (self.slots.get(slot).and_then(Option::as_ref))
            .is_some_and(|s| s.guest && s.ending.is_none() && s.task == task);
        if named && self.attempt(task) == attempt {
            self.cancel_session(slot);
            self.ended(slot);
        }
    }

    /// The slot a request's `badge` speaks for: an agent process's slot
    /// badge for its process's slot, never a guest's; a guest attempt's
    /// badge only for the slot holding that attempt bound (#301, M6.3
    /// review). A request queued before its attempt ended, or sent through
    /// a capability an earlier runtime minted, names no slot.
    fn slot_of(&self, badge: u32) -> Option<usize> {
        if agents::is_guest(badge) {
            return (0..SLOTS).find(|&i| {
                self.slots[i]
                    .as_ref()
                    .is_some_and(|s| s.guest && s.bound != 0 && s.badge == badge)
            });
        }
        let i = agent_slot(badge)?;
        (!self.slots[i].as_ref().is_some_and(|s| s.guest)).then_some(i)
    }

    /// `BIND` from the bridge (#298): the first guest attempt waiting for
    /// it gets a capability minted for it, recorded before it is given.
    /// One already held is revoked first, its attempt failed.
    fn bind(&mut self, out: &mut [u8; 256]) -> Result<usize, u8> {
        for i in 0..SLOTS {
            let held = self.slots[i]
                .as_ref()
                .filter(|s| s.guest && s.bound != 0 && s.ending.is_none())
                .map(|s| s.task);
            if let Some(id) = held {
                self.end(i, Ending::Lost);
                self.event(id, b"bridge restarted", None);
            }
        }
        let i = (0..SLOTS)
            .find(|&i| {
                self.slots[i]
                    .as_ref()
                    .is_some_and(|s| s.guest && s.bound == 0 && s.ending.is_none())
            })
            .ok_or(status::NOT_FOUND)?;
        let id = self.slots[i].as_ref().map_or(0, |s| s.task);
        let badge = agents::guest_badge(id, self.attempt(id));
        let minted = mint(badge).ok_or(status::INTERNAL)?;
        if !self.bind_event(id, action::BIND, outcome::OK, b"") {
            let _ = delete(minted);
            return Err(NO_AUDIT);
        }
        if let Some(s) = self.slots[i].as_mut() {
            s.bound = minted;
            s.badge = badge;
            s.last = uptime();
        }
        self.pass = Some(minted);
        Bound {
            task: id,
            attempt: self.attempt(id),
        }
        .encode(out)
        .ok_or(status::INTERNAL)
    }

    /// `BIND`'s reply carrying `minted` was not taken (#302, M6.3 review
    /// R-3): the bridge's wait ended first, or it sent no reply
    /// capability. The capability never left the runtime, so it is
    /// revoked, the slot unbound, and the attempt waits for the next
    /// `BIND`, recorded `unbind` (`not taken`). Without this the next
    /// `BIND` would end the attempt as `bridge restarted`, spending one of
    /// the task's attempts on a bind no bridge held.
    fn not_taken(&mut self, minted: Handle) {
        let _ = revoke(minted);
        let _ = delete(minted);
        let found = (0..SLOTS).find(|&i| {
            self.slots[i]
                .as_ref()
                .is_some_and(|s| s.guest && s.bound == minted)
        });
        let Some(s) = found.and_then(|i| self.slots[i].as_mut()) else {
            return;
        };
        s.bound = 0;
        s.badge = 0;
        let id = s.task;
        self.bind_event(id, action::UNBIND, outcome::OK, b"not taken");
        self.event(id, b"bind not taken", None);
    }

    /// A `bind` or `unbind` record for task `id`'s attempt.
    fn bind_event(&self, id: u32, act: u8, result: u8, detail: &[u8]) -> bool {
        let agent = self.agent_of(id);
        self.audit(&Record {
            kind: Kind::Event,
            refers: 0,
            actor: &agent,
            task: id,
            attempt: self.attempt(id),
            action: act,
            permission: None,
            service: b"bridge",
            outcome: result,
            detail,
        })
        .is_some()
    }

    fn running(&self) -> usize {
        self.slots.iter().flatten().count()
    }

    /// Ends task `id` with `state`, stored; says so if the store refused.
    fn finish(&mut self, id: u32, state: State, result: &[u8]) -> bool {
        let stored = self
            .tasks
            .find(id)
            .is_some_and(|i| self.tasks.finish(&mut self.store, i, state, result).is_ok());
        if !stored {
            self.event(id, b"not stored", None);
        }
        stored
    }

    /// Starts runnable tasks, oldest first, while slots are free.
    fn start_pending(&mut self) {
        while self.running() < self.max_running {
            let Some(slot) = self.slots.iter().position(Option::is_none) else {
                return;
            };
            // Each group's running attempts and their pages (D-022).
            let mut in_group = alloc::vec![(0u32, 0u64); self.groups.len()];
            for s in self.slots.iter().flatten() {
                let Some(l) = self.task_limits(s.task) else {
                    continue;
                };
                if let Some(g) = self
                    .groups
                    .iter()
                    .position(|g| g.name == l.entry.budget.group)
                {
                    in_group[g].0 += 1;
                    in_group[g].1 += u64::from(l.pages);
                }
            }
            let (agents, groups) = (&self.agents, self.groups);
            // A subtask of an ended goal whose cancellation is not yet
            // recorded never starts (#231).
            let orphans = self.tasks.orphans();
            let runnable = |t: &tasks::Task| {
                !orphans.contains(&t.id)
                    && agents
                        .iter()
                        .find(|l| l.entry.name == t.agent)
                        .is_some_and(|l| {
                            match groups.iter().position(|g| g.name == l.entry.budget.group) {
                                Some(g) => {
                                    budgets::room(&groups[g], in_group[g].0, in_group[g].1, l.pages)
                                }
                                None => true,
                            }
                        })
            };
            let Some(i) = self.tasks.next(&mut self.store, runnable) else {
                return;
            };
            // The attempt is counted and stored before the agent runs; if
            // the store refuses, try again on the next event.
            if self.tasks.start(&mut self.store, i).is_err() {
                return;
            }
            self.start(self.tasks.list[i].id, slot);
        }
    }

    fn start(&mut self, id: u32, slot: usize) {
        let Some(limits) = self
            .tasks
            .find(id)
            .and_then(|i| self.limits(&self.tasks.list[i].agent))
        else {
            return;
        };
        // Its owner must be a current person (#311), before anything runs
        // or is granted; the start record names the owner either way.
        let owner = limits.entry.owner;
        let checked = check_owner(owner, self.reply);
        // And the policy it runs under (#338).
        let mut d = [0u8; 20];
        let under: &[u8] = match &self.in_force {
            Some(p) => decimal(p.version, &mut d),
            None => b"compiled",
        };
        let detail = match &checked {
            // A long owner is cut, never the version (#342).
            Ok(()) => pharos_programs::policy::fit(
                b"owner ",
                owner,
                &[&b" policy "[..], under].concat(),
                audit::MAX_DETAIL,
            ),
            Err(why) => why.clone(),
        };
        let detail = &detail[..detail.len().min(audit::MAX_DETAIL)];
        let result = if checked.is_ok() {
            outcome::OK
        } else {
            outcome::REFUSED
        };
        self.start_event(limits.entry.name, id, result, detail);
        if let Err(why) = checked {
            self.finish(id, State::Failed, &why);
            self.event(id, &[&b"refused: "[..], &why].concat(), None);
            return;
        }
        // A guest has no program (#298): its attempt waits for `BIND`.
        let guest = limits.entry.guest;
        let process = if guest {
            Ok(0)
        } else {
            open(ROOT, limits.entry.program).and_then(|file| {
                let grant = Grant {
                    handle: SERVICE,
                    rights: SEND,
                    badge: slot as u32 + 1,
                };
                let notify = Some((SERVICE, slot as u32));
                let agent = SpawnLimits {
                    pages: limits.pages,
                    class: Class::Agents,
                    processes: 0,
                    handles: AGENT_HANDLES,
                };
                let p = spawn_with(file, 0, &[grant], notify, agent);
                let _ = delete(file);
                p
            })
        };
        let Ok(process) = process else {
            self.finish(id, State::Failed, b"spawn failed");
            self.event(id, b"failed", None);
            return;
        };
        // `trust` holds the agent's STOP before the runtime answers it; a
        // guest is registered with none, and stopped through the runtime.
        let mut msg = [0u8; 128];
        let register = trust::Request::Register {
            slot: slot as u8,
            name: limits.entry.name,
            group: limits.entry.budget.group,
            task: id,
            attempt: self.attempt(id),
            owner,
        };
        let registered = trust::encode(&register, &mut msg)
            .is_some_and(|n| send(TRUST, &msg[..n], process, STOP | WAIT, 0).is_ok());
        let now = uptime();
        let mut g = self.grants_of(id, &limits);
        // The task's chain (#381): set when it was submitted, never by its
        // agent.
        let chain = self.tasks.find(id).map_or(Chain::start(id, id, 0), |t| {
            let t = &self.tasks.list[t];
            Chain::start(id, t.correlation, t.depth)
        });
        self.slots[slot] = Some(Slot {
            task: id,
            limits,
            process,
            buffer: None,
            started: now,
            last: now,
            session: None,
            session_model: 0,
            session_new: 0,
            session_charged: 0,
            session_seen: 0,
            session_out: Vec::new(),
            ending: None,
            grants: Grants::default(),
            peers: Vec::new(),
            inbox: Vec::new(),
            refused: 0,
            noted: 0,
            usage: Usage::default(),
            chain,
            bucket: Bucket::full(limits.entry.budget.rate, now),
            held: None,
            open_infer: None,
            requests: 0,
            confirm: None,
            guest,
            bound: 0,
            badge: 0,
        });
        // Every grant is recorded before it is given; none is given if a
        // record fails (#108).
        let delegated = self.delegated(id, now);
        let from = self.source(id);
        let recorded = g.list().iter().all(|grant| {
            self.permission_event(
                limits.entry.name,
                id,
                action::GRANT,
                grant.permission,
                outcome::OK,
                b"",
            )
        }) && delegated.iter().all(|&(p, _)| {
            self.permission_event(limits.entry.name, id, action::GRANT, p, outcome::OK, &from)
        });
        if recorded {
            for (p, until) in delegated {
                g.add(p, until);
            }
            if let Some(s) = self.slots[slot].as_mut() {
                s.grants = g;
            }
        }
        if !registered {
            self.finish(id, State::Failed, b"trust registration failed");
            self.end(slot, Ending::Finished);
            self.event(id, b"failed", None);
            return;
        }
        self.event(id, b"started", None);
    }

    /// What an attempt of task `id` starts with, before what its
    /// supervisor delegates: its manifest within the policy entry, what
    /// was approved for the task, less what was revoked from it.
    fn grants_of(&self, id: u32, limits: &Limits) -> Grants {
        let files = &limits.files[..limits.file_count];
        let channels = &limits.channels[..limits.channel_count];
        let mut g = Grants::new(
            limits.models,
            limits.data,
            limits.net.as_slice(),
            files,
            channels,
            limits.knowledge,
        );
        if limits.propose {
            g.add(Permission::UpdatePropose, None);
        }
        for p in limits.https[..limits.https_count]
            .iter()
            .filter_map(|r| Permission::https(r))
        {
            g.add(p, None);
        }
        self.kept.apply(id, &mut g, |p| askable(limits.entry, p));
        g
    }

    /// Stops agents with no request for `progress_ms`, or over `task_ms`.
    /// Returns how long until the next deadline.
    fn check_deadlines(&mut self) -> u64 {
        let now = uptime();
        let mut wait = u64::MAX;
        // Grants past their deadline: gone (as `allows` already treats
        // them), and recorded.
        for i in 0..SLOTS {
            let Some(s) = self.slots[i].as_mut() else {
                continue;
            };
            let task = s.task;
            // The only session, idle: ended, so it does not hold the
            // service for everyone after the service dropped it (#211).
            if s.session.is_some() {
                let idle_at = s.session_seen.saturating_add(infer::IDLE_US);
                if now >= idle_at {
                    self.cancel_session(i);
                } else {
                    wait = wait.min(idle_at - now);
                }
            }
            let Some(s) = self.slots[i].as_mut() else {
                continue;
            };
            let gone = s.grants.expire(now);
            if let Some(u) = s.grants.list().iter().filter_map(|g| g.until).min() {
                wait = wait.min(u.saturating_sub(now));
            }
            if !gone.is_empty() {
                // A session on an expired model ends with it, as on
                // revocation (#210).
                if gone.contains(&Permission::Model(s.session_model)) {
                    self.cancel_session(i);
                }
                // A call to it too, as on revocation (#234).
                for p in &gone {
                    self.drop_confirm(i, p);
                }
                let agent = self.agent_of(task);
                for p in gone {
                    self.permission_event(&agent, task, action::EXPIRE, p, outcome::OK, b"");
                }
            }
        }
        for i in 0..SLOTS {
            let Some(s) = &self.slots[i] else { continue };
            if s.ending.is_some() {
                continue;
            }
            // A paused agent waits on the runtime, not hung (#383): only
            // the attempt's own time bounds it.
            let paused = s.held.as_ref().is_some_and(|h| h.pause.is_some());
            let last = if paused { now } else { s.last };
            let (id, started) = (s.task, s.started);
            let Some(l) = self.task_limits(id) else {
                continue;
            };
            let deadline = (last + l.progress_us).min(started + l.task_us);
            let cpu_ms = l.entry.budget.cpu_ms;
            let cpu = (cpu_ms != u32::MAX)
                .then(|| {
                    self.slots[i]
                        .as_ref()
                        .map(|s| process_usage(s.process, Use::CpuMicros))
                })
                .flatten();
            if now >= deadline {
                self.end(i, Ending::Hung);
                self.event(id, b"hung", None);
            } else if cpu.is_some_and(|c| c.is_ok_and(|us| us > u64::from(cpu_ms) * 1000)) {
                self.end(i, Ending::OverCpu);
                self.event(id, b"over cpu", None);
                let agent = self.agent_of(id);
                self.refusal_event(&agent, id, None, b"over cpu");
            } else {
                wait = wait.min(deadline - now);
                if cpu.is_some() {
                    wait = wait.min(CPU_CHECK_US);
                }
            }
        }
        wait
    }

    /// Slot `i`'s process ended (its notification bit).
    fn ended(&mut self, i: usize) {
        let status = match &self.slots[i] {
            // A guest's attempt has no process: its ending says why.
            Some(s) if s.guest => Ok(Status::Stopped),
            Some(s) => process_status(s.process),
            None => return,
        };
        if status == Ok(Status::Running) {
            return;
        }
        self.cancel_session(i);
        // A paused request ends with its attempt (#383): a stop, the
        // deadline, or a crash.
        self.end_pause(i, pause::End::Ended);
        let Some(s) = self.slots[i].take() else {
            return;
        };
        // What it was given and did not acknowledge comes again to its
        // agent's next attempt (#380): at least once.
        self.channels.rewind(s.limits.entry.name);
        // `trust` lists and stops a guest's attempt only while it runs (#304).
        if s.guest {
            self.tell_trust(&trust::Request::Ended {
                slot: i as u8,
                task: s.task,
                attempt: self.attempt(s.task),
            });
        }
        // What the attempt used, recorded as it ends (#119).
        let cpu_ms = if s.guest {
            0
        } else {
            let us = process_usage(s.process, Use::CpuMicros).unwrap_or(0);
            let _ = delete(s.process);
            us / 1000
        };
        // The bridge's capability for the attempt goes with it (#298).
        if s.bound != 0 {
            let _ = revoke(s.bound);
            let _ = delete(s.bound);
            // A failed task's reason, the guest's or the bridge's for it (a
            // protocol error), is the record's (#300).
            let failed = (self.tasks.find(s.task).map(|t| &self.tasks.list[t]))
                .filter(|t| t.state == State::Failed)
                .map(|t| {
                    let mut why = Vec::from(&b"failed: "[..]);
                    why.extend_from_slice(&t.result);
                    why.truncate(audit::MAX_DETAIL);
                    why
                });
            let why: &[u8] = match s.ending {
                Some(Ending::Finished) => failed.as_deref().unwrap_or(b"attempt ended"),
                Some(Ending::Hung) => b"hung",
                Some(Ending::Cancelled) => b"cancelled",
                Some(Ending::OverCpu) => b"over cpu",
                Some(Ending::Lost) => b"bridge restarted",
                None => b"stopped",
            };
            self.bind_event(s.task, action::UNBIND, outcome::OK, why);
        }
        if let Some(h) = s.held {
            let _ = delete(h.cap);
        }
        if let Some(b) = s.buffer {
            unmap(b);
        }
        let id = s.task;
        let mut detail = Vec::new();
        for (word, v) in [
            (&b"cpu "[..], cpu_ms),
            (b" tok ", s.usage.tokens),
            (b" net ", s.usage.net_sends),
            (b"/", s.usage.net_bytes),
            (b" req ", u64::from(s.requests)),
        ] {
            let mut d = [0u8; 20];
            detail.extend_from_slice(word);
            detail.extend_from_slice(decimal(v, &mut d));
        }
        let agent = self.agent_of(id);
        self.audit(&Record {
            kind: Kind::Event,
            refers: 0,
            actor: &agent,
            task: id,
            attempt: self.attempt(id),
            action: action::USAGE,
            permission: None,
            service: b"",
            outcome: outcome::OK,
            detail: &detail,
        });
        if s.refused > 0 {
            let mut d = [0u8; 20];
            let mut detail = Vec::from(decimal(u64::from(s.refused), &mut d));
            detail.extend_from_slice(b" requests refused");
            let agent = self.agent_of(id);
            self.refusal_event(&agent, id, None, &detail);
        }
        // Its open requests end with it.
        let open: Vec<u16> = self
            .pending
            .iter()
            .filter(|q| q.task == id)
            .map(|q| q.number)
            .collect();
        for number in open {
            self.resolve(number, trust::Resolution::Ended);
        }
        match (s.ending, status) {
            (Some(Ending::Finished | Ending::Cancelled), _) => {}
            (Some(Ending::Hung | Ending::OverCpu | Ending::Lost), _) => self.retry(id),
            // Stopped, but not by the runtime: the user, on the trusted path.
            (None, Ok(Status::Stopped)) => {
                self.finish(id, State::Cancelled, b"stopped");
                self.event(id, b"stopped", None);
            }
            (None, Ok(Status::Killed(vector))) => {
                self.event(id, b"crashed", Some(vector));
                self.retry(id);
            }
            // Ending without COMPLETE or FAIL is a failed attempt.
            (None, Ok(Status::Exited(code))) => {
                self.event(id, b"exited", Some(code));
                self.retry(id);
            }
            (None, _) => self.retry(id),
        }
    }

    /// A failed attempt: run again, or fail the task.
    fn retry(&mut self, id: u32) {
        let Some(i) = self.tasks.find(id) else { return };
        let max = self
            .limits(&self.tasks.list[i].agent)
            .map_or(0, |l| l.attempts);
        let outcome = self.tasks.retry(&mut self.store, i, max);
        self.retried(id, max, outcome);
    }

    /// Reports a retry's outcome.
    fn retried(&self, id: u32, max: u8, outcome: Result<bool, tasks::Error>) {
        let Some(i) = self.tasks.find(id) else { return };
        match outcome {
            Ok(false) => self.event(id, b"failed", None),
            Ok(true) => {
                let mut d = [0u8; 20];
                let mut e = [0u8; 20];
                let next = decimal(u64::from(self.tasks.list[i].attempts) + 1, &mut d);
                let max = decimal(u64::from(max), &mut e);
                let mut what = [0u8; 64];
                let mut n = 0;
                for p in [&b"restarting "[..], next, b"/", max] {
                    what[n..n + p.len()].copy_from_slice(p);
                    n += p.len();
                }
                self.event(id, &what[..n], None);
            }
            // Still marked running: tried again by `retry_stranded`.
            Err(_) => self.event(id, b"not stored", None),
        }
    }

    /// Retries tasks left running without a process because the store
    /// refused their retry. Returns whether any are still left.
    fn retry_stranded(&mut self) -> bool {
        let slots = &self.slots;
        // An orphan stopped before its cancellation was recorded is not
        // retried (#231).
        let orphans = self.tasks.orphans();
        let has = |id: u32| orphans.contains(&id) || slots.iter().flatten().any(|s| s.task == id);
        let agents = &self.agents;
        let max = |name: &[u8]| {
            agents
                .iter()
                .find(|l| l.entry.name == name)
                .map(|l| l.attempts)
        };
        let outcomes = self.tasks.retry_stranded(&mut self.store, has, max);
        let mut left = false;
        for (id, outcome) in outcomes {
            if outcome.is_err() {
                // Said once, when the first retry was refused.
                left = true;
                continue;
            }
            let max = self.task_limits(id).map_or(0, |l| l.attempts);
            self.retried(id, max, outcome);
        }
        left
    }

    /// `ATTACH`: maps the caller's buffer read-write.
    fn attach(&mut self, badge: u32, memory: Handle, len: u64) {
        let mapped = (len <= MAX_BUFFER)
            .then(|| mem_map_cap(memory, true, len).ok())
            .flatten();
        let _ = delete(memory);
        let Some(m) = mapped else { return };
        let slot = self.slot_of(badge);
        // A guest attempt's buffer is the bridge's one `ATTACH` (#303).
        let attached =
            slot.is_some_and(|i| self.slots[i].as_ref().is_some_and(|s| s.buffer.is_some()));
        if let Some(i) =
            slot.filter(|_| !bridge::runtime_serves(badge, pharos_proto::op::ATTACH, attached))
        {
            unmap(m);
            self.note(i, refusal::NOT_PASSED, None);
        } else if let Some(s) = slot.and_then(|i| self.slots[i].as_mut()) {
            if let Some(old) = s.buffer.replace(m) {
                unmap(old);
            }
        } else if badge >= CONTROL && !agents::is_guest(badge) {
            let at = self
                .controls
                .iter()
                .position(|c| c.as_ref().is_some_and(|c| c.0 == badge))
                .or_else(|| self.controls.iter().position(Option::is_none));
            match at {
                Some(at) => {
                    if let Some((_, old)) = self.controls[at].replace((badge, m)) {
                        unmap(old);
                    }
                }
                None => unmap(m),
            }
        } else {
            unmap(m);
        }
    }

    fn info(&self, out: &mut [u8]) -> Option<usize> {
        let mut details = [0u8; 2];
        details[0] = self.agents.len() as u8;
        details[1] = self.running() as u8;
        Info {
            name: NAME,
            low: VERSION,
            high: VERSION,
            details: &details,
        }
        .encode(out)
    }

    /// One request from the agent in slot `i`.
    fn agent(&mut self, i: usize, req: Request<'_>, out: &mut [u8; 256]) -> Result<usize, u8> {
        let now = uptime();
        let Some(s) = self.slots[i].as_mut().filter(|s| s.ending.is_none()) else {
            return Err(NO_SESSION);
        };
        s.last = now;
        if !self.retrying {
            s.requests = s.requests.saturating_add(1);
        }
        // The attempt's own, from its start (#338).
        let (id, session, limits) = (s.task, s.session, s.limits);
        let t = self.tasks.find(id).ok_or(NO_SESSION)?;
        let buffer = self.slots[i].as_ref().and_then(|s| s.buffer.as_ref());
        let buffer_len = buffer.map_or(0, Mapped::len);
        let stored = |r: Result<(), tasks::Error>| r.map_err(store_error);
        match req {
            Request::Task => {
                let task = &self.tasks.list[t];
                let cp = task.checkpoint.len();
                if task.input.len() > buffer_len
                    || (cp > 0 && CHECKPOINT_AT as usize + cp > buffer_len)
                {
                    return Err(status::NO_BUFFER);
                }
                if let Some(b) = buffer {
                    b.write_bytes(0, &task.input);
                    b.write_bytes(CHECKPOINT_AT as usize, &task.checkpoint);
                }
                Assigned {
                    task: task.id,
                    attempt: task.attempts,
                    input_len: task.input.len() as u32,
                    checkpoint_len: cp as u32,
                }
                .encode(out)
                .ok_or(status::INTERNAL)
            }
            Request::Checkpoint { len } => {
                if len > MAX_CHECKPOINT {
                    return Err(status::TOO_LARGE);
                }
                if CHECKPOINT_AT as usize + len as usize > buffer_len {
                    return Err(status::NO_BUFFER);
                }
                let mut bytes = alloc::vec![0u8; len as usize];
                if let Some(b) = buffer {
                    b.read_bytes(CHECKPOINT_AT as usize, &mut bytes);
                }
                stored(self.tasks.checkpoint(&mut self.store, t, &bytes))?;
                Ok(done(out))
            }
            Request::Begin { key } => {
                let begun = self
                    .tasks
                    .begin(&mut self.store, t, key)
                    .map_err(store_error)?;
                match begun {
                    Begin::Go => Begun::Go.encode(out),
                    Begin::Done(r) => Begun::Done(&r).encode(out),
                    Begin::Unknown => Begun::Unknown.encode(out),
                }
                .ok_or(status::INTERNAL)
            }
            Request::End { key, result } => {
                stored(self.tasks.end(&mut self.store, t, key, result))?;
                Ok(done(out))
            }
            Request::Complete { len } => {
                if len > MAX_RESULT {
                    return Err(status::TOO_LARGE);
                }
                if len as usize > buffer_len {
                    return Err(status::NO_BUFFER);
                }
                let mut result = alloc::vec![0u8; len as usize];
                if let Some(b) = buffer {
                    b.read_bytes(0, &mut result);
                }
                // The group's verifier first (#137): a refused result ends
                // the task failed, and the decision is recorded before.
                if let Some(v) = self.verifier(limits.entry) {
                    let subtasks_done = self
                        .tasks
                        .list
                        .iter()
                        .filter(|c| c.parent == id)
                        .all(|c| c.state == State::Done);
                    let checked = groups::verify(v, &result, subtasks_done);
                    let (how, detail) = match checked {
                        Ok(()) => (outcome::OK, &b"verified"[..]),
                        Err(why) => (outcome::REFUSED, why.detail()),
                    };
                    let agent = limits.entry.name;
                    self.verify_event(agent, id, how, detail).ok_or(NO_AUDIT)?;
                    if checked.is_err() {
                        stored(self.tasks.finish(&mut self.store, t, State::Failed, detail))?;
                        self.end(i, Ending::Finished);
                        self.event(id, b"not verified", None);
                        return Ok(done(out));
                    }
                }
                stored(self.tasks.finish(&mut self.store, t, State::Done, &result))?;
                self.end(i, Ending::Finished);
                self.event(id, b"completed", None);
                Ok(done(out))
            }
            Request::Fail { reason } => {
                stored(self.tasks.finish(&mut self.store, t, State::Failed, reason))?;
                self.end(i, Ending::Finished);
                self.event(id, b"failed", None);
                Ok(done(out))
            }
            Request::Log { text } => {
                say(&[b"agents: ", limits.entry.name, b": ", text]);
                Ok(done(out))
            }
            Request::Infer {
                model,
                max_new,
                prompt_len,
            } => {
                let allowed = self.slots[i]
                    .as_ref()
                    .is_some_and(|s| s.grants.allows(&Permission::Model(model), now));
                if !allowed {
                    return Err(status::NO_ACCESS);
                }
                self.infer_health.ready()?;
                if prompt_len as usize > buffer_len {
                    return Err(status::NO_BUFFER);
                }
                if prompt_len as usize > self.infer_buffer.len() {
                    return Err(status::TOO_LARGE);
                }
                // The one session (#383): the agent's own is `BUSY` at once,
                // as it cannot end while the agent waits; another agent's
                // pauses the request until it ends.
                if self.slots[i].as_ref().is_some_and(|s| s.session.is_some()) {
                    return Err(status::BUSY);
                }
                let name = limits.entry.name;
                let infer_permission = Some(Permission::Model(model));
                if self.slots.iter().flatten().any(|s| s.session.is_some()) {
                    self.pausing = Some((Reason::Session, infer_permission));
                    return Err(status::BUSY);
                }
                let remote = model >= pharos_programs::broker::FIRST_REMOTE;
                // A paused `GENERATE` goes on under its intent and charge,
                // with the prompt recorded then (#383).
                let resumed = (self.slots[i].as_ref()).is_some_and(|s| s.open_infer.is_some());
                // Copied out of the agent's buffer before the service sees it.
                let fresh = (!resumed).then(|| {
                    let mut prompt = alloc::vec![0u8; prompt_len as usize];
                    if let Some(b) = buffer {
                        b.read_bytes(0, &mut prompt);
                    }
                    prompt
                });
                let open = match fresh {
                    None => (self.slots[i].as_mut())
                        .and_then(|s| s.open_infer.take())
                        .ok_or(status::INTERNAL)?,
                    Some(prompt) => {
                        // The prompt's bytes bound its tokens, with a remote
                        // provider's framing; settled when the service or the
                        // provider reports the real count (#118, #369).
                        let prompt_charge = budgets::prompt_charge(remote, prompt_len);
                        let tokens = prompt_charge + u64::from(max_new);
                        let budget = limits.entry.budget;
                        self.charge(i, &budget, infer_permission, |u, g| {
                            u.tokens(&budget, g, now, tokens)
                        })?;
                        // The prompt's HMAC, never its text (#350, evidence.md).
                        let hashed = (self.evidence_key.as_ref())
                            .map(|k| pharos_programs::evidence::hashed(b'p', k, &prompt))
                            .unwrap_or_default();
                        let seq = match self.intent(
                            name,
                            id,
                            action::INFER,
                            infer_permission,
                            b"infer",
                            &hashed,
                        ) {
                            Ok(seq) => seq,
                            Err(code) => {
                                self.refund(i, now, tokens);
                                return Err(code);
                            }
                        };
                        OpenInfer {
                            seq,
                            prompt,
                            tokens,
                            prompt_charge,
                            charged: now,
                        }
                    }
                };
                self.infer_buffer.write_bytes(0, &open.prompt);
                let req = InferRequest::Generate {
                    model,
                    max_new,
                    prompt_len: open.prompt.len() as u32,
                };
                let mut n = self.infer(&req, infer::GENERATE_US, out);
                if n.is_some() && out[0] == status::NO_BUFFER && attach_prompt(&self.infer_buffer) {
                    n = self.infer(&req, infer::GENERATE_US, out);
                }
                let started = n.and_then(|n| Started::parse(&out[..n]));
                let reply = n.filter(|&n| n > 0).map(|_| out[0]);
                // The service's `BUSY` or tokens-a-minute `OVER_LIMIT` (#383):
                // held, still charged and its intent open, and tried again.
                let paused = started.is_none().then_some(reply).flatten();
                if let Some(reason) = paused.and_then(pause::infer_reply) {
                    if let Some(s) = self.slots[i].as_mut() {
                        s.open_infer = Some(open);
                    }
                    self.pausing = Some((reason, infer_permission));
                    return n.ok_or(status::INTERNAL);
                }
                let OpenInfer {
                    seq,
                    tokens,
                    prompt_charge,
                    charged,
                    ..
                } = open;
                self.outcome(seq, name, id, action::INFER, started.is_some(), b"");
                // The prompt's bytes were charged for its tokens (#118); a
                // provider's count over that is charged anyway (#369), and
                // is the `o` record's input count.
                // A remote request that may have reached the provider keeps
                // its whole charge (M6.9 review F2).
                match started.map(|st| budgets::settle(prompt_charge, st.prompt_tokens)) {
                    Some(budgets::Settle::Refund(n)) => self.refund(i, charged, n),
                    Some(budgets::Settle::Extra(n)) => self.spend(i, now, n),
                    None if remote && budgets::remote_failure_keeps(reply) => {}
                    None => self.refund(i, charged, tokens),
                }
                let n = n.ok_or(status::INTERNAL)?;
                if let (Some(started), Some(s)) = (started, &mut self.slots[i]) {
                    s.session = Some(started.session);
                    s.session_model = model;
                    s.session_new = max_new;
                    s.session_charged = charged;
                    s.session_seen = uptime();
                    s.session_out.clear();
                }
                Ok(n)
            }
            Request::Next => {
                let session = session.ok_or(NO_SESSION)?;
                self.infer_health.ready()?;
                let n = self
                    .infer(&InferRequest::Next { session }, INFER_US, out)
                    .ok_or(status::INTERNAL)?;
                // Ended, or refused: the session is over either way.
                let tokens = Tokens::parse(&out[..n]);
                let more = tokens.is_some_and(|t| t.stop.is_none());
                if let (Some(t), Some(s)) = (tokens, &mut self.slots[i]) {
                    s.session_out.extend_from_slice(t.text);
                }
                if !more {
                    if let Some(s) = &mut self.slots[i] {
                        s.session = None;
                    }
                    self.session_ended(i, session);
                } else if let Some(s) = &mut self.slots[i] {
                    s.session_seen = uptime();
                }
                Ok(n)
            }
            Request::CancelInfer => {
                if session.is_none() {
                    return Err(NO_SESSION);
                }
                self.cancel_session(i);
                Ok(done(out))
            }
            Request::DataPut { name, len } => {
                let allowed = self.slots[i]
                    .as_ref()
                    .is_some_and(|s| s.grants.allows(&Permission::DataWrite, now));
                if !allowed {
                    return Err(status::NO_ACCESS);
                }
                self.store.health.ready()?;
                if len > agents::MAX_DATA {
                    return Err(status::TOO_LARGE);
                }
                if len as usize > buffer_len {
                    return Err(status::NO_BUFFER);
                }
                let mut bytes = alloc::vec![0u8; len as usize];
                if let Some(b) = buffer {
                    b.read_bytes(0, &mut bytes);
                }
                let agent = limits.entry.name;
                let path = data_path(agent, name);
                let write = Some(Permission::DataWrite);
                let budget = limits.entry.budget;
                // At most `MAX_FILES` files, whatever its budget: `data_kb`
                // counts bytes, so empty files were free (D-046, #212).
                let prefix = data_path(agent, b"");
                let names = self.store.list(&prefix).map_err(|_| status::INTERNAL)?;
                let new = !names
                    .iter()
                    .any(|n| n.strip_prefix(prefix.as_slice()) == Some(name));
                if new && names.len() >= agents::MAX_FILES {
                    self.charge(i, &budget, write, |_, _| Err(Over::Data))?;
                }
                if budget.data_kb != u32::MAX {
                    let (stored, old) = self.data_stored(agent, name)?;
                    let new = u64::from(len);
                    self.charge(i, &budget, write, |_, _| {
                        budgets::data_fits(&budget, stored, old, new)
                    })?;
                }
                let seq = self.intent(agent, id, action::DATA_WRITE, write, b"store", name)?;
                let written = self.store.write(&path, &bytes).is_ok();
                self.outcome(seq, agent, id, action::DATA_WRITE, written, name);
                if !written {
                    return Err(status::INTERNAL);
                }
                Ok(done(out))
            }
            Request::DataGet { name } => {
                let allowed = self.slots[i]
                    .as_ref()
                    .is_some_and(|s| s.grants.allows(&Permission::DataRead, now));
                if !allowed {
                    return Err(status::NO_ACCESS);
                }
                self.store.health.ready()?;
                let path = data_path(limits.entry.name, name);
                let bytes = self
                    .store
                    .read(&path)
                    .map_err(|_| status::INTERNAL)?
                    .ok_or(status::NOT_FOUND)?;
                if bytes.len() > buffer_len {
                    return Err(status::NO_BUFFER);
                }
                if let Some(b) = self.slots[i].as_ref().and_then(|s| s.buffer.as_ref()) {
                    b.write_bytes(0, &bytes);
                }
                out[0] = status::OK;
                out[1..5].copy_from_slice(&(bytes.len() as u32).to_le_bytes());
                Ok(5)
            }
            Request::Propose { file } => self.propose(i, id, &limits, file, now, out),
            Request::KnowledgePut { .. }
            | Request::Promote { .. }
            | Request::KnowledgeGet { .. }
            | Request::KnowledgeHistory { .. }
            | Request::KnowledgeQuery { .. } => self.knowledge(i, id, &limits, req, now, out),
            Request::SendTo { addr, port, len } => {
                let p = Permission::Net { addr, port };
                let allowed = self.slots[i]
                    .as_ref()
                    .is_some_and(|s| s.grants.allows(&p, now));
                if !allowed {
                    return Err(status::NO_ACCESS);
                }
                self.net_health.ready()?;
                if len > agents::MAX_DATAGRAM {
                    return Err(status::TOO_LARGE);
                }
                if len as usize > buffer_len {
                    return Err(status::NO_BUFFER);
                }
                let mut payload = alloc::vec![0u8; len as usize];
                if let Some(b) = buffer {
                    b.read_bytes(0, &mut payload);
                }
                let how = (action::NET_SEND, net::NAME, &b""[..]);
                self.send_datagram(i, id, &limits, addr, port, &payload, how)?;
                Ok(done(out))
            }
            Request::Request {
                route,
                path_len,
                body_len,
            } => self.https(i, id, &limits, route, (path_len, body_len), out),
            Request::ReceiveFrom => {
                // Only with a destination held (M3.4 review F1): else any
                // agent could make the runtime wait on the network service.
                let (net, sent) = self.slots[i].as_ref().map_or((false, false), |s| {
                    let net = s.grants.list().iter().any(|g| {
                        matches!(g.permission, Permission::Net { .. })
                            && g.until.is_none_or(|u| now < u)
                    });
                    (net, !s.peers.is_empty())
                });
                if !net {
                    return Err(status::NO_ACCESS);
                }
                if sent {
                    self.poll_net();
                }
                let s = self.slots[i].as_mut().ok_or(NO_SESSION)?;
                while !s.inbox.is_empty() {
                    let ((addr, port), bytes) = s.inbox.remove(0);
                    // Revoked or expired since it arrived: dropped.
                    if !s.grants.allows(&Permission::Net { addr, port }, now) {
                        continue;
                    }
                    let b = s.buffer.as_ref().filter(|b| b.len() >= bytes.len());
                    let b = b.ok_or(status::NO_BUFFER)?;
                    b.write_bytes(0, &bytes);
                    let len = bytes.len() as u32;
                    return agents::Datagram { addr, port, len }
                        .encode(out)
                        .ok_or(status::INTERNAL);
                }
                Err(status::NOT_FOUND)
            }
            Request::MessageSend { to, kind, len } => {
                let p = Permission::channel(to).ok_or(status::BAD_REQUEST)?;
                let allowed = self.slots[i]
                    .as_ref()
                    .is_some_and(|s| s.grants.allows(&p, now));
                if !allowed {
                    return Err(status::NO_ACCESS);
                }
                if len as usize > buffer_len {
                    return Err(status::NO_BUFFER);
                }
                // A full channel pauses the sender before anything is
                // charged (#383): held until the receiver acknowledges.
                let agent = limits.entry.name;
                match self.channels.has_room(&mut self.store, agent, to) {
                    Ok(true) => {}
                    Ok(false) => {
                        self.pausing = Some((Reason::Channel, Some(p)));
                        return Err(status::BUSY);
                    }
                    Err(_) => return Err(status::INTERNAL),
                }
                // Copied out first; never read by the runtime.
                let mut bytes = alloc::vec![0u8; len as usize];
                if let Some(b) = buffer {
                    b.read_bytes(0, &mut bytes);
                }
                let budget = limits.entry.budget;
                // Its place in the chain, set here (#381): past `depth`,
                // refused before anything is charged.
                let t = self.slots[i].as_ref().ok_or(NO_SESSION)?.chain.message();
                self.within_depth(i, &budget, Some(p), &t)?;
                self.charge(i, &budget, Some(p), |u, _| u.message(&budget))?;
                // Kind, length, and chain only: the content is never
                // recorded.
                let mut d = [[0u8; 20]; 2];
                let [k, l] = &mut d;
                let mut suffix = [0u8; trace::MAX_SUFFIX];
                let n = t.write(&mut suffix);
                let detail = [
                    &b"kind "[..],
                    decimal(u64::from(kind), k),
                    b" len ",
                    decimal(u64::from(len), l),
                    &suffix[..n],
                ]
                .concat();
                let seq = self.intent(agent, id, action::MESSAGE, Some(p), NAME, &detail)?;
                // One store commit: the record number is the message's
                // identity (#380); the intent's sequence is the cause of
                // what its receiver sends next (#381).
                let link = Link {
                    trace: t,
                    sequence: seq,
                };
                let sent = self
                    .channels
                    .send(&mut self.store, agent, to, kind, link, &bytes);
                self.outcome(seq, agent, id, action::MESSAGE, sent.is_ok(), &detail);
                match sent {
                    Ok(_) => Ok(done(out)),
                    Err(channels::Error::Full) => Err(status::BUSY),
                    Err(_) => Err(status::INTERNAL),
                }
            }
            Request::Subtask {
                worker,
                input_len,
                delegate,
            } => {
                let agent = limits.entry.name;
                let entry = |n: &[u8]| {
                    self.agents
                        .iter()
                        .find(|l| l.entry.name == n)
                        .map(|l| l.entry)
                };
                if groups::assigning(self.groups, entry, agent, worker).is_none() {
                    self.note(i, refusal::NOT_IN_GROUP, None);
                    return Err(status::NO_ACCESS);
                }
                if self.limits(worker).is_none() {
                    return Err(status::NOT_FOUND);
                }
                // Only what the supervisor holds now (#135); its deadline
                // is checked again when each attempt starts.
                let Some(held) = self.slots[i].as_ref().map(|s| &s.grants) else {
                    return Err(status::INTERNAL);
                };
                let delegated: Vec<Permission> = match groups::delegable(held, delegate.iter(), now)
                {
                    Ok(d) => d.into_iter().map(|(p, _)| p).collect(),
                    Err(p) => {
                        self.note(i, refusal::NO_GRANT, Some(p));
                        return Err(status::NO_ACCESS);
                    }
                };
                if self.tasks.children(id) >= MAX_GOAL_SUBTASKS {
                    self.note(i, refusal::OVER_SUBTASKS, None);
                    return Err(status::OVER_LIMIT);
                }
                if self.tasks.open_children(id) >= MAX_SUBTASKS {
                    return Err(status::BUSY);
                }
                if input_len as usize > buffer_len {
                    self.note(i, refusal::MALFORMED, None);
                    return Err(status::NO_BUFFER);
                }
                let mut input = alloc::vec![0u8; input_len as usize];
                if let Some(b) = buffer {
                    b.read_bytes(0, &mut input);
                }
                // One deeper in the supervisor's chain (#381).
                let t = self.slots[i].as_ref().ok_or(NO_SESSION)?.chain.subtask();
                self.within_depth(i, &limits.entry.budget, None, &t)?;
                let mut suffix = [0u8; trace::MAX_SUFFIX];
                let n = t.write(&mut suffix);
                let suffix = &suffix[..n];
                let seq = self.intent(
                    agent,
                    id,
                    action::SUBMIT,
                    None,
                    NAME,
                    &[worker, suffix].concat(),
                )?;
                let submitted = self.tasks.submit_child(
                    &mut self.store,
                    worker,
                    (id, t.depth),
                    &input,
                    &delegated,
                );
                let mut d = [0u8; 20];
                let detail = match &submitted {
                    Ok(task) => [worker, b" ", decimal(u64::from(*task), &mut d), suffix].concat(),
                    Err(_) => [worker, suffix].concat(),
                };
                self.outcome(seq, agent, id, action::SUBMIT, submitted.is_ok(), &detail);
                let t = submitted.map_err(store_error)?;
                agents::submitted(t, out).ok_or(status::INTERNAL)
            }
            Request::SubtaskStatus { task } => {
                let t = self
                    .tasks
                    .find(task)
                    .map(|j| &self.tasks.list[j])
                    .filter(|t| t.parent == id)
                    .ok_or(NO_SESSION)?;
                if t.result.len() > buffer_len {
                    return Err(status::NO_BUFFER);
                }
                if let Some(b) = buffer {
                    b.write_bytes(0, &t.result);
                }
                TaskStatus {
                    state: t.state,
                    attempts: t.attempts,
                    result_len: t.result.len() as u32,
                }
                .encode(out)
                .ok_or(status::INTERNAL)
            }
            Request::MessageReceive => {
                if buffer_len < agents::MAX_MESSAGE as usize {
                    return Err(status::NO_BUFFER);
                }
                // Kept until acknowledged (#380).
                let m = self
                    .channels
                    .receive(limits.entry.name)
                    .ok_or(status::NOT_FOUND)?;
                if let Some(s) = self.slots[i].as_mut() {
                    // The receiver's chain follows the message's (#381).
                    s.chain
                        .received(m.link.map(|l| l.trace.depth), m.link.map(|l| l.sequence));
                    if let Some(b) = s.buffer.as_ref() {
                        b.write_bytes(0, &m.bytes);
                    }
                }
                agents::Message {
                    from: &m.from,
                    kind: m.kind,
                    len: m.bytes.len() as u32,
                    number: m.number,
                }
                .encode(out)
                .ok_or(status::INTERNAL)
            }
            // Its own channels only, so no permission (#380); no audit
            // record: the `ack` file is the state (tenants.md, question 5).
            Request::MessageAck { from, number } => {
                let to = limits.entry.name;
                match self.channels.ack(&mut self.store, from, to, number) {
                    Ok(()) => {
                        // A sender paused on a full channel tries again now
                        // (#383).
                        self.wake_channels();
                        Ok(done(out))
                    }
                    Err(channels::Error::Past) => Err(status::BAD_REQUEST),
                    Err(_) => Err(status::INTERNAL),
                }
            }
            Request::Tool {
                call_at,
                call_len,
                result_at,
            } => {
                let (at, n) = (call_at as usize, usize::from(call_len));
                if at.checked_add(n).is_none_or(|end| end > buffer_len) {
                    self.note(i, refusal::MALFORMED, None);
                    return Err(status::NO_BUFFER);
                }
                // Copied out first: the agent may change its buffer meanwhile.
                let mut text = [0u8; tool::MAX_CALL];
                if let Some(b) = buffer {
                    b.read_bytes(at, &mut text[..n]);
                }
                let mut scratch = [0u8; tool::MAX_CALL];
                let planned = match tools::plan(&text[..n], limits.tools, &mut scratch) {
                    Ok(p) => p,
                    Err(tools::Refused::NotListed) => {
                        self.note(i, refusal::TOOL_NOT_LISTED, None);
                        return Err(status::NO_ACCESS);
                    }
                    Err(_) => {
                        self.note(i, refusal::TOOL_MALFORMED, None);
                        return Err(status::BAD_REQUEST);
                    }
                };
                let p = planned.permission;
                let granted = self.slots[i]
                    .as_ref()
                    .is_some_and(|s| s.grants.allows(&p, now));
                if !granted {
                    // Revoked or expired while the user was asked, or
                    // since: that call ends.
                    self.drop_confirm(i, &p);
                    self.note(i, refusal::NO_GRANT, Some(p));
                    return Err(status::NO_ACCESS);
                }
                if tools::sensitive(planned.tool) {
                    let data = planned.data.to_vec();
                    return self.confirmed_send(i, id, &limits, p, &data, out);
                }
                self.read_file(i, id, &limits, p, result_at, out)
            }
            Request::Info => self.info(out).ok_or(status::INTERNAL),
            Request::Ask { permission, for_ms } => {
                let asked = self.ask(i, id, limits.entry, permission, for_ms);
                if asked == Asked::Refused && !askable(limits.entry, &permission) {
                    self.note(i, refusal::NOT_ASKABLE, Some(permission));
                }
                asked.encode(out).ok_or(status::INTERNAL)
            }
            Request::Revoke { .. }
            | Request::Answer { .. }
            | Request::Usage
            | Request::Policy
            | Request::Bind
            | Request::StopGuest { .. } => Err(status::NO_ACCESS),
            Request::Submit { .. }
            | Request::Status { .. }
            | Request::Cancel { .. }
            | Request::Forget { .. } => Err(status::NO_ACCESS),
            Request::Attach { .. } => Err(status::BAD_REQUEST),
        }
    }

    /// One datagram from slot `i` on task `id` to `addr:port`, its grant
    /// already checked: charged, audited as `how` (action, service,
    /// detail), and sent on the runtime's port (`SEND_TO`, #109, and the
    /// `send` tool, #128).
    /// `PROPOSE` (#165): slot `i`'s file `file` copied, audited first, to
    /// `system/incoming/<agent>-<n>`; the reply `[OK, n]`.
    fn propose(
        &mut self,
        i: usize,
        id: u32,
        limits: &Limits,
        file: &[u8],
        now: u64,
        out: &mut [u8; 256],
    ) -> Result<usize, u8> {
        let p = Permission::UpdatePropose;
        let allowed = (self.slots[i].as_ref()).is_some_and(|s| s.grants.allows(&p, now));
        if !allowed {
            return Err(status::NO_ACCESS);
        }
        self.store.health.ready()?;
        let incoming = self.incoming.as_mut().ok_or(status::INTERNAL)?;
        incoming.health.ready()?;
        let waiting = incoming.list(b"").map_err(|_| status::INTERNAL)?;
        // The policy bundle is not a proposed image (#343).
        let images = waiting
            .iter()
            .filter(|n| pharos_programs::system::is_image(n));
        if images.count() >= pharos_programs::system::MAX_PROPOSED {
            return Err(status::OVER_LIMIT);
        }
        let agent = limits.entry.name;
        // The first free `<agent>-<n>`, a valid name for `trust` to show.
        let mut d = [0u8; 20];
        let (n, name) = (1..=pharos_programs::system::MAX_PROPOSED as u64)
            .map(|n| (n, [agent, b"-", decimal(n, &mut d)].concat()))
            .find(|(_, name)| !waiting.contains(name))
            .ok_or(status::OVER_LIMIT)?;
        if !trust::valid_name(&name) {
            return Err(status::BAD_REQUEST);
        }
        let bytes = (self.store.read(&data_path(agent, file)))
            .map_err(|_| status::INTERNAL)?
            .ok_or(status::NOT_FOUND)?;
        let detail = [&b"propose "[..], file, b" as ", &name].concat();
        let detail = &detail[..detail.len().min(audit::MAX_DETAIL)];
        let seq = self.intent(agent, id, action::SYSTEM, Some(p), b"store", detail)?;
        let written = (self.incoming.as_mut()).is_some_and(|s| s.write(&name, &bytes).is_ok());
        self.outcome(seq, agent, id, action::SYSTEM, written, detail);
        if !written {
            return Err(status::INTERNAL);
        }
        out[0] = status::OK;
        out[1] = n as u8;
        Ok(2)
    }

    /// A knowledge request from slot `i`, task `id` (#144).
    fn knowledge(
        &mut self,
        i: usize,
        id: u32,
        limits: &Limits,
        req: Request<'_>,
        now: u64,
        out: &mut [u8; 256],
    ) -> Result<usize, u8> {
        let slot = self.slots[i].as_ref().ok_or(NO_SESSION)?;
        // Taken now, so a revocation holds from the next request.
        let readable = slot.grants.readable(now);
        let buffer_len = slot.buffer.as_ref().map_or(0, Mapped::len);
        let (req, scope, page) = match req {
            Request::KnowledgePut { len } => {
                return self.knowledge_put(i, id, limits, len, None, readable, now, out);
            }
            Request::Promote { file, len } => {
                return self.knowledge_put(i, id, limits, len, Some(file), readable, now, out);
            }
            Request::KnowledgeGet {
                scope,
                key,
                version,
            } => {
                let req = KnowledgeRequest::Get {
                    scope,
                    key,
                    version,
                    readable,
                };
                (req, scope, None)
            }
            Request::KnowledgeHistory { scope, key, from } => {
                let req = KnowledgeRequest::History {
                    scope,
                    key,
                    from,
                    readable,
                };
                (req, scope, Some(false))
            }
            Request::KnowledgeQuery { scope, tag, start } => {
                let req = KnowledgeRequest::Query {
                    scope,
                    tag,
                    start,
                    readable,
                };
                (req, scope, Some(true))
            }
            _ => return Err(status::INTERNAL),
        };
        if readable & 1 << scope == 0 {
            return Err(status::NO_ACCESS);
        }
        let k = self.knowledge.as_ref().ok_or(status::INTERNAL)?;
        k.health.ready()?;
        let n = k.call(&req, out)?;
        if out[0] != status::OK {
            return Ok(n);
        }
        // Exactly what the service wrote: never bytes left from an
        // earlier answer, perhaps for another agent.
        let len = match (page, &out[..n]) {
            (None, [_, _, a, b, c, d]) => u32::from_le_bytes([*a, *b, *c, *d]) as usize,
            (Some(query), [_, count, _]) => {
                let mut bytes = alloc::vec![0u8; knowledge::MAX_PAGE_BYTES.min(k.buffer.len())];
                k.buffer.read_bytes(0, &mut bytes);
                knowledge::page_len(&bytes, *count, query).ok_or(status::INTERNAL)?
            }
            _ => return Err(status::INTERNAL),
        };
        if len > k.buffer.len() {
            return Err(status::INTERNAL);
        }
        if len > buffer_len {
            return Err(status::NO_BUFFER);
        }
        let mut bytes = alloc::vec![0u8; len];
        k.buffer.read_bytes(0, &mut bytes);
        if let Some(b) = self.slots[i].as_ref().and_then(|s| s.buffer.as_ref()) {
            b.write_bytes(0, &bytes);
        }
        Ok(n)
    }

    /// `KNOWLEDGE_PUT` (#144): the put in the agent's buffer, with the
    /// runtime's author, source, and readable scopes; audited first. With
    /// `file`, `PROMOTE` (#145): that file of the agent's, read by the
    /// runtime, is the content.
    #[allow(clippy::too_many_arguments)]
    fn knowledge_put(
        &mut self,
        i: usize,
        id: u32,
        limits: &Limits,
        len: u16,
        file: Option<&[u8]>,
        readable: u8,
        now: u64,
        out: &mut [u8; 256],
    ) -> Result<usize, u8> {
        let len = usize::from(len);
        let buffer = self.slots[i].as_ref().and_then(|s| s.buffer.as_ref());
        if len > knowledge::MAX_RECORD || len > buffer.map_or(0, Mapped::len) {
            self.note(i, refusal::MALFORMED, None);
            return Err(status::TOO_LARGE);
        }
        // Copied out first: the agent may change its buffer meanwhile.
        let mut body = alloc::vec![0u8; len];
        if let Some(b) = buffer {
            b.read_bytes(0, &mut body);
        }
        let Some(put) = Put::parse(&body) else {
            self.note(i, refusal::MALFORMED, None);
            return Err(status::BAD_REQUEST);
        };
        let scope = knowledge::SCOPES[usize::from(put.scope)];
        let p = Permission::knowledge(scope, true).ok_or(status::INTERNAL)?;
        let allowed = self.slots[i]
            .as_ref()
            .is_some_and(|s| s.grants.allows(&p, now));
        if !allowed {
            self.note(i, refusal::NO_GRANT, Some(p));
            return Err(status::NO_ACCESS);
        }
        self.knowledge
            .as_ref()
            .ok_or(status::INTERNAL)?
            .health
            .ready()?;
        let agent = limits.entry.name;
        // A promotion: a claim whose content is the file, never the
        // agent's own bytes.
        let mut promoted = Vec::new();
        if let Some(f) = file {
            if put.kind != knowledge::Kind::Claim || !put.content.is_empty() {
                self.note(i, refusal::MALFORMED, None);
                return Err(status::BAD_REQUEST);
            }
            let readable_data = self.slots[i]
                .as_ref()
                .is_some_and(|s| s.grants.allows(&Permission::DataRead, now));
            if !readable_data {
                self.note(i, refusal::NO_GRANT, Some(Permission::DataRead));
                return Err(status::NO_ACCESS);
            }
            self.store.health.ready()?;
            promoted = (self.store.read(&data_path(agent, f)))
                .map_err(|_| status::INTERNAL)?
                .ok_or(status::NOT_FOUND)?;
            if promoted.len() > knowledge::MAX_CONTENT {
                self.note(i, refusal::MALFORMED, None);
                return Err(status::TOO_LARGE);
            }
        }
        let budget = limits.entry.budget;
        self.charge(i, &budget, Some(p), |u, _| u.knowledge(&budget))?;
        let put = Put {
            author: Author::Agent {
                name: agent,
                task: id,
            },
            source: file.map_or(Source::Written, Source::Promoted),
            readable,
            content: if file.is_some() {
                &promoted
            } else {
                put.content
            },
            ..put
        };
        let mut record = alloc::vec![0u8; knowledge::MAX_RECORD];
        let n = put.encode(&mut record).ok_or(status::BAD_REQUEST)?;
        // The key, what it replaces, the kind, and the length: never the
        // content.
        let mut d = [[0u8; 20]; 2];
        let [a, b] = &mut d;
        let kind: &[u8] = match put.kind {
            knowledge::Kind::Claim => b" claim ",
            knowledge::Kind::Retraction => b" retraction ",
        };
        let replaces = decimal(u64::from(put.replaces), a);
        let size = decimal(put.content.len() as u64, b);
        let detail = match file {
            Some(f) => [&b"promote "[..], f].concat(),
            None => [put.key, b" replaces ", replaces, kind, size, b" bytes"].concat(),
        };
        let detail = &detail[..detail.len().min(audit::MAX_DETAIL)];
        let seq = self.intent(
            agent,
            id,
            action::KNOWLEDGE,
            Some(p),
            knowledge::NAME,
            detail,
        )?;
        let k = self.knowledge.as_ref().ok_or(status::INTERNAL)?;
        k.buffer.write_bytes(0, &record[..n]);
        let r = k.call(&KnowledgeRequest::Put { len: n as u16 }, out);
        let version = match (r, &out[..]) {
            (Ok(5), [status::OK, v0, v1, v2, v3, ..]) => {
                Some(u32::from_le_bytes([*v0, *v1, *v2, *v3]))
            }
            _ => None,
        };
        let mut v = [0u8; 20];
        let ended: Vec<u8> = match version {
            Some(n) => [&b"version "[..], decimal(u64::from(n), &mut v)].concat(),
            None => [&b"status "[..], decimal(u64::from(out[0]), &mut v)].concat(),
        };
        self.outcome(seq, agent, id, action::KNOWLEDGE, version.is_some(), &ended);
        r
    }

    #[allow(clippy::too_many_arguments)]
    fn send_datagram(
        &mut self,
        i: usize,
        id: u32,
        limits: &Limits,
        addr: [u8; 4],
        port: u16,
        payload: &[u8],
        how: (u8, &[u8], &[u8]),
    ) -> Result<(), u8> {
        let p = Permission::Net { addr, port };
        let req = NetRequest::Send {
            ip: addr,
            port,
            payload,
        };
        let mut msg = [0u8; 256];
        let n = net::encode(&req, &mut msg).ok_or(status::INTERNAL)?;
        let now = uptime();
        let agent = limits.entry.name;
        let budget = limits.entry.budget;
        let len = payload.len() as u64;
        self.charge(i, &budget, Some(p), |u, g| u.send(&budget, g, now, len))?;
        let (act, service, detail) = how;
        let seq = self.intent(agent, id, act, Some(p), service, detail)?;
        // The request is sent from the reply buffer too.
        let mut reply = [0u8; 256];
        let code = match self
            .net_health
            .call(NET, &msg[..n], self.reply, &mut reply, NET_US)
        {
            Ok(Received::Message { len, .. }) if len >= 1 => reply[0],
            _ => status::INTERNAL,
        };
        self.outcome(seq, agent, id, act, code == net::OK, detail);
        if code != net::OK {
            return Err(code);
        }
        if let Some(s) = self.slots[i].as_mut()
            && !s.peers.contains(&(addr, port))
        {
            s.peers.push((addr, port));
        }
        Ok(())
    }

    /// `REQUEST` (#282) for slot `i` on task `id`: the path and the body
    /// at the start of its buffer to the gateway on `route`, the answer
    /// back into its buffer. The reply is the gateway's.
    fn https(
        &mut self,
        i: usize,
        id: u32,
        limits: &Limits,
        route: &[u8],
        (path_len, body_len): (u16, u32),
        out: &mut [u8; 256],
    ) -> Result<usize, u8> {
        let now = uptime();
        let p = Permission::https(route).ok_or(status::BAD_REQUEST)?;
        let allowed = self.slots[i]
            .as_ref()
            .is_some_and(|s| s.grants.allows(&p, now));
        if !allowed {
            return Err(status::NO_ACCESS);
        }
        let gw = self.https.as_ref().ok_or(status::INTERNAL)?;
        gw.health.ready()?;
        let room = gw.buffer.len();
        let len = usize::from(path_len) + body_len as usize;
        let agent_buffer = self.slots[i].as_ref().and_then(|s| s.buffer.as_ref());
        let agent_len = agent_buffer.map_or(0, Mapped::len);
        if len > agent_len || len > room {
            return Err(status::NO_BUFFER);
        }
        let mut bytes = alloc::vec![0u8; len];
        if let Some(b) = agent_buffer {
            b.read_bytes(0, &mut bytes);
        }
        // A marked route, or one its manifest marks higher (#326): its
        // bytes approved first, as `send`'s are; the gateway checks again.
        let raise = (limits.https[..limits.https_count].iter())
            .position(|n| *n == route)
            .map_or(0, |k| limits.https_approve[k]);
        let (mark, keys) = self.route_mark(route, &bytes, path_len)?;
        let keyed = keys & gateway::KEYED != 0;
        let need = mark.max(raise);
        let (target, body) = bytes.split_at(usize::from(path_len));
        let approved = pharos_programs::gateway::approved_bytes(route, target, body);
        // Its idempotency key (#382, tenants.md), on a marked or keyed
        // route: begun in the task file before it is sent, so a request
        // whose outcome is unknown is not sent again unless a person
        // approves the retry, one at least even on an unmarked route.
        let key =
            (need > 0 || keyed).then(|| pharos_programs::gateway::key(self.tenant, id, &approved));
        let t = self.tasks.find(id).ok_or(status::INTERNAL)?;
        let retry = key.is_some_and(|k| self.tasks.runtime_begun(t, &k));
        match pharos_programs::gateway::ask_first(need, keyed, retry) {
            // Asked, or still waiting: not sent, and the agent learns why
            // by repeating it.
            Some((trust::Kind::Retry, n)) => {
                let kind = pharos_programs::gateway::retry_kind(keys & gateway::KEY_SENT != 0);
                let asked = self.approved_call(i, id, limits, p, kind, n, approved);
                pharos_programs::gateway::retry_answer(asked)?;
            }
            Some((kind, n)) => self.approved_call(i, id, limits, p, kind, n, approved)?,
            None => {}
        }
        if let Some(k) = key.filter(|_| !retry) {
            match self.tasks.begin_runtime(&mut self.store, t, k) {
                Ok(()) => {}
                Err(tasks::Error::TooLarge) => return Err(status::OVER_LIMIT),
                Err(e) => return Err(store_error(e)),
            }
        }
        // Not sent after all: a key begun for it ends (a retry's stays, as
        // the earlier request's outcome is still unknown).
        let unsent = |rt: &mut Self, e: u8| {
            if let Some(k) = key.filter(|_| !retry) {
                let _ = rt.tasks.end_runtime(&mut rt.store, t, &k);
            }
            e
        };
        let agent = limits.entry.name;
        let budget = limits.entry.budget;
        let charged = self.charge(i, &budget, Some(p), |u, g| {
            u.send(&budget, g, now, len as u64)
        });
        if let Err(e) = charged {
            return Err(unsent(self, e));
        }
        let detail = pharos_programs::gateway::runtime_intent_detail(route, key.as_ref());
        let seq = match self.intent(agent, id, action::HTTPS, Some(p), gateway::NAME, &detail) {
            Ok(seq) => seq,
            Err(e) => return Err(unsent(self, e)),
        };
        let gw = self.https.as_ref().ok_or(status::INTERNAL)?;
        gw.buffer.write_bytes(0, &bytes);
        let req = GatewayRequest::Request {
            route,
            path_len,
            body_len,
            key,
        };
        let mut msg = [0u8; 64];
        let n = gateway::encode(&req, &mut msg).ok_or(status::INTERNAL)?;
        let mut reply = [0u8; 256];
        let ask = |reply: &mut [u8; 256]| match gw.health.call(
            GATEWAY,
            &msg[..n],
            gw.reply,
            reply,
            GATEWAY_US,
        ) {
            Ok(Received::Message { len, .. }) => Answered::parse(&reply[..len.min(256)]),
            _ => None,
        };
        let mut answered = ask(&mut reply);
        // A restarted gateway has no buffer of ours (M6.2 review): attach
        // it again and ask once more. The path and body are still in it,
        // as the gateway read nothing.
        if answered.is_some_and(|a| a.status == gateway::NO_BUFFER) && gw.attach() {
            answered = ask(&mut reply);
        }
        // No answer within the wait: the outcome is unknown (#375).
        let a = answered.unwrap_or_else(pharos_programs::gateway::unanswered);
        let back = usize::from(a.type_len) + a.answer_len as usize;
        let fits = a.status == gateway::OK && back <= agent_len && back <= room;
        let mut answer = alloc::vec![0u8; if fits { back } else { 0 }];
        gw.buffer.read_bytes(0, &mut answer);
        // `status <s> [sent][ unknown]`: a request the server may have
        // acted on is marked, its answer failed or not (#293, M6.2 review
        // R-11), and one with no answer from the server is unknown (#382).
        let detail = pharos_programs::gateway::runtime_outcome_detail(&a);
        self.outcome(seq, agent, id, action::HTTPS, fits, &detail);
        // An answer from the server ends its key; an unknown outcome keeps
        // it begun (#382). A store that does not take the removal leaves
        // it begun: a later repeat asks a person, never sends unasked.
        if let Some(k) = key
            && !pharos_programs::gateway::keeps(&a, retry)
        {
            let _ = self.tasks.end_runtime(&mut self.store, t, &k);
        }
        if a.status == gateway::OK && !fits {
            return Err(status::NO_BUFFER);
        }
        if let Some(b) = self.slots[i].as_ref().and_then(|s| s.buffer.as_ref()) {
            b.write_bytes(0, &answer);
        }
        if let Some(s) = self.slots[i].as_mut() {
            s.usage.received(back as u64);
        }
        out[..Answered::LEN].copy_from_slice(&a.encode());
        Ok(Answered::LEN)
    }

    /// How many people approve a request on `route` (#326), and whether
    /// its requests are keyed (#382): the gateway's `MARK`. No answer in
    /// [`MARK_US`] is `BUSY`: the request would not be served either.
    fn route_mark(&self, route: &[u8], bytes: &[u8], path_len: u16) -> Result<(u8, u8), u8> {
        let gw = self.https.as_ref().ok_or(status::INTERNAL)?;
        // The request goes in our buffer first: the gateway checks it as
        // `REQUEST` would, so no one approves one it refuses (#332).
        gw.buffer.write_bytes(0, bytes);
        let req = GatewayRequest::Mark {
            route,
            path_len,
            body_len: (bytes.len() - usize::from(path_len)) as u32,
        };
        let mut msg = [0u8; 64];
        let n = gateway::encode(&req, &mut msg).ok_or(status::INTERNAL)?;
        let ask = || {
            let mut reply = [0u8; 256];
            match gw
                .health
                .call(GATEWAY, &msg[..n], gw.reply, &mut reply, MARK_US)
            {
                Ok(Received::Message { len: 3, .. }) if reply[0] == gateway::OK => {
                    Ok((reply[1].min(trust::MAX_APPROVERS), reply[2]))
                }
                Ok(Received::Message { len: 1, .. }) => Err(reply[0]),
                _ => Err(status::BUSY),
            }
        };
        match ask() {
            // A restarted gateway has no buffer of ours: attach it again.
            Err(gateway::NO_BUFFER) if gw.attach() => ask(),
            other => other,
        }
    }

    /// `read_file` (#127) for slot `i` on task `id`, its `file` permission
    /// `p` already checked: the file into the agent's buffer at
    /// `result_at`, charged to `file_kb` and audited first.
    fn read_file(
        &mut self,
        i: usize,
        id: u32,
        limits: &Limits,
        p: Permission,
        result_at: u32,
        out: &mut [u8; 256],
    ) -> Result<usize, u8> {
        let name = p.file_name().ok_or(status::INTERNAL)?;
        let files = self.files.as_ref().ok_or(status::NOT_FOUND)?;
        files.health.ready()?;
        let size = files
            .stat(name)
            .map_err(|_| status::INTERNAL)?
            .ok_or(status::NOT_FOUND)?;
        if size > FILES_BUFFER {
            return Err(status::TOO_LARGE);
        }
        let buffer_len = self.slots[i]
            .as_ref()
            .and_then(|s| s.buffer.as_ref())
            .map_or(0, Mapped::len);
        if (result_at as u64).saturating_add(size) > buffer_len as u64 {
            return Err(status::NO_BUFFER);
        }
        let budget = limits.entry.budget;
        self.charge(i, &budget, Some(p), |u, _| u.read_file(&budget, size))?;
        let agent = limits.entry.name;
        let seq = self.intent(agent, id, action::TOOL, Some(p), b"files", b"read_file")?;
        let bytes = self
            .files
            .as_mut()
            .and_then(|f| f.read(name).ok().flatten());
        self.outcome(seq, agent, id, action::TOOL, bytes.is_some(), b"read_file");
        let bytes = bytes.ok_or(status::INTERNAL)?;
        if let Some(b) = self.slots[i].as_ref().and_then(|s| s.buffer.as_ref()) {
            // The size was checked; a file replaced since would not fit.
            if result_at as usize + bytes.len() > b.len() {
                return Err(status::INTERNAL);
            }
            b.write_bytes(result_at as usize, &bytes);
        }
        out[0] = status::OK;
        out[1..5].copy_from_slice(&(bytes.len() as u32).to_le_bytes());
        Ok(5)
    }

    /// Takes the datagrams waiting at the network service and keeps each
    /// for every agent that sent to its source (`RECEIVE_FROM` checks the
    /// grant when the agent takes it).
    fn poll_net(&mut self) {
        // The service keeps at most four for us.
        for _ in 0..4 {
            let mut msg = [0u8; 2];
            let Some(poll) = net::encode(&NetRequest::Poll, &mut msg) else {
                return;
            };
            let mut out = [0u8; 256];
            let len = match self
                .net_health
                .call(NET, &msg[..poll], self.reply, &mut out, NET_US)
            {
                Ok(Received::Message { len, .. }) => len.min(256),
                _ => return,
            };
            let Some((addr, port, payload)) = net::parse_datagram(&out[..len]) else {
                return;
            };
            for s in self.slots.iter_mut().flatten() {
                if s.peers.contains(&(addr, port)) {
                    if s.inbox.len() == MAX_INBOX {
                        s.inbox.remove(0);
                    }
                    s.inbox.push(((addr, port), payload.to_vec()));
                }
            }
        }
    }

    /// Appends `e` to the audit trail; its sequence number if stored.
    fn audit(&self, e: &Record<'_>) -> Option<u64> {
        let mut msg = [0u8; 256];
        let n = audit::encode(&audit::Request::Append(*e), &mut msg)?;
        let mut out = [0u8; 256];
        match self
            .audit_health
            .call(AUDIT, &msg[..n], self.reply, &mut out, AUDIT_US)
        {
            Ok(Received::Message { len: 9, .. }) if out[0] == status::OK => Some(u64_at(&out, 1)),
            _ => None,
        }
    }

    /// The attempt task `id` is on.
    fn attempt(&self, id: u32) -> u8 {
        self.tasks
            .find(id)
            .map_or(0, |t| self.tasks.list[t].attempts)
    }

    /// Records an `INTENT` for `act` by `actor` on `task`; its sequence
    /// number, or `NO_AUDIT` (the action must not happen).
    fn intent(
        &self,
        actor: &[u8],
        task: u32,
        act: u8,
        permission: Option<Permission>,
        service: &[u8],
        detail: &[u8],
    ) -> Result<u64, u8> {
        self.audit(&Record {
            kind: Kind::Intent,
            refers: 0,
            actor,
            task,
            attempt: self.attempt(task),
            action: act,
            permission,
            service,
            outcome: outcome::NONE,
            detail,
        })
        .ok_or(NO_AUDIT)
    }

    /// The `OUTCOME` of intent `seq` (best effort: the action happened).
    fn outcome(&self, seq: u64, actor: &[u8], task: u32, act: u8, ok: bool, detail: &[u8]) {
        self.audit(&Record {
            kind: Kind::Outcome,
            refers: seq,
            actor,
            task,
            attempt: self.attempt(task),
            action: act,
            permission: None,
            service: b"",
            outcome: if ok { outcome::OK } else { outcome::FAILED },
            detail,
        });
    }

    /// An event about `task`'s `permission`; true if recorded.
    /// The `start` record of task `task`'s attempt (#311): its owner, or
    /// why it was refused.
    fn start_event(&self, actor: &[u8], task: u32, result: u8, detail: &[u8]) -> bool {
        self.audit(&Record {
            kind: Kind::Event,
            refers: 0,
            actor,
            task,
            attempt: self.attempt(task),
            action: action::START,
            permission: None,
            service: b"",
            outcome: result,
            detail,
        })
        .is_some()
    }

    fn permission_event(
        &self,
        actor: &[u8],
        task: u32,
        act: u8,
        permission: Permission,
        result: u8,
        detail: &[u8],
    ) -> bool {
        self.audit(&Record {
            kind: Kind::Event,
            refers: 0,
            actor,
            task,
            attempt: self.attempt(task),
            action: act,
            permission: Some(permission),
            service: b"",
            outcome: result,
            detail,
        })
        .is_some()
    }

    /// Counts a refused request from slot `i`; the first of its `kind` this
    /// attempt is recorded (best effort, as other refusals).
    fn note(&mut self, i: usize, kind: u32, p: Option<Permission>) {
        let why: &[u8] = match kind {
            refusal::MALFORMED => b"malformed",
            refusal::NO_GRANT => b"no grant",
            refusal::NOT_FOR_AGENTS => b"not for agents",
            refusal::NOT_ASKABLE => b"not askable",
            refusal::OVER_TOKENS => b"over tokens",
            refusal::OVER_NET_SENDS => b"over net sends",
            refusal::OVER_NET_BYTES => b"over net bytes",
            refusal::OVER_DATA => b"over data",
            refusal::OVER_GROUP_TOKENS => b"over group tokens",
            refusal::OVER_GROUP_NET => b"over group net",
            refusal::TOOL_MALFORMED => b"tool malformed",
            refusal::TOOL_NOT_LISTED => b"tool not listed",
            refusal::OVER_FILES => b"over files",
            refusal::OVER_MESSAGES => b"over messages",
            refusal::OVER_SUBTASKS => b"over subtasks",
            refusal::OVER_KNOWLEDGE => b"over knowledge",
            refusal::NOT_PASSED => b"not passed",
            refusal::OVER_DEPTH => b"over depth",
            _ => b"not in group",
        };
        self.note_as(i, kind, p, why);
    }

    /// [`Self::note`], recorded with `detail`.
    fn note_as(&mut self, i: usize, kind: u32, p: Option<Permission>, detail: &[u8]) {
        let Some(s) = self.slots[i].as_mut() else {
            return;
        };
        s.refused = s.refused.saturating_add(1);
        if s.noted & kind != 0 {
            return;
        }
        s.noted |= kind;
        let task = s.task;
        let agent = self.agent_of(task);
        self.refusal_event(&agent, task, p, detail);
    }

    /// Checks a message or subtask of slot `i` at `trace` against the
    /// attempt's `depth` (#381): past it, refused with `OVER_LIMIT` and
    /// noted as `over depth` with the trace refused.
    fn within_depth(
        &mut self,
        i: usize,
        budget: &Budget,
        p: Option<Permission>,
        t: &Trace,
    ) -> Result<(), u8> {
        if chain::within(t, budget).is_ok() {
            return Ok(());
        }
        let mut suffix = [0u8; trace::MAX_SUFFIX];
        let n = t.write(&mut suffix);
        let detail = [&b"over depth"[..], &suffix[..n]].concat();
        self.note_as(i, refusal::OVER_DEPTH, p, &detail);
        Err(status::OVER_LIMIT)
    }

    /// Charges slot `i`'s attempt and its group with `f` (D-022, #116); over
    /// a budget, the request is refused with `OVER_LIMIT` and noted.
    fn charge(
        &mut self,
        i: usize,
        budget: &Budget,
        p: Option<Permission>,
        f: impl FnOnce(&mut Usage, Option<(&Group, &mut GroupUse)>) -> Result<(), Over>,
    ) -> Result<(), u8> {
        let g = self
            .groups
            .iter()
            .position(|g| !budget.group.is_empty() && g.name == budget.group);
        let groups = self.groups;
        let Some(s) = self.slots[i].as_mut() else {
            return Err(NO_SESSION);
        };
        let group = g.map(|g| (&groups[g], &mut self.group_use[g]));
        let Err(over) = f(&mut s.usage, group) else {
            return Ok(());
        };
        let kind = match over {
            Over::Tokens => refusal::OVER_TOKENS,
            Over::NetSends => refusal::OVER_NET_SENDS,
            Over::NetBytes => refusal::OVER_NET_BYTES,
            Over::Data => refusal::OVER_DATA,
            Over::GroupTokens => refusal::OVER_GROUP_TOKENS,
            Over::GroupNet => refusal::OVER_GROUP_NET,
            Over::Files => refusal::OVER_FILES,
            Over::Messages => refusal::OVER_MESSAGES,
            Over::Knowledge => refusal::OVER_KNOWLEDGE,
            Over::Depth => refusal::OVER_DEPTH,
        };
        self.note(i, kind, p);
        Err(status::OVER_LIMIT)
    }

    /// The bytes in agent `agent`'s files, and in `file` among them.
    fn data_stored(&mut self, agent: &[u8], file: &[u8]) -> Result<(u64, u64), u8> {
        let prefix = data_path(agent, b"");
        let names = self.store.list(&prefix).map_err(|_| status::INTERNAL)?;
        let (mut total, mut old) = (0, 0);
        for name in names {
            let size = self.store.size(&name).map_err(|_| status::INTERNAL)?;
            total += size;
            if name.strip_prefix(prefix.as_slice()) == Some(file) {
                old = size;
            }
        }
        Ok((total, old))
    }

    fn refusal_event(&self, actor: &[u8], task: u32, p: Option<Permission>, detail: &[u8]) {
        self.audit(&Record {
            kind: Kind::Event,
            refers: 0,
            actor,
            task,
            attempt: self.attempt(task),
            action: action::REFUSE,
            permission: p,
            service: b"",
            outcome: outcome::REFUSED,
            detail,
        });
    }

    /// The agent name of task `id`.
    /// The verifier of the coordinated group `entry` belongs to (#137).
    fn verifier(&self, entry: &Entry) -> Option<Verifier> {
        groups::verifier(self.groups, self.table, entry)
    }

    fn verify_event(&self, actor: &[u8], task: u32, how: u8, detail: &[u8]) -> Option<u64> {
        self.audit(&Record {
            kind: Kind::Event,
            refers: 0,
            actor,
            task,
            attempt: self.attempt(task),
            action: action::VERIFY,
            permission: None,
            service: b"",
            outcome: how,
            detail,
        })
    }

    /// What subtask `id` gets from its supervisor (#135): each delegated
    /// permission its parent's running attempt still holds at `now`, with
    /// that grant's deadline, and not revoked from `id`.
    fn delegated(&self, id: u32, now: u64) -> Vec<(Permission, Option<u64>)> {
        let Some(t) = self.tasks.find(id).map(|t| &self.tasks.list[t]) else {
            return Vec::new();
        };
        let held = self
            .slots
            .iter()
            .flatten()
            .find(|s| t.parent != 0 && s.task == t.parent);
        let revoked = |p: &Permission| {
            self.kept
                .revoked
                .iter()
                .any(|(r, q)| *r == id && (q.covers(p) || p.covers(q)))
        };
        let wanted = t.delegated.iter().copied().filter(|p| !revoked(p));
        groups::given(held.map(|s| &s.grants), wanted, now)
    }

    /// `from <supervisor> task <id>`: the detail of a grant or revocation
    /// that subtask `id` has from its supervisor.
    fn source(&self, id: u32) -> Vec<u8> {
        let parent = self.tasks.find(id).map_or(0, |t| self.tasks.list[t].parent);
        let mut d = [0u8; 20];
        let n = decimal(u64::from(parent), &mut d);
        [&b"from "[..], &self.agent_of(parent), b" task ", n].concat()
    }

    fn agent_of(&self, id: u32) -> Vec<u8> {
        self.tasks
            .find(id)
            .map_or_else(Vec::new, |t| self.tasks.list[t].agent.clone())
    }

    /// `REVOKE` from `trust`: takes `permission` from every task of agent
    /// `name` that may still run, its running attempt or the next one
    /// (#230), and from their running subtasks; ends a session opened with
    /// it, and tells `trust`.
    fn revoke(&mut self, name: &[u8], permission: Permission) {
        let mut outcome = trust::Outcome::NoAgent;
        let slots = &self.slots;
        let running = |id: u32| slots.iter().flatten().any(|s| s.task == id);
        for task in grants::revocable(&self.tasks, name, running) {
            if outcome == trust::Outcome::NoAgent {
                outcome = trust::Outcome::NotHeld;
            }
            let slot = (self.slots.iter()).position(|s| s.as_ref().is_some_and(|s| s.task == task));
            let held = match slot {
                Some(i) => self.take(i, permission, b"user"),
                None => self.take_next(task, permission),
            };
            if held {
                outcome = trust::Outcome::Revoked;
                // With its source (#135): from every running subtask it
                // was delegated to.
                for j in 0..SLOTS {
                    let Some(child) = self.slots[j].as_ref().map(|c| c.task) else {
                        continue;
                    };
                    let passed = self.tasks.find(child).is_some_and(|t| {
                        let t = &self.tasks.list[t];
                        t.parent == task
                            && t.delegated
                                .iter()
                                .any(|p| p.covers(&permission) || permission.covers(p))
                    });
                    if passed {
                        let from = self.source(child);
                        self.take(j, permission, &from);
                    }
                }
            }
        }
        self.tell_trust(&trust::Request::Revoked {
            outcome,
            name,
            permission,
        });
    }

    /// Takes `permission` from task `task`, which waits to start or
    /// restart (#230), if its next attempt would hold it, and keeps it
    /// taken; recorded as on a running attempt. Returns true if it would
    /// have been held.
    fn take_next(&mut self, task: u32, permission: Permission) -> bool {
        let Some(limits) = self.task_limits(task) else {
            return false;
        };
        let now = uptime();
        let mut g = self.grants_of(task, &limits);
        for (p, until) in self.delegated(task, now) {
            g.add(p, until);
        }
        g.expire(now);
        if !g.revoke(&permission) {
            return false;
        }
        self.close(task, permission, false);
        // Always taken away; recorded when the trail can be.
        let agent = self.agent_of(task);
        self.permission_event(
            &agent,
            task,
            action::REVOKE,
            permission,
            outcome::OK,
            b"user",
        );
        true
    }

    /// Takes `permission` from the attempt in slot `i` and keeps it taken
    /// for its restarts; ends a session or a waiting call that used it.
    /// Records it with `detail`. Returns true if it was held.
    fn take(&mut self, i: usize, permission: Permission, detail: &[u8]) -> bool {
        let Some(s) = self.slots[i].as_mut() else {
            return false;
        };
        if !s.grants.revoke(&permission) {
            return false;
        }
        let (task, model) = (s.task, s.session_model);
        self.close(task, permission, false);
        if permission == Permission::Model(model) {
            self.cancel_session(i);
        }
        // Always taken away; recorded when the trail can be.
        let agent = self.agent_of(task);
        self.permission_event(
            &agent,
            task,
            action::REVOKE,
            permission,
            audit::outcome::OK,
            detail,
        );
        self.drop_confirm(i, &permission);
        true
    }

    /// Ends slot `i`'s call to a destination `gone` covers (revoked or
    /// expired): one waiting for the user at once, as a session does
    /// (D-012 item 8; M3.6 review F1), and an answered one too, so its yes
    /// does not hold for the destination granted again (#234).
    fn drop_confirm(&mut self, i: usize, gone: &Permission) {
        let taken = self.slots[i]
            .as_mut()
            .and_then(|s| tools::take_for(&mut s.confirm, gone));
        if let Some(c) = taken.filter(|c| c.answer.is_none()) {
            self.resolve(c.number, trust::Resolution::Refused);
        }
    }

    /// Keeps `p` revoked from task `task` (or, if `refused`, refused to
    /// it), in memory and in its record, so a restart of the runtime keeps
    /// it too (#207).
    fn close(&mut self, task: u32, p: Permission, refused: bool) {
        let list = if refused {
            &mut self.kept.refused
        } else {
            &mut self.kept.revoked
        };
        list.push((task, p));
        // ponytail: a record the store does not take, or one already
        // holding `MAX_CLOSED`, keeps it for this run only; a runtime
        // restart before the task ends would lose it. Said, so the user
        // knows to revoke again; ending the task instead if that matters.
        let stored = self
            .tasks
            .find(task)
            .is_some_and(|at| self.tasks.close(&mut self.store, at, p, refused).is_ok());
        if !stored {
            let mut d = [0u8; 20];
            say(&[
                b"agents: task ",
                decimal(task.into(), &mut d),
                b": not stored; kept until the runtime restarts",
            ]);
        }
    }

    /// `ASK` from the agent in slot `i`, running task `task` of `entry`.
    fn ask(&mut self, i: usize, task: u32, entry: &Entry, p: Permission, for_ms: u32) -> Asked {
        let now = uptime();
        if self.slots[i]
            .as_ref()
            .is_some_and(|s| s.grants.allows(&p, now))
        {
            return Asked::Granted;
        }
        let closed = |list: &[(u32, Permission)]| list.iter().any(|(t, q)| *t == task && *q == p);
        if !askable(entry, &p) || closed(&self.kept.revoked) || closed(&self.kept.refused) {
            return Asked::Refused;
        }
        if self
            .pending
            .iter()
            .any(|q| q.task == task && q.permission == p)
        {
            return Asked::Pending;
        }
        // At most one waiting per agent, so no agent fills the queue (#117).
        if self.pending.len() >= MAX_PENDING || self.pending.iter().any(|q| q.task == task) {
            return Asked::Refused;
        }
        self.next_request = self.next_request.wrapping_add(1).max(1);
        let number = self.next_request;
        // The ask is recorded before it is put (#361), as a payload ask is
        // (#330): the agent, task, attempt, and permission, with its
        // number, so pending asks come from the trail. No record, no ask.
        let agent = self.agent_of(task);
        let detail = approval::permission_ask_detail(number, for_ms);
        if !self.permission_event(&agent, task, action::APPROVE, p, outcome::NONE, &detail) {
            return Asked::Refused;
        }
        let asked = self.tell_trust(&trust::Request::Approve {
            number,
            name: entry.name,
            task,
            permission: p,
            for_ms,
        });
        // `trust` unreachable means no (D-018 item 4).
        if !asked {
            let why = approval::of_ask(number, b"trust not answering");
            self.permission_event(&agent, task, action::REFUSE, p, outcome::REFUSED, &why);
            self.close(task, p, true);
            return Asked::Refused;
        }
        self.pending.push(Pending {
            number,
            task,
            permission: p,
            for_ms,
            deadline: now + approval::timeout_us(1, self.short_approvals),
            call: false,
        });
        Asked::Pending
    }

    /// Ends approval request `number` as `how`, and tells `trust`.
    fn resolve(&mut self, number: u16, how: trust::Resolution) {
        self.resolve_as(number, how, false);
    }

    /// [`Self::resolve`]; `mismatch` if a yes came with a digest other
    /// than the runtime's copy's, recorded as such, not as a person's no
    /// (M6.4 review F8, #330).
    fn resolve_as(&mut self, number: u16, how: trust::Resolution, mismatch: bool) {
        let Some(at) = self.pending.iter().position(|q| q.number == number) else {
            return;
        };
        let q = self.pending.remove(at);
        let agent = self.agent_of(q.task);
        if q.call {
            self.resolve_call(&agent, &q, how, mismatch);
            return;
        }
        // An approval is given only once recorded; anything else is a
        // refusal, recorded when the trail can be.
        // Each end names its ask (#361).
        let approved = how == trust::Resolution::Granted
            && self.permission_event(
                &agent,
                q.task,
                action::APPROVE,
                q.permission,
                outcome::OK,
                &approval::of_ask(number, b"user"),
            );
        let how = if how == trust::Resolution::Granted && !approved {
            trust::Resolution::Refused
        } else {
            how
        };
        if how != trust::Resolution::Granted {
            // An expiry is recorded `expire` (#330).
            let (act, why) = approval::ended(how, mismatch);
            let why = approval::of_ask(number, why);
            self.permission_event(&agent, q.task, act, q.permission, outcome::REFUSED, &why);
        }
        if how == trust::Resolution::Granted {
            let until = (q.for_ms > 0).then(|| uptime() + u64::from(q.for_ms) * 1000);
            self.kept.approved.push((q.task, q.permission, until));
            for s in self.slots.iter_mut().flatten().filter(|s| s.task == q.task) {
                s.grants.add(q.permission, until);
            }
        } else {
            self.close(q.task, q.permission, true);
        }
        self.tell_trust(&trust::Request::Resolved {
            number,
            resolution: how,
        });
    }

    /// Ends confirmation `q` (#128): a yes only once recorded, and either
    /// way only for that call; the agent takes the answer on its next
    /// repeat.
    fn resolve_call(&mut self, agent: &[u8], q: &Pending, how: trust::Resolution, mismatch: bool) {
        let yes = how == trust::Resolution::Granted
            && self.permission_event(
                agent,
                q.task,
                action::APPROVE,
                q.permission,
                outcome::OK,
                &approval::of_ask(q.number, b"user"),
            );
        if !yes {
            let (act, why) = approval::ended(how, mismatch);
            let why = approval::of_ask(q.number, why);
            self.permission_event(agent, q.task, act, q.permission, outcome::REFUSED, &why);
        }
        for s in self.slots.iter_mut().flatten().filter(|s| s.task == q.task) {
            if let Some(c) = s.confirm.as_mut().filter(|c| c.number == q.number) {
                c.answer = Some(yes);
                c.answered_at = uptime();
            }
        }
        let resolution = match how {
            trust::Resolution::Granted if !yes => trust::Resolution::Refused,
            how => how,
        };
        self.tell_trust(&trust::Request::Resolved {
            number: q.number,
            resolution,
        });
    }

    /// `send` from slot `i` on task `id` (#128), its grant checked: sent
    /// once the user approves this call's bytes; `PENDING` until then.
    fn confirmed_send(
        &mut self,
        i: usize,
        id: u32,
        limits: &Limits,
        p: Permission,
        data: &[u8],
        out: &mut [u8; 256],
    ) -> Result<usize, u8> {
        let Permission::Net { addr, port } = p else {
            return Err(status::INTERNAL);
        };
        let bytes = approval::send_bytes(addr, port, data);
        self.approved_call(i, id, limits, p, trust::Kind::Send, 1, bytes)?;
        self.net_health.ready()?;
        let how = (action::TOOL, net::NAME, &b"send"[..]);
        self.send_datagram(i, id, limits, addr, port, data, how)?;
        Ok(done(out))
    }

    /// A call whose approved `bytes` need `approvers` people (#128, #324,
    /// #326): `Ok` once they approved these very bytes, then the call
    /// goes on; `PENDING` while it waits and the agent repeats it;
    /// `BUSY` for another call meanwhile; `REFUSED` for a no, no answer, or
    /// `trust` unreachable. The first time, the bytes go into `trust`'s
    /// buffer and `trust` is sent `ASK`.
    #[allow(clippy::too_many_arguments)]
    fn approved_call(
        &mut self,
        i: usize,
        id: u32,
        limits: &Limits,
        p: Permission,
        kind: trust::Kind,
        approvers: u8,
        bytes: Vec<u8>,
    ) -> Result<(), u8> {
        // An answer not used within a minute is asked anew (#332).
        let now = uptime();
        if let Some(s) = self.slots[i].as_mut() {
            s.confirm.take_if(|c| c.expired(now));
        }
        let state = self.slots[i]
            .as_ref()
            .and_then(|s| s.confirm.as_ref())
            .map(|c| (c.permission == p && c.data == bytes, c.answer));
        match state {
            Some((true, None)) => return Err(agents::PENDING),
            Some((false, None)) => return Err(status::BUSY),
            Some((true, Some(yes))) => {
                if let Some(s) = self.slots[i].as_mut() {
                    s.confirm = None;
                }
                return if yes { Ok(()) } else { Err(agents::REFUSED) };
            }
            // Answered, then a different call: asked anew.
            Some((false, Some(_))) | None => {}
        }
        // One request waiting per agent (#117).
        if self.pending.len() >= MAX_PENDING || self.pending.iter().any(|q| q.task == id) {
            return Err(status::BUSY);
        }
        self.next_request = self.next_request.wrapping_add(1).max(1);
        let number = self.next_request;
        // Two approvers log in one after the other (#327); `trust` keeps
        // the same deadline (M6.4 review F3).
        let wait = approval::timeout_us(approvers, self.short_approvals);
        if bytes.len() > trust::MAX_PAYLOAD {
            return Err(agents::REFUSED);
        }
        // The ask is recorded before it is put (M6.4 review F8, #330): the
        // agent, task, and permission, with its number, kind, length,
        // digest prefix, and approvers, so a person's answer in `trust`'s
        // records ties to these bytes. No record, no ask.
        let agent = self.agent_of(id);
        let detail = approval::ask_detail(number, kind, &bytes, approvers);
        if !self.permission_event(&agent, id, action::APPROVE, p, outcome::NONE, &detail) {
            return Err(agents::REFUSED);
        }
        let asked = write_ask(&bytes, self.reply)
            && self.tell_trust(&trust::Request::Ask {
                number,
                name: limits.entry.name,
                task: id,
                kind,
                approvers,
                length: bytes.len() as u16,
                wait_ms: (wait / 1000) as u32,
            });
        // `trust` unreachable means no (D-018 item 4).
        if !asked {
            let why = approval::of_ask(number, b"trust not answering");
            self.permission_event(&agent, id, action::REFUSE, p, outcome::REFUSED, &why);
            return Err(agents::REFUSED);
        }
        self.pending.push(Pending {
            number,
            task: id,
            permission: p,
            for_ms: 0,
            deadline: uptime() + wait,
            call: true,
        });
        if let Some(s) = self.slots[i].as_mut() {
            s.confirm = Some(Confirm {
                number,
                permission: p,
                data: bytes,
                answer: None,
                answered_at: 0,
            });
        }
        Err(agents::PENDING)
    }

    /// A policy event (#337), by the runtime; whether it was recorded.
    fn policy_event(&self, ok: bool, detail: &[u8]) -> bool {
        self.audit(&Record {
            kind: Kind::Event,
            refers: 0,
            actor: NAME,
            task: 0,
            attempt: 0,
            action: action::POLICY,
            permission: None,
            service: b"",
            outcome: if ok { outcome::OK } else { outcome::REFUSED },
            detail: &detail[..detail.len().min(audit::MAX_DETAIL)],
        })
        .is_some()
    }

    /// Sends `req` to `trust`, trying for a second. `trust` takes it only
    /// while it waits to receive, and it may be sending to the runtime at
    /// the same time: between tries the runtime receives, keeping what
    /// comes for the main loop, so crossing sends cannot both fail (#345).
    fn tell_trust(&self, req: &trust::Request<'_>) -> bool {
        let mut msg = [0u8; 96];
        let Some(n) = trust::encode(req, &mut msg) else {
            return false;
        };
        let mut buf = [0u8; 256];
        for _ in 0..100 {
            if try_send(TRUST, &msg[..n]).is_ok() {
                return true;
            }
            let mut d = self.deferred.borrow_mut();
            if d.messages.len() >= MAX_DEFERRED {
                drop(d);
                pharos_user::sleep(10_000);
                continue;
            }
            match receive_timeout(SERVICE, &mut buf, 10_000) {
                Ok(Received::Notification(bits)) => d.bits |= bits,
                Ok(Received::Message { len, cap, badge }) => {
                    let len = len.min(buf.len());
                    d.messages.push_back((buf[..len].to_vec(), cap, badge));
                }
                Err(_) => {}
            }
        }
        false
    }

    /// The next thing the main loop handles: one kept while sending to
    /// `trust` first (#345), else one received within `wait`. A message's
    /// bytes go into `msg`.
    fn next_event(&self, msg: &mut [u8; 256], wait: u64) -> Option<Event> {
        let mut d = self.deferred.borrow_mut();
        if d.bits != 0 {
            return Some(Event::Bits(core::mem::take(&mut d.bits)));
        }
        if let Some((bytes, cap, badge)) = d.messages.pop_front() {
            msg[..bytes.len()].copy_from_slice(&bytes);
            return Some(Event::Message(bytes.len(), cap, badge));
        }
        drop(d);
        match receive_timeout(SERVICE, msg, wait) {
            Ok(Received::Notification(bits)) => Some(Event::Bits(bits)),
            Ok(Received::Message { len, cap, badge }) => Some(Event::Message(len, cap, badge)),
            Err(_) => None,
        }
    }

    /// Tells `trust` what came of `policy` (#337), cut to one line.
    fn policy_line(&self, parts: &[&[u8]]) {
        let line = parts.concat();
        say(&[b"agents: policy: ", &line]);
        let line = &line[..line.len().min(trust::MAX_POLICY_LINE)];
        self.tell_trust(&trust::Request::Policy { line });
    }

    /// The user's `policy` (#337, policy.md): checks the bundle staged at
    /// `system/incoming/policy` and asks `trust` to approve its diff, or
    /// says why not. Nothing changes until a yes.
    fn offer_policy(&mut self) {
        if self.staged.is_some() {
            return self.policy_line(&[b"a load is already waiting for an answer"]);
        }
        let Some(key) = pharos_programs::system::parse_key(POLICY_KEY) else {
            return self.policy_line(&[b"no policy key built in; nothing loads"]);
        };
        let Some(incoming) = self.incoming.as_mut() else {
            return self.policy_line(&[b"no incoming store; nothing loads"]);
        };
        // Larger than the buffer is not a store failure (#342).
        if let Ok(Some(len)) = incoming.len(b"policy")
            && len > incoming.buffer.len() as u64
        {
            let mut d = [0u8; 20];
            let kib = decimal((incoming.buffer.len() / 1024) as u64, &mut d).to_vec();
            return self.policy_line(&[
                b"system/incoming/policy is too large (over ",
                &kib,
                b" KiB); nothing loads",
            ]);
        }
        let file = match incoming.read(b"policy") {
            Ok(Some(f)) => f,
            Ok(None) => return self.policy_line(&[b"nothing staged at system/incoming/policy"]),
            Err(_) => return self.policy_line(&[b"the store did not answer; nothing loads"]),
        };
        let current =
            (self.in_force.as_ref()).map(|p| (p.version, pharos_programs::policy::body(p.file)));
        let offer = pharos_programs::policy::offer(&file, &key, current, self.floor, self.table);
        let offer = match offer {
            Ok(o) => o,
            Err(why) => {
                // `why` already starts with `refused`.
                self.policy_event(false, &why);
                return self.policy_line(&[&why]);
            }
        };
        let hex = approval::hex8(&offer.sha256);
        let mut d = [0u8; 20];
        let v = decimal(offer.version, &mut d).to_vec();
        // The ask is recorded before it is put, with its number (#361):
        // `ask #<n> offered <v> <8 hex>`; its end is `ask #<n> refused` or
        // `ask #<n> applied`. No record, no ask.
        self.next_request = self.next_request.wrapping_add(1).max(1);
        let number = self.next_request;
        let offered = approval::of_ask(number, &[&b"offered "[..], &v, b" ", &hex].concat());
        if !self.policy_event(true, &offered) {
            return self.policy_line(&[b"the audit trail did not record it; nothing loads"]);
        }
        let wait = approval::timeout_us(1, self.short_approvals);
        let asked = write_ask(&offer.bytes, self.reply)
            && self.tell_trust(&trust::Request::Ask {
                number,
                name: b"policy",
                task: 0,
                kind: trust::Kind::Policy,
                approvers: 1,
                length: offer.bytes.len() as u16,
                wait_ms: (wait / 1000) as u32,
            });
        if !asked {
            let why = [&b"refused "[..], &v, b" trust did not take the ask"].concat();
            self.policy_event(false, &approval::of_ask(number, &why));
            return;
        }
        self.staged = Some(Staged {
            number,
            version: offer.version,
            sha256: offer.sha256,
            digest: approval::digest(&offer.bytes),
            file,
            deadline: uptime() + wait,
        });
    }

    /// Ends the policy load waiting (#337): on a yes, stores the bundle it
    /// diffed at `agents/policy`, recorded first; anything else leaves the
    /// policy in force, recorded with `why` (` no`, ` no answer`, or ` the
    /// digest did not match`).
    fn resolve_policy(&mut self, how: trust::Resolution, why: &[u8]) {
        let Some(s) = self.staged.take() else { return };
        let hex = approval::hex8(&s.sha256);
        let mut d = [0u8; 20];
        let v = decimal(s.version, &mut d).to_vec();
        let mut resolution = how;
        let line: Vec<u8>;
        if how == trust::Resolution::Granted {
            let detail = approval::of_ask(s.number, &[&b"applied "[..], &v, b" ", &hex].concat());
            let applied = self
                .intent(NAME, 0, action::POLICY, None, b"store", &detail)
                .is_ok_and(|seq| {
                    let written = self.store.write(b"policy", &s.file).is_ok();
                    self.outcome(seq, NAME, 0, action::POLICY, written, &detail);
                    written
                });
            // Kept for the runtime's life, as the policy's entries are.
            let parsed = applied
                .then(|| {
                    let file: &'static [u8] = Vec::leak(s.file);
                    let body = pharos_programs::policy::body(file);
                    policy::parse(body).ok().map(|p| (file, p))
                })
                .flatten();
            if let Some((file, p)) = parsed {
                // Each agent's next attempt; running ones keep theirs.
                self.agents = limits_for(self.table, Some(&p));
                self.in_force = Some(InForce {
                    version: s.version,
                    file,
                    policy: p,
                });
                line = [
                    &b"version "[..],
                    &v,
                    b" applied; from each agent's next attempt",
                ]
                .concat();
            } else {
                resolution = trust::Resolution::Refused;
                line = [
                    &b"version "[..],
                    &v,
                    b" not applied: the store or the trail failed",
                ]
                .concat();
            }
        } else {
            let refused = [&b"refused "[..], &v, why].concat();
            self.policy_event(false, &approval::of_ask(s.number, &refused));
            line = [&b"version "[..], &v, b" not applied;", why].concat();
        }
        self.tell_trust(&trust::Request::Resolved {
            number: s.number,
            resolution,
        });
        // The line last: a person who acts on it (`policy` again) then
        // does not send to the runtime while it sends to `trust`, which
        // neither would take (a rendezvous; the M6.6 gate's CI run).
        self.policy_line(&[&line]);
    }

    /// The digest of the approved bytes of call `number` on `task` (#324).
    fn call_digest(&self, task: u32, number: u16) -> Option<[u8; 32]> {
        let c = self
            .slots
            .iter()
            .flatten()
            .filter(|s| s.task == task)
            .find_map(|s| s.confirm.as_ref().filter(|c| c.number == number))?;
        Some(approval::digest(&c.data))
    }

    /// Requests past their deadline are refused; returns the wait until
    /// the next one.
    fn expire_pending(&mut self) -> u64 {
        let now = uptime();
        let due: Vec<u16> = self
            .pending
            .iter()
            .filter(|q| q.deadline <= now)
            .map(|q| q.number)
            .collect();
        for number in due {
            self.resolve(number, trust::Resolution::Unanswered);
        }
        if self.staged.as_ref().is_some_and(|s| s.deadline <= now) {
            self.resolve_policy(trust::Resolution::Unanswered, b" no answer");
        }
        (self.pending.iter().map(|q| q.deadline))
            .chain(self.staged.as_ref().map(|s| s.deadline))
            .map(|d| d - now)
            .min()
            .unwrap_or(u64::MAX)
    }

    fn control_buffer(&self, badge: u32) -> Option<&Mapped> {
        self.controls
            .iter()
            .flatten()
            .find(|c| c.0 == badge)
            .map(|c| &c.1)
    }

    /// One request from control client `badge`.
    fn control(&mut self, badge: u32, req: Request<'_>, out: &mut [u8; 256]) -> Result<usize, u8> {
        let buffer_len = self.control_buffer(badge).map_or(0, Mapped::len);
        match req {
            Request::Submit {
                name,
                input_len,
                deps,
            } => {
                if self.limits(name).is_none() {
                    return Err(status::NOT_FOUND);
                }
                if input_len > MAX_INPUT {
                    return Err(status::TOO_LARGE);
                }
                if input_len as usize > buffer_len {
                    return Err(status::NO_BUFFER);
                }
                let mut input = alloc::vec![0u8; input_len as usize];
                if let Some(b) = self.control_buffer(badge) {
                    b.read_bytes(0, &mut input);
                }
                let seq = self.intent(name, 0, action::SUBMIT, None, NAME, b"")?;
                let submitted = self
                    .tasks
                    .submit(&mut self.store, name, deps.as_slice(), &input);
                let mut d = [0u8; 20];
                let detail = match &submitted {
                    Ok(id) => decimal(u64::from(*id), &mut d),
                    Err(_) => &b""[..],
                };
                self.outcome(seq, name, 0, action::SUBMIT, submitted.is_ok(), detail);
                let id = submitted.map_err(store_error)?;
                agents::submitted(id, out).ok_or(status::INTERNAL)
            }
            Request::Status { task } => {
                let t = &self.tasks.list[self.tasks.find(task).ok_or(status::NOT_FOUND)?];
                if t.result.len() > buffer_len {
                    return Err(status::NO_BUFFER);
                }
                if let Some(b) = self.control_buffer(badge) {
                    b.write_bytes(0, &t.result);
                }
                TaskStatus {
                    state: t.state,
                    attempts: t.attempts,
                    result_len: t.result.len() as u32,
                }
                .encode(out)
                .ok_or(status::INTERNAL)
            }
            Request::Cancel { task } => {
                self.cancel(task, b"")?;
                Ok(done(out))
            }
            Request::Forget { task } => {
                self.tasks
                    .forget(&mut self.store, task)
                    .map_err(store_error)?;
                Ok(done(out))
            }
            Request::Info => self.info(out).ok_or(status::INTERNAL),
            Request::Attach { .. } => Err(status::BAD_REQUEST),
            _ => Err(status::NO_ACCESS),
        }
    }

    /// Cancels task `id` (recorded, with `why` as the intent's detail) and
    /// stops its agent if it runs. An ended task is left as it is.
    fn cancel(&mut self, id: u32, why: &[u8]) -> Result<(), u8> {
        let at = self.tasks.find(id).ok_or(status::NOT_FOUND)?;
        if self.tasks.list[at].ended() {
            return Ok(());
        }
        let agent = self.agent_of(id);
        let seq = self.intent(&agent, id, action::CANCEL, None, NAME, why)?;
        let cancelled = self
            .tasks
            .finish(&mut self.store, at, State::Cancelled, b"cancelled");
        self.outcome(seq, &agent, id, action::CANCEL, cancelled.is_ok(), b"");
        cancelled.map_err(store_error)?;
        if let Some(slot) = self
            .slots
            .iter()
            .position(|s| s.as_ref().is_some_and(|s| s.task == id))
        {
            self.end(slot, Ending::Cancelled);
        }
        self.event(id, b"cancelled", None);
        Ok(())
    }

    /// Cancels the open subtasks of goals that ended, however they ended
    /// (#136). Each running one is stopped and its grants dropped first,
    /// as a revocation takes effect whatever the trail does (#231); the
    /// cancellation is recorded and stored when the trail and the store
    /// take it, tried again each pass until then, and the task is neither
    /// started nor retried meanwhile.
    fn cancel_orphans(&mut self) {
        for id in self.tasks.orphans() {
            let slot = (self.slots.iter()).position(|s| {
                s.as_ref()
                    .is_some_and(|s| s.task == id && s.ending.is_none())
            });
            if let Some(i) = slot {
                if let Some(s) = self.slots[i].as_mut() {
                    s.grants = Grants::default();
                }
                self.end(i, Ending::Cancelled);
            }
            let _ = self.cancel(id, b"goal ended");
        }
    }

    /// Drops what is kept for tasks that ended or were forgotten, once no
    /// attempt of theirs runs (#233).
    fn prune(&mut self) {
        let slots = &self.slots;
        let running = |id: u32| slots.iter().flatten().any(|s| s.task == id);
        self.kept.prune(&self.tasks, running);
    }

    /// `USAGE` from `trust` (#119): what each running attempt has used, and
    /// each group, as numbers `trust` writes out.
    fn report_usage(&self) {
        let now = uptime();
        let clip = |v: u64| u32::try_from(v).unwrap_or(u32::MAX);
        for s in self.slots.iter().flatten() {
            let used = trust::Used {
                cpu_ms: clip(process_usage(s.process, Use::CpuMicros).unwrap_or(0) / 1000),
                pages: clip(process_usage(s.process, Use::Pages).unwrap_or(0)),
                tokens: clip(s.usage.tokens),
                sends: clip(s.usage.net_sends),
                bytes: clip(s.usage.net_bytes),
                requests: s.requests,
            };
            let name = self.agent_of(s.task);
            self.tell_trust(&trust::Request::Used {
                name: &name,
                task: s.task,
                used,
            });
        }
        for (g, u) in self.groups.iter().zip(&self.group_use) {
            let (mut running, mut pages) = (0, 0);
            for s in self.slots.iter().flatten() {
                let l = self.task_limits(s.task);
                if let Some(l) = l.filter(|l| l.entry.budget.group == g.name) {
                    running += 1;
                    pages += u64::from(l.pages);
                }
            }
            self.tell_trust(&trust::Request::GroupUsed {
                name: g.name,
                running,
                pages: clip(pages),
                tokens: clip(u.tokens.used(now)),
                bytes: clip(u.net.used(now)),
            });
        }
    }

    /// Slot `i`'s requests a second ([`Budget::rate`]).
    fn rate(&self, i: usize) -> Option<u32> {
        Some(self.slots[i].as_ref()?.limits.entry.budget.rate)
    }

    /// The agent's rate (#117): true to serve `msg` now. Past its rate the
    /// request is held with its reply capability `cap` and served later
    /// ([`Runtime::serve_held`]); one more while one is held is `BUSY`.
    fn admit(&mut self, badge: u32, msg: &[u8], cap: Handle) -> bool {
        let Some(i) = self.slot_of(badge) else {
            return true;
        };
        let Some(rate) = self.rate(i) else {
            return true;
        };
        let now = uptime();
        let Some(s) = self.slots[i].as_mut() else {
            return true;
        };
        if s.held.is_some() {
            if cap != 0 {
                let _ = try_send(cap, &[status::BUSY]);
                let _ = delete(cap);
            }
            return false;
        }
        // One without a reply capability counts too (#209): held like any
        // other, and dropped while one is held.
        if s.bucket.take(rate, now).is_ok() {
            return true;
        }
        // It counts as progress when it arrives.
        s.last = now;
        s.held = Some(Held {
            msg: msg.to_vec(),
            cap,
            badge,
            pause: None,
        });
        false
    }

    /// Serves held requests the agents' rates now allow, and tries paused
    /// ones again (#383); returns how long until the next one may be
    /// served or tried.
    fn serve_held(&mut self) -> u64 {
        let mut wait = u64::MAX;
        for i in 0..SLOTS {
            let Some(rate) = self.rate(i) else { continue };
            let now = uptime();
            let Some(s) = self.slots[i].as_mut().filter(|s| s.ending.is_none()) else {
                continue;
            };
            let Some(h) = &s.held else { continue };
            if let Some(due) = h.pause.as_ref().map(|(p, _)| p.due(now)) {
                if due {
                    self.try_paused(i);
                }
                let paused = self.slots[i].as_ref().and_then(|s| s.held.as_ref());
                if let Some((p, _)) = paused.and_then(|h| h.pause.as_ref()) {
                    wait = wait.min(p.wait(uptime()));
                }
                continue;
            }
            match s.bucket.take(rate, now) {
                Ok(()) => {
                    let Some(Held { msg, cap, .. }) = s.held.take() else {
                        continue;
                    };
                    let mut out = [0u8; 256];
                    let badge = i as u32 + 1;
                    let n = self.handle(&msg, badge, &mut out);
                    // Served at its rate, and then paused (#383).
                    if self.hold_paused(badge, &msg, cap) {
                        wait = wait.min(pause::RETRY_US);
                        continue;
                    }
                    if cap != 0 {
                        let _ = try_send(cap, &out[..n]);
                        let _ = delete(cap);
                    }
                }
                Err(us) => wait = wait.min(us),
            }
        }
        wait
    }

    /// Holds the request just handled for `badge` if it set `pausing`
    /// (#383): its start recorded, then tried again by
    /// [`Runtime::serve_held`]. False to answer it now (no pause, or one
    /// that cannot be held, its open `GENERATE` then ended).
    fn hold_paused(&mut self, badge: u32, msg: &[u8], cap: Handle) -> bool {
        let Some((reason, permission)) = self.pausing.take() else {
            return false;
        };
        let Some(i) = self.slot_of(badge) else {
            return false;
        };
        let now = uptime();
        let ends = match self.slots[i].as_ref() {
            Some(s) if s.held.is_none() && s.ending.is_none() => self
                .task_limits(s.task)
                .map_or(now, |l| s.started.saturating_add(l.task_us)),
            _ => {
                self.close_infer(i);
                return false;
            }
        };
        let p = Pause::new(reason, now, ends);
        self.pause_event(i, &p, permission, None);
        if let Some(s) = self.slots[i].as_mut() {
            s.held = Some(Held {
                msg: msg.to_vec(),
                cap,
                badge,
                pause: Some((p, permission)),
            });
        }
        true
    }

    /// Tries slot `i`'s paused request again (#383): held still if what it
    /// waits for is still taken and its bound not reached; else answered,
    /// with the status it would have had at once at the bound, and its end
    /// recorded.
    fn try_paused(&mut self, i: usize) {
        let Some(h) = self.slots[i].as_mut().and_then(|s| s.held.take()) else {
            return;
        };
        let Some((mut p, permission)) = h.pause else {
            return;
        };
        let mut out = [0u8; 256];
        self.retrying = true;
        let n = self.handle(&h.msg, h.badge, &mut out);
        self.retrying = false;
        let again = self.pausing.take().is_some();
        let now = uptime();
        if again
            && p.again(now)
            && let Some(s) = self.slots[i].as_mut().filter(|s| s.held.is_none())
        {
            s.held = Some(Held {
                pause: Some((p, permission)),
                ..h
            });
            return;
        }
        let how = if again {
            pause::End::TimedOut
        } else {
            pause::End::Served
        };
        self.close_infer(i);
        self.pause_event(i, &p, permission, Some(how));
        if h.cap != 0 {
            let _ = try_send(h.cap, &out[..n]);
            let _ = delete(h.cap);
        }
    }

    /// Ends slot `i`'s paused request, if any, `how` (#383): its end
    /// recorded and an open `GENERATE` ended. Its reply capability goes
    /// with the slot.
    fn end_pause(&mut self, i: usize, how: pause::End) {
        let paused = (self.slots[i].as_ref())
            .and_then(|s| s.held.as_ref())
            .and_then(|h| h.pause);
        if let Some((p, permission)) = paused {
            self.close_infer(i);
            self.pause_event(i, &p, permission, Some(how));
        }
    }

    /// Ends slot `i`'s paused `GENERATE` that did not go on (#383): its
    /// outcome failed, its charge given back, as for a `BUSY` at once.
    fn close_infer(&mut self, i: usize) {
        let Some(s) = self.slots[i].as_mut() else {
            return;
        };
        let Some(open) = s.open_infer.take() else {
            return;
        };
        let (name, task) = (s.limits.entry.name, s.task);
        self.outcome(open.seq, name, task, action::INFER, false, b"");
        self.refund(i, open.charged, open.tokens);
    }

    /// Records slot `i`'s pause `p` for `permission` (#383): its start, or
    /// its end `how`, as an audit event and a console line.
    fn pause_event(
        &self,
        i: usize,
        p: &Pause,
        permission: Option<Permission>,
        how: Option<pause::End>,
    ) {
        let Some(s) = self.slots[i].as_ref() else {
            return;
        };
        let (name, task) = (s.limits.entry.name, s.task);
        let (detail, result) = match how {
            None => (p.started(), outcome::NONE),
            Some(pause::End::Served) => (p.ended(pause::End::Served, uptime()), outcome::OK),
            Some(how) => (p.ended(how, uptime()), outcome::FAILED),
        };
        self.event(task, &detail, None);
        self.audit(&Record {
            kind: Kind::Event,
            refers: 0,
            actor: name,
            task,
            attempt: self.attempt(task),
            action: action::PAUSE,
            permission,
            service: b"",
            outcome: result,
            detail: &detail,
        });
    }

    /// Every request paused on a full channel is tried at once: a receiver
    /// acknowledged (#383).
    fn wake_channels(&mut self) {
        for s in self.slots.iter_mut().flatten() {
            if let Some((p, _)) = s.held.as_mut().and_then(|h| h.pause.as_mut())
                && p.reason == Reason::Channel
            {
                p.wake();
            }
        }
    }

    /// Handles one `call`; writes the reply (status first) into `out`.
    fn handle(&mut self, msg: &[u8], badge: u32, out: &mut [u8; 256]) -> usize {
        self.pausing = None;
        let req = match parse(msg) {
            Ok(req) => req,
            Err(refused) => {
                if let Some(i) = self.slot_of(badge) {
                    self.note(i, refusal::MALFORMED, None);
                }
                return refusal(refused, VERSION, out);
            }
        };
        // A guest attempt gets only what the bridge passes, checked here
        // too: a compromised bridge reaches no more (#303, M6.3 review R-5).
        let op = msg.get(1).copied().unwrap_or(0);
        let passed = |i: usize| {
            let attached = self.slots[i].as_ref().is_some_and(|s| s.buffer.is_some());
            bridge::runtime_serves(badge, op, attached)
        };
        let result = match self.slot_of(badge) {
            Some(i) if !passed(i) => {
                self.note(i, refusal::NOT_PASSED, None);
                Err(status::NO_ACCESS)
            }
            Some(i) => {
                let result = self.agent(i, req, out);
                // `TOOL`, `SUBTASK`, and `KNOWLEDGE_PUT` record their own
                // refusals, by kind (#126, #135, #144).
                let tool = matches!(
                    req,
                    Request::Tool { .. }
                        | Request::Subtask { .. }
                        | Request::KnowledgePut { .. }
                        | Request::Promote { .. }
                );
                match result {
                    _ if tool => {}
                    Err(status::NO_ACCESS) => match needed(&req) {
                        Some(p) => self.note(i, refusal::NO_GRANT, Some(p)),
                        None => self.note(i, refusal::NOT_FOR_AGENTS, None),
                    },
                    Err(status::BAD_REQUEST | status::TOO_LARGE | status::NO_BUFFER) => {
                        self.note(i, refusal::MALFORMED, None);
                    }
                    _ => {}
                }
                result
            }
            // An attempt that is over, or a capability from a runtime
            // before this one (#301): the bridge ends what it holds.
            None if agents::is_guest(badge) => Err(NO_SESSION),
            None if badge >= CONTROL => self.control(badge, req, out),
            None if badge == agents::TRUST => match req {
                Request::Usage => {
                    self.report_usage();
                    Ok(done(out))
                }
                Request::Revoke { name, permission } => {
                    self.revoke(name, permission);
                    Ok(done(out))
                }
                Request::StopGuest {
                    slot,
                    task,
                    attempt,
                } => {
                    self.stop_guest(usize::from(slot), task, attempt);
                    Ok(done(out))
                }
                Request::Policy => {
                    self.offer_policy();
                    Ok(done(out))
                }
                Request::Answer {
                    number,
                    yes,
                    digest,
                } if self.staged.as_ref().is_some_and(|s| s.number == number) => {
                    let own = self.staged.as_ref().map(|s| s.digest);
                    // A yes for other bytes is not the person's no (F5).
                    let (how, why): (_, &[u8]) = if approval::holds(yes, own, digest, true) {
                        (trust::Resolution::Granted, b"")
                    } else if yes {
                        (trust::Resolution::Refused, b" the digest did not match")
                    } else {
                        (trust::Resolution::Refused, b" no")
                    };
                    self.resolve_policy(how, why);
                    Ok(done(out))
                }
                Request::Answer {
                    number,
                    yes,
                    digest,
                } => {
                    // A call's yes holds only with the digest of the bytes
                    // `trust` showed, equal to its own copy's (#324); a
                    // permission's carries none.
                    let call = self.pending.iter().find(|q| q.number == number && q.call);
                    let own = call.and_then(|q| self.call_digest(q.task, number));
                    let typed = yes;
                    let yes = approval::holds(yes, own, digest, call.is_some());
                    let how = if yes {
                        trust::Resolution::Granted
                    } else {
                        trust::Resolution::Refused
                    };
                    // A yes for other bytes is no person's no (#330).
                    self.resolve_as(number, how, typed && !yes && call.is_some());
                    Ok(done(out))
                }
                _ => Err(status::NO_ACCESS),
            },
            None if badge == agents::BRIDGE => match req {
                Request::Bind => self.bind(out),
                _ => Err(status::NO_ACCESS),
            },
            None => Err(status::NO_ACCESS),
        };
        match result {
            Ok(n) => n,
            Err(code) => {
                out[0] = code;
                1
            }
        }
    }
}

/// A capability for the bridge (#298): `SEND` on the runtime's endpoint
/// with the attempt's `badge` (`agents::guest_badge`, #301), derived in
/// the runtime's own table, so that revoking it reaches only what was
/// passed on from it. `GRANT` lets the runtime pass it on; the bridge's
/// copy has `SEND` alone.
fn mint(badge: u32) -> Option<Handle> {
    derive(SERVICE, SEND | GRANT, badge).ok()
}

/// The permission an agent request needs, if any.
fn needed(req: &Request<'_>) -> Option<Permission> {
    match *req {
        Request::Infer { model, .. } => Some(Permission::Model(model)),
        Request::DataPut { .. } => Some(Permission::DataWrite),
        Request::DataGet { .. } => Some(Permission::DataRead),
        Request::Propose { .. } => Some(Permission::UpdatePropose),
        Request::SendTo { addr, port, .. } => Some(Permission::Net { addr, port }),
        Request::Request { route, .. } => Permission::https(route),
        Request::MessageSend { to, .. } => Permission::channel(to),
        Request::KnowledgeGet { scope, .. }
        | Request::KnowledgeHistory { scope, .. }
        | Request::KnowledgeQuery { scope, .. } => knowledge::SCOPES
            .get(usize::from(scope))
            .and_then(|s| Permission::knowledge(s, false)),
        _ => None,
    }
}

/// How long the runtime waits for the inference service to take its
/// prompt buffer (M4.6, #182): a hung service must not hold it.
const ATTACH_US: u64 = agents::PROMPT_ATTACH_US;

/// Attaches the prompt buffer at the inference service: at start, and
/// again after the service restarted and lost it (#100). Never blocks
/// longer than [`ATTACH_US`] (M4.6, #182): it sends only while the
/// service is waiting for a request.
fn attach_prompt(buffer: &Mapped) -> bool {
    mem_share(buffer).is_ok_and(|memory| {
        let mut msg = [0u8; 16];
        let len = infer::MAX_BUFFER;
        let sent = infer::encode(&InferRequest::Attach { len }, &mut msg).is_some_and(|n| {
            let mut waited = 0;
            loop {
                // Writable, so the model broker writes back the redacted
                // prompt a remote model was sent (#369); the inference
                // service maps it read-only.
                if try_send_cap(INFER, &msg[..n], memory, READ | WRITE, 0).is_ok() {
                    break true;
                }
                if waited >= ATTACH_US {
                    break false;
                }
                sleep(10_000);
                waited += 10_000;
            }
        });
        let _ = delete(memory);
        sent
    })
}

fn main(arg: u64) -> u64 {
    let arg = RuntimeArg::parse(arg);
    let (table, groups): (&'static [Entry], &'static [Group]) = match arg.policy {
        0 => (BOOT, &[]),
        1 => (TEST, TEST_GROUPS),
        2 => (BUDGETS, BUDGET_GROUPS),
        3 => (HTTPS_TABLE, &[]),
        4 => (GUEST_TABLE, &[]),
        // The `approval` kernel (#328): `fetcher`, with short timeouts.
        5 => (HTTPS_TABLE, &[]),
        // The `policy` kernel (#339): `worker` and `spare`, short timeouts.
        6 => (POLICY_TABLE, &[]),
        // The `broker` kernel (#370): `worker` and `remoter`.
        7 => (BROKER_TABLE, &[]),
        // The `tenants` kernel (#385): `bworker` and `cworker`.
        8 => (TENANT_TABLE, &[]),
        // The `demo` table (#393): the guest agent `assistant`.
        9 => (DEMO_TABLE, &[]),
        _ => (&[], &[]),
    };
    let Ok(reply) = endpoint_create() else {
        return 1;
    };
    // The runtime's prompt buffer at the inference service.
    let Ok(infer_buffer) = mem_map(infer::MAX_BUFFER) else {
        return 2;
    };
    // A hung inference service must not stop the runtime (M4.6, #182):
    // without the buffer, inference starts stalled, so requests are `BUSY`
    // until it answers `INFO`, and the first `GENERATE` then attaches it.
    let infer_attached = attach_prompt(&infer_buffer);
    if !infer_attached {
        say(&[b"agents: inference service not taking requests; starting without it"]);
    }
    for g in groups.iter().filter(|g| !g.supervisor.is_empty()) {
        let entry = |n: &[u8]| table.iter().find(|e| e.name == n);
        if !groups::coordinated(g, entry) {
            say(&[b"agents: group ", g.name, b" cannot coordinate"]);
        }
    }
    // The runtime's buffer at the storage service, for task files.
    let Ok(buffer) = mem_map(STORE_BUFFER) else {
        return 5;
    };
    let mut store = Store {
        handle: STORE,
        buffer,
        reply,
        health: Health::default(),
    };
    if !store.attach() {
        return 6;
    }
    // The policy applied before (#338): checked again, or the compiled
    // table, recorded once the runtime can.
    // A store slow at boot is asked again before the compiled table runs.
    let mut read = store.read(b"policy");
    for _ in 0..4 {
        if read.is_ok() {
            break;
        }
        pharos_user::sleep(250_000);
        read = store.read(b"policy");
    }
    let mut floor = 0;
    let (in_force, compiled_why) = match read {
        Ok(None) => (None, None),
        Ok(Some(file)) => {
            let file: &'static [u8] = Vec::leak(file);
            let key = pharos_programs::system::parse_key(POLICY_KEY);
            match pharos_programs::policy::stored(file, key.as_ref(), table) {
                Ok((version, policy)) => (
                    Some(InForce {
                        version,
                        file,
                        policy,
                    }),
                    None,
                ),
                Err(why) => {
                    floor = pharos_programs::policy::floor(file);
                    (None, Some(why))
                }
            }
        }
        Err(_) => (None, Some(b"the store did not answer".to_vec())),
    };
    let agents = limits_for(table, in_force.as_ref().map(|p| &p.policy));
    // Granted files (#127): optional, as handle 10 is.
    let files = mem_map(FILES_BUFFER).ok().and_then(|buffer| {
        let files = Store {
            handle: FILES,
            buffer,
            reply,
            health: Health::default(),
        };
        files.attach().then_some(files)
    });
    // The egress gateway (#282, #284): handle 12 if it answers as one;
    // its buffer holds a request's path and body, then the answer.
    let https = mem_map(gateway::MAX_BUFFER).ok().and_then(|buffer| {
        let h = Https {
            buffer,
            reply,
            health: Health::default(),
        };
        h.attach().then_some(h)
    });
    // Proposed updates (#165): optional, as handle 12 is; one data file
    // at a time goes through it.
    let incoming = mem_map(INCOMING_BUFFER)
        .ok()
        .filter(|_| https.is_none())
        .and_then(|buffer| {
            let s = Store {
                handle: INCOMING,
                buffer,
                reply,
                health: Health::default(),
            };
            s.attach().then_some(s)
        });
    // Shared knowledge (#144): optional, as handle 11 is.
    let knowledge = mem_map(knowledge::MIN_BUFFER).ok().and_then(|buffer| {
        let k = Knowledge {
            buffer,
            reply,
            health: Health::default(),
        };
        k.attach().then_some(k)
    });
    let attempts = |name: &[u8]| {
        agents
            .iter()
            .find(|l| l.entry.name == name)
            .map(|l| l.attempts)
    };
    let Ok((tasks, found)) = Tasks::load(&mut store, attempts) else {
        say(&[b"agents: cannot read the task store"]);
        return 7;
    };
    let mut d = [[0u8; 20]; 3];
    let [a, b, c] = &mut d;
    say(&[
        b"agents: ",
        decimal(found.tasks as u64, a),
        b" tasks recovered, ",
        decimal(found.recovered as u64, b),
        b" were running, ",
        decimal(found.unreadable as u64, c),
        b" unreadable",
    ]);
    // The channels, with every message not yet acknowledged (#380).
    let Ok(channels) = Channels::load(&mut store) else {
        say(&[b"agents: cannot read the channels"]);
        return 8;
    };
    // Kept in each task's record (#207).
    let (revoked, refused) = (closed(&tasks, false), closed(&tasks, true));
    let mut r = Runtime {
        agents,
        tasks,
        store,
        files,
        knowledge,
        incoming,
        https,
        channels,
        slots: Default::default(),
        controls: Default::default(),
        infer_buffer,
        evidence_key: pharos_user::key_read(EVIDENCE_KEY).ok(),
        reply,
        kept: Kept {
            revoked,
            approved: Vec::new(),
            refused,
        },
        pending: Vec::new(),
        next_request: 0,
        short_approvals: matches!(arg.policy, 1 | 5 | 6),
        max_running: arg.running,
        tenant: arg.tenant,
        groups,
        group_use: alloc::vec![GroupUse::default(); groups.len()],
        infer_health: Health {
            stalled: core::cell::Cell::new(!infer_attached),
            probe_at: core::cell::Cell::new(0),
        },
        audit_health: Health::default(),
        net_health: Health::default(),
        pass: None,
        table,
        in_force,
        staged: None,
        floor,
        deferred: Default::default(),
        pausing: None,
        retrying: false,
    };
    match (&compiled_why, &r.in_force) {
        (Some(why), _) => {
            say(&[b"agents: policy refused: ", why, b"; compiled"]);
            r.policy_event(false, &[&b"compiled "[..], why].concat());
        }
        (None, Some(p)) => {
            let mut d = [0u8; 20];
            say(&[b"agents: policy version ", decimal(p.version, &mut d)]);
        }
        (None, None) => {}
    }
    // `trust`'s way to send `REVOKE`, badged so only it is served as `trust`.
    let mut msg = [0u8; 8];
    let channel = trust::encode(&trust::Request::Channel, &mut msg)
        .is_some_and(|n| send(TRUST, &msg[..n], SERVICE, SEND, agents::TRUST).is_ok());
    if !channel {
        return 8;
    }
    // The console sees a fallback too, not only the trail (M6.6 review F1).
    if let Some(why) = &compiled_why {
        r.policy_line(&[b"refused at start: ", why, b"; running compiled"]);
    }
    // Every owner, so `trust` refuses `person remove` of one before its
    // agents run (#311); each attempt's start checks again.
    for (i, e) in table.iter().enumerate() {
        if !table[..i].iter().any(|o| o.owner == e.owner) {
            let _ = check_owner(e.owner, r.reply);
        }
    }
    if send(REPORT, b"ready", 0, 0, 0).is_err() {
        return 4;
    }
    let mut msg = [0u8; 256];
    loop {
        // A refused retry is tried again within a second.
        let stranded = r.retry_stranded();
        // Before starting any: a subtask of an ended goal never starts.
        r.cancel_orphans();
        r.prune();
        r.start_pending();
        let wait = r
            .check_deadlines()
            .min(r.expire_pending())
            .min(r.serve_held());
        let wait = if stranded { wait.min(1_000_000) } else { wait };
        match r.next_event(&mut msg, wait) {
            Some(Event::Bits(bits)) => {
                for i in 0..SLOTS {
                    if bits & 1 << i != 0 {
                        r.ended(i);
                    }
                }
            }
            Some(Event::Message(len, cap, badge)) => {
                let msg = &msg[..len.min(256)];
                if let Ok(Request::Attach { len }) = parse(msg) {
                    if cap != 0 {
                        r.attach(badge, cap, len);
                    }
                    continue;
                }
                if !r.admit(badge, msg, cap) {
                    continue;
                }
                let mut out = [0u8; 256];
                let n = r.handle(msg, badge, &mut out);
                // Held while what it needs is taken (#383).
                if r.hold_paused(badge, msg, cap) {
                    continue;
                }
                // `BIND`'s capability goes with its reply; the slot keeps
                // its own, to revoke. A reply not taken (the bridge
                // stopped waiting) gives it to no one: the bind is undone
                // (#302).
                match r.pass.take() {
                    Some(h) => {
                        let given = cap != 0 && try_send_cap(cap, &out[..n], h, SEND, 0).is_ok();
                        if !given {
                            r.not_taken(h);
                        }
                    }
                    None if cap != 0 => {
                        let _ = try_send(cap, &out[..n]);
                    }
                    None => {}
                }
                if cap != 0 {
                    let _ = delete(cap);
                }
            }
            _ => {}
        }
    }
}
