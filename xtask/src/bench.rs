//! `cargo xtask bench [<name>] [--runs <N>] [--check]` (#384, tenants.md):
//! `ipc`, the IPC round trip under KVM against D-004's 2 µs budget (#81),
//! `infer`, scenario S1 through the inference service under KVM (#90)
//! (`bench-ipc` and `bench-infer` are their old names), `tenants`, the
//! `tenants` test kernel's three numbers under KVM (#385), and since #387
//! `broker` (what the model broker adds to S1's first token, with the real
//! model), `remote` (a remote request's time in Pharos, from the release
//! `broker` kernel and its mock provider), `durable` (a durable message,
//! from the release `channels` kernel), and `boot` (boot to `system
//! ready`, from the release `system` kernel). Each prints one
//! `bench <metric> <value> <unit>` line per metric of [`BUDGET`], D-042's
//! table; a value past its ceiling fails. With `--check`, each is also
//! compared with this CPU model's value in [`BASELINE_FILE`], which the
//! maintainer commits and CI never writes: past its regression threshold
//! fails, and a CPU model with no value there prints and passes. CI runs
//! under emulation (TCG), where timing means nothing, except the weekly
//! `kvm` cell, which runs `bench --check`.

use std::env;
use std::fs::OpenOptions;
use std::path::PathBuf;
use std::process::Command;
use std::time::Duration;

use crate::{
    KERNEL_PACKAGE, KERNEL_TARGET, MODEL_ENV, Paths, Result, STORE_BLOCKS, STORE_IMAGE,
    TENANTS_REFUSED, TENANTS_SCRIPT, TENANTS_STOP_STEP, TESTS_MARKER, bench_value, boot_headless,
    build_user_programs, console, evaluate_boot, image, kernel_modules, matrix, run, store_image,
    tenants_files, tenants_store, test_modules,
};

/// Round trips per boot, set at build time in the `ipc` test kernel.
const ROUND_TRIPS: u64 = 100_000;
const KVM: &str = "/dev/kvm";

/// The executable of test kernel `name` from Cargo's JSON messages.
fn executable(json: &str, name: &str) -> Option<PathBuf> {
    // `<name>-<hash>`, in `deps/` before Cargo 1.100 and in
    // `build/<package>/<hash>/out/` since.
    let file = format!("{name}-");
    json.lines()
        .filter(|l| l.contains("\"reason\":\"compiler-artifact\""))
        .find_map(|l| {
            let at = l.find("\"executable\":\"")? + "\"executable\":\"".len();
            let path = PathBuf::from(&l[at..at + l[at..].find('"')?]);
            path.file_name()?
                .to_str()?
                .starts_with(&file)
                .then_some(path)
        })
}

/// The nanoseconds in the kernel's `IPC round trip: <n> ns` line.
fn round_trip_ns(log: &str) -> Option<u64> {
    let rest = log.split("IPC round trip: ").nth(1)?;
    rest.split(' ').next()?.parse().ok()
}

pub fn kvm() -> Result<()> {
    OpenOptions::new()
        .read(true)
        .write(true)
        .open(KVM)
        .map_err(|e| {
            format!(
                "KVM is not available ({KVM}: {e}); the budget is defined under KVM. \
                 Enable virtualization in the firmware, load the kvm module, and add \
                 your user to the kvm group"
            )
        })?;
    Ok(())
}

/// Builds release test kernel `name` with environment variable `env` set.
fn release_kernel(paths: &Paths, name: &str, env: (&str, &str)) -> Result<PathBuf> {
    let cargo = env::var_os("CARGO").unwrap_or_else(|| "cargo".into());
    let json = run(
        Command::new(cargo)
            .current_dir(&paths.root)
            .env(env.0, env.1)
            .args(["test", "--locked", "--release", "--no-run"])
            .args(["--message-format=json", "--package", KERNEL_PACKAGE])
            .args(["--target", KERNEL_TARGET, "--test", name]),
        false,
    )?;
    executable(&String::from_utf8_lossy(&json), name).ok_or(format!(
        "cargo built no {name} test kernel (no executable in its output)"
    ))
}

fn ipc(paths: &Paths, runs: u32) -> Result<Vec<(&'static str, f64)>> {
    kvm()?;
    let elf = release_kernel(
        paths,
        "ipc",
        ("PHAROS_IPC_ROUND_TRIPS", &ROUND_TRIPS.to_string()),
    )?;
    let out = paths.runner_dir("bench-ipc");
    std::fs::create_dir_all(&out).map_err(|e| format!("cannot create {}: {e}", out.display()))?;
    let modules = test_modules(&build_user_programs(paths)?);
    let iso = image(paths, Some(elf), &modules, &out, Some(""))?;
    let kvm = ["-enable-kvm".into(), "-cpu".into(), "host".into()];
    let timeout = Duration::from_secs(60);
    let mut times = Vec::new();
    for i in 1..=runs {
        let log = out.join(format!("run-{i}.log"));
        let boot = boot_headless(&iso, &out.join("ovmf-vars.fd"), &log, false, timeout, &kvm)?;
        evaluate_boot(&boot, TESTS_MARKER, timeout)
            .map_err(|e| format!("run {i}: {e} (log: {})", log.display()))?;
        let ns = round_trip_ns(&boot.log).ok_or(format!(
            "run {i}: no round-trip line (log: {})",
            log.display()
        ))?;
        println!("  run {i}: {ns} ns per round trip ({ROUND_TRIPS} round trips, KVM)");
        times.push(ns);
    }
    times.sort_unstable();
    let median = times[times.len() / 2];
    println!(
        "IPC round trip: median {median} ns, min {} ns, max {} ns",
        times[0],
        times[times.len() - 1]
    );
    Ok(vec![("ipc_round_trip", median as f64)])
}

/// S1's numbers from the client's line (microseconds and tokens).
#[derive(Debug, PartialEq)]
struct S1Run {
    load_us: u64,
    prompt_tokens: u64,
    prompt_us: u64,
    first_token_us: u64,
    generated: u64,
    generate_us: u64,
    peak_pages: u64,
}

impl S1Run {
    fn tokens_per_s(&self) -> f64 {
        self.generated as f64 * 1e6 / self.generate_us.max(1) as f64
    }
}

/// Parses `S1: load <a> us, prompt <n> tokens in <b> us, first token <c>
/// us, <m> tokens in <d> us` and `S1 peak: <p> pages`.
fn s1_run(log: &str) -> Option<S1Run> {
    let line = log.lines().find_map(|l| l.split("S1: load ").nth(1))?;
    let n: Vec<u64> = line
        .split(|c: char| !c.is_ascii_digit())
        .filter(|w| !w.is_empty())
        .map(|w| w.parse().ok())
        .collect::<Option<_>>()?;
    let peak = log
        .split("S1 peak: ")
        .nth(1)?
        .split(' ')
        .next()?
        .parse()
        .ok()?;
    match n[..] {
        [
            load_us,
            prompt_tokens,
            prompt_us,
            first_token_us,
            generated,
            generate_us,
        ] => Some(S1Run {
            load_us,
            prompt_tokens,
            prompt_us,
            first_token_us,
            generated,
            generate_us,
            peak_pages: peak,
        }),
        _ => None,
    }
}

fn infer(paths: &Paths, runs: u32) -> Result<Vec<(&'static str, f64)>> {
    kvm()?;
    let model = env::var_os(MODEL_ENV).map(PathBuf::from).ok_or(format!(
        "{MODEL_ENV} must name qwen2.5-0.5b-instruct-q8_0.gguf (inference-evaluation.md says where to get it)"
    ))?;
    let elf = release_kernel(paths, "inference", ("PHAROS_INFER_S1", "1"))?;
    let out = paths.runner_dir("bench-infer");
    std::fs::create_dir_all(&out).map_err(|e| format!("cannot create {}: {e}", out.display()))?;
    let modules = test_modules(&build_user_programs(paths)?);
    let iso = image(paths, Some(elf), &modules, &out, Some(""))?;
    store_image::s1(&out.join(STORE_IMAGE), &model)?;
    let qemu = [
        "-enable-kvm".into(),
        "-cpu".into(),
        "host".into(),
        "-m".into(),
        "2G".into(),
    ];
    let timeout = Duration::from_secs(300);
    let mut results = Vec::new();
    for i in 1..=runs {
        let log = out.join(format!("run-{i}.log"));
        let boot = boot_headless(&iso, &out.join("ovmf-vars.fd"), &log, false, timeout, &qemu)?;
        evaluate_boot(&boot, TESTS_MARKER, timeout)
            .map_err(|e| format!("run {i}: {e} (log: {})", log.display()))?;
        let r =
            s1_run(&boot.log).ok_or(format!("run {i}: no S1 lines (log: {})", log.display()))?;
        println!(
            "  run {i}: load {:.2} s, prompt {} tokens in {:.2} s, first token {:.2} s, {} tokens at {:.1} tokens/s, service peak {} MiB mapped; text identical to the host's",
            r.load_us as f64 / 1e6,
            r.prompt_tokens,
            r.prompt_us as f64 / 1e6,
            r.first_token_us as f64 / 1e6,
            r.generated,
            r.tokens_per_s(),
            (r.peak_pages * 4096) >> 20,
        );
        results.push(r);
    }
    let median = |f: &dyn Fn(&S1Run) -> f64| {
        let mut v: Vec<f64> = results.iter().map(f).collect();
        v.sort_by(f64::total_cmp);
        v[v.len() / 2]
    };
    let first = median(&|r| r.first_token_us as f64);
    let cold = median(&|r| (r.load_us + r.first_token_us) as f64);
    let rate = median(&|r| r.tokens_per_s());
    println!(
        "S1 on Pharos (KVM, median of {runs}): first token {:.2} s, {rate:.1} tokens/s; \
         the first request after boot also loads the model: {:.2} s + {:.2} s = {:.2} s",
        first / 1e6,
        median(&|r| r.load_us as f64) / 1e6,
        first / 1e6,
        cold / 1e6,
    );
    Ok(vec![
        ("s1_first_token", (first / 1e3).round()),
        ("s1_tokens_per_s", (rate * 10.0).round() / 10.0),
    ])
}

/// Which way a metric gets worse.
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Worse {
    /// A time: higher is worse; the limit is a ceiling.
    Higher,
    /// A rate: lower is worse; the limit is a floor.
    Lower,
}

/// One row of D-042's budget (tenants.md, "The budget and the benchmark
/// harness").
#[derive(Debug)]
pub struct Metric {
    pub name: &'static str,
    /// The `cargo xtask bench <name>` that measures it.
    pub bench: &'static str,
    pub unit: &'static str,
    pub worse: Worse,
    /// D-042's ceiling (a floor for [`Worse::Lower`]); `None`: measured and
    /// stated, no ceiling.
    pub limit: Option<f64>,
    /// How far past this CPU model's baseline fails, in percent of it;
    /// for a metric in `%`, which may be zero or negative, in percentage
    /// points instead.
    pub threshold: u32,
    /// What D-042 asks, for the printout.
    pub budget: &'static str,
    /// `Some(why)`: not measured yet, and what it waits for.
    pub planned: Option<&'static str>,
}

/// The `tenants` kernel's three numbers under KVM (#385), each boot a
/// fresh store: agents of tenants `b` and `c` failed by `BUSY` (the most
/// of any run), the pages an added tenant's runtime holds once ready (the
/// median), and `stop all`'s answer on the trusted console with every
/// tenant loaded, by the runner's wall clock (the worst run, as D-042's
/// "worst of 20").
fn tenants(paths: &Paths, runs: u32) -> Result<Vec<(&'static str, f64)>> {
    kvm()?;
    let elf = release_kernel(paths, "tenants", ("PHAROS_BENCH_TENANTS", "1"))?;
    let out = paths.runner_dir("bench-tenants");
    std::fs::create_dir_all(&out).map_err(|e| format!("cannot create {}: {e}", out.display()))?;
    let modules = kernel_modules(paths, &tenants_files(&build_user_programs(paths)?))?;
    let iso = image(paths, Some(elf), &modules, &out, Some(""))?;
    let qemu = ["-enable-kvm".into(), "-cpu".into(), "host".into()];
    let timeout = crate::TENANTS_TIMEOUT;
    let (mut busy, mut pages, mut stops) = (Vec::new(), Vec::new(), Vec::new());
    for i in 1..=runs {
        let store = out.join(STORE_IMAGE);
        store_image::fresh(&store, STORE_BLOCKS)?;
        tenants_store(&store)?;
        let log = out.join(format!("run-{i}.log"));
        let _ = std::fs::remove_file(&log);
        let base = console::fresh(&out, console::PIPE)?;
        let script =
            console::Script::start_looping(&base, None, Some(&log), TENANTS_SCRIPT, None, true)?;
        let boot = boot_headless(&iso, &out.join("ovmf-vars.fd"), &log, false, timeout, &qemu)?;
        let at = |e: String| format!("run {i}: {e} (log: {})", log.display());
        evaluate_boot(&boot, TESTS_MARKER, timeout).map_err(at)?;
        script.finish(TENANTS_REFUSED).map_err(at)?;
        let stop = script
            .took(TENANTS_STOP_STEP)
            .ok_or_else(|| at("no stop all answer".to_owned()))?;
        let value = |metric: &str| {
            bench_value(&boot.log, metric).ok_or_else(|| at(format!("no bench {metric} line")))
        };
        let (b, p) = (value("agents_busy")?, value("tenant_memory")?);
        let ms = stop.as_secs_f64() * 1e3;
        println!(
            "  run {i}: {b} agents failed by BUSY, {p} pages per added tenant, stop all answered in {ms:.1} ms (KVM)"
        );
        busy.push(b);
        pages.push(p);
        stops.push(ms);
    }
    let most = |v: &[f64]| v.iter().copied().fold(0.0, f64::max);
    pages.sort_by(f64::total_cmp);
    Ok(vec![
        ("agents_busy", most(&busy)),
        ("tenant_memory", pages[pages.len() / 2]),
        ("stop_all_kvm", (most(&stops) * 10.0).round() / 10.0),
    ])
}

/// The `inference` kernel built with `PHAROS_INFER_BROKER` (#387): the
/// model broker started in front of the inference service, and S1's first
/// token taken five times in turn, directly and through the broker, with
/// the real model under KVM. Each boot prints the broker's mean over the
/// direct mean, less 100 %; the median of the runs.
fn broker(paths: &Paths, runs: u32) -> Result<Vec<(&'static str, f64)>> {
    kvm()?;
    let model = env::var_os(MODEL_ENV).map(PathBuf::from).ok_or(format!(
        "{MODEL_ENV} must name qwen2.5-0.5b-instruct-q8_0.gguf (inference-evaluation.md says where to get it)"
    ))?;
    let elf = release_kernel(paths, "inference", ("PHAROS_INFER_BROKER", "1"))?;
    let out = paths.runner_dir("bench-broker");
    std::fs::create_dir_all(&out).map_err(|e| format!("cannot create {}: {e}", out.display()))?;
    let modules = test_modules(&build_user_programs(paths)?);
    let iso = image(paths, Some(elf), &modules, &out, Some(""))?;
    store_image::s1(&out.join(STORE_IMAGE), &model)?;
    let qemu = [
        "-enable-kvm".into(),
        "-cpu".into(),
        "host".into(),
        "-m".into(),
        "2G".into(),
    ];
    let timeout = Duration::from_secs(300);
    let mut values = Vec::new();
    for i in 1..=runs {
        let log = out.join(format!("run-{i}.log"));
        let boot = boot_headless(&iso, &out.join("ovmf-vars.fd"), &log, false, timeout, &qemu)?;
        let at = |e: String| format!("run {i}: {e} (log: {})", log.display());
        evaluate_boot(&boot, TESTS_MARKER, timeout).map_err(at)?;
        let times = boot
            .log
            .lines()
            .find_map(|l| l.split("S1 first token, ").nth(1))
            .ok_or_else(|| at("no first-token line".to_owned()))?;
        let value = bench_value(&boot.log, "broker_first_token_overhead")
            .ok_or_else(|| at("no bench broker_first_token_overhead line".to_owned()))?;
        println!(
            "  run {i}: first token {}; the broker adds {value} % (KVM)",
            times.trim_end()
        );
        values.push(value);
    }
    values.sort_by(f64::total_cmp);
    Ok(vec![(
        "broker_first_token_overhead",
        values[values.len() / 2],
    )])
}

/// Runs test kernel `name`, built for release, as `cargo xtask test` runs
/// it (its image, store, host servers, trusted console, and every check
/// after the boot), under KVM: Cargo's runner in the `kvm` cell. Its
/// serial log.
fn release_test(paths: &Paths, name: &str) -> Result<String> {
    kvm()?;
    let log =
        (paths.target.join("xtask").join("logs").join("kvm")).join(format!("test-{name}.log"));
    let _ = std::fs::remove_file(&log);
    let cargo = env::var_os("CARGO").unwrap_or_else(|| "cargo".into());
    run(
        Command::new(cargo)
            .current_dir(&paths.root)
            .env(matrix::CELL_ENV, "kvm")
            .args(["test", "--locked", "--release", "--package", KERNEL_PACKAGE])
            .args(["--target", KERNEL_TARGET, "--test", name]),
        true,
    )?;
    std::fs::read_to_string(&log).map_err(|e| format!("cannot read {}: {e}", log.display()))
}

/// The median of `runs` boots of release test kernel `name` under KVM,
/// each printing `bench <metric> <value> <unit>` (#387): `boot`'s `system`
/// kernel and `durable`'s `channels` kernel.
fn release_metric(
    paths: &Paths,
    name: &str,
    metric: &'static str,
    runs: u32,
) -> Result<Vec<(&'static str, f64)>> {
    let mut values = Vec::new();
    for i in 1..=runs {
        let log = release_test(paths, name)?;
        let value = bench_value(&log, metric)
            .ok_or_else(|| format!("run {i}: the {name} kernel printed no bench {metric} line"))?;
        println!("  run {i}: {metric} {value} ms (KVM)");
        values.push(value);
    }
    values.sort_by(f64::total_cmp);
    Ok(vec![(metric, values[values.len() / 2])])
}

/// The mock provider's routes of `remoter`'s timed models (#387): 32's
/// Messages, 33's Chat.
const REMOTE_ROUTES: [(u32, &str); 2] = [(32, "/v1/messages"), (33, "/v1/chat/completions")];

/// A remote request's time in Pharos (#387), in ms: for each of
/// [`REMOTE_ROUTES`], `remoter`'s `remote request <model>: <us> us` (the
/// guest's clock, from its `INFER` to the whole text) less the mock
/// provider's `time <path> <us> us` (its own clock, from the request's
/// headers read to its answer written); the slower of the two.
fn remote_ms(log: &str, server: &str) -> Option<f64> {
    let micros = |text: &str, head: &str| -> Option<u64> {
        text.lines()
            .find_map(|l| l.split(head).nth(1))?
            .split(' ')
            .next()?
            .parse()
            .ok()
    };
    REMOTE_ROUTES
        .iter()
        .map(|&(model, path)| {
            let guest = micros(log, &format!("remote request {model}: "))?;
            let own = micros(server, &format!("time {path} "))?;
            Some(guest.checked_sub(own)? as f64 / 1e3)
        })
        .try_fold(0.0, |most: f64, v| Some(most.max(v?)))
}

/// The `broker` kernel in release under KVM (#387), with its mock
/// provider: [`remote_ms`] per boot, the median.
fn remote(paths: &Paths, runs: u32) -> Result<Vec<(&'static str, f64)>> {
    let mut values = Vec::new();
    for i in 1..=runs {
        let log = release_test(paths, "broker")?;
        let file = paths
            .runner_dir("broker")
            .join("tls")
            .join("vault-server.log");
        let server = std::fs::read_to_string(&file)
            .map_err(|e| format!("run {i}: cannot read {}: {e}", file.display()))?;
        let ms = remote_ms(&log, &server).ok_or_else(|| {
            format!(
                "run {i}: no remote request time in the log, or none in {}",
                file.display()
            )
        })?;
        println!(
            "  run {i}: a remote request's time in Pharos, the slower of two, {ms:.1} ms (KVM)"
        );
        values.push(ms);
    }
    values.sort_by(f64::total_cmp);
    Ok(vec![(
        "remote_request",
        (values[values.len() / 2] * 10.0).round() / 10.0,
    )])
}

/// D-042's budget: every row of tenants.md's table, measured or planned.
/// `stop all` in every CI cell (TCG) is not here: the `exhaustion` runner
/// holds it to `EXHAUSTION_BOUND` (200 ms, never raised, #333).
pub const BUDGET: &[Metric] = &[
    Metric {
        name: "ipc_round_trip",
        bench: "ipc",
        unit: "ns",
        worse: Worse::Higher,
        limit: Some(2_000.0),
        threshold: 10,
        budget: "median at most 2,000 ns (D-004)",
        planned: None,
    },
    Metric {
        name: "s1_first_token",
        bench: "infer",
        unit: "ms",
        worse: Worse::Higher,
        limit: Some(10_000.0),
        threshold: 10,
        budget: "S1's first token within 10 s",
        planned: None,
    },
    Metric {
        name: "s1_tokens_per_s",
        bench: "infer",
        unit: "tokens/s",
        worse: Worse::Lower,
        limit: Some(5.0),
        threshold: 10,
        budget: "S1 at 5 tokens/s or more",
        planned: None,
    },
    Metric {
        name: "broker_first_token_overhead",
        bench: "broker",
        unit: "%",
        worse: Worse::Higher,
        limit: Some(5.0),
        threshold: 10,
        budget: "the broker adds at most 5 % to S1's first token, the same day",
        planned: None,
    },
    Metric {
        name: "remote_request",
        bench: "remote",
        unit: "ms",
        worse: Worse::Higher,
        limit: Some(100.0),
        threshold: 25,
        budget: "a remote request's time in Pharos, the server's excluded, at most 100 ms",
        planned: None,
    },
    Metric {
        name: "durable_message",
        bench: "durable",
        unit: "ms",
        worse: Worse::Higher,
        limit: Some(50.0),
        threshold: 25,
        budget: "a durable message, send to receive, at most 50 ms",
        planned: None,
    },
    Metric {
        name: "agents_busy",
        bench: "tenants",
        unit: "failures",
        worse: Worse::Higher,
        limit: Some(0.0),
        threshold: 0,
        budget: "8 agents across 2 tenants, none failed by BUSY",
        planned: None,
    },
    Metric {
        name: "tenant_memory",
        bench: "tenants",
        unit: "pages",
        worse: Worse::Higher,
        limit: None,
        threshold: 10,
        budget: "the memory each added tenant costs, measured and stated",
        planned: None,
    },
    Metric {
        name: "stop_all_kvm",
        bench: "tenants",
        unit: "ms",
        worse: Worse::Higher,
        limit: Some(100.0),
        threshold: 50,
        budget: "stop all under KVM with every tenant loaded, at most 100 ms",
        planned: None,
    },
    Metric {
        name: "boot_system_ready",
        bench: "boot",
        unit: "ms",
        worse: Worse::Higher,
        limit: None,
        threshold: 25,
        budget: "boot to `system ready`, measured and stated",
        planned: None,
    },
];

/// The benchmarks `bench` runs with no name: those that need only KVM
/// (the weekly `kvm` cell's).
pub const DEFAULT: &[&str] = &["ipc", "tenants", "durable", "boot", "remote"];

/// The benchmarks `name` selects (`None`: [`DEFAULT`]), or why not.
pub fn select(name: Option<&str>) -> Result<Vec<&'static str>> {
    let Some(name) = name else {
        return Ok(DEFAULT.to_vec());
    };
    let rows: Vec<&Metric> = BUDGET.iter().filter(|m| m.bench == name).collect();
    match rows.iter().find_map(|m| m.planned) {
        _ if rows.is_empty() => {
            let mut names: Vec<&str> = BUDGET.iter().map(|m| m.bench).collect();
            names.dedup();
            Err(format!(
                "no benchmark '{name}'; the benchmarks are {}",
                names.join(", ")
            ))
        }
        Some(why) => Err(format!(
            "bench {name} is planned, not implemented: it {why} (tenants.md)"
        )),
        None => Ok(vec![rows[0].bench]),
    }
}

/// The committed baselines, from the workspace root (CI never writes it).
pub const BASELINE_FILE: &str = "xtask/bench-baseline.txt";

/// One baseline: a metric's value on one CPU model.
#[derive(Debug, PartialEq)]
pub struct Baseline {
    pub metric: &'static str,
    pub value: f64,
    pub cpu: String,
}

/// Parses [`BASELINE_FILE`]: `<metric> <value> <cpu model>` per line, the
/// CPU model as `/proc/cpuinfo`'s `model name` gives it; `#` starts a
/// comment line. A metric not in [`BUDGET`], a planned one, a value that is
/// not a number (negative only for a metric in `%`), or a second value for
/// one metric and model is refused, with its line number.
pub fn parse_baselines(text: &str) -> Result<Vec<Baseline>> {
    let mut out: Vec<Baseline> = Vec::new();
    for (i, line) in text.lines().enumerate() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let at = |e: String| format!("{BASELINE_FILE} line {}: {e}", i + 1);
        let mut words = line.split_whitespace();
        let (name, value) = (words.next().unwrap_or(""), words.next().unwrap_or(""));
        let cpu = words.collect::<Vec<_>>().join(" ");
        let metric = BUDGET
            .iter()
            .find(|m| m.name == name)
            .ok_or_else(|| at(format!("no metric '{name}'")))?;
        if metric.planned.is_some() {
            return Err(at(format!("{name} is planned; it has no measurement")));
        }
        let value: f64 = value
            .parse()
            .ok()
            .filter(|v: &f64| v.is_finite() && (*v >= 0.0 || metric.unit == "%"))
            .ok_or_else(|| at(format!("'{value}' is not a number of {}", metric.unit)))?;
        if cpu.is_empty() {
            return Err(at("no CPU model after the value".to_owned()));
        }
        if out.iter().any(|b| b.metric == metric.name && b.cpu == cpu) {
            return Err(at(format!("a second {name} for {cpu}")));
        }
        out.push(Baseline {
            metric: metric.name,
            value,
            cpu,
        });
    }
    Ok(out)
}

/// A CPU model name with its runs of spaces made one.
fn cpu_name(s: &str) -> String {
    s.split_whitespace().collect::<Vec<_>>().join(" ")
}

/// The first `model name` in `/proc/cpuinfo`'s text; `None` if there is
/// none (then no baseline matches, and `--check` prints and passes).
pub fn cpu_model(cpuinfo: &str) -> Option<String> {
    cpuinfo
        .lines()
        .find(|l| l.split(':').next().map(str::trim) == Some("model name"))
        .and_then(|l| l.split_once(':'))
        .map(|(_, v)| cpu_name(v))
        .filter(|v| !v.is_empty())
}

/// A measured value against its budget and baseline.
#[derive(Debug, PartialEq)]
pub enum Verdict {
    /// Past D-042's limit: always fails.
    OverLimit(f64),
    /// Past the baseline by more than the threshold: fails `--check`.
    Regressed {
        baseline: f64,
        bound: f64,
    },
    Within {
        baseline: f64,
        bound: f64,
    },
    /// No baseline for this CPU model: printed, passes.
    NoBaseline,
}

impl Verdict {
    pub fn fails(&self) -> bool {
        matches!(self, Self::OverLimit(_) | Self::Regressed { .. })
    }
}

/// `value` of `metric` against its limit and, if any, this CPU model's
/// `baseline`.
pub fn judge(metric: &Metric, value: f64, baseline: Option<f64>) -> Verdict {
    let past = |v: f64, bound: f64| match metric.worse {
        Worse::Higher => v > bound,
        Worse::Lower => v < bound,
    };
    if let Some(limit) = metric.limit.filter(|&l| past(value, l)) {
        return Verdict::OverLimit(limit);
    }
    let Some(baseline) = baseline else {
        return Verdict::NoBaseline;
    };
    // A metric in `%` (the broker's overhead) sits near zero, either side,
    // so its threshold is in percentage points, not a share of it.
    let t = f64::from(metric.threshold);
    let bound = match (metric.unit == "%", metric.worse) {
        (true, Worse::Higher) => baseline + t,
        (true, Worse::Lower) => baseline - t,
        (false, Worse::Higher) => baseline * (1.0 + t / 100.0),
        (false, Worse::Lower) => baseline * (1.0 - t / 100.0),
    };
    if past(value, bound) {
        Verdict::Regressed { baseline, bound }
    } else {
        Verdict::Within { baseline, bound }
    }
}

/// A value as the baseline file and the printout write it.
fn shown(v: f64) -> String {
    format!("{}", (v * 10.0).round() / 10.0)
}

/// One line for `metric`'s `verdict`.
fn verdict_line(metric: &Metric, verdict: &Verdict, cpu: &str) -> String {
    let u = metric.unit;
    match verdict {
        Verdict::OverLimit(l) => format!(
            "FAILED: past D-042's limit of {} {u} ({})",
            shown(*l),
            metric.budget
        ),
        Verdict::Regressed { baseline, bound } => format!(
            "FAILED: regressed past {} {u}, {} % from this CPU's baseline of {} {u}",
            shown(*bound),
            metric.threshold,
            shown(*baseline)
        ),
        Verdict::Within { baseline, bound } => format!(
            "within {} {u} ({} % from this CPU's baseline of {} {u}) and {}",
            shown(*bound),
            metric.threshold,
            shown(*baseline),
            metric.budget
        ),
        Verdict::NoBaseline => format!(
            "within {}; no baseline for '{cpu}' in {BASELINE_FILE}, so not compared",
            metric.budget
        ),
    }
}

/// Runs `benches` (`runs` boots each, or each one's default) and judges
/// every metric they measure; with `check`, against [`BASELINE_FILE`] for
/// this CPU model. Fails if any value is past its limit, or, with `check`,
/// past its baseline's threshold.
pub fn bench(paths: &Paths, benches: &[&str], runs: Option<u32>, check: bool) -> Result<()> {
    let cpu = std::fs::read_to_string("/proc/cpuinfo")
        .ok()
        .and_then(|t| cpu_model(&t))
        .unwrap_or_else(|| "unknown".to_owned());
    let baselines = if check {
        let path = paths.root.join(BASELINE_FILE);
        let text = std::fs::read_to_string(&path)
            .map_err(|e| format!("cannot read {}: {e}", path.display()))?;
        parse_baselines(&text)?
    } else {
        Vec::new()
    };
    let mut measured = Vec::new();
    for &b in benches {
        measured.extend(match b {
            "ipc" => ipc(paths, runs.unwrap_or(5))?,
            "infer" => infer(paths, runs.unwrap_or(3))?,
            "tenants" => tenants(paths, runs.unwrap_or(3))?,
            "broker" => broker(paths, runs.unwrap_or(3))?,
            "remote" => remote(paths, runs.unwrap_or(3))?,
            "durable" => release_metric(paths, "channels", "durable_message", runs.unwrap_or(3))?,
            "boot" => release_metric(paths, "system", "boot_system_ready", runs.unwrap_or(5))?,
            other => return Err(format!("bench {other} has no runner")),
        });
    }
    println!("CPU model: {cpu}");
    let mut failed = Vec::new();
    for (name, value) in measured {
        let metric = BUDGET
            .iter()
            .find(|m| m.name == name)
            .ok_or(format!("{name} is not in the budget table"))?;
        let baseline = baselines
            .iter()
            .find(|b| b.metric == name && b.cpu == cpu)
            .map(|b| b.value);
        let verdict = judge(metric, value, baseline);
        println!("bench {name} {} {}", shown(value), metric.unit);
        let line = match verdict {
            Verdict::NoBaseline if !check => {
                format!(
                    "within {}; not compared with a baseline (no --check)",
                    metric.budget
                )
            }
            _ => verdict_line(metric, &verdict, &cpu),
        };
        println!("  {line}");
        println!(
            "  baseline line, for the maintainer: {name} {} {cpu}",
            shown(value)
        );
        if verdict.fails() {
            failed.push(name);
        }
    }
    for m in BUDGET {
        if let Some(why) = m.planned {
            println!("planned: {} ({}): {why}; not measured", m.name, m.budget);
        }
    }
    if failed.is_empty() {
        Ok(())
    } else {
        Err(format!("benchmark failed: {}", failed.join(", ")))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn finds_the_executable_and_the_time() {
        let json = concat!(
            r#"{"reason":"compiler-artifact","target":{"name":"pharos_kernel"},"executable":null}"#,
            "\n",
            r#"{"reason":"compiler-artifact","executable":"/w/target/x86_64-unknown-none/release/deps/ipc-0f3a"}"#,
            "\n",
            r#"{"reason":"build-finished","success":true}"#,
        );
        assert_eq!(
            executable(json, "ipc"),
            Some(PathBuf::from(
                "/w/target/x86_64-unknown-none/release/deps/ipc-0f3a"
            ))
        );
        assert_eq!(executable(r#"{"reason":"build-finished"}"#, "ipc"), None);
        // Cargo 1.100's layout; the kernel itself is not a match.
        let new = concat!(
            r#"{"reason":"compiler-artifact","executable":"/w/target/x86_64-unknown-none/release/pharos-kernel"}"#,
            "\n",
            r#"{"reason":"compiler-artifact","executable":"/w/target/x86_64-unknown-none/release/build/pharos-kernel/bb3e/out/inference-bb3e"}"#,
        );
        assert_eq!(
            executable(new, "inference"),
            Some(PathBuf::from(
                "/w/target/x86_64-unknown-none/release/build/pharos-kernel/bb3e/out/inference-bb3e"
            ))
        );
        assert_eq!(executable(new, "ipc"), None);
        assert_eq!(executable(json, "inference"), None);
        let log = "x\nIPC round trip: 1987 ns (100000 round trips in 198700 us; ...)\n";
        assert_eq!(round_trip_ns(log), Some(1987));
        assert_eq!(round_trip_ns("nothing"), None);
    }

    #[test]
    fn parses_the_s1_lines() {
        let log = "  9: S1: load 2500000 us, prompt 233 tokens in 8100000 us, first token 8300000 us, 128 tokens in 9000000 us\nS1 peak: 200000 pages mapped by the service\n";
        let r = s1_run(log).unwrap();
        assert_eq!(
            r,
            S1Run {
                load_us: 2_500_000,
                prompt_tokens: 233,
                prompt_us: 8_100_000,
                first_token_us: 8_300_000,
                generated: 128,
                generate_us: 9_000_000,
                peak_pages: 200_000,
            }
        );
        assert!((r.tokens_per_s() - 14.222).abs() < 0.01);
        assert_eq!(
            s1_run("  S1: load 1 us, prompt 2 tokens\nS1 peak: 3 pages"),
            None
        );
        assert_eq!(s1_run(&log.replace("S1 peak", "x")), None);
    }
    #[test]
    fn the_budget_table_holds_d042s_ceilings() {
        let row = |n: &str| BUDGET.iter().find(|m| m.name == n).unwrap();
        let limit = |n: &str| row(n).limit;
        assert_eq!(limit("ipc_round_trip"), Some(2_000.0));
        assert_eq!(limit("s1_first_token"), Some(10_000.0));
        assert_eq!(limit("s1_tokens_per_s"), Some(5.0));
        assert_eq!(row("s1_tokens_per_s").worse, Worse::Lower);
        assert_eq!(limit("broker_first_token_overhead"), Some(5.0));
        assert_eq!(limit("remote_request"), Some(100.0));
        assert_eq!(limit("durable_message"), Some(50.0));
        assert_eq!(limit("agents_busy"), Some(0.0));
        assert_eq!(limit("stop_all_kvm"), Some(100.0));
        // Thresholds as tenants.md's table gives them.
        for (n, t) in [
            ("ipc_round_trip", 10),
            ("s1_first_token", 10),
            ("remote_request", 25),
            ("durable_message", 25),
            ("tenant_memory", 10),
            ("boot_system_ready", 25),
            ("stop_all_kvm", 50),
        ] {
            assert_eq!(row(n).threshold, t, "{n}");
        }
        // Names are unique; since #387 every row is measured, each by a
        // bench with a runner.
        for (i, m) in BUDGET.iter().enumerate() {
            assert!(BUDGET[..i].iter().all(|o| o.name != m.name), "{}", m.name);
            assert!(m.planned.is_none(), "{}", m.name);
            assert!(
                matches!(
                    m.bench,
                    "ipc" | "infer" | "tenants" | "broker" | "remote" | "durable" | "boot"
                ),
                "{}",
                m.name
            );
        }
        for n in ["agents_busy", "tenant_memory", "stop_all_kvm"] {
            assert_eq!(row(n).bench, "tenants", "{n}");
        }
        for (n, bench) in [
            ("broker_first_token_overhead", "broker"),
            ("remote_request", "remote"),
            ("durable_message", "durable"),
            ("boot_system_ready", "boot"),
        ] {
            assert_eq!(row(n).bench, bench, "{n}");
        }
        assert_eq!(limit("boot_system_ready"), None);
    }

    #[test]
    fn selects_a_benchmark_or_says_why_not() {
        // No name: every benchmark that needs only KVM (the weekly `kvm`
        // cell's); `infer` and `broker` need the model file.
        assert_eq!(
            select(None),
            Ok(vec!["ipc", "tenants", "durable", "boot", "remote"])
        );
        assert_eq!(select(Some("ipc")), Ok(vec!["ipc"]));
        assert_eq!(select(Some("infer")), Ok(vec!["infer"]));
        assert_eq!(select(Some("tenants")), Ok(vec!["tenants"]));
        for b in ["broker", "remote", "durable", "boot"] {
            assert_eq!(select(Some(b)), Ok(vec![b]));
        }
        let unknown = select(Some("nope")).unwrap_err();
        assert!(unknown.contains("ipc, infer"), "{unknown}");
        assert!(
            unknown.ends_with("ipc, infer, broker, remote, durable, tenants, boot"),
            "{unknown}"
        );
    }

    #[test]
    fn reads_the_new_kernels_numbers() {
        // `inferclient` 7's and the `system` and `channels` kernels' lines
        // (#387), as the serial log has them.
        let log = "process 9: S1 first token, direct 6400123 us, broker 6410456 us\r\n\
                   process 9: bench broker_first_token_overhead -0.12 %\n\
                   bench boot_system_ready 1234.5 ms\n\
                   process 4: bench durable_message 3.456 ms\n";
        assert_eq!(bench_value(log, "broker_first_token_overhead"), Some(-0.12));
        assert_eq!(bench_value(log, "boot_system_ready"), Some(1234.5));
        assert_eq!(bench_value(log, "durable_message"), Some(3.456));
    }

    #[test]
    fn takes_the_server_s_time_off_a_remote_request() {
        let log = "process 7: agents: remoter: remote request 32: 41500 us\n\
                   process 7: agents: remoter: remote request 33: 30250 us\n";
        let server = "ready\nPOST /v1/messages auth=ok body x\ntime /v1/messages 1500 us\n\
                      POST /v1/chat/completions auth=ok body y\ntime /v1/chat/completions 250 us\n";
        // 40 ms and 30 ms: the slower.
        assert_eq!(remote_ms(log, server), Some(40.0));
        let faster = log.replace("41500", "20500");
        assert_eq!(remote_ms(&faster, server), Some(30.0));
        // Either side missing, or the server's longer than the guest's.
        assert_eq!(remote_ms(log, "ready\ntime /v1/messages 1500 us\n"), None);
        assert_eq!(remote_ms("process 7: nothing", server), None);
        assert_eq!(remote_ms(log, &server.replace("1500 us", "50000 us")), None);
    }

    #[test]
    fn reads_the_tenants_kernel_s_numbers() {
        let log = "  bench agents_busy 0 failures\r\n  bench tenant_memory 412 pages\n";
        assert_eq!(bench_value(log, "agents_busy"), Some(0.0));
        assert_eq!(bench_value(log, "tenant_memory"), Some(412.0));
        assert_eq!(bench_value(log, "stop_all_kvm"), None);
        assert_eq!(
            bench_value("bench agents_busy x failures", "agents_busy"),
            None
        );
    }

    const CPU: &str = "Intel(R) Core(TM) i9-10900K CPU @ 3.70GHz";

    #[test]
    fn parses_the_baseline_file() {
        let text = format!(
            "# comment\n\nipc_round_trip 1888 {CPU}\nipc_round_trip   1950   AMD  EPYC 7763 64-Core Processor\ns1_tokens_per_s 13.9 {CPU}\n"
        );
        let b = parse_baselines(&text).unwrap();
        assert_eq!(
            b,
            [
                Baseline {
                    metric: "ipc_round_trip",
                    value: 1888.0,
                    cpu: CPU.to_owned()
                },
                Baseline {
                    metric: "ipc_round_trip",
                    value: 1950.0,
                    cpu: "AMD EPYC 7763 64-Core Processor".to_owned()
                },
                Baseline {
                    metric: "s1_tokens_per_s",
                    value: 13.9,
                    cpu: CPU.to_owned()
                },
            ]
        );
        assert_eq!(parse_baselines("# only comments\n"), Ok(Vec::new()));
        // A count may be 0 (no agent failed by BUSY), and only a metric in
        // `%` may be negative (the broker faster than direct, within noise).
        let signed = parse_baselines(&format!(
            "agents_busy 0 {CPU}\nbroker_first_token_overhead -0.2 {CPU}\n"
        ))
        .unwrap();
        assert_eq!((signed[0].value, signed[1].value), (0.0, -0.2));
        // The committed file parses.
        parse_baselines(include_str!("../bench-baseline.txt")).unwrap();
        for bad in [
            format!("nope 1 {CPU}"),
            format!("ipc_round_trip x {CPU}"),
            format!("ipc_round_trip -5 {CPU}"),
            format!("agents_busy -1 {CPU}"),
            format!("ipc_round_trip NaN {CPU}"),
            "ipc_round_trip 1888".to_owned(),
            format!("ipc_round_trip 1888 {CPU}\nipc_round_trip 1900 {CPU}"),
        ] {
            let e = parse_baselines(&bad).unwrap_err();
            assert!(e.contains("line "), "{bad}: {e}");
        }
    }

    #[test]
    fn reads_the_cpu_model() {
        let info = format!(
            "processor\t: 0\nvendor_id\t: GenuineIntel\nmodel\t\t: 165\nmodel name\t: {CPU}\n\nprocessor\t: 1\nmodel name\t: other\n"
        );
        assert_eq!(cpu_model(&info).as_deref(), Some(CPU));
        assert_eq!(cpu_model("processor : 0\nmodel : 1\n"), None);
        assert_eq!(cpu_model("model name :   \n"), None);
    }

    #[test]
    fn compares_against_the_baseline_and_the_limit() {
        let row = |n: &str| BUDGET.iter().find(|m| m.name == n).unwrap();
        let ipc = row("ipc_round_trip");
        // Within 10 % of 1,700 ns (bound 1,870).
        let within = judge(ipc, 1_860.0, Some(1_700.0));
        assert!(matches!(within, Verdict::Within { .. }) && !within.fails());
        // Past it: a regression fails, though under the 2,000 ns ceiling.
        let regressed = judge(ipc, 1_880.0, Some(1_700.0));
        assert!(matches!(regressed, Verdict::Regressed { .. }) && regressed.fails());
        // A CPU model with no baseline prints and passes.
        assert_eq!(judge(ipc, 1_990.0, None), Verdict::NoBaseline);
        assert!(!judge(ipc, 1_990.0, None).fails());
        // Past the ceiling fails always: with no baseline, and within one.
        assert_eq!(judge(ipc, 2_001.0, None), Verdict::OverLimit(2_000.0));
        assert!(judge(ipc, 2_001.0, Some(1_990.0)).fails());
        assert!(!judge(ipc, 2_000.0, None).fails());
        // A rate gets worse downwards: 10 % under 13.9 is 12.51.
        let rate = row("s1_tokens_per_s");
        assert!(!judge(rate, 12.6, Some(13.9)).fails());
        assert!(judge(rate, 12.4, Some(13.9)).fails());
        assert_eq!(judge(rate, 4.9, None), Verdict::OverLimit(5.0));
        // A metric in `%` regresses by percentage points, not a share: a
        // baseline of -0.2 % with 10 points fails past 9.8 %, and the 5 %
        // ceiling still fails first.
        let overhead = row("broker_first_token_overhead");
        assert_eq!(
            judge(overhead, 3.0, Some(-0.2)),
            Verdict::Within {
                baseline: -0.2,
                bound: 9.8
            }
        );
        assert_eq!(judge(overhead, 5.1, Some(-0.2)), Verdict::OverLimit(5.0));
        // A count with a 0 baseline and threshold fails at the first one.
        let busy = row("agents_busy");
        assert!(!judge(busy, 0.0, Some(0.0)).fails());
        assert!(judge(busy, 1.0, Some(0.0)).fails());
        // A row with no ceiling only regresses.
        let boot = row("boot_system_ready");
        assert_eq!(judge(boot, 1e9, None), Verdict::NoBaseline);
    }
}
