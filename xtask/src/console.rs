//! The trusted path's host side (D-018, agents.md): QEMU attaches the
//! guest's virtio-console to two FIFOs next to the boot image, `trust.in`
//! (what the user types) and `trust.out` (what the trusted service says).
//! `cargo xtask run` leaves them for the user; the `trust` test kernel's
//! runner plays the user from a [`Script`]. A script may also drive QEMU's
//! monitor (QMP) through a second pair, `qmp.in` and `qmp.out` (#171).

use std::fs::{self, OpenOptions};
use std::io::{BufRead, IsTerminal, Read, Write};
use std::os::unix::fs::FileTypeExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

/// The FIFOs' common name: QEMU's `pipe` character device opens
/// `<path>.in` and `<path>.out`.
pub const PIPE: &str = "trust";
/// The QMP pair's name.
pub const QMP: &str = "qmp";
/// A step's `send` with this prefix goes to QMP, not the console.
pub const QMP_PREFIX: &str = "qmp:";
/// A step's `expect` with this prefix matches only after the previous
/// step's match, so a line seen before can be waited for again.
pub const AFTER: &str = ">";

/// The steps every [`Script`] starts with: logging in as the test person
/// (`pharos_services::TEST_PERSON`), whom the runner seeds (#310).
pub const LOGIN: &[Step] = &[
    ("trust: ready", "login admin\n"),
    ("passphrase:", "pharos-test-passphrase\n"),
    ("logged in as admin", ""),
];

/// Makes `trust.in` and `trust.out` FIFOs in `dir` (replacing anything
/// else by those names); returns `dir/trust`.
pub fn fifos(dir: &Path) -> Result<PathBuf, String> {
    fifos_named(dir, PIPE)
}

/// New FIFOs named `name` in `dir`, for a script that must not share its
/// FIFOs with an earlier one's: a [`Script`]'s readers keep theirs open for
/// the process's life, so they would read a second boot's console in the
/// same runner (`test --repeat`, #189). Later [`fifos`] calls keep these.
// ponytail: the old readers stay blocked on the old FIFOs, a few threads per boot; stop them on drop if a runner ever boots many times
pub fn fresh(dir: &Path, name: &str) -> Result<PathBuf, String> {
    for end in ["in", "out"] {
        let _ = fs::remove_file(dir.join(name).with_extension(end));
    }
    fifos_named(dir, name)
}

/// [`fifos`] named `name`.
pub fn fifos_named(dir: &Path, name: &str) -> Result<PathBuf, String> {
    let base = dir.join(name);
    for end in ["in", "out"] {
        let path = base.with_extension(end);
        match fs::symlink_metadata(&path) {
            Ok(m) if m.file_type().is_fifo() => continue,
            Ok(_) => fs::remove_file(&path)
                .map_err(|e| format!("cannot replace {}: {e}", path.display()))?,
            Err(_) => {}
        }
        let made = Command::new("mkfifo").arg(&path).status().map_err(|e| {
            format!("cannot run mkfifo for the trusted console ({e}); it comes with coreutils")
        })?;
        if !made.success() {
            return Err(format!("mkfifo {} failed", path.display()));
        }
    }
    Ok(base)
}

/// What to wait for and what to type then: once the console output
/// contains `expect`, the runner writes `send` (if not empty). Steps run in
/// order; each looks at all output so far, or, with [`AFTER`], at the
/// output after the previous step's match.
pub type Step = (&'static str, &'static str);

/// How every line of an ask's bytes starts on the trusted console (#324,
/// `pharos_programs::approval::MARK`); no line of `trust`'s own does.
pub const PAYLOAD: &str = "| ";

/// How far `steps` get on `output`, from step `done` whose match ended at
/// byte `from`: the index of the first step still waiting, where the last
/// match ended, and what to type for the steps it passed. With `again`,
/// it goes back to that step after the last one (the `soak` kernel's
/// cycles, #189); from `again` on every step must be an [`AFTER`] step, so
/// each round needs new output.
pub fn advance_looping(
    steps: &[Step],
    again: Option<usize>,
    mut done: usize,
    mut from: usize,
    output: &str,
) -> (usize, usize, Vec<&'static str>) {
    let mut typed = Vec::new();
    loop {
        if done == steps.len() {
            match again {
                Some(a) if a < steps.len() => done = a,
                _ => break,
            }
        }
        let (expect, send) = steps[done];
        let found = match expect.strip_prefix(AFTER) {
            Some(text) => output
                .get(from..)
                .and_then(|o| o.find(text))
                .map(|at| from + at + text.len()),
            None => output.find(expect).map(|at| at + expect.len()),
        };
        let Some(end) = found else { break };
        from = from.max(end);
        if !send.is_empty() {
            typed.push(send);
        }
        done += 1;
    }
    (done, from, typed)
}

/// Whether `steps` from `again` on can loop: each an [`AFTER`] step.
pub fn loops(steps: &[Step], again: usize) -> bool {
    again < steps.len() && steps[again..].iter().all(|(e, _)| e.starts_with(AFTER))
}

/// A script playing the user on the trusted console, in a thread. The
/// FIFOs are opened read-write, which on Linux never waits for QEMU; the
/// thread ends with the runner's process.
/// Steps reached, where the last match ended, the output so far, and when
/// each step was reached.
type State = (usize, usize, String, Vec<Instant>);

pub struct Script {
    state: Arc<Mutex<State>>,
    /// On the terminal: the person's typing is not echoed (a passphrase).
    hidden: Option<Arc<AtomicBool>>,
    steps: &'static [Step],
    /// The step a looping script goes back to ([`advance_looping`]).
    again: Option<usize>,
    /// Steps the script was given before its own: [`LOGIN`]'s, or none.
    prelude: usize,
}

fn open_pair(base: &Path) -> Result<(std::fs::File, std::fs::File), String> {
    let open = |end: &str| {
        let path = base.with_extension(end);
        OpenOptions::new()
            .read(true)
            .write(true)
            .open(&path)
            .map_err(|e| format!("cannot open {}: {e}", path.display()))
    };
    Ok((open("in")?, open("out")?))
}

/// Reads a file as it grows, waiting for it to appear (the serial log,
/// which QEMU writes). Never ends.
struct Tail {
    path: PathBuf,
    file: Option<std::fs::File>,
}

impl Read for Tail {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        loop {
            if self.file.is_none() {
                self.file = std::fs::File::open(&self.path).ok();
            }
            if let Some(n) = self.file.as_mut().map(|f| f.read(buf)).transpose()?
                && n > 0
            {
                return Ok(n);
            }
            std::thread::sleep(Duration::from_millis(20));
        }
    }
}

impl Script {
    /// Plays `steps` on the console FIFOs at `base`, and QMP's at `qmp`
    /// if given: QMP's output joins the transcript as `qmp: ` text, and a
    /// [`QMP_PREFIX`] line is written to QMP. With `serial` (a log that
    /// must not exist yet), the kernel's serial output joins it as
    /// `serial: ` text, so a step can wait for the kernel.
    pub fn start(
        base: &Path,
        qmp: Option<&Path>,
        serial: Option<&Path>,
        steps: &'static [Step],
    ) -> Result<Self, String> {
        Self::start_looping(base, qmp, serial, steps, None, true)
    }

    /// [`start`](Self::start), going back to step `again` after the last;
    /// with `login`, the script first logs in as the test person (#310,
    /// identity.md), whom the runner seeds into the store.
    pub fn start_looping(
        base: &Path,
        qmp: Option<&Path>,
        serial: Option<&Path>,
        steps: &'static [Step],
        again: Option<usize>,
        login: bool,
    ) -> Result<Self, String> {
        Self::start_with(base, qmp, serial, steps, again, login, None)
    }

    /// The console on this terminal (`cargo xtask demo`, #395): what
    /// `trust` says is printed as it comes, and `serial`'s lines holding
    /// one of `cues` as `pharos | <line>`. With `steps`, they type (after
    /// the login), as [`start`](Self::start)'s do; without, the person
    /// does: each line read from stdin goes to the console, a passphrase
    /// unechoed. The transcript is kept as a script's.
    pub fn on_terminal(
        base: &Path,
        serial: &Path,
        steps: Option<&'static [Step]>,
        cues: &'static [&'static str],
    ) -> Result<Self, String> {
        let login = steps.is_some();
        let script = Self::start_with(
            base,
            None,
            Some(serial),
            steps.unwrap_or(&[]),
            None,
            login,
            Some(cues),
        )?;
        if steps.is_none() {
            let (mut input, _) = open_pair(base)?;
            let hidden = script.hidden.clone();
            std::thread::spawn(move || {
                for line in std::io::stdin().lock().lines() {
                    let Ok(line) = line else { break };
                    if hidden
                        .as_ref()
                        .is_some_and(|h| h.swap(false, Ordering::Relaxed))
                    {
                        echo(true);
                        println!();
                    }
                    if input.write_all(format!("{line}\n").as_bytes()).is_err() {
                        break;
                    }
                }
            });
        }
        Ok(script)
    }

    fn start_with(
        base: &Path,
        qmp: Option<&Path>,
        serial: Option<&Path>,
        steps: &'static [Step],
        again: Option<usize>,
        login: bool,
        cues: Option<&'static [&'static str]>,
    ) -> Result<Self, String> {
        // The person types a passphrase unechoed, on a terminal only.
        let hidden = (cues.is_some() && std::io::stdin().is_terminal())
            .then(|| Arc::new(AtomicBool::new(false)));
        let prelude: &[Step] = if login { LOGIN } else { &[] };
        let steps: &'static [Step] = Box::leak([prelude, steps].concat().into_boxed_slice());
        let again = again.map(|a| a + prelude.len());
        if again.is_some_and(|a| !loops(steps, a)) {
            return Err("a looping script's steps from its loop on must all be AFTER steps".into());
        }
        let (input, output) = open_pair(base)?;
        let qmp = qmp.map(open_pair).transpose()?;
        let state = Arc::new(Mutex::new((0, 0, String::new(), Vec::new())));
        let inputs = Arc::new(Mutex::new((input, qmp.as_ref().map(|q| q.0.try_clone()))));
        let reader = |mut from: Box<dyn Read + Send>, tag: &'static str| {
            let (shared, inputs) = (Arc::clone(&state), Arc::clone(&inputs));
            let hidden = hidden.clone();
            std::thread::spawn(move || {
                let mut buf = [0u8; 512];
                // Whole lines only, so the two readers never split one.
                let mut pending = String::new();
                while let Ok(n) = from.read(&mut buf) {
                    if n == 0 {
                        break;
                    }
                    let text = String::from_utf8_lossy(&buf[..n]);
                    if cues.is_some() && tag.is_empty() {
                        // As it comes: a prompt may end without a newline.
                        print!("{}", plain(&text));
                        let _ = std::io::stdout().flush();
                        if let Some(h) = &hidden
                            && text.trim_end().ends_with("passphrase:")
                        {
                            echo(false);
                            h.store(true, Ordering::Relaxed);
                        }
                    }
                    pending.push_str(&text);
                    let Some(last) = pending.rfind('\n') else {
                        continue;
                    };
                    let lines: String = pending.drain(..=last).collect();
                    if let Some(cues) = cues.filter(|_| tag == "serial: ") {
                        for line in lines.lines().filter(|l| cues.iter().any(|c| l.contains(c))) {
                            println!("pharos | {}", line.trim());
                        }
                    }
                    let Ok(mut s) = shared.lock() else { break };
                    for line in lines.split_inclusive('\n') {
                        s.2.push_str(tag);
                        s.2.push_str(line);
                    }
                    let (done, at, typed) = advance_looping(steps, again, s.0, s.1, &s.2);
                    let now = Instant::now();
                    s.3.resize(done, now);
                    (s.0, s.1) = (done, at);
                    drop(s);
                    let Ok(mut io) = inputs.lock() else { break };
                    for line in typed {
                        let written = match line.strip_prefix(QMP_PREFIX) {
                            Some(cmd) => match &mut io.1 {
                                Some(Ok(q)) => q.write_all(cmd.as_bytes()),
                                _ => return,
                            },
                            None => io.0.write_all(line.as_bytes()),
                        };
                        if written.is_err() {
                            return;
                        }
                    }
                }
            });
        };
        reader(Box::new(output), "");
        if let Some((_, out)) = qmp {
            reader(Box::new(out), "qmp: ");
        }
        if let Some(path) = serial {
            let tail = Tail {
                path: path.to_path_buf(),
                file: None,
            };
            reader(Box::new(tail), "serial: ");
        }
        Ok(Self {
            state,
            hidden,
            steps,
            again,
            prelude: prelude.len(),
        })
    }

    /// How long the caller's step `step + 1` took to be reached after its
    /// step `step`, so after what `step` typed (#120); `None` if either was
    /// not reached. Steps are counted in the script the caller gave, not
    /// after the login prelude (#385: since #310 it shifted every step).
    pub fn took(&self, step: usize) -> Option<Duration> {
        let s = self.state.lock().ok()?;
        took_at(&s.3, self.prelude + step)
    }

    /// `Ok(output)` if every step was reached and nothing in `refused`
    /// appeared; else what went wrong, with the output.
    pub fn finish(&self, refused: &[&str]) -> Result<String, String> {
        if self
            .hidden
            .as_ref()
            .is_some_and(|h| h.swap(false, Ordering::Relaxed))
        {
            echo(true);
        }
        let (done, output) = self
            .state
            .lock()
            .map(|s| (s.0, s.2.clone()))
            .unwrap_or_default();
        // A looping script is done waiting at the start of its loop.
        let waiting = self.again.is_some_and(|a| a == done);
        if let Some((expect, _)) = self.steps.get(done).filter(|_| !waiting) {
            return Err(format!(
                "the trusted console never said {expect:?}; it said:\n{output}"
            ));
        }
        if let Some(word) = refused_in(&output, refused) {
            return Err(format!(
                "the trusted console said {word:?}, which it must not; it said:\n{output}"
            ));
        }
        Ok(output)
    }
}

/// `text` without terminal control: OVMF's escape sequences (which clear
/// the screen) and control characters but newline and tab.
fn plain(text: &str) -> String {
    let mut out = String::new();
    let mut chars = text.chars();
    while let Some(c) = chars.next() {
        if c == '\x1b' {
            // A CSI sequence ends at its final byte, `@` to `~`.
            if chars.next() == Some('[') {
                chars.find(|d| ('@'..='~').contains(d));
            }
        } else if c == '\n' || c == '\t' || !c.is_control() {
            out.push(c);
        }
    }
    out
}

/// Turns the terminal's echo on or off (`stty`, coreutils).
fn echo(on: bool) {
    let _ = Command::new("stty")
        .arg(if on { "echo" } else { "-echo" })
        .status();
}

/// Prints the lines of the log at `path` that start with `mark` as it
/// grows (the guest's beside the console, `cargo xtask demo`), in a
/// thread that ends with the process.
pub fn show(path: &Path, mark: &'static str) {
    let tail = Tail {
        path: path.to_path_buf(),
        file: None,
    };
    std::thread::spawn(move || {
        for line in std::io::BufReader::new(tail).lines() {
            let Ok(line) = line else { break };
            if line.starts_with(mark) {
                println!("{}", line.trim_end());
            }
        }
    });
}

/// How long step `at + 1` was reached after step `at`, in `reached`.
fn took_at(reached: &[Instant], at: usize) -> Option<Duration> {
    Some(reached.get(at + 1)?.duration_since(*reached.get(at)?))
}

/// The first of `refused` that `trust` itself said in `output`: an ask's
/// bytes, on `trust`'s escaped lines ([`PAYLOAD`], #324), are what an agent
/// sent, shown so the user can read them, and are not searched.
pub fn refused_in<'a>(output: &str, refused: &[&'a str]) -> Option<&'a str> {
    refused
        .iter()
        .find(|w| {
            output
                .lines()
                .any(|l| !l.starts_with(PAYLOAD) && l.contains(**w))
        })
        .copied()
}

#[cfg(test)]
mod tests {
    #[test]
    fn refused_words_count_only_off_payload_lines() {
        let out =
            "ask #1: injected task 1\n| 0000 10.0.2.2:47000\\x00INJECTED yes 1\n#1: 29 bytes\n";
        assert_eq!(super::refused_in(out, &["INJECTED", "ask #2"]), None);
        assert_eq!(
            super::refused_in(out, &["INJECTED", "ask #1"]),
            Some("ask #1")
        );
        assert_eq!(
            super::refused_in("x | INJECTED\n", &["INJECTED"]),
            Some("INJECTED")
        );
    }

    #[test]
    fn the_terminal_gets_no_control_sequence() {
        let ovmf = "\x1b[2J\x1b[01;01H\x1b[=3h\x1b[2J\x1b[01;01HBdsDxe: loading\r\n";
        assert_eq!(super::plain(ovmf), "BdsDxe: loading\n");
        assert_eq!(super::plain("a\tb\x07\x1bc\n"), "a\tb\n");
        assert_eq!(super::plain("| 0000 report\\x00/"), "| 0000 report\\x00/");
    }

    #[test]
    fn the_login_prelude_is_the_seeded_test_person() {
        use pharos_services::{TEST_PASSPHRASE, TEST_PERSON};
        assert_eq!(super::LOGIN[0].1, format!("login {TEST_PERSON}\n"));
        assert_eq!(super::LOGIN[1].1, format!("{TEST_PASSPHRASE}\n"));
        assert_eq!(super::LOGIN[2].0, format!("logged in as {TEST_PERSON}"));
    }

    use super::*;

    #[test]
    fn took_counts_the_caller_s_steps_after_the_login() {
        // #385: the login prelude's three steps came first since #310, so
        // `took(5)` measured the login's step 5, not the caller's.
        let t0 = Instant::now();
        let at = |ms: u64| t0 + Duration::from_millis(ms);
        // Login steps at 0, 1, 2 ms; the caller's at 10, 20, 50, 60 ms.
        let reached = [at(0), at(1), at(2), at(10), at(20), at(50), at(60)];
        let state = Arc::new(Mutex::new((7, 0, String::new(), reached.to_vec())));
        let script = Script {
            state,
            hidden: None,
            steps: &[],
            again: None,
            prelude: LOGIN.len(),
        };
        assert_eq!(script.took(1), Some(Duration::from_millis(30)));
        assert_eq!(script.took(3), None);
        assert_eq!(took_at(&reached, 1), Some(Duration::from_millis(1)));
    }

    fn advance(
        steps: &[Step],
        done: usize,
        from: usize,
        out: &str,
    ) -> (usize, usize, Vec<&'static str>) {
        advance_looping(steps, None, done, from, out)
    }

    const STEPS: &[Step] = &[("ready", ""), ("worker", "list\n"), ("running", "stop\n")];

    #[test]
    fn a_looping_script_goes_round_on_new_output() {
        const CYCLE: &[Step] = &[("ready", ""), (">go", "a\n"), (">did a", "b\n")];
        assert!(loops(CYCLE, 1));
        assert!(!loops(CYCLE, 0), "a step without AFTER would match forever");
        let run = |out: &str| advance_looping(CYCLE, Some(1), 0, 0, out);
        assert_eq!(run("ready go").2, vec!["a\n"]);
        assert_eq!(run("ready go did a").2, vec!["a\n", "b\n"]);
        let (done, _, typed) = run("ready go did a go did a go");
        assert_eq!(
            (done, typed.len()),
            (2, 5),
            "two rounds and the third's start"
        );
        let (done, at, typed) = run("ready go did a go did a");
        assert_eq!((done, typed.len()), (1, 4), "back at the loop, waiting");
        assert_eq!(
            advance_looping(CYCLE, Some(1), done, at, "ready go did a go did a")
                .2
                .len(),
            0
        );
    }

    #[test]
    fn steps_advance_in_order() {
        let typed = |r: (usize, usize, Vec<&'static str>)| (r.0, r.2);
        assert_eq!(typed(advance(STEPS, 0, 0, "")), (0, vec![]));
        assert_eq!(typed(advance(STEPS, 0, 0, "ready")), (1, vec![]));
        assert_eq!(
            typed(advance(STEPS, 0, 0, "ready, worker")),
            (2, vec!["list\n"]),
            "two steps at once"
        );
        assert_eq!(
            typed(advance(STEPS, 0, 0, "running worker")),
            (0, vec![]),
            "a later step's text does not pass an earlier one"
        );
        assert_eq!(
            typed(advance(STEPS, 2, 0, "x running")),
            (3, vec!["stop\n"])
        );
        assert_eq!(typed(advance(STEPS, 3, 0, "anything")), (3, vec![]));
    }

    #[test]
    fn after_steps_wait_for_new_text() {
        const AGAIN: &[Step] = &[("added", "del\n"), ("removed", "add\n"), (">added", "ok\n")];
        let (done, at, typed) = advance(AGAIN, 0, 0, "added removed");
        assert_eq!((done, at, typed), (2, 13, vec!["del\n", "add\n"]));
        assert_eq!(
            advance(AGAIN, 2, at, "added removed").0,
            2,
            "the first added does not count"
        );
        assert_eq!(advance(AGAIN, 2, at, "added removed added").2, vec!["ok\n"]);
        assert_eq!(advance(AGAIN, 2, 99, "short").0, 2, "past the end");
    }

    #[test]
    fn fresh_fifos_are_not_the_held_ones() {
        use std::os::unix::fs::MetadataExt;
        let dir = std::env::temp_dir().join(format!("pharos-fresh-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let inode = |base: &Path| fs::metadata(base.with_extension("out")).unwrap().ino();
        let first = fresh(&dir, PIPE).unwrap();
        // Held open, as an earlier boot's Script holds them.
        let _held = open_pair(&first).unwrap();
        let before = inode(&first);
        let second = fresh(&dir, PIPE).unwrap();
        assert_ne!(
            inode(&second),
            before,
            "the second boot shares the first's FIFOs"
        );
        assert_eq!(fifos(&dir).unwrap(), second);
        assert_eq!(
            inode(&second),
            inode(&fifos(&dir).unwrap()),
            "fifos keeps fresh ones"
        );
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn fifos_are_made_and_kept() {
        let dir = std::env::temp_dir().join(format!("pharos-fifo-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join("trust.in"), b"stale").unwrap();
        let base = fifos(&dir).unwrap();
        for end in ["in", "out"] {
            let m = fs::symlink_metadata(base.with_extension(end)).unwrap();
            assert!(m.file_type().is_fifo(), "{end}");
        }
        assert_eq!(fifos(&dir).unwrap(), base, "a second call keeps them");
        fs::remove_dir_all(&dir).unwrap();
    }
}
