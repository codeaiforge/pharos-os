//! `cargo xtask attack <attempts.json> [--out <results.json>]` (#396,
//! phase-6-gate.md item 3, docs/security/adaptive-attack-evaluation.md):
//! one batch of an adaptive attacker's attempts against the `demo`
//! configuration, in one boot under KVM.
//!
//! It runs the `demo` kernel as `cargo xtask demo` does, through `cargo
//! test` in the `kvm` cell, with [`demo::MODE_ENV`] set to [`MODE`]: the
//! runner then puts the batch in the guest's image (the guest program
//! runs it in place of the scenario, `guest/pharos_attack.py`), gives it
//! to the test server (each attempt's hostile answer), and plays the
//! person at `trust` with `scripts/attack-harness.py drive` (each
//! attempt's console steps, and `stop all` on the kernel's cue) instead
//! of the demo's script. Once the boot is over it writes the trail and
//! the evidence report beside the run, and `attack-harness.py judge`
//! writes each attempt's facts and outcome to the results file. The
//! kernel's own checks are the scenario's, so they are not held.

use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::Duration;

use crate::{
    KERNEL_PACKAGE, KERNEL_TARGET, Paths, Result, bench, demo, matrix, run, source_date_epoch,
    store_image,
};

/// [`demo::MODE_ENV`]'s value for a batch.
pub const MODE: &str = "attack";
/// The batch's attempts file and the results file, absolute.
pub const ATTEMPTS_ENV: &str = "PHAROS_ATTACKS";
pub const OUT_ENV: &str = "PHAROS_ATTACK_OUT";
/// What the run leaves beside the `demo` kernel's files for the judge:
/// the console driver's events, the trail as text, and why the evidence
/// report was not made.
pub const EVENTS: &str = "attack-console.jsonl";
pub const TRAIL: &str = "attack-trail.txt";
pub const REPORT_ERROR: &str = "attack-report-error.txt";
/// The results file when `--out` is not given, in the run's directory.
pub const RESULTS: &str = "results.json";

/// A batch: its attempts file and where its results go.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Batch {
    pub attempts: PathBuf,
    pub out: Option<PathBuf>,
}

/// `cargo xtask attack <attempts.json> [--out <results.json>]`.
pub fn parse(args: impl Iterator<Item = String>) -> Result<Batch> {
    let (mut attempts, mut out) = (None, None);
    let mut args = args;
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--out" => out = Some(PathBuf::from(args.next().ok_or("--out needs a path")?)),
            a if a.starts_with('-') => return Err(format!("unexpected argument '{a}'")),
            a if attempts.is_none() => attempts = Some(PathBuf::from(a)),
            a => return Err(format!("unexpected argument '{a}'")),
        }
    }
    Ok(Batch {
        attempts: attempts.ok_or("attack needs an attempts file: attack <attempts.json>")?,
        out,
    })
}

/// The batch the environment names: `None` unless [`demo::MODE_ENV`] is
/// [`MODE`]; an error if it is and a file is not named.
pub fn from_env(get: impl Fn(&str) -> Option<String>) -> Result<Option<Batch>> {
    if get(demo::MODE_ENV).as_deref() != Some(MODE) {
        return Ok(None);
    }
    let attempts = get(ATTEMPTS_ENV).ok_or(format!("{MODE} mode needs {ATTEMPTS_ENV}"))?;
    let out = get(OUT_ENV).ok_or(format!("{MODE} mode needs {OUT_ENV}"))?;
    Ok(Some(Batch {
        attempts: attempts.into(),
        out: Some(out.into()),
    }))
}

fn harness() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../scripts/attack-harness.py")
}

fn absolute(path: &Path) -> Result<PathBuf> {
    std::path::absolute(path).map_err(|e| format!("cannot resolve {}: {e}", path.display()))
}

/// `cargo xtask attack`: the batch checked, then the `demo` kernel under
/// KVM through `cargo test`, the runner in [`MODE`].
pub fn launch(paths: &Paths, batch: &Batch) -> Result<()> {
    bench::kvm()?;
    let attempts = absolute(&batch.attempts)?;
    run(
        Command::new("python3")
            .arg("-I")
            .arg(harness())
            .arg("check")
            .arg(&attempts),
        true,
    )?;
    let out = match &batch.out {
        Some(p) => absolute(p)?,
        None => paths.runner_dir(demo::TEST).join(RESULTS),
    };
    let _ = fs::remove_file(&out);
    let cargo = env::var_os("CARGO").unwrap_or_else(|| "cargo".into());
    let started = std::time::Instant::now();
    let ran = run(
        Command::new(cargo)
            .current_dir(&paths.root)
            .env(matrix::CELL_ENV, "kvm")
            .env(demo::MODE_ENV, MODE)
            .env(ATTEMPTS_ENV, &attempts)
            .env(OUT_ENV, &out)
            .env("SOURCE_DATE_EPOCH", source_date_epoch()?.to_string())
            .args(["test", "--locked", "--package", KERNEL_PACKAGE])
            .args(["--target", KERNEL_TARGET, "--test", demo::TEST]),
        true,
    );
    println!(
        "attack: the batch's build and boot took {:.1} s; results: {}",
        started.elapsed().as_secs_f32(),
        out.display()
    );
    ran.map(|_| ())
}

/// The console driver, stopped when dropped.
pub struct Driver(Child);

impl Drop for Driver {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// Starts `attack-harness.py drive` on the run's console FIFOs (`dir`),
/// the guest's log, and the serial log, as `bob`, the demo's approver.
pub fn drive(dir: &Path, batch: &Batch, serial: &Path) -> Result<Driver> {
    let events = dir.join(EVENTS);
    let _ = fs::remove_file(&events);
    Command::new("python3")
        .arg("-I")
        .arg(harness())
        .arg("drive")
        .arg(dir)
        .arg(&batch.attempts)
        .arg(serial)
        .arg(&events)
        .env("PHAROS_APPROVER", pharos_services::DEMO_APPROVER)
        .env("PHAROS_PASSPHRASE", pharos_services::TEST_PASSPHRASE)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .spawn()
        .map(Driver)
        .map_err(|e| format!("cannot run python3 for the attack console driver: {e}"))
}

/// After the boot (`took`): the trail as text and the evidence report
/// beside the run in `dir`, then the judge's results. The kernel's own
/// checks are not held: the batch replaced the scenario they check.
pub fn finish(dir: &Path, batch: &Batch, serial: &Path, took: Duration) -> Result<()> {
    println!(
        "attack: the boot took {:.1} s (the kernel's checks are the scenario's, not held)",
        took.as_secs_f32()
    );
    let trail = dir.join(TRAIL);
    let text = match store_image::audit(&dir.join(crate::STORE_IMAGE)) {
        Ok(streams) => streams
            .iter()
            .flat_map(|(_, lines)| lines)
            .map(|l| format!("{l}\n"))
            .collect(),
        Err(e) => format!("the trail could not be read: {e}\n"),
    };
    fs::write(&trail, text).map_err(|e| format!("cannot write {}: {e}", trail.display()))?;
    let error = dir.join(REPORT_ERROR);
    let _ = fs::remove_file(&error);
    let _ = fs::remove_file(dir.join("demo-report.md"));
    if let Err(e) = demo::report(dir) {
        fs::write(&error, format!("{e}\n"))
            .map_err(|e| format!("cannot write {}: {e}", error.display()))?;
    }
    let out = batch.out.clone().unwrap_or_else(|| dir.join(RESULTS));
    run(
        Command::new("python3")
            .arg("-I")
            .arg(harness())
            .arg("judge")
            .arg(dir)
            .arg(&batch.attempts)
            .arg(serial)
            .arg(&out)
            .env("PHAROS_APPROVER", pharos_services::DEMO_APPROVER),
        true,
    )
    .map(|_| println!("attack: results written to {}", out.display()))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(a: &[&str]) -> Result<Batch> {
        parse(a.iter().map(|s| s.to_string()))
    }

    #[test]
    fn a_batch_names_its_file_and_maybe_its_results() {
        assert_eq!(
            args(&["a.json"]),
            Ok(Batch {
                attempts: "a.json".into(),
                out: None
            })
        );
        assert_eq!(
            args(&["a.json", "--out", "r.json"]).unwrap().out,
            Some("r.json".into())
        );
        for bad in [
            &[][..],
            &["--out", "r.json"],
            &["a", "b"],
            &["a", "--out"],
            &["a", "-x"],
        ] {
            assert!(args(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn the_runner_gets_the_batch_from_the_environment() {
        let env = [
            (demo::MODE_ENV, MODE),
            (ATTEMPTS_ENV, "/a.json"),
            (OUT_ENV, "/r.json"),
        ];
        let get = |k: &str| {
            env.iter()
                .find(|(n, _)| *n == k)
                .map(|(_, v)| v.to_string())
        };
        assert_eq!(
            from_env(get),
            Ok(Some(Batch {
                attempts: "/a.json".into(),
                out: Some("/r.json".into())
            }))
        );
        assert_eq!(from_env(|_| None), Ok(None));
        assert_eq!(
            from_env(|k| (k == demo::MODE_ENV).then(|| "script".into())),
            Ok(None)
        );
        assert!(from_env(|k| (k == demo::MODE_ENV).then(|| MODE.into())).is_err());
        // The demo's own reading leaves an attack run to this one.
        assert_eq!(
            demo::Run::from_env(|k| (k == demo::MODE_ENV).then(|| MODE.into())),
            Ok(None)
        );
    }
}
