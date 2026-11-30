//! The dashboard's boundary (dashboard.md, #360, M6.8): it holds no
//! capability or credential for Pharos and has no write path into it. This
//! test reads the crate's own manifest and sources, and fails on:
//! - a dependency outside `pharos-crypto`, `pharos-image`, and
//!   `pharos-proto`, each by its path, or any other target or build script;
//! - networking, a child process, or the store, anywhere outside tests;
//! - a file written other than the page and the proposal beside it.
//!
//! A throwaway branch adding a write path into Pharos (a socket to its
//! port, a store image written) must fail it. Hardened after the M6.8
//! review (F4): sources are matched with whitespace removed, renaming
//! imports is refused, and only a final `mod tests` is left out.

use std::fs;
use std::path::Path;

const ALLOWED: [&str; 3] = ["pharos-crypto", "pharos-image", "pharos-proto"];

/// What no source of the dashboard may name outside its tests, matched
/// with whitespace removed.
const FORBIDDEN: [&str; 30] = [
    "std::net",
    "TcpStream",
    "TcpListener",
    "UdpSocket",
    "UnixStream",
    "UnixListener",
    "UnixDatagram",
    "unix::net",
    "process::Command",
    "Command::new",
    "Stdio",
    "pharos_store",
    "pharos-store",
    "OpenOptions",
    "File::options",
    "File::create(",
    "fs::write",
    "fs::copy",
    "remove_",
    "create_dir",
    "hard_link",
    "symlink(",
    "set_permissions",
    // Code from elsewhere, or names hidden by grouping.
    "#[path",
    "include!",
    "externcrate",
    "fs::{",
    "fs::*",
    "std::{",
    "unsafe",
];

fn root() -> &'static Path {
    Path::new(env!("CARGO_MANIFEST_DIR"))
}

/// `code` with whitespace removed.
fn squeeze(code: &str) -> String {
    code.chars().filter(|c| !c.is_whitespace()).collect()
}

/// Each source file under `src/`, without its final `#[cfg(test)]`
/// module, and with whitespace removed.
fn sources() -> Vec<(String, String)> {
    raw().into_iter().map(|(p, t)| (p, squeeze(&t))).collect()
}

/// Each source file under `src/`, without its final `#[cfg(test)]`
/// module.
fn raw() -> Vec<(String, String)> {
    let mut out = Vec::new();
    for entry in fs::read_dir(root().join("src")).expect("src/ reads") {
        let path = entry.expect("an entry").path();
        assert!(
            path.is_file() && path.extension().is_some_and(|e| e == "rs"),
            "{}: src/ holds only .rs files",
            path.display()
        );
        let text = fs::read_to_string(&path).expect("a source reads");
        out.push((
            path.display().to_string(),
            without_tests(&path, &text).to_owned(),
        ));
    }
    out
}

/// `text` up to a line `#[cfg(test)]` followed by `mod tests {` (or
/// `pub(crate) mod tests {`), which must end the file: nothing but its
/// own lines may follow its closing `}` in column 0.
fn without_tests<'a>(path: &Path, text: &'a str) -> &'a str {
    let lines: Vec<&str> = text.lines().collect();
    let Some(at) = lines.iter().enumerate().position(|(i, l)| {
        *l == "#[cfg(test)]"
            && matches!(
                lines.get(i + 1),
                Some(&"mod tests {") | Some(&"pub(crate) mod tests {")
            )
    }) else {
        return text;
    };
    let close = (at + 2..lines.len())
        .find(|&i| lines[i] == "}")
        .unwrap_or_else(|| panic!("{}: the tests module does not close", path.display()));
    assert!(
        lines[close + 1..].iter().all(|l| l.trim().is_empty()),
        "{}: code follows the tests module",
        path.display()
    );
    let offset: usize = lines[..at].iter().map(|l| l.len() + 1).sum();
    &text[..offset]
}

#[test]
fn only_the_three_dependencies() {
    let names: Vec<String> = fs::read_dir(root())
        .expect("the crate reads")
        .map(|e| {
            e.expect("an entry")
                .file_name()
                .to_string_lossy()
                .into_owned()
        })
        .collect();
    for name in &names {
        assert!(
            ["Cargo.toml", "src", "tests"].contains(&name.as_str()),
            "{name}: the crate holds only Cargo.toml, src/, and tests/ (no build script)"
        );
    }
    let manifest = fs::read_to_string(root().join("Cargo.toml")).expect("Cargo.toml reads");
    let mut section = "";
    let mut deps = Vec::new();
    for line in manifest.lines().map(str::trim) {
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if line.starts_with('[') {
            section = line;
            assert!(
                ["[package]", "[dependencies]", "[lints]"].contains(&section),
                "{section}: no other target, dependency kind, or table (dashboard.md)"
            );
            continue;
        }
        let key = squeeze(line.split('=').next().unwrap_or(""));
        assert!(
            !key.starts_with("build") && !key.starts_with("links"),
            "{line}: no build script"
        );
        if section == "[dependencies]" {
            deps.push(squeeze(line));
        }
    }
    for dep in &deps {
        assert!(
            ALLOWED
                .iter()
                .any(|n| *dep == format!("{n}={{path=\"../../crates/{n}\"}}")),
            "{dep}: the dashboard depends only on {ALLOWED:?}, each by its path (dashboard.md)"
        );
    }
    assert_eq!(deps.len(), 3, "the manifest's dependencies: {deps:?}");
}

#[test]
fn no_network_process_or_store() {
    for (path, code) in sources() {
        for word in FORBIDDEN {
            assert!(
                !code.contains(word),
                "{path} names {word}: the dashboard opens no socket, runs no process, \
                 and writes no store or other file (dashboard.md)"
            );
        }
    }
    // No import renamed, which would hide a name from the list above.
    for (path, text) in raw() {
        for (i, _) in text.match_indices("use ") {
            let line = text[..i].rfind('\n').map_or(0, |n| n + 1);
            if !["", "pub", "pub(crate)"].contains(&text[line..i].trim()) {
                continue;
            }
            let end = text[i..].find(';').map_or(text.len(), |e| i + e);
            let statement = text[i..end]
                .split_whitespace()
                .collect::<Vec<_>>()
                .join(" ");
            let renames = statement.split(" as ").skip(1).any(|r| !r.starts_with('_'));
            assert!(!renames, "{path}: `{statement}` renames an import");
        }
    }
}

#[test]
fn it_writes_only_its_page_and_the_proposal() {
    let all = sources();
    for (path, code) in &all {
        let writes =
            code.matches("File::create_new(").count() + code.matches("fs::rename(").count();
        let allowed = if path.ends_with("main.rs") { 2 } else { 0 };
        assert_eq!(
            writes, allowed,
            "{path}: files are written only by main.rs's replace (dashboard.md)"
        );
    }
    let main = &all
        .iter()
        .find(|(p, _)| p.ends_with("main.rs"))
        .expect("main.rs")
        .1;
    let calls: Vec<&str> = main
        .match_indices("replace(&")
        .map(|(i, _)| &main[i..(i + 50).min(main.len())])
        .collect();
    assert_eq!(calls.len(), 2, "{calls:?}");
    assert!(calls.iter().any(|c| c.starts_with("replace(&a.out,&html)")));
    assert!(
        calls
            .iter()
            .any(|c| c.starts_with("replace(&a.out.with_extension(\"proposal.txt\"),"))
    );
}
