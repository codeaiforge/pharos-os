//! The dashboard's boundary (dashboard.md, #360, M6.8): it holds no
//! capability or credential for Pharos and has no write path into it. This
//! test reads the crate's own manifest and sources, and fails on:
//! - a dependency outside `pharos-crypto`, `pharos-image`, and
//!   `pharos-proto`;
//! - networking, a child process, or the store, anywhere outside tests;
//! - a file written other than the page and the proposal beside it.
//!
//! A throwaway branch adding a write path into Pharos (a socket to its
//! port, a store image written) must fail it.

use std::fs;
use std::path::Path;

const ALLOWED: [&str; 3] = ["pharos-crypto", "pharos-image", "pharos-proto"];

/// What no source of the dashboard may name outside its tests.
const FORBIDDEN: [&str; 14] = [
    "std::net",
    "TcpStream",
    "TcpListener",
    "UdpSocket",
    "UnixStream",
    "std::os::unix::net",
    "process::Command",
    "Command::new",
    "Stdio",
    "pharos_store",
    "pharos-store",
    "OpenOptions",
    "File::create",
    "set_permissions",
];

fn root() -> &'static Path {
    Path::new(env!("CARGO_MANIFEST_DIR"))
}

/// Each source file under `src/`, without its `#[cfg(test)]` module.
fn sources() -> Vec<(String, String)> {
    let mut out = Vec::new();
    for entry in fs::read_dir(root().join("src")).expect("src/ reads") {
        let path = entry.expect("an entry").path();
        let text = fs::read_to_string(&path).expect("a source reads");
        let code = text.split("#[cfg(test)]").next().unwrap_or("").to_owned();
        out.push((path.display().to_string(), code));
    }
    out
}

#[test]
fn only_the_three_dependencies() {
    let manifest = fs::read_to_string(root().join("Cargo.toml")).expect("Cargo.toml reads");
    let mut section = "";
    let mut deps = Vec::new();
    for line in manifest.lines().map(str::trim) {
        if line.starts_with('[') {
            section = line;
            continue;
        }
        if section.contains("dependencies") && !line.is_empty() && !line.starts_with('#') {
            let name = line.split(['=', '.']).next().unwrap_or("").trim();
            deps.push((section.to_owned(), name.to_owned()));
        }
    }
    for (section, name) in &deps {
        assert!(
            section == "[dependencies]" && ALLOWED.contains(&name.as_str()),
            "{section} {name}: the dashboard depends only on {ALLOWED:?} (dashboard.md)"
        );
    }
    assert!(
        !deps.is_empty(),
        "the manifest's dependencies were not found"
    );
}

#[test]
fn no_network_process_or_store() {
    for (path, code) in sources() {
        for word in FORBIDDEN {
            assert!(
                !code.contains(word),
                "{path} names {word}: the dashboard opens no socket, runs no process, \
                 and writes no store (dashboard.md)"
            );
        }
    }
}

#[test]
fn it_writes_only_its_page_and_the_proposal() {
    let all = sources();
    for (path, code) in &all {
        let writes = code.matches("fs::write").count() + code.matches("fs::rename").count();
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
        .map(|(i, _)| &main[i..(i + 60).min(main.len())])
        .collect();
    assert_eq!(calls.len(), 2, "{calls:?}");
    assert!(calls.iter().any(|c| c.starts_with("replace(&a.out, ")));
    assert!(
        calls
            .iter()
            .any(|c| c.starts_with("replace(&a.out.with_extension(\"proposal.txt\")"))
    );
}
