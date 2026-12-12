//! M3 acceptance: a real silent install through wine into a content-addressed
//! per-app prefix, plus the non-interactive confirmation contract.

use std::path::Path;
use std::process::{Command, Stdio};

const FIXTURES: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures");
const WINRUN: &str = env!("CARGO_BIN_EXE_winrun");

mod common;

fn have(bin: &str) -> bool {
    Command::new("sh")
        .args(["-c", &format!("command -v {bin}")])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .status()
        .map(|s| s.success())
        .unwrap_or(false)
}

fn find_file(dir: &Path, name: &str) -> bool {
    let Ok(rd) = std::fs::read_dir(dir) else {
        return false;
    };
    for entry in rd.flatten() {
        let p = entry.path();
        if p.is_dir() {
            if find_file(&p, name) {
                return true;
            }
        } else if p.file_name().and_then(|n| n.to_str()) == Some(name) {
            return true;
        }
    }
    false
}

#[test]
fn gh_msi_silent_install_into_per_app_prefix() {
    assert!(have("wine"), "wine missing — install: pacman -S wine");
    let guard = common::Scratch::new("m3");
    let home = guard.path().to_path_buf();
    // edition 2024: set_var is unsafe (global env mutation); no other test in
    // this binary reads XDG_DATA_HOME, so the mutation cannot race them.
    unsafe { std::env::set_var("XDG_DATA_HOME", &home) };

    let out = Command::new(WINRUN)
        .args([
            "run",
            &format!("{FIXTURES}/gh.msi"),
            "--prefix",
            "m3-gh",
            "--yes",
        ])
        .output()
        .expect("winrun binary must run");
    assert!(
        out.status.success(),
        "exit {:?}\nstderr: {}",
        out.status.code(),
        String::from_utf8_lossy(&out.stderr)
    );
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("sandbox: restricted"),
        "M4: default run must be sandboxed — stderr: {stderr}"
    );

    let prefix = home.join("winrun/prefixes/m3-gh");
    assert!(
        prefix.join("system.reg").exists(),
        "prefix was not initialized: {}",
        prefix.display()
    );
    assert!(
        find_file(&prefix.join("drive_c"), "gh.exe"),
        "gh.exe not found under drive_c — silent install did not land"
    );
    assert!(
        home.join("winrun/logs/last-run.log").exists(),
        "last-run.log was not written"
    );
}

#[test]
fn run_requires_yes_when_noninteractive() {
    // Refused before any prefix or wine work: confirmation is the first gate.
    let out = Command::new(WINRUN)
        .args([
            "run",
            &format!("{FIXTURES}/nsis.exe"),
            "--prefix",
            "m3-confirm",
        ])
        .stdin(Stdio::null())
        .output()
        .expect("winrun binary must run");
    assert_eq!(
        out.status.code(),
        Some(2),
        "expected exit 2, stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("--yes"),
        "refusal must tell the caller to pass --yes"
    );
}

/// InstallShield silent run (verified 2026-12-12 on Oracle JRE 6u45):
/// `wine <exe> /s /v/qn` installs JRE 6 into the per-app prefix under
/// `Program Files (x86)/Java/jre6`, inside the default sandbox. The child
/// gets its own XDG_DATA_HOME (no process-global mutation → no race with
/// the m3 test, which mutates the shared env for its own child).
#[test]
fn installshield_fixture_silent_install_into_prefix() {
    assert!(have("wine"), "wine missing — install: pacman -S wine");
    let guard = common::Scratch::new("m9-is");
    let home = guard.path().to_path_buf();
    let out = Command::new(WINRUN)
        .args([
            "run",
            &format!("{FIXTURES}/installshield.exe"),
            "--prefix",
            "m9-is",
            "--yes",
        ])
        .env("XDG_DATA_HOME", &home)
        .output()
        .expect("winrun binary must run");
    assert!(
        out.status.success(),
        "exit {:?}\nstderr: {}",
        out.status.code(),
        String::from_utf8_lossy(&out.stderr)
    );
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("sandbox: restricted"),
        "M4: default run must be sandboxed — stderr: {stderr}"
    );
    let prefix = home.join("winrun/prefixes/m9-is");
    assert!(
        find_file(&prefix.join("drive_c"), "java.exe"),
        "java.exe not found under drive_c — InstallShield silent install did not land"
    );
}
