//! M7 bulletproof audit (MVP-SPEC §7): the exit-code matrix against real
//! invocations, hostile path shapes (UTF-8, symlink, directory, device,
//! unreadable), `--json` validity through a real parser, concurrent-run
//! isolation, and fixture-script idempotency.
//!
//! Documented as untestable-on-this-host (recorded, not silently skipped):
//! exit 13 (needs a kernel with userns disabled — probe logic is unit-covered)
//! and exit 30 (needs an internal panic — hook implemented in main, no
//! test-only backdoor exists by design).

use std::path::PathBuf;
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

fn run(args: &[&str]) -> std::process::Output {
    Command::new(WINRUN)
        .args(args)
        .stdin(Stdio::null())
        .output()
        .expect("winrun must run")
}

/// A real PE with no installer engine: wine's own builtin DLLs.
fn wine_builtin_dll() -> Option<PathBuf> {
    let rd = std::fs::read_dir("/usr/lib/wine/x86_64-windows").ok()?;
    rd.flatten()
        .map(|e| e.path())
        .find(|p| p.extension().is_some_and(|e| e.eq_ignore_ascii_case("dll")))
}

fn assert_json(label: &str, out: &str) {
    let status = Command::new("python3")
        .args(["-c", "import json,sys; json.loads(sys.argv[1])", out])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .expect("python3 must exist for JSON validation");
    assert!(status.success(), "{label}: invalid JSON: {out}");
}

#[test]
fn exit10_for_directory_and_device_inputs() {
    let dir = run(&["inspect", "tests"]);
    assert_eq!(dir.status.code(), Some(10), "directory must be refused");
    let dev = run(&["inspect", "/dev/null"]);
    assert_eq!(
        dev.status.code(),
        Some(10),
        "character device must be refused"
    );
    let err = String::from_utf8_lossy(&dev.stderr);
    assert!(err.contains("not a regular file"), "stderr: {err}");
}

#[test]
fn exit11_when_extracting_a_non_installer_pe() {
    let Some(dll) = wine_builtin_dll() else {
        panic!("wine builtin DLLs missing — install: pacman -S wine");
    };
    let out = run(&["extract", &dll.display().to_string()]);
    assert_eq!(
        out.status.code(),
        Some(11),
        "engine-less PE must be refused, stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(err.contains("no installer engine"), "stderr: {err}");
    assert!(err.contains("next:"), "refusals must state the next step");
}

#[test]
fn exit12_when_the_toolchain_is_absent() {
    // Empty PATH: winrun itself is spawned by absolute path, its extract
    // tools are not found → spec §5 exit 12 with an install hint.
    let tmp = common::Scratch::new("m7nopath");
    let out = Command::new(WINRUN)
        .args([
            "extract",
            "-o",
            &tmp.path().join("out").display().to_string(),
            &format!("{FIXTURES}/nsis.exe"),
        ])
        .env("PATH", "/nonexistent")
        .stdin(Stdio::null())
        .output()
        .expect("winrun must run");
    assert_eq!(
        out.status.code(),
        Some(12),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(err.contains("missing dependency `7z`"), "stderr: {err}");
    assert!(err.contains("pacman -S"), "must name the package");
}

#[test]
fn exit21_when_wine_cannot_run_the_target() {
    assert!(have("wine"), "wine missing — install: pacman -S wine");
    let Some(dll) = wine_builtin_dll() else {
        panic!("wine builtin DLLs missing");
    };
    let tmp = common::Scratch::new("m7baddll");
    let out = Command::new(WINRUN)
        .args([
            "run",
            "--prefix",
            "m7-baddll",
            "--yes",
            &dll.display().to_string(),
        ])
        .env("XDG_DATA_HOME", tmp.path().join("data"))
        .stdin(Stdio::null())
        .output()
        .expect("winrun must run");
    assert_eq!(
        out.status.code(),
        Some(21),
        "wine must fail on a DLL-as-app, stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
fn utf8_and_symlink_inputs_are_handled() {
    let tmp = common::Scratch::new("m7paths");
    let weird = tmp.path().join("ünïcødé-inställer.exe");
    std::fs::copy(format!("{FIXTURES}/nsis.exe"), &weird).expect("copy");
    let out = run(&["inspect", &weird.display().to_string()]);
    assert!(
        out.status.success(),
        "UTF-8 path must work: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("engine: nsis"), "stdout: {stdout}");

    let link = tmp.path().join("link.exe");
    std::os::unix::fs::symlink(format!("{FIXTURES}/nsis.exe"), &link).expect("symlink");
    let out = run(&["inspect", &link.display().to_string()]);
    assert!(out.status.success(), "symlink must be followed");
}

#[test]
fn unreadable_file_is_refused_not_crashed() {
    if !have("chmod") {
        return;
    }
    let tmp = common::Scratch::new("m7unreadable");
    let f = tmp.path().join("secret.exe");
    std::fs::copy(format!("{FIXTURES}/nsis.exe"), &f).expect("copy");
    let mut perms = std::fs::metadata(&f).expect("meta").permissions();
    use std::os::unix::fs::PermissionsExt;
    perms.set_mode(0o000);
    std::fs::set_permissions(&f, perms).expect("chmod");
    let out = run(&["inspect", &f.display().to_string()]);
    // As root the chmod is ineffective and the read succeeds — skip loudly.
    if out.status.code() == Some(0) {
        eprintln!("note: running as root — permission refusal not testable");
        return;
    }
    assert_eq!(
        out.status.code(),
        Some(10),
        "unreadable → exit 10, not a crash"
    );
}

#[test]
fn json_outputs_parse_with_a_real_parser() {
    let out = run(&["inspect", "--json", &format!("{FIXTURES}/gh.msi")]);
    assert!(out.status.success());
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert_json("inspect", &stdout);
    assert!(stdout.contains(r#""engine":"msi""#), "stdout: {stdout}");

    // Refusal path also emits valid JSON (exit 11, engine-less PE).
    if let Some(dll) = wine_builtin_dll() {
        let out = run(&["extract", "--json", &dll.display().to_string()]);
        assert_eq!(out.status.code(), Some(11));
        let stdout = String::from_utf8_lossy(&out.stdout);
        assert_json("extract-refuse", &stdout);
        assert!(stdout.contains(r#""action":"refuse""#), "stdout: {stdout}");
        assert!(stdout.contains(r#""code":11"#), "stdout: {stdout}");
    }
}

#[test]
fn concurrent_runs_use_isolated_prefixes() {
    assert!(have("wine"), "wine missing — install: pacman -S wine");
    let tmp = common::Scratch::new("m7conc");
    let data_home = tmp.path().join("data");
    let msi = format!("{FIXTURES}/gh.msi");

    let a = Command::new(WINRUN)
        .args(["run", "--prefix", "conc-a", "--yes", &msi])
        .env("XDG_DATA_HOME", &data_home)
        .stdin(Stdio::null())
        .spawn()
        .expect("spawn a");
    let b = Command::new(WINRUN)
        .args(["run", "--prefix", "conc-b", "--yes", &msi])
        .env("XDG_DATA_HOME", &data_home)
        .stdin(Stdio::null())
        .spawn()
        .expect("spawn b");
    let oa = a.wait_with_output().expect("wait a");
    let ob = b.wait_with_output().expect("wait b");
    assert!(
        oa.status.success(),
        "a failed: {}",
        String::from_utf8_lossy(&oa.stderr)
    );
    assert!(
        ob.status.success(),
        "b failed: {}",
        String::from_utf8_lossy(&ob.stderr)
    );

    for prefix in ["conc-a", "conc-b"] {
        let gh = data_home
            .join("winrun/prefixes")
            .join(prefix)
            .join("drive_c/Program Files/GitHub CLI/gh.exe");
        assert!(
            gh.is_file(),
            "{prefix}: {} must exist — runs must not share state",
            gh.display()
        );
    }
    let logs = data_home.join("winrun/logs");
    let last = std::fs::read_to_string(logs.join("last-run.log")).expect("last-run.log");
    assert_eq!(
        last.lines().count(),
        1,
        "last-run.log holds exactly one run"
    );
    // History counts *runs*, not files: two runs in the same second share one
    // run-<ts>.log (appended), so sum the lines across history files.
    let history_lines: usize = std::fs::read_dir(&logs)
        .expect("logs")
        .flatten()
        .filter(|e| e.file_name().to_string_lossy().starts_with("run-"))
        .map(|e| {
            std::fs::read_to_string(e.path())
                .map(|c| c.lines().count())
                .unwrap_or(0)
        })
        .sum();
    assert_eq!(history_lines, 2, "both runs recorded in history");
}

#[test]
fn fetch_script_is_idempotent_and_verifies_hashes() {
    let out = Command::new("sh")
        .arg(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/tests/fetch_fixtures.sh"
        ))
        .stdin(Stdio::null())
        .output()
        .expect("script must run");
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        stdout.contains("have nsis.exe"),
        "second run must skip downloads: {stdout}"
    );
    assert!(!stdout.contains("fetched"), "no re-downloads: {stdout}");
}
