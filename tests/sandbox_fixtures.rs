//! M4 acceptance (MVP-SPEC §7): sandbox isolation proofs — write isolation,
//! session-bus hiding, empty network namespace, real userns probe — plus the
//! two documented full-access modes (`ROOT=on` perm file, `--no-sandbox`),
//! both of which must log loudly.

use std::path::{Path, PathBuf};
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

struct Sandboxed {
    args: Vec<String>,
    prefix: PathBuf,
}

fn make(tag: &str) -> Sandboxed {
    let base = std::env::temp_dir().join(format!("winrun-m4-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&base);
    let prefix = base.join("prefix");
    let prog = base.join("prog");
    std::fs::create_dir_all(&prefix).expect("prefix dir");
    std::fs::create_dir_all(&prog).expect("prog dir");
    std::fs::write(prog.join("payload.txt"), b"x").expect("prog file");
    let args = winrun::sandbox::argv(&prefix, &prog);
    Sandboxed { args, prefix }
}

fn sh_in(sb: &Sandboxed, script: &str) -> std::process::Output {
    Command::new("bwrap")
        .args(&sb.args)
        .args(["/bin/sh", "-c", script])
        .stdin(Stdio::null())
        .output()
        .expect("bwrap must run")
}

#[test]
fn restricted_write_isolation() {
    assert!(
        have("bwrap"),
        "bwrap missing — install: pacman -S bubblewrap"
    );
    let sb = make("write");

    // The prefix (a declared rw area) must be writable inside the sandbox.
    let inside = sh_in(
        &sb,
        &format!("echo ok > '{}/inside.txt'", sb.prefix.display()),
    );
    assert!(
        inside.status.success(),
        "prefix write must succeed: {}",
        String::from_utf8_lossy(&inside.stderr)
    );
    assert!(sb.prefix.join("inside.txt").exists());

    // Everywhere else (home included) is read-only: the canary must not
    // appear even though the sandboxed shell tried to create it.
    let canary = PathBuf::from(std::env::var("HOME").expect("HOME"))
        .join(format!(".winrun-m4-canary-{}", std::process::id()));
    let _ = std::fs::remove_file(&canary);
    let outside = sh_in(&sb, &format!("echo evil > '{}'", canary.display()));
    assert!(
        !outside.status.success(),
        "writing outside the rw areas must fail"
    );
    assert!(
        !canary.exists(),
        "canary file was created outside the sandbox"
    );
    let _ = std::fs::remove_dir_all(sb.prefix.parent().unwrap_or(Path::new("/nonexistent")));
}

#[test]
fn session_bus_is_hidden_wayland_survives() {
    assert!(
        have("bwrap"),
        "bwrap missing — install: pacman -S bubblewrap"
    );
    let rd = std::env::var("XDG_RUNTIME_DIR").expect("XDG_RUNTIME_DIR");

    // Sanity: the host session bus exists — otherwise this test proves nothing.
    let host = Command::new("sh")
        .args(["-c", &format!("test -S '{rd}/bus'")])
        .status()
        .expect("sh");
    assert!(host.success(), "host session bus must exist for this test");

    let sb = make("bus");
    let bus = sh_in(&sb, &format!("test -S '{rd}/bus'"));
    assert!(
        !bus.status.success(),
        "session bus must be hidden inside the sandbox"
    );

    let wd = std::env::var("WAYLAND_DISPLAY").unwrap_or_else(|_| "wayland-0".into());
    let wayland = sh_in(&sb, &format!("test -S '{rd}/{wd}'"));
    assert!(
        wayland.status.success(),
        "wayland socket must remain reachable for wine's display"
    );
    let _ = std::fs::remove_dir_all(sb.prefix.parent().unwrap_or(Path::new("/nonexistent")));
}

#[test]
fn network_namespace_is_empty() {
    assert!(
        have("bwrap"),
        "bwrap missing — install: pacman -S bubblewrap"
    );
    let physical = "grep -qE 'eth|enp|wlp|wlan|tun|docker|virbr|bridge' /proc/net/dev";

    // Host sanity: at least one non-lo interface exists, or the inside
    // assertion below would be vacuous.
    let host = Command::new("sh")
        .args(["-c", physical])
        .status()
        .expect("sh");
    assert!(
        host.success(),
        "host must have a non-lo interface for this test"
    );

    let sb = make("net");
    let inside = sh_in(&sb, physical);
    assert!(
        !inside.status.success(),
        "physical/virtual interfaces must be invisible in the empty netns"
    );
    let _ = std::fs::remove_dir_all(sb.prefix.parent().unwrap_or(Path::new("/nonexistent")));
}

#[test]
fn userns_probe_succeeds_and_caches() {
    let data = std::env::temp_dir().join(format!("winrun-m4-probe-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&data);
    assert_eq!(
        winrun::sandbox::probe_userns(&data),
        winrun::sandbox::Probe::Ready
    );
    assert!(
        data.join("cache").join("bwrap-ok").exists(),
        "probe success must be cached"
    );
    let _ = std::fs::remove_dir_all(&data);
}

#[test]
fn full_access_modes_are_explicit_and_logged() {
    assert!(have("wine"), "wine missing — install: pacman -S wine");
    let guard = common::Scratch::new("m4e2e");
    let home = guard.path().to_path_buf();
    // edition 2024: unsafe global env mutation; no other test in this binary
    // reads XDG_DATA_HOME.
    unsafe { std::env::set_var("XDG_DATA_HOME", &home) };

    // Mode 1: perm file ROOT=on.
    std::fs::create_dir_all(home.join("winrun").join("perms")).expect("perms dir");
    std::fs::write(home.join("winrun/perms/full1.perm"), "ROOT=on\n").expect("perm write");
    let out = Command::new(WINRUN)
        .args([
            "run",
            &format!("{FIXTURES}/gh.msi"),
            "--prefix",
            "full1",
            "--yes",
        ])
        .output()
        .expect("winrun must run");
    assert!(
        out.status.success(),
        "ROOT=on run failed: {:?}\nstderr: {}",
        out.status.code(),
        String::from_utf8_lossy(&out.stderr)
    );
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(
        err.contains("ROOT=on"),
        "must log full access — stderr: {err}"
    );

    // Mode 2: --no-sandbox flag.
    let out = Command::new(WINRUN)
        .args([
            "run",
            &format!("{FIXTURES}/gh.msi"),
            "--prefix",
            "open2",
            "--no-sandbox",
            "--yes",
        ])
        .output()
        .expect("winrun must run");
    assert!(
        out.status.success(),
        "--no-sandbox run failed: {:?}\nstderr: {}",
        out.status.code(),
        String::from_utf8_lossy(&out.stderr)
    );
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(
        err.contains("DISABLED by --no-sandbox"),
        "must log the opt-out — stderr: {err}"
    );
}
