//! M8 usability acceptance (MVP-SPEC §8): the friendly no-args card, the
//! `setup` one-shot orchestration, and doctor's double-click row — all with
//! hermetic XDG environments (child env only, no global mutation).

use std::process::{Command, Stdio};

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

#[test]
fn no_arguments_prints_friendly_card() {
    let out = Command::new(WINRUN)
        .stdin(Stdio::null())
        .output()
        .expect("winrun must run");
    assert!(out.status.success(), "bare winrun must exit 0");
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("First time here?"), "stdout: {stdout}");
    assert!(stdout.contains("winrun setup"), "must point at setup");
    assert!(stdout.contains("winrun --help"), "must point at full help");
    assert!(
        !stdout.contains("Usage:"),
        "must not be the clap flag wall: {stdout}"
    );
}

#[test]
fn setup_registers_and_reports_plainly() {
    assert!(
        have("xdg-mime"),
        "xdg-mime missing — install: pacman -S xdg-utils"
    );
    let tmp = common::Scratch::new("m8setup");
    let data_home = tmp.path().join("data");
    let config_home = tmp.path().join("config");

    let out = Command::new(WINRUN)
        .arg("setup")
        .env("XDG_DATA_HOME", &data_home)
        .env("XDG_CONFIG_HOME", &config_home)
        .output()
        .expect("winrun must run");
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        out.status.success(),
        "setup must succeed: exit {:?}\nstdout: {stdout}\nstderr: {}",
        out.status.code(),
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        stdout.contains("[1/3] double-click handling"),
        "stdout: {stdout}"
    );
    assert!(stdout.contains("[2/3] dependencies"), "stdout: {stdout}");
    assert!(
        stdout.contains("[3/3] double-click check"),
        "stdout: {stdout}"
    );
    assert!(stdout.contains("now open with winrun"), "stdout: {stdout}");
    assert!(stdout.contains("Done."), "stdout: {stdout}");
    assert!(
        data_home.join("applications/winrun.desktop").is_file(),
        "setup must write the handler"
    );
}

#[test]
fn doctor_reports_handler_state_both_ways() {
    assert!(
        have("xdg-mime"),
        "xdg-mime missing — install: pacman -S xdg-utils"
    );
    let tmp = common::Scratch::new("m8doctor");
    let data_home = tmp.path().join("data");
    let config_home = tmp.path().join("config");
    let env = |c: &mut Command| {
        c.env("XDG_DATA_HOME", &data_home);
        c.env("XDG_CONFIG_HOME", &config_home);
    };

    // Phase 1: fresh temp config → system fallback → not registered.
    let mut cmd = Command::new(WINRUN);
    cmd.arg("doctor");
    env(&mut cmd);
    let out = cmd.output().expect("winrun must run");
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        stdout.contains("not registered — run: winrun setup"),
        "stdout: {stdout}"
    );
    assert!(stdout.contains("MISSING"), "deps/status rows must render");

    // Phase 2: after register, doctor must flip to registered.
    let mut cmd = Command::new(WINRUN);
    cmd.arg("register");
    env(&mut cmd);
    assert!(cmd.output().expect("register").status.success());

    let mut cmd = Command::new(WINRUN);
    cmd.arg("doctor");
    env(&mut cmd);
    let out = cmd.output().expect("winrun must run");
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        stdout.contains("registered — .exe/.msi open with winrun"),
        "stdout: {stdout}"
    );
}

#[test]
fn gui_window_launches_and_stays_alive() {
    if std::env::var("DISPLAY").is_err() && std::env::var("WAYLAND_DISPLAY").is_err() {
        panic!("GUI smoke test needs a graphical session (DISPLAY/WAYLAND_DISPLAY)");
    }
    let mut child = Command::new(WINRUN)
        .arg("gui")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .expect("gui must spawn");
    std::thread::sleep(std::time::Duration::from_secs(4));
    match child.try_wait().expect("try_wait") {
        Some(status) => {
            let mut err = String::new();
            if let Some(mut s) = child.stderr.take() {
                let _ = std::io::Read::read_to_string(&mut s, &mut err);
            }
            panic!("gui exited early ({status}); stderr: {err}");
        }
        None => {
            // Alive after 4 s = window created and event loop running.
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}
