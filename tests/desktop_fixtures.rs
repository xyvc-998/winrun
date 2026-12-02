//! M5 acceptance (MVP-SPEC §7): MIME registration hermetically (temp XDG
//! dirs, no global env mutation), the opt-in binfmt command, the direct
//! `winrun <file>` argv rewrite, and harvesting from a real wine install.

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

#[test]
fn register_claims_both_mime_types_hermetically() {
    assert!(
        have("xdg-mime"),
        "xdg-mime missing — install: pacman -S xdg-utils"
    );
    let tmp = common::Scratch::new("m5reg");
    let data_home = tmp.path().join("data");
    let config_home = tmp.path().join("config");

    let out = Command::new(WINRUN)
        .arg("register")
        .env("XDG_DATA_HOME", &data_home)
        .env("XDG_CONFIG_HOME", &config_home)
        .output()
        .expect("winrun must run");
    assert!(
        out.status.success(),
        "register failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        stdout.contains("claimed application/x-ms-dos-executable"),
        "stdout: {stdout}"
    );
    assert!(
        stdout.contains("claimed application/x-msdownload"),
        "stdout: {stdout}"
    );

    let desktop = data_home.join("applications/winrun.desktop");
    let content = std::fs::read_to_string(&desktop).expect("winrun.desktop written");
    assert!(
        content.contains(
            "MimeType=application/vnd.microsoft.portable-executable;application/x-msi;application/x-ms-dos-executable;application/x-msdownload;"
        ),
        "content: {content}"
    );
    assert!(content.contains(" run --yes %f"));
    assert!(
        stdout.contains("claimed application/vnd.microsoft.portable-executable"),
        "stdout: {stdout}"
    );
    assert!(
        stdout.contains("claimed application/x-msi"),
        "stdout: {stdout}"
    );

    // The claim must be queryable back through the same XDG view.
    let q = Command::new("xdg-mime")
        .args(["query", "default", "application/x-ms-dos-executable"])
        .env("XDG_DATA_HOME", &data_home)
        .env("XDG_CONFIG_HOME", &config_home)
        .output()
        .expect("xdg-mime query");
    let claimed = String::from_utf8_lossy(&q.stdout).trim().to_string();
    assert_eq!(
        claimed, "winrun.desktop",
        "xdg-mime query must return our handler"
    );
}

#[test]
fn binfmt_is_printed_for_manual_install_only() {
    let out = Command::new(WINRUN)
        .args(["register", "--print-binfmt"])
        .output()
        .expect("winrun must run");
    assert!(out.status.success());
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains(":winrun:M::MZ::"), "stdout: {stdout}");
    assert!(
        stdout.contains("/etc/binfmt.d/winrun.conf"),
        "stdout: {stdout}"
    );
    assert!(stdout.contains("sudo tee"), "must be a paste-ready command");
    assert!(
        stdout.contains("systemd-binfmt"),
        "must restart the handler after install"
    );
    // Execution-safety is asserted elsewhere: `register` without the flag
    // only ever writes under XDG dirs (test above), never /etc.
}

#[test]
fn direct_argv_routes_to_the_run_gate() {
    // The binfmt layout `winrun <file>` must become `run <file>`: non-tty
    // stdin then stops at the confirmation gate (exit 2, --yes hint) instead
    // of executing anything.
    let out = Command::new(WINRUN)
        .arg(format!("{FIXTURES}/nsis.exe"))
        .stdin(Stdio::null())
        .output()
        .expect("winrun must run");
    assert_eq!(
        out.status.code(),
        Some(2),
        "expected confirmation-gate exit 2, stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(err.contains("confirmation required"), "stderr: {err}");
    // Subcommands still win over the file fallback.
    let out = Command::new(WINRUN)
        .args(["inspect", &format!("{FIXTURES}/nsis.exe")])
        .output()
        .expect("winrun must run");
    assert!(out.status.success(), "inspect must keep working");
}

#[test]
fn harvest_after_real_install_produces_menu_entries() {
    assert!(have("wine"), "wine missing — install: pacman -S wine");
    let tmp = common::Scratch::new("m5harvest");
    let data_home = tmp.path().join("data");

    // Inno Setup's installer creates a full Start-Menu group.
    let out = Command::new(WINRUN)
        .args([
            "run",
            &format!("{FIXTURES}/inno70.exe"),
            "--prefix",
            "m5harvest",
            "--yes",
        ])
        .env("XDG_DATA_HOME", &data_home)
        .output()
        .expect("winrun must run");
    assert!(
        out.status.success(),
        "run failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    let apps = data_home.join("applications");
    let entries: Vec<_> = std::fs::read_dir(&apps)
        .map(|rd| {
            rd.flatten()
                .map(|e| e.path())
                .filter(|p| {
                    p.file_name().and_then(|n| n.to_str()).is_some_and(|n| {
                        n.starts_with("winrun-m5harvest-") && n.ends_with(".desktop")
                    })
                })
                .collect()
        })
        .unwrap_or_default();
    assert!(
        !entries.is_empty(),
        "expected harvested .desktop entries in {}",
        apps.display()
    );

    let content = std::fs::read_to_string(&entries[0]).expect("entry readable");
    assert!(content.contains("[Desktop Entry]"), "content: {content}");
    assert!(
        content.contains("X-Winrun-Generated=true"),
        "content: {content}"
    );
    assert!(content.contains("WINEPREFIX="), "content: {content}");
    assert!(
        content.contains("/prefixes/m5harvest/drive_"),
        "content: {content}"
    );
    assert!(content.contains(" wine "), "content: {content}");

    // The mapped target must actually exist in the prefix.
    let exec_line = content
        .lines()
        .find(|l| l.starts_with("Exec="))
        .expect("Exec line");
    let target = exec_line
        .rsplit_once(" wine ")
        .map(|(_, t)| t.trim_matches('"'))
        .expect("Exec shape");
    assert!(
        Path::new(target).is_file(),
        "harvested target must exist: {target}"
    );
}
