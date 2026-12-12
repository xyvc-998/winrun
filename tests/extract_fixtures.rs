//! Real extraction of the golden fixtures (M2 acceptance, MVP-SPEC §7).
//! Tools must be present: a missing tool fails loudly with the install
//! command — never silently skipped.

use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

const FIXTURES: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures");
const WINRUN: &str = env!("CARGO_BIN_EXE_winrun");

fn have(bin: &str) -> bool {
    Command::new("sh")
        .args(["-c", &format!("command -v {bin}")])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .status()
        .map(|s| s.success())
        .unwrap_or(false)
}

fn outdir(tag: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("winrun-m2-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    d
}

fn run_extract(fixture: &str, out: &Path) -> std::process::Output {
    Command::new(WINRUN)
        .args([
            "extract",
            &format!("{FIXTURES}/{fixture}"),
            "-o",
            &out.display().to_string(),
        ])
        .output()
        .expect("winrun binary must run")
}

fn assert_extracted(fixture: &str, out: &Path) {
    let output = run_extract(fixture, out);
    assert!(
        output.status.success(),
        "{fixture}: exit {:?}\nstderr: {}",
        output.status.code(),
        String::from_utf8_lossy(&output.stderr)
    );
    let err = String::from_utf8_lossy(&output.stderr);
    assert!(
        err.contains("extracted") && err.contains("file(s) to"),
        "M8: extract must summarize — stderr: {err}"
    );
    let count = std::fs::read_dir(out).map(|d| d.count()).unwrap_or(0);
    assert!(
        count > 0,
        "{fixture}: extracted nothing into {}",
        out.display()
    );
}

#[test]
fn nsis_fixture_extracts_with_7z() {
    assert!(have("7z"), "7z missing — install: pacman -S 7zip");
    assert_extracted("nsis.exe", &outdir("nsis"));
}

#[test]
fn inno6_fixture_extracts_with_innoextract() {
    assert!(
        have("innoextract"),
        "innoextract missing — install: pacman -S innoextract"
    );
    assert_extracted("inno6.exe", &outdir("inno6"));
}

/// Inno Setup 7.1.0 extraction (the §10 resolution): built from
/// `dscharrer/innoextract` PR #219 (through 7.1.0) into `~/.local/bin`,
/// which is PATH position 2 — it wins over `/usr/bin`. The version assert
/// proves the right binary runs before extraction; when the distro ships
/// innoextract ≥ 1.11, delete `~/.local/bin/innoextract` and the package
/// takes over.
#[test]
fn inno70_fixture_extracts_with_built_innoextract() {
    assert!(
        have("innoextract"),
        "innoextract missing — install: pacman -S innoextract"
    );
    let v = Command::new("innoextract")
        .arg("--version")
        .output()
        .expect("innoextract --version");
    let text = String::from_utf8_lossy(&v.stdout);
    assert!(
        text.contains("7.1.0"),
        "innoextract must advertise support through 7.1.0 — got: {text}"
    );
    assert_extracted("inno70.exe", &outdir("inno70"));
}

/// Inno Setup 7.1.1 (released 2026-10-28) is newer than every available
/// innoextract — checked dscharrer master + PR #219/#221 and crazy-max
/// v1.13 on 2026-12-02, all cap at 7.1.0. Extraction must fail
/// *gracefully*: exit 20 with innoextract's own diagnosis, no panic.
/// `winrun run` handles 7.1.1 today via wine. Flip this when upstream
/// gains 7.1.1 support.
#[test]
fn inno711_fails_gracefully_until_upstream_supports_it() {
    assert!(
        have("innoextract"),
        "innoextract missing — install: pacman -S innoextract"
    );
    let output = run_extract("inno.exe", &outdir("inno711"));
    assert_eq!(
        output.status.code(),
        Some(20),
        "expected graceful exit 20, got {:?}",
        output.status.code()
    );
    let err = String::from_utf8_lossy(&output.stderr);
    assert!(
        err.contains("setup data version"),
        "expected innoextract's own diagnosis, stderr: {err}"
    );
}

#[test]
fn msi_fixture_extracts_with_msiextract() {
    assert!(
        have("msiextract"),
        "msiextract missing — install: pacman -S msitools"
    );
    assert_extracted("gh.msi", &outdir("msi"));
}

/// InstallShield extraction (verified 2026-12-12 on Oracle JRE 6u45):
/// 7z reads the InstallShield SFX's LZX cab and yields `core.zip` plus
/// `patchjre.exe`, `regutils.dll`, `zipper.exe`. Fixture is pinned by
/// `tests/fetch_fixtures.sh`.
#[test]
fn installshield_fixture_extracts_with_7z() {
    assert!(have("7z"), "7z missing — install: pacman -S 7zip");
    let out = outdir("installshield");
    assert_extracted("installshield.exe", &out);
    assert!(
        out.join("core.zip").exists(),
        "InstallShield payload core.zip missing in {}",
        out.display()
    );
}
