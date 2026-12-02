//! Dependency and registration checks shared by `doctor` and `setup`
//! (MVP-SPEC §8, M8): one status source, two frontends.

use std::process::{Command, Stdio};

pub struct Dep {
    pub bin: &'static str,
    pub pkg: &'static str,
    pub ok: bool,
}

fn have(bin: &str) -> bool {
    Command::new("sh")
        .args(["-c", &format!("command -v {bin}")])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .map(|s| s.success())
        .unwrap_or(false)
}

pub fn deps() -> Vec<Dep> {
    [
        ("wine", "wine"),
        ("7z", "7zip"),
        ("innoextract", "innoextract"),
        ("msiextract", "msitools"),
        ("bwrap", "bubblewrap"),
        ("xdg-mime", "xdg-utils"),
    ]
    .into_iter()
    .map(|(bin, pkg)| Dep {
        bin,
        pkg,
        ok: have(bin),
    })
    .collect()
}

/// Is winrun the default handler for the types the mime db actually uses?
/// `None` = xdg-mime unavailable.
pub fn handler_registered() -> Option<bool> {
    let mut all_match = true;
    let mut any_query = false;
    for mime in [
        "application/vnd.microsoft.portable-executable",
        "application/x-msi",
    ] {
        let out = Command::new("xdg-mime")
            .args(["query", "default", mime])
            .stdin(Stdio::null())
            .stderr(Stdio::null())
            .output()
            .ok()?;
        if out.status.success() {
            any_query = true;
            if String::from_utf8_lossy(&out.stdout).trim() != "winrun.desktop" {
                all_match = false;
            }
        } else {
            all_match = false;
        }
    }
    if any_query {
        Some(all_match)
    } else {
        Some(false)
    }
}
