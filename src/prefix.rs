//! Per-app Wine prefix policy (MVP-SPEC §6): content-addressed identity so
//! two different files named `setup.exe` can never share state — Polycarbon's
//! shared prefix is its documented weakness.

use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::process::Command;

use sha2::{Digest, Sha256};

const MAX_STEM: usize = 24;
const MAX_NAME: usize = 40;

/// `$XDG_DATA_HOME/winrun`, falling back to `~/.local/share/winrun`.
pub fn data_dir() -> Result<PathBuf, (u8, String)> {
    data_dir_from(std::env::var_os("XDG_DATA_HOME"), std::env::var_os("HOME"))
}

pub fn data_dir_from(
    xdg: Option<OsString>,
    home: Option<OsString>,
) -> Result<PathBuf, (u8, String)> {
    if let Some(x) = xdg.filter(|v| !v.is_empty()) {
        return Ok(PathBuf::from(x).join("winrun"));
    }
    match home {
        Some(h) if !h.is_empty() => Ok(PathBuf::from(h).join(".local/share/winrun")),
        _ => Err((
            2,
            "HOME and XDG_DATA_HOME are both unset — cannot locate winrun data directory".into(),
        )),
    }
}

/// `<sanitized-stem>-<sha256[:8]>`: human-readable, deterministic, and
/// collision-free (identical bytes reuse one prefix, different bytes never do).
pub fn slug(file_stem: &str, bytes: &[u8]) -> String {
    let base = sanitize(file_stem, MAX_STEM);
    let base = if base.is_empty() { "app" } else { &base };
    let digest = Sha256::digest(bytes);
    let hash: String = digest.iter().take(4).map(|b| format!("{b:02x}")).collect();
    format!("{base}-{hash}")
}

/// User-supplied `--prefix NAME`: sanitized, no hash — the user explicitly
/// chose this label (and accepts that same-name runs share the prefix).
pub fn sanitize_name(name: &str) -> Result<String, (u8, String)> {
    let s = sanitize(name, MAX_NAME);
    if s.is_empty() {
        Err((
            2,
            format!("prefix name {name:?} has no usable characters [a-z0-9-]"),
        ))
    } else {
        Ok(s)
    }
}

pub fn sanitize(raw: &str, max: usize) -> String {
    let mut out = String::new();
    let mut prev_dash = false;
    for c in raw.chars().map(|c| c.to_ascii_lowercase()) {
        if c.is_ascii_alphanumeric() {
            out.push(c);
            prev_dash = false;
        } else if !prev_dash && !out.is_empty() {
            out.push('-');
            prev_dash = true;
        }
        if out.len() >= max {
            break;
        }
    }
    while out.ends_with('-') {
        out.pop();
    }
    out
}

/// Create the prefix if absent (headless `wineboot -i`), reuse if present.
/// Failure carries a spec §5 exit class: 12 = wine missing, 20/21 = the rest.
pub fn ensure(dir: &Path) -> Result<(), (u8, String)> {
    std::fs::create_dir_all(dir)
        .map_err(|e| (20, format!("cannot create {}: {e}", dir.display())))?;
    if dir.join("system.reg").exists() {
        return Ok(());
    }
    let status = Command::new("wineboot")
        .arg("-i")
        .env("WINEPREFIX", dir)
        .env("WINEDEBUG", "-all")
        // wine registers file associations into XDG_DATA_HOME/applications on
        // prefix init — keep that inside the prefix so wine's
        // wine-extension-*.desktop files can never compete with (or hang
        // ahead of) our handler in the real session.
        .env("XDG_DATA_HOME", dir.join(".winexdg"))
        .status()
        .map_err(|e| {
            if e.kind() == std::io::ErrorKind::NotFound {
                (
                    12,
                    "missing `wineboot` — install with: pacman -S wine (or: winrun doctor)".into(),
                )
            } else {
                (21, format!("cannot launch wineboot: {e}"))
            }
        })?;
    if !status.success() {
        return Err((21, format!("wineboot -i failed: {status}")));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn data_dir_prefers_xdg_then_home() {
        let xdg = data_dir_from(Some("/x".into()), Some("/h".into()));
        assert_eq!(xdg, Ok(PathBuf::from("/x/winrun")));
        let home = data_dir_from(None, Some("/h".into()));
        assert_eq!(home, Ok(PathBuf::from("/h/.local/share/winrun")));
        let neither = data_dir_from(None, None);
        assert_eq!(neither.unwrap_err().0, 2);
        let empty_xdg = data_dir_from(Some("".into()), Some("/h".into()));
        assert_eq!(empty_xdg, Ok(PathBuf::from("/h/.local/share/winrun")));
    }

    #[test]
    fn slug_is_deterministic_and_content_addressed() {
        let a = slug("setup", b"first-binary");
        let b = slug("setup", b"first-binary");
        let c = slug("setup", b"other-binary");
        assert_eq!(a, b, "same bytes must map to the same prefix");
        assert_ne!(a, c, "different bytes must never share a prefix");
        assert!(a.starts_with("setup-"), "got {a}");
        assert_eq!(a.len(), "setup-".len() + 8);
    }

    #[test]
    fn slug_sanitizes_hostile_stems() {
        let s = slug("../../etc/  evil name.exe", b"x");
        assert!(!s.contains('/'), "got {s}");
        assert!(!s.contains(' '), "got {s}");
        assert!(!s.contains('.'), "got {s}");
        let empty = slug("...", b"x");
        assert!(empty.starts_with("app-"), "got {empty}");
    }

    #[test]
    fn prefix_name_validation() {
        assert_eq!(sanitize_name("My Test-2").unwrap(), "my-test-2");
        assert!(sanitize_name("///").is_err());
        assert_eq!(sanitize_name("///").unwrap_err().0, 2);
    }
}
