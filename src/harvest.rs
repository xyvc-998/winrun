//! Start-Menu → .desktop harvesting (MVP-SPEC §6): walk the prefix's
//! Start-Menu trees, resolve each `.lnk` target to a prefix path, and write
//! `winrun-<prefix-key>-<name>.desktop` launchers that run the installed
//! program through wine in its own prefix.

use std::path::{Path, PathBuf};
use std::process::Command;

use crate::desktop::exec_quote;
use crate::lnk;
use crate::prefix;

/// Windows path → prefix path: `C:\Program Files\x.exe` →
/// `<prefix>/drive_c/Program Files/x.exe`. Returns `None` for anything that
/// isn't a single-letter drive path (relative paths are joined by callers).
pub fn map_target(prefix: &Path, win: &str) -> Option<PathBuf> {
    let w = win.trim().trim_matches('"');
    let (drive, rest) = w.split_once(':')?;
    if drive.len() != 1 || !drive.chars().next()?.is_ascii_alphabetic() {
        return None;
    }
    let rel = rest.replace('\\', "/");
    let rel = rel.trim_start_matches('/');
    if rel.is_empty() {
        return None;
    }
    Some(
        prefix
            .join(format!("drive_{}", drive.to_ascii_lowercase()))
            .join(rel),
    )
}

/// Expand the well-known environment variables an .lnk may carry; `None` if
/// an unknown `%VAR%` remains (caller skips — never guesses).
pub fn expand(target: &str, profile_user: Option<&str>) -> Option<String> {
    let mut s = target.to_string();
    for (var, val) in [
        ("%ProgramFiles(x86)%", r"C:\Program Files (x86)"),
        ("%ProgramFiles%", r"C:\Program Files"),
        ("%SystemRoot%", r"C:\Windows"),
        ("%windir%", r"C:\Windows"),
    ] {
        s = s.replace(var, val);
    }
    if let Some(u) = profile_user {
        s = s.replace("%USERPROFILE%", &format!(r"C:\users\{u}"));
    }
    if s.contains('%') {
        return None;
    }
    Some(s)
}

/// Harvest every reachable Start-Menu shortcut. Returns
/// `(written, skipped)` — skipped covers unparseable links, unmappable or
/// missing targets; a skip is never an error.
pub fn into(data: &Path, prefix: &Path, key: &str) -> (usize, usize) {
    let Some(apps) = data.parent().map(|p| p.join("applications")) else {
        return (0, 0);
    };
    let mut lnks = Vec::new();
    collect_start_menu(prefix, &mut lnks);
    if lnks.is_empty() || std::fs::create_dir_all(&apps).is_err() {
        return (0, 0);
    }

    let mut written = 0;
    let mut skipped = 0;
    for lnk_path in &lnks {
        let Ok(bytes) = std::fs::read(lnk_path) else {
            skipped += 1;
            continue;
        };
        let Ok(sc) = lnk::parse(&bytes) else {
            skipped += 1;
            continue;
        };
        let profile = profile_user_of(lnk_path, prefix);
        let win_path = match (&sc.target, &sc.relative) {
            (Some(t), _) => match expand(t, profile.as_deref()) {
                Some(w) => w,
                None => {
                    skipped += 1;
                    continue;
                }
            },
            (None, Some(r)) => {
                // Relative targets resolve against the .lnk's directory.
                let dir = lnk_path.parent().unwrap_or(Path::new("."));
                let joined = dir.join(r.replace('\\', "/"));
                match std::fs::canonicalize(&joined) {
                    Ok(abs) => {
                        write_entry(&apps, key, lnk_path, prefix, &abs);
                        written += 1;
                        continue;
                    }
                    Err(_) => {
                        skipped += 1;
                        continue;
                    }
                }
            }
            (None, None) => {
                skipped += 1;
                continue;
            }
        };
        let Some(target) = map_target(prefix, &win_path) else {
            skipped += 1;
            continue;
        };
        if target.is_file() {
            write_entry(&apps, key, lnk_path, prefix, &target);
            written += 1;
        } else {
            skipped += 1;
        }
    }

    if written > 0 {
        let _ = Command::new("sh")
            .args([
                "-c",
                &format!(
                    "command -v update-desktop-database >/dev/null && update-desktop-database '{}'",
                    apps.display()
                ),
            ])
            .status();
    }
    (written, skipped)
}

fn collect_start_menu(prefix: &Path, out: &mut Vec<PathBuf>) {
    let drive_c = prefix.join("drive_c");
    if let Ok(users) = std::fs::read_dir(drive_c.join("users")) {
        for u in users.flatten() {
            walk(&u.path().join("Start Menu").join("Programs"), out);
        }
    }
    walk(
        &drive_c.join("ProgramData/Microsoft/Windows/Start Menu/Programs"),
        out,
    );
}

fn walk(dir: &Path, out: &mut Vec<PathBuf>) {
    let Ok(rd) = std::fs::read_dir(dir) else {
        return;
    };
    for entry in rd.flatten() {
        let p = entry.path();
        if p.is_dir() {
            walk(&p, out);
        } else if p.extension().is_some_and(|e| e.eq_ignore_ascii_case("lnk")) {
            out.push(p);
        }
    }
}

/// The Windows profile user owning this .lnk, derived from its path
/// (`.../drive_c/users/<u>/...`) — used for `%USERPROFILE%` expansion.
fn profile_user_of(lnk: &Path, prefix: &Path) -> Option<String> {
    let rel = lnk.strip_prefix(prefix).ok()?;
    let mut comps = rel.components();
    while let Some(c) = comps.next() {
        if c.as_os_str() == "users" {
            return comps
                .next()
                .map(|u| u.as_os_str().to_string_lossy().into_owned());
        }
    }
    None
}

fn write_entry(apps: &Path, key: &str, lnk_path: &Path, prefix: &Path, target: &Path) {
    let stem = lnk_path
        .file_stem()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_else(|| "shortcut".to_string());
    let name: String = stem.chars().filter(|c| !c.is_control()).collect();
    let slug = {
        let s = prefix::sanitize(&stem, 40);
        if s.is_empty() { "entry".to_string() } else { s }
    };
    let path = apps.join(format!("winrun-{key}-{slug}.desktop"));
    let content = format!(
        "[Desktop Entry]\nType=Application\nName={name}\nExec=env WINEPREFIX={} wine {}\nTerminal=false\nX-Winrun-Generated=true\n",
        exec_quote(&prefix.display().to_string()),
        exec_quote(&target.display().to_string()),
    );
    let _ = std::fs::write(path, content);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn map_target_windows_to_prefix() {
        let p = Path::new("/data/pfx");
        assert_eq!(
            map_target(p, r"C:\Program Files\App\app.exe"),
            Some(PathBuf::from("/data/pfx/drive_c/Program Files/App/app.exe"))
        );
        assert_eq!(
            map_target(p, "c:/tools/x.exe"),
            Some(PathBuf::from("/data/pfx/drive_c/tools/x.exe"))
        );
        assert_eq!(
            map_target(p, r"C:\Program Files\App"), // no trailing file check here
            Some(PathBuf::from("/data/pfx/drive_c/Program Files/App"))
        );
        // Non-drive shapes must not map.
        assert_eq!(map_target(p, r"relative\x.exe"), None);
        assert_eq!(map_target(p, "http://evil/x"), None);
        assert_eq!(map_target(p, r"D:\"), None);
        assert!(map_target(p, r#""C:\quoted\app.exe""#).is_some());
    }

    #[test]
    fn expand_known_variables_only() {
        assert_eq!(
            expand(r"%ProgramFiles%\App\run.exe", None),
            Some(r"C:\Program Files\App\run.exe".to_string())
        );
        assert_eq!(
            expand(r"%ProgramFiles(x86)%\App", None),
            Some(r"C:\Program Files (x86)\App".to_string())
        );
        assert_eq!(
            expand(r"%USERPROFILE%\Desktop\x.exe", Some("alice")),
            Some(r"C:\users\alice\Desktop\x.exe".to_string())
        );
        assert_eq!(
            expand(r"%UNKNOWN%\x.exe", None),
            None,
            "unknown variables must never guess"
        );
        assert_eq!(expand(r"%USERPROFILE%\x.exe", None), None);
    }

    #[test]
    fn slug_reuses_prefix_sanitizer() {
        assert_eq!(prefix::sanitize("My App (2026)!", 40), "my-app-2026");
        assert_eq!(prefix::sanitize("...", 40), "");
    }
}
