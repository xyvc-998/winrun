//! MIME/desktop registration (MVP-SPEC §2): explicit, opt-in, and side-effect
//! scoped — `--print-binfmt` only prints the privileged command; winrun
//! itself never touches `/etc` or restarts services.

use std::path::Path;
use std::process::{Command, Stdio};

/// Desktop-entry quoting for Exec values (spec: escape `\`, `` ` ``, `"`,
/// `$` inside double quotes).
pub fn exec_quote(s: &str) -> String {
    format!(
        "\"{}\"",
        s.replace('\\', "\\\\")
            .replace('`', "\\`")
            .replace('"', "\\\"")
            .replace('$', "\\$")
    )
}

pub fn desktop_content(exe: &Path) -> String {
    format!(
        "[Desktop Entry]\n\
         Type=Application\n\
         Name=winrun\n\
         Comment=Identify, extract, or safely run Windows executables\n\
         Exec={} run --yes %f\n\
         MimeType=application/vnd.microsoft.portable-executable;application/x-msi;application/x-ms-dos-executable;application/x-msdownload;\n\
         NoDisplay=true\n\
         Terminal=false\n\
         Categories=Utility;\n",
        exec_quote(&exe.display().to_string())
    )
}

/// The privileged binfmt registration, as a paste-ready shell command.
/// Printed, never executed (MVP-SPEC §2): registering `MZ` system-wide is an
/// owner decision. MSI gets its own OLE-magic line so `.msi` double-clicks
/// route too. Empty flags field → kernel invokes `winrun <file>` (the
/// script-style layout `main` rewrites to `run <file>`).
pub fn binfmt_command(exe: &Path) -> String {
    let e = exe.display();
    format!(
        "printf ':winrun:M::MZ::%s:\\n:winrun-msi:M::\\xd0\\xcf\\x11\\xe0\\xa1\\xb1\\x1a\\xe1::%s:\\n' '{e}' '{e}' | sudo tee /etc/binfmt.d/winrun.conf >/dev/null && sudo systemctl restart systemd-binfmt\n"
    )
}

/// Claim both Windows-executable MIME types for winrun. `config_home` and
/// the child's `XDG_DATA_HOME` are passed explicitly so tests (and unusual
/// sessions) stay hermetic — no global env mutation.
pub fn register(
    data: &Path,
    config_home: Option<&Path>,
    exe: &Path,
) -> Result<Vec<String>, (u8, String)> {
    let data_home = data.parent().ok_or((
        30u8,
        "winrun data directory has no parent (cannot derive XDG_DATA_HOME)".to_string(),
    ))?;
    let apps = data_home.join("applications");
    std::fs::create_dir_all(&apps)
        .map_err(|e| (20u8, format!("cannot create {}: {e}", apps.display())))?;
    let desktop = apps.join("winrun.desktop");
    std::fs::write(&desktop, desktop_content(exe))
        .map_err(|e| (20, format!("cannot write {}: {e}", desktop.display())))?;
    let mut lines = vec![format!("winrun: wrote {}", desktop.display())];

    // Claim the types the system's mime db ACTUALLY reports for these files
    // (observed 2026-12-02: .exe → vnd.microsoft.portable-executable,
    // .msi → x-msi whose default was wine.desktop — whose GUI msiexec hangs
    // silently), plus the legacy aliases other databases still use.
    for mime in [
        "application/vnd.microsoft.portable-executable",
        "application/x-msi",
        "application/x-ms-dos-executable",
        "application/x-msdownload",
    ] {
        let mut cmd = Command::new("xdg-mime");
        cmd.args(["default", "winrun.desktop", mime])
            .env("XDG_DATA_HOME", data_home)
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        if let Some(c) = config_home {
            cmd.env("XDG_CONFIG_HOME", c);
        }
        let status = cmd.status().map_err(|e| {
            if e.kind() == std::io::ErrorKind::NotFound {
                (
                    12u8,
                    "missing `xdg-mime` — install with: pacman -S xdg-utils".to_string(),
                )
            } else {
                (20, format!("cannot launch xdg-mime: {e}"))
            }
        })?;
        if !status.success() {
            return Err((20, format!("xdg-mime default {mime} failed: {status}")));
        }
        lines.push(format!("winrun: claimed {mime} → winrun.desktop"));
    }

    // Cache refresh is best-effort (desktop-file-utils / KDE are optdepends).
    if let Some(tool) = refresh_caches(&apps) {
        lines.push(format!("winrun: refreshed KDE handler cache ({tool})"));
    }

    lines.push("winrun: double-clicking .exe/.msi now runs `winrun run --yes` (sandboxed)".into());
    Ok(lines)
}

/// Best-effort desktop cache refresh after writing `.desktop` files.
/// Returns the KDE tool used, when one ran. KDE's KIO keeps its own cache —
/// without a refresh, Dolphin won't see the new entries (observed
/// 2026-12-02). Skipped when `XDG_DATA_HOME` is set: tests (and unusual
/// sessions) must not rebuild the user's real cache from a scratch dir.
pub(crate) fn refresh_caches(apps: &Path) -> Option<String> {
    let have_db = Command::new("sh")
        .args(["-c", "command -v update-desktop-database"])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .map(|s| s.success())
        .unwrap_or(false);
    if have_db {
        let _ = Command::new("update-desktop-database")
            .arg(apps)
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
    }

    if std::env::var_os("XDG_DATA_HOME").is_none() {
        for tool in ["kbuildsycoca6", "kbuildsycoca5"] {
            match Command::new(tool)
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status()
            {
                Ok(_) => return Some(tool.to_string()),
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
                Err(_) => break,
            }
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn desktop_content_claims_the_mime_aliases_and_runs_sandboxed() {
        let c = desktop_content(Path::new("/opt/win run/winrun"));
        assert!(c.contains("[Desktop Entry]"));
        assert!(
            c.contains(
                "MimeType=application/vnd.microsoft.portable-executable;application/x-msi;application/x-ms-dos-executable;application/x-msdownload;"
            ),
            "content: {c}"
        );
        assert!(c.contains(r#"Exec="/opt/win run/winrun" run --yes %f"#));
        assert!(c.contains("NoDisplay=true"));
    }

    #[test]
    fn binfmt_command_prints_but_never_installs() {
        let cmd = binfmt_command(Path::new("/usr/bin/winrun"));
        assert!(cmd.contains(":winrun:M::MZ::"));
        assert!(cmd.contains("/etc/binfmt.d/winrun.conf"));
        assert!(cmd.contains("systemd-binfmt"));
        assert!(
            cmd.contains("sudo tee"),
            "must be a paste-ready privileged command"
        );
        // OLE magic bytes for .msi, printf-escaped for the conf file.
        assert!(cmd.contains(r"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"));
    }

    #[test]
    fn exec_quote_escapes_shell_metacharacters() {
        assert_eq!(exec_quote("plain"), "\"plain\"");
        assert_eq!(exec_quote("a b"), "\"a b\"");
        assert_eq!(exec_quote(r#"x"y"#), r#""x\"y""#);
        assert_eq!(exec_quote("a$b"), r#""a\$b""#);
        assert_eq!(exec_quote("a`b"), r#""a\`b""#);
    }
}
