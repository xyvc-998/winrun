//! Subprocess layer: show the command, stream its output, map failures to
//! MVP-SPEC §5 exit codes (12 missing dependency, 20 tool failure).

use std::path::Path;
use std::process::{Command, Stdio};

use crate::route::Tool;

/// Extract with the routed tool. Returns the spec §5 exit code.
pub fn extract(tool: Tool, args: &[String]) -> u8 {
    extract_bin(tool.bin(), tool.package(), args)
}

pub fn extract_bin(bin: &str, package: &str, args: &[String]) -> u8 {
    eprintln!("+ {bin} {args:?}");
    match Command::new(bin).args(args).status() {
        Ok(status) if status.success() => 0,
        Ok(status) => {
            eprintln!("winrun: {bin} failed: {status}");
            20
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            eprintln!(
                "winrun: missing dependency `{bin}` — install with: pacman -S {package} (or: winrun doctor)"
            );
            12
        }
        Err(err) => {
            eprintln!("winrun: cannot launch {bin}: {err}");
            20
        }
    }
}

/// Run `wine` inside `prefix`, optionally wrapped in the restricted sandbox.
/// Exit: 0 ok · 12 missing binary · 21 command failed.
///
/// No `wineserver -w` anywhere: prefix background processes (services.exe,
/// explorer.exe) persist by design, so an unbounded wait hangs forever —
/// proven during M3. The installer command's own exit code is the
/// authoritative result; tests verify installed files as ground truth.
pub fn wine(prefix: &Path, args: &[String], sandbox: Option<&crate::sandbox::Sandbox>) -> u8 {
    eprintln!("+ wine {args:?}  [WINEPREFIX={}]", prefix.display());
    let (bin, argv): (String, Vec<String>) = match sandbox {
        None => ("wine".into(), args.to_vec()),
        Some(sb) => {
            let mut wrapped: Vec<String> = Vec::new();
            let mut bin = "bwrap";
            let wants_caps = sb.memory_max.is_some() || sb.cpu_quota.is_some();
            if wants_caps && systemd_run_available() {
                wrapped.push("--user".into());
                wrapped.push("--scope".into());
                wrapped.push("--quiet".into());
                if let Some(m) = &sb.memory_max {
                    wrapped.push("-p".into());
                    wrapped.push(format!("MemoryMax={m}"));
                }
                if let Some(c) = &sb.cpu_quota {
                    wrapped.push("-p".into());
                    wrapped.push(format!("CPUQuota={c}"));
                }
                bin = "systemd-run";
            } else if wants_caps {
                eprintln!(
                    "winrun: warning: systemd-run unavailable — running without memory/CPU caps"
                );
            }
            wrapped.extend(sb.bwrap_args.iter().cloned());
            wrapped.push("wine".into());
            wrapped.extend(args.iter().cloned());
            (bin.into(), wrapped)
        }
    };
    let status = Command::new(&bin)
        .args(&argv)
        .env("WINEPREFIX", prefix)
        .env("WINEDEBUG", "-all")
        // Same isolation as prefix::ensure: association files wine writes
        // stay inside the prefix (see prefix.rs).
        .env("XDG_DATA_HOME", prefix.join(".winexdg"))
        .status();
    match status {
        Ok(status) if status.success() => 0,
        Ok(status) => {
            eprintln!("winrun: {bin} failed: {status}");
            21
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            let pkg = if bin == "wine" { "wine" } else { "bubblewrap" };
            eprintln!(
                "winrun: missing `{bin}` — install with: pacman -S {pkg} (or: winrun doctor)"
            );
            12
        }
        Err(err) => {
            eprintln!("winrun: cannot launch {bin}: {err}");
            21
        }
    }
}

fn systemd_run_available() -> bool {
    Command::new("systemd-run")
        .arg("--version")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .map(|s| s.success())
        .unwrap_or(false)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn missing_binary_maps_to_exit_12() {
        assert_eq!(extract_bin("winrun-no-such-tool", "fakepkg", &[]), 12);
    }
}
