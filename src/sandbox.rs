//! Restricted-run sandbox (MVP-SPEC §6), modeled on Polycarbon's
//! `confine_setup()` (RESEARCH-REPORT §3.5): base filesystem read-only, only
//! the prefix and the program's own directory writable, session directory
//! *replaced* (a ro-bind would not hide sockets — `connect()` ignores
//! EROFS), system bus hidden, empty network namespace. PID/IPC stay shared
//! because wineserver ptraces prefix processes. Fail-safe: a missing or
//! hand-mangled perm file can only ever fail toward *less* access.

use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Policy {
    pub root: bool,
    pub memory_max: Option<String>,
    pub cpu_quota: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Sandbox {
    pub bwrap_args: Vec<String>,
    pub memory_max: Option<String>,
    pub cpu_quota: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Probe {
    Ready,
    NoBwrap,
    NoUserns,
}

/// Parse `<data>/perms/<prefix>.perm`. Exact-match `ROOT=on` only; unknown
/// or malformed lines are ignored — a mangled file cannot grant access.
pub fn parse_perm(text: &str) -> Policy {
    let mut policy = Policy::default();
    for line in text.lines() {
        let line = line.trim();
        if line == "ROOT=on" {
            policy.root = true;
        } else if let Some(v) = line.strip_prefix("MEMORY_MAX=")
            && valid_mem(v)
        {
            policy.memory_max = Some(v.to_string());
        } else if let Some(v) = line.strip_prefix("CPU_QUOTA=")
            && valid_cpu(v)
        {
            policy.cpu_quota = Some(v.to_string());
        }
    }
    policy
}

fn valid_mem(v: &str) -> bool {
    let num = match v.chars().last() {
        Some('K' | 'M' | 'G') => &v[..v.len() - 1],
        Some(c) if c.is_ascii_digit() => v,
        _ => return false,
    };
    !num.is_empty() && num.len() <= 12 && num.bytes().all(|b| b.is_ascii_digit())
}

fn valid_cpu(v: &str) -> bool {
    if !v.ends_with('%') {
        return false;
    }
    let num = &v[..v.len() - 1];
    !num.is_empty()
        && num.len() <= 4
        && num.bytes().all(|b| b.is_ascii_digit())
        && num.parse::<u16>().is_ok_and(|n| (1..=1000).contains(&n))
}

/// Load the perm file for a prefix; absent/unreadable → fully restricted.
pub fn load(data: &Path, key: &str) -> Policy {
    match std::fs::read_to_string(data.join("perms").join(format!("{key}.perm"))) {
        Ok(text) => parse_perm(&text),
        Err(_) => Policy::default(),
    }
}

/// Probe unprivileged user namespaces once, cache success at
/// `<data>/cache/bwrap-ok` (Polycarbon's `.bwrap-ok` pattern).
pub fn probe_userns(data: &Path) -> Probe {
    let cache = data.join("cache").join("bwrap-ok");
    if cache.exists() {
        return Probe::Ready;
    }
    let result = Command::new("bwrap")
        .args(["--unshare-user", "--ro-bind", "/", "/", "/bin/true"])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status();
    match result {
        Ok(status) if status.success() => {
            let _ = std::fs::create_dir_all(cache.parent().unwrap_or(Path::new(".")));
            let _ = std::fs::write(&cache, b"1");
            Probe::Ready
        }
        Ok(_) => Probe::NoUserns,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Probe::NoBwrap,
        Err(_) => Probe::NoUserns,
    }
}

/// bwrap argument prefix for a restricted run; the command is appended by
/// `exec::wine`. Reads the live session environment (XDG_RUNTIME_DIR,
/// WAYLAND_DISPLAY) — tests run on a real session.
pub fn argv(prefix: &Path, program_dir: &Path) -> Vec<String> {
    let mut a: Vec<String> = vec![
        "--die-with-parent".into(),
        "--ro-bind".into(),
        "/".into(),
        "/".into(),
        "--dev".into(),
        "/dev".into(),
        "--proc".into(),
        "/proc".into(),
    ];
    if Path::new("/dev/dri").exists() {
        a.push("--dev-bind".into());
        a.push("/dev/dri".into());
        a.push("/dev/dri".into());
    }
    push_existing(&mut a, Path::new("/dev/ntsync"));
    if let Some(rd) = std::env::var_os("XDG_RUNTIME_DIR").filter(|v| !v.is_empty()) {
        let rd = PathBuf::from(rd);
        // Replace, don't protect: session sockets are connect()-able even on
        // a read-only mount, and the session bus/compositor control sockets
        // are code execution outside the sandbox (Z: → / lets wine exec
        // native binaries).
        a.push("--tmpfs".into());
        a.push(rd.display().to_string());
        let wayland = std::env::var("WAYLAND_DISPLAY").unwrap_or_else(|_| "wayland-0".into());
        push_existing(&mut a, &rd.join(wayland));
        push_existing(&mut a, &rd.join("pulse"));
        push_existing(&mut a, &rd.join("pipewire-0"));
    }
    // The X11 auth cookie frequently lives inside the session dir we just
    // replaced — bind it back read-only, or every X client in the sandbox
    // dies with "Authorization required" (exposed by the Inno GUI test;
    // msiexec never opened a window, so it never hit this).
    if let Some(xa) = std::env::var_os("XAUTHORITY").filter(|v| !v.is_empty()) {
        push_ro(&mut a, Path::new(&xa));
    }
    a.push("--tmpfs".into());
    a.push("/run/dbus".into());
    a.push("--bind".into());
    a.push("/tmp".into());
    a.push("/tmp".into());
    push(&mut a, prefix);
    push(&mut a, program_dir);
    a.push("--unshare-net".into());
    a
}

fn push(a: &mut Vec<String>, p: &Path) {
    a.push("--bind".into());
    a.push(p.display().to_string());
    a.push(p.display().to_string());
}

fn push_ro(a: &mut Vec<String>, p: &Path) {
    a.push("--ro-bind".into());
    a.push(p.display().to_string());
    a.push(p.display().to_string());
}

fn push_existing(a: &mut Vec<String>, p: &Path) {
    if p.exists() {
        push(a, p);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn perm_defaults_restricted() {
        assert_eq!(parse_perm(""), Policy::default());
        assert_eq!(parse_perm("garbage line\nanother"), Policy::default());
        assert!(!parse_perm("ROOT=ON").root, "must be exact-match lowercase");
        assert!(!parse_perm(" ROOT = on ").root, "no loose matching");
    }

    #[test]
    fn perm_root_on_only_exact() {
        assert!(parse_perm("ROOT=on").root);
        assert!(parse_perm("# comment\nROOT=on\n").root);
        let p = parse_perm("ROOT=on\nMEMORY_MAX=2G\nCPU_QUOTA=150%");
        assert!(p.root);
        assert_eq!(p.memory_max.as_deref(), Some("2G"));
        assert_eq!(p.cpu_quota.as_deref(), Some("150%"));
    }

    #[test]
    fn caps_values_are_validated() {
        assert_eq!(
            parse_perm("MEMORY_MAX=512M").memory_max.as_deref(),
            Some("512M")
        );
        assert_eq!(
            parse_perm("MEMORY_MAX=2g").memory_max,
            None,
            "lowercase unit rejected"
        );
        assert_eq!(parse_perm("MEMORY_MAX=abc").memory_max, None);
        assert_eq!(parse_perm("MEMORY_MAX=").memory_max, None);
        assert_eq!(
            parse_perm("CPU_QUOTA=150%").cpu_quota.as_deref(),
            Some("150%")
        );
        assert_eq!(
            parse_perm("CPU_QUOTA=9999%").cpu_quota,
            None,
            "out of range"
        );
        assert_eq!(parse_perm("CPU_QUOTA=x%").cpu_quota, None);
        // caps never imply root
        assert!(!parse_perm("MEMORY_MAX=1G").root);
    }

    #[test]
    fn load_is_fail_safe_without_file() {
        let dir = std::env::temp_dir().join(format!("winrun-perm-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        assert_eq!(load(&dir, "nope"), Policy::default());
        std::fs::create_dir_all(dir.join("perms")).expect("temp dir");
        std::fs::write(dir.join("perms").join("a.perm"), "ROOT=on").expect("write");
        assert!(load(&dir, "a").root);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn argv_restricts_by_default() {
        let prefix = Path::new("/tmp/winrun-argv-test/prefix");
        let prog = Path::new("/tmp/winrun-argv-test/prog");
        let a = argv(prefix, prog);
        let joined = a.join(" ");
        assert!(joined.contains("--die-with-parent"), "{joined}");
        assert!(joined.contains("--ro-bind / /"), "{joined}");
        assert!(joined.contains("--unshare-net"), "{joined}");
        assert!(joined.contains("--tmpfs /run/dbus"), "{joined}");
        assert!(
            joined.contains("/tmp/winrun-argv-test/prefix"),
            "prefix must be rw-bound: {joined}"
        );
        assert!(
            !a.windows(2).any(|w| w[0] == "--unshare-pid"),
            "PID must stay shared (wineserver ptraces prefix processes)"
        );
        assert!(
            !a.windows(2).any(|w| w[0] == "--unshare-ipc"),
            "IPC must stay shared"
        );
        if let Some(rd) = std::env::var_os("XDG_RUNTIME_DIR").filter(|v| !v.is_empty()) {
            let rd = PathBuf::from(rd);
            assert!(
                a.windows(2).any(|w| w[0] == "--tmpfs" && w[1] == rd),
                "session dir must be replaced, not ro-bound"
            );
        }
        if let Some(xa) = std::env::var_os("XAUTHORITY").filter(|v| !v.is_empty()) {
            let xa = xa.to_string_lossy().into_owned();
            assert!(
                a.windows(3)
                    .any(|w| w[0] == "--ro-bind" && w[1] == xa && w[2] == xa),
                "XAUTHORITY cookie must be bound back read-only"
            );
        }
    }
}
