//! Decision engine: identification report → concrete action or refusal.
//!
//! Two plan types keep impossible states unrepresentable: extraction never
//! executes anything (so unsafe imports don't block it), running always can.
//! Refusals carry the MVP-SPEC §5 exit code and an actionable next step —
//! there is no `--force` (MVP-SPEC §3.4, owner-approved).

use std::path::{Path, PathBuf};

use crate::detect::{Engine, Report};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Tool {
    Msiextract,
    SevenZip,
    Innoextract,
}

impl Tool {
    pub fn bin(self) -> &'static str {
        match self {
            Tool::Msiextract => "msiextract",
            Tool::SevenZip => "7z",
            Tool::Innoextract => "innoextract",
        }
    }

    pub fn package(self) -> &'static str {
        match self {
            Tool::Msiextract => "msitools",
            Tool::SevenZip => "7zip",
            Tool::Innoextract => "innoextract",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Refusal {
    pub code: u8,
    pub reason: String,
    pub hint: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ExtractPlan {
    Go {
        tool: Tool,
        /// Created before the tool runs (tools disagree on mkdir behavior).
        dir: PathBuf,
        args: Vec<String>,
        note: Option<String>,
    },
    Stop(Refusal),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RunPlan {
    Go {
        wine_args: Vec<String>,
        prefix: PathBuf,
        /// Directory containing the dropped file — the only other rw path
        /// the sandbox allows (so self-extracting installers beside the exe
        /// keep working).
        program_dir: PathBuf,
        note: Option<String>,
    },
    Stop(Refusal),
}

/// Plan the default workflow: extract, never execute (MVP-SPEC §2, §4).
pub fn extract_plan(report: &Report, file: &Path, out: Option<&Path>) -> ExtractPlan {
    let dir = match out {
        Some(d) => d.to_path_buf(),
        None => PathBuf::from(
            file.file_stem()
                .map(|s| s.to_string_lossy().into_owned())
                .unwrap_or_else(|| "extracted".to_string()),
        ),
    };
    let file_arg = file.display().to_string();
    let dir_arg = dir.display().to_string();

    match report.engine {
        Engine::Msi => ExtractPlan::Go {
            tool: Tool::Msiextract,
            dir,
            args: vec!["-C".into(), dir_arg, file_arg],
            note: None,
        },
        Engine::Nsis => ExtractPlan::Go {
            tool: Tool::SevenZip,
            dir,
            args: vec!["x".into(), format!("-o{dir_arg}"), "-y".into(), file_arg],
            note: None,
        },
        Engine::Inno => ExtractPlan::Go {
            tool: Tool::Innoextract,
            dir,
            args: vec!["-d".into(), dir_arg, file_arg],
            note: None,
        },
        // Verified 2026-12-12 on Oracle JRE 6u45 (InstallShield SFX, LZX cab):
        // 7z yields core.zip + patchjre.exe + regutils.dll + zipper.exe.
        Engine::InstallShield => ExtractPlan::Go {
            tool: Tool::SevenZip,
            dir,
            args: vec!["x".into(), format!("-o{dir_arg}"), "-y".into(), file_arg],
            note: None,
        },
        Engine::Unknown if report.clr => ExtractPlan::Stop(Refusal {
            code: 11,
            reason: ".NET application: no installer payload to extract".into(),
            hint: format!("winrun run {file_arg}"),
        }),
        Engine::Unknown => ExtractPlan::Stop(Refusal {
            code: 11,
            reason: "no installer engine detected (portable application?)".into(),
            hint: format!("winrun run {file_arg}"),
        }),
    }
}

/// Plan run mode: silent flags per engine (MVP-SPEC §4), default-deny on
/// unsafe imports (§3.4). The path is canonicalized so wine sees an absolute
/// path regardless of the caller's cwd.
pub fn run_plan(report: &Report, file: &Path, prefix: PathBuf) -> RunPlan {
    if let Some(why) = report.unsafe_import {
        return RunPlan::Stop(Refusal {
            code: 11,
            reason: format!("unsafe-to-run: {why}"),
            hint: "if this is a false positive, report it as a detection bug — no --force exists (MVP-SPEC §3.4)".into(),
        });
    }
    let abs = std::fs::canonicalize(file).unwrap_or_else(|_| file.to_path_buf());
    let program_dir = abs
        .parent()
        .map(Path::to_path_buf)
        .unwrap_or_else(|| PathBuf::from("/"));
    let f = abs.display().to_string();

    let (wine_args, note) = match report.engine {
        Engine::Msi => (
            vec![
                "msiexec".into(),
                "/i".into(),
                f,
                "/qn".into(),
                "/norestart".into(),
            ],
            None,
        ),
        Engine::Nsis => (vec![f, "/S".into()], None),
        Engine::Inno => (
            vec![
                f,
                "/VERYSILENT".into(),
                "/SUPPRESSMSGBOXES".into(),
                "/NORESTART".into(),
                "/SP-".into(),
            ],
            None,
        ),
        // Verified 2026-12-12 on Oracle JRE 6u45: silent install lands in the
        // prefix under `Program Files (x86)/Java/jre6`.
        Engine::InstallShield => (vec![f, "/s".into(), "/v/qn".into()], None),
        // Portable app or .NET binary: no silent flags known — interactive.
        Engine::Unknown => (vec![f], None),
    };

    RunPlan::Go {
        wine_args,
        prefix,
        program_dir,
        note,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn report(engine: Engine, clr: bool) -> Report {
        Report {
            kind: if engine == Engine::Msi { "ole" } else { "pe" },
            engine,
            machine: Some(0x14c),
            sections: 5,
            clr,
            unsafe_import: None,
            markers: Vec::new(),
        }
    }

    fn expect_extract(plan: ExtractPlan) -> (Tool, Vec<String>, Option<String>) {
        match plan {
            ExtractPlan::Go {
                tool, args, note, ..
            } => (tool, args, note),
            other => panic!("expected Go, got {other:?}"),
        }
    }

    #[test]
    fn msi_routes_to_msiextract_with_default_stem_dir() {
        let (tool, args, note) = expect_extract(extract_plan(
            &report(Engine::Msi, false),
            Path::new("/x/gh.msi"),
            None,
        ));
        assert_eq!(tool, Tool::Msiextract);
        assert_eq!(args, vec!["-C", "gh", "/x/gh.msi"]);
        assert_eq!(note, None);
    }

    #[test]
    fn nsis_routes_to_7z_with_attached_out_flag() {
        let (tool, args, _) = expect_extract(extract_plan(
            &report(Engine::Nsis, false),
            Path::new("/x/setup.exe"),
            Some(Path::new("/tmp/out")),
        ));
        assert_eq!(tool, Tool::SevenZip);
        assert_eq!(args, vec!["x", "-o/tmp/out", "-y", "/x/setup.exe"]);
    }

    #[test]
    fn inno_routes_to_innoextract() {
        let (tool, args, _) = expect_extract(extract_plan(
            &report(Engine::Inno, false),
            Path::new("/x/is.exe"),
            Some(Path::new("/tmp/out")),
        ));
        assert_eq!(tool, Tool::Innoextract);
        assert_eq!(args, vec!["-d", "/tmp/out", "/x/is.exe"]);
    }

    #[test]
    fn installshield_extracts_with_7z() {
        let (tool, _, note) = expect_extract(extract_plan(
            &report(Engine::InstallShield, false),
            Path::new("/x/legacy.exe"),
            Some(Path::new("/tmp/out")),
        ));
        assert_eq!(tool, Tool::SevenZip);
        assert_eq!(
            note, None,
            "InstallShield extraction is verified (JRE 6u45)"
        );
    }

    #[test]
    fn dotnet_refuses_extract_with_run_hint() {
        match extract_plan(
            &report(Engine::Unknown, true),
            Path::new("/x/app.exe"),
            None,
        ) {
            ExtractPlan::Stop(r) => {
                assert_eq!(r.code, 11);
                assert!(r.reason.contains(".NET"));
                assert_eq!(r.hint, "winrun run /x/app.exe");
            }
            other => panic!("expected Stop, got {other:?}"),
        }
    }

    #[test]
    fn portable_refuses_extract_offering_run() {
        match extract_plan(
            &report(Engine::Unknown, false),
            Path::new("/x/tool.exe"),
            None,
        ) {
            ExtractPlan::Stop(r) => {
                assert_eq!(r.code, 11);
                assert!(r.reason.contains("portable"));
                assert_eq!(r.hint, "winrun run /x/tool.exe");
            }
            other => panic!("expected Stop, got {other:?}"),
        }
    }

    #[test]
    fn nsis_run_gets_silent_flag_and_prefix() {
        let prefix = PathBuf::from("/p/abc");
        match run_plan(
            &report(Engine::Nsis, false),
            Path::new("/x/setup.exe"),
            prefix.clone(),
        ) {
            RunPlan::Go {
                wine_args,
                prefix: got,
                note,
                ..
            } => {
                assert_eq!(got, prefix);
                assert_eq!(note, None);
                // canonicalize of a nonexistent path falls back to as-is
                assert_eq!(wine_args, vec!["/x/setup.exe", "/S"]);
            }
            other => panic!("expected Go, got {other:?}"),
        }
    }

    #[test]
    fn msi_run_gets_silent_msiexec_flags() {
        match run_plan(
            &report(Engine::Msi, false),
            Path::new("/x/gh.msi"),
            PathBuf::from("/p"),
        ) {
            RunPlan::Go { wine_args, .. } => assert_eq!(
                wine_args,
                vec!["msiexec", "/i", "/x/gh.msi", "/qn", "/norestart"]
            ),
            other => panic!("expected Go, got {other:?}"),
        }
    }

    #[test]
    fn inno_run_gets_verysilent_flags() {
        match run_plan(
            &report(Engine::Inno, false),
            Path::new("/x/is.exe"),
            PathBuf::from("/p"),
        ) {
            RunPlan::Go {
                wine_args, note, ..
            } => {
                assert_eq!(wine_args[1], "/VERYSILENT");
                assert_eq!(wine_args[3], "/NORESTART");
                assert_eq!(note, None);
            }
            other => panic!("expected Go, got {other:?}"),
        }
    }

    #[test]
    fn installshield_run_uses_silent_flags() {
        match run_plan(
            &report(Engine::InstallShield, false),
            Path::new("/x/legacy.exe"),
            PathBuf::from("/p"),
        ) {
            RunPlan::Go {
                wine_args, note, ..
            } => {
                assert_eq!(note, None, "InstallShield run is verified (JRE 6u45)");
                assert!(wine_args.iter().any(|a| a == "/s"));
                assert!(wine_args.iter().any(|a| a == "/v/qn"));
            }
            other => panic!("expected Go, got {other:?}"),
        }
    }

    #[test]
    fn unsafe_import_refuses_run_default_deny() {
        let mut r = report(Engine::Unknown, false);
        r.unsafe_import = Some("imports ntoskrnl.exe (kernel-driver binary)");
        match run_plan(&r, Path::new("/x/driver.exe"), PathBuf::from("/p")) {
            RunPlan::Stop(refusal) => {
                assert_eq!(refusal.code, 11);
                assert!(refusal.reason.contains("unsafe-to-run"));
                assert!(refusal.hint.contains("detection bug"));
            }
            other => panic!("expected Stop, got {other:?}"),
        }
    }

    #[test]
    fn portable_run_is_interactive_single_arg() {
        match run_plan(
            &report(Engine::Unknown, true),
            Path::new("/x/app.exe"),
            PathBuf::from("/p"),
        ) {
            RunPlan::Go { wine_args, .. } => assert_eq!(wine_args, vec!["/x/app.exe"]),
            other => panic!("expected Go, got {other:?}"),
        }
    }
}
