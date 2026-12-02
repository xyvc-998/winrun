use std::io::{IsTerminal, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode};

use clap::{Parser, Subcommand};
use winrun::detect::{Report, detect};
use winrun::route::{self, ExtractPlan, Refusal, RunPlan};
use winrun::sandbox::{self, Probe, Sandbox};

#[derive(Parser)]
#[command(
    name = "winrun",
    version,
    about = "Identify, extract, or safely run Windows executables on Linux"
)]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
    /// machine-readable output
    #[arg(long, global = true)]
    json: bool,
    /// verbose logging on stderr
    #[arg(short, long, global = true)]
    verbose: bool,
}

#[derive(Subcommand)]
enum Cmd {
    /// Detect only: print the verdict, no side effects
    Inspect { file: PathBuf },
    /// Extract an installer without running it (the default workflow)
    Extract {
        file: PathBuf,
        /// output directory (default: ./<file-stem>)
        #[arg(short, long)]
        out: Option<PathBuf>,
    },
    /// Run an installer in a per-app Wine prefix (sandbox ships in M4)
    Run {
        file: PathBuf,
        /// prefix label (default: content-addressed slug)
        #[arg(long)]
        prefix: Option<String>,
        /// skip the sandbox (reserved — sandbox ships in M4)
        #[arg(long)]
        no_sandbox: bool,
        /// required for non-interactive runs
        #[arg(short = 'y', long)]
        yes: bool,
    },
    /// Check host dependencies
    Doctor,
    /// Claim .exe/.msi file types for winrun (opt-in)
    Register {
        /// print the privileged binfmt command instead of registering
        #[arg(long)]
        print_binfmt: bool,
    },
}

fn main() -> ExitCode {
    // MVP-SPEC §5: a panic is a bug — report it on stderr and exit 30,
    // never a raw backtrace on stdout.
    std::panic::set_hook(Box::new(|info| {
        eprintln!("winrun: internal error (bug): {info}");
        std::process::exit(30);
    }));
    // binfmt compatibility: the kernel invokes `winrun <file>` (layout from
    // `register --print-binfmt`); rewrite it to the `run` subcommand so the
    // confirm gate and sandbox apply exactly as for an explicit `run`.
    let mut args: Vec<String> = std::env::args().collect();
    if args.len() >= 2 {
        let known = ["inspect", "extract", "run", "register", "doctor", "help"];
        if !known.contains(&args[1].as_str()) && !args[1].starts_with('-') {
            let idx = (1..args.len()).find(|&i| Path::new(&args[i]).exists());
            if let Some(i) = idx {
                args.insert(i, "run".to_string());
            }
        }
    }
    let cli = Cli::parse_from(args);
    match cli.cmd {
        Cmd::Inspect { file } => inspect(&file, cli.json, cli.verbose),
        Cmd::Extract { file, out } => extract_cmd(&file, out.as_deref(), cli.json),
        Cmd::Run {
            file,
            prefix,
            no_sandbox,
            yes,
        } => run_cmd(&file, prefix.as_deref(), no_sandbox, yes, cli.json),
        Cmd::Doctor => doctor(),
        Cmd::Register { print_binfmt } => register_cmd(print_binfmt),
    }
}

/// Read a regular file as bytes; never handles devices or partitions
/// (MVP-SPEC: files only). Maps to exit 10.
fn load_bytes(path: &Path) -> Result<Vec<u8>, ExitCode> {
    let meta = std::fs::metadata(path).map_err(|e| {
        eprintln!("winrun: cannot read {}: {e}", path.display());
        ExitCode::from(10)
    })?;
    if !meta.is_file() {
        eprintln!(
            "winrun: refusing {}: not a regular file (winrun never handles devices or partitions)",
            path.display()
        );
        return Err(ExitCode::from(10));
    }
    std::fs::read(path).map_err(|e| {
        eprintln!("winrun: cannot read {}: {e}", path.display());
        ExitCode::from(10)
    })
}

fn inspect(path: &Path, json: bool, verbose: bool) -> ExitCode {
    let bytes = match load_bytes(path) {
        Ok(b) => b,
        Err(code) => return code,
    };
    if verbose {
        eprintln!("winrun: read {} bytes from {}", bytes.len(), path.display());
    }
    match detect(&bytes) {
        Ok(report) => {
            if json {
                println!("{}", report_json(path, bytes.len(), &report));
            } else {
                print_report(path, bytes.len(), &report);
            }
            ExitCode::SUCCESS
        }
        Err(why) => {
            eprintln!("winrun: refusing {}: {why}", path.display());
            ExitCode::from(10)
        }
    }
}

fn extract_cmd(path: &Path, out: Option<&Path>, json: bool) -> ExitCode {
    let bytes = match load_bytes(path) {
        Ok(b) => b,
        Err(code) => return code,
    };
    let report = match detect(&bytes) {
        Ok(r) => r,
        Err(why) => {
            eprintln!("winrun: refusing {}: {why}", path.display());
            return ExitCode::from(10);
        }
    };
    match route::extract_plan(&report, path, out) {
        ExtractPlan::Go {
            tool,
            dir,
            args,
            note,
        } => {
            if let Some(note) = &note {
                eprintln!("winrun: warning: {note}");
            }
            if let Err(e) = std::fs::create_dir_all(&dir) {
                eprintln!("winrun: cannot create {}: {e}", dir.display());
                return ExitCode::from(20);
            }
            if json {
                println!("{}", action_json(path, "extract", tool.bin(), &args, None));
            }
            ExitCode::from(winrun::exec::extract(tool, &args))
        }
        ExtractPlan::Stop(refusal) => stop(path, &refusal, json),
    }
}

fn run_cmd(
    path: &Path,
    prefix_name: Option<&str>,
    no_sandbox: bool,
    yes: bool,
    json: bool,
) -> ExitCode {
    let bytes = match load_bytes(path) {
        Ok(b) => b,
        Err(code) => return code,
    };
    let report = match detect(&bytes) {
        Ok(r) => r,
        Err(why) => {
            eprintln!("winrun: refusing {}: {why}", path.display());
            return ExitCode::from(10);
        }
    };
    let data = match winrun::prefix::data_dir() {
        Ok(d) => d,
        Err((code, msg)) => {
            eprintln!("winrun: {msg}");
            return ExitCode::from(code);
        }
    };
    let prefixes = data.join("prefixes");
    let dir = match prefix_name {
        Some(name) => match winrun::prefix::sanitize_name(name) {
            Ok(s) => prefixes.join(s),
            Err((code, msg)) => {
                eprintln!("winrun: {msg}");
                return ExitCode::from(code);
            }
        },
        None => {
            let stem = path
                .file_stem()
                .map(|s| s.to_string_lossy().into_owned())
                .unwrap_or_else(|| "app".to_string());
            prefixes.join(winrun::prefix::slug(&stem, &bytes))
        }
    };

    match route::run_plan(&report, path, dir) {
        RunPlan::Stop(refusal) => stop(path, &refusal, json),
        RunPlan::Go {
            wine_args,
            prefix,
            program_dir,
            note,
        } => {
            if let Some(note) = &note {
                eprintln!("winrun: warning: {note}");
            }
            if !yes {
                match confirm_run(path) {
                    Ok(true) => {}
                    Ok(false) => {
                        eprintln!("winrun: cancelled");
                        return ExitCode::from(2);
                    }
                    Err(code) => return code,
                }
            }
            let key = prefix
                .file_name()
                .map(|k| k.to_string_lossy().into_owned())
                .unwrap_or_else(|| "default".to_string());
            let policy = sandbox::load(&data, &key);
            let active: Option<Sandbox> = if no_sandbox {
                eprintln!(
                    "winrun: sandbox DISABLED by --no-sandbox (full Wine access to your files)"
                );
                None
            } else if policy.root {
                eprintln!("winrun: sandbox DISABLED — perm file grants ROOT=on (full access)");
                None
            } else {
                match sandbox::probe_userns(&data) {
                    Probe::Ready => {
                        eprintln!(
                            "winrun: sandbox: restricted (net off, session bus hidden; prefix + program dir rw)"
                        );
                        Some(Sandbox {
                            bwrap_args: sandbox::argv(&prefix, &program_dir),
                            memory_max: policy.memory_max,
                            cpu_quota: policy.cpu_quota,
                        })
                    }
                    Probe::NoBwrap => {
                        eprintln!(
                            "winrun: missing `bwrap` — install with: pacman -S bubblewrap (or: winrun doctor)"
                        );
                        return ExitCode::from(12);
                    }
                    Probe::NoUserns => {
                        eprintln!(
                            "winrun: sandbox unavailable: user namespaces are disabled on this kernel — pass --no-sandbox to run unsandboxed"
                        );
                        return ExitCode::from(13);
                    }
                }
            };
            if let Err((code, msg)) = winrun::prefix::ensure(&prefix) {
                eprintln!("winrun: {msg}");
                return ExitCode::from(code);
            }
            if json {
                println!("{}", run_json(path, &wine_args, &prefix, active.is_some()));
            }
            let started = std::time::Instant::now();
            let code = winrun::exec::wine(&prefix, &wine_args, active.as_ref());
            winrun::log::record(
                &data,
                path,
                &prefix,
                &wine_args,
                code,
                started.elapsed().as_millis(),
            );
            let (harvested, skipped) = winrun::harvest::into(&data, &prefix, &key);
            if harvested > 0 {
                let skipped_note = if skipped > 0 {
                    format!(" ({skipped} skipped)")
                } else {
                    String::new()
                };
                eprintln!(
                    "winrun: harvested {harvested} Start-Menu shortcut(s) into the applications menu{skipped_note}"
                );
            }
            ExitCode::from(code)
        }
    }
}

/// Confirm an interactive run; non-interactive callers must pass `--yes`.
fn confirm_run(path: &Path) -> Result<bool, ExitCode> {
    if !std::io::stdin().is_terminal() {
        eprintln!("winrun: confirmation required in non-interactive mode — pass --yes");
        return Err(ExitCode::from(2));
    }
    eprint!(
        "winrun: run {}? executes Windows code in a Wine prefix [y/N] ",
        path.display()
    );
    let _ = std::io::stderr().flush();
    let mut line = String::new();
    match std::io::stdin().read_line(&mut line) {
        Ok(0) => Ok(false),
        Ok(_) => Ok(matches!(line.trim().chars().next(), Some('y') | Some('Y'))),
        Err(e) => {
            eprintln!("winrun: cannot read confirmation: {e}");
            Err(ExitCode::from(2))
        }
    }
}

fn stop(path: &Path, refusal: &Refusal, json: bool) -> ExitCode {
    eprintln!("winrun: refusing {}: {}", path.display(), refusal.reason);
    eprintln!("  next: {}", refusal.hint);
    if json {
        println!("{}", refuse_json(path, refusal.code, &refusal.reason));
    }
    ExitCode::from(refusal.code)
}

fn register_cmd(print_binfmt: bool) -> ExitCode {
    if print_binfmt {
        return match std::env::current_exe() {
            Ok(exe) => {
                print!("{}", winrun::desktop::binfmt_command(&exe));
                ExitCode::SUCCESS
            }
            Err(e) => {
                eprintln!("winrun: cannot locate own binary: {e}");
                ExitCode::from(30)
            }
        };
    }
    let data = match winrun::prefix::data_dir() {
        Ok(d) => d,
        Err((code, msg)) => {
            eprintln!("winrun: {msg}");
            return ExitCode::from(code);
        }
    };
    let exe = match std::env::current_exe() {
        Ok(e) => e,
        Err(e) => {
            eprintln!("winrun: cannot locate own binary: {e}");
            return ExitCode::from(30);
        }
    };
    match winrun::desktop::register(&data, None, &exe) {
        Ok(lines) => {
            for line in &lines {
                println!("{line}");
            }
            ExitCode::SUCCESS
        }
        Err((code, msg)) => {
            eprintln!("winrun: {msg}");
            ExitCode::from(code)
        }
    }
}

fn doctor() -> ExitCode {
    let checks = [
        ("wine", "wine"),
        ("7z", "7zip"),
        ("innoextract", "innoextract"),
        ("msiextract", "msitools"),
        ("bwrap", "bubblewrap"),
        ("xdg-mime", "xdg-utils"),
    ];
    for (bin, pkg) in checks {
        let ok = Command::new("sh")
            .args(["-c", &format!("command -v {bin}")])
            .status()
            .map(|s| s.success())
            .unwrap_or(false);
        let state = if ok { "OK     " } else { "MISSING" };
        println!("{state} {bin:<12} pacman -S {pkg}");
    }
    ExitCode::SUCCESS
}

fn print_report(path: &Path, size: usize, report: &Report) {
    println!("{}", path.display());
    println!("  size:   {size} bytes");
    match report.machine {
        Some(machine) => println!(
            "  type:   PE machine=0x{machine:x} sections={} clr={}",
            report.sections,
            yes_no(report.clr)
        ),
        None => println!("  type:   {}", report.kind),
    }
    println!("  engine: {}", report.engine.as_str());
    if let Some(why) = report.unsafe_import {
        println!("  danger: {why}");
    }
    for m in &report.markers {
        println!(
            "  marker  {:?} @0x{:x} -> {}",
            m.needle, m.offset, m.section
        );
    }
}

fn yes_no(v: bool) -> &'static str {
    if v { "yes" } else { "no" }
}

fn report_json(path: &Path, size: usize, report: &Report) -> String {
    let machine = match report.machine {
        Some(m) => m.to_string(),
        None => "null".into(),
    };
    let mut markers = String::new();
    for (i, m) in report.markers.iter().enumerate() {
        if i > 0 {
            markers.push(',');
        }
        markers.push_str(&format!(
            r#"{{"needle":"{}","offset":{},"section":"{}"}}"#,
            m.needle,
            m.offset,
            json_escape(&m.section)
        ));
    }
    format!(
        r#"{{"file":"{}","size":{size},"kind":"{}","machine":{machine},"sections":{},"clr":{},"unsafe_import":{},"engine":"{}","markers":[{markers}]}}"#,
        json_escape(&path.display().to_string()),
        report.kind,
        report.sections,
        report.clr,
        match report.unsafe_import {
            Some(w) => format!("\"{}\"", json_escape(w)),
            None => "null".into(),
        },
        report.engine.as_str()
    )
}

fn action_json(
    path: &Path,
    action: &str,
    tool: &str,
    args: &[String],
    prefix: Option<&Path>,
) -> String {
    let args = args
        .iter()
        .map(|a| format!("\"{}\"", json_escape(a)))
        .collect::<Vec<_>>()
        .join(",");
    let prefix = match prefix {
        Some(p) => format!(",\"prefix\":\"{}\"", json_escape(&p.display().to_string())),
        None => String::new(),
    };
    format!(
        r#"{{"file":"{}","action":"{action}","tool":"{tool}","args":[{args}]{prefix}}}"#,
        json_escape(&path.display().to_string())
    )
}

fn run_json(path: &Path, args: &[String], prefix: &Path, sandboxed: bool) -> String {
    let args = args
        .iter()
        .map(|a| format!("\"{}\"", json_escape(a)))
        .collect::<Vec<_>>()
        .join(",");
    format!(
        r#"{{"file":"{}","action":"run","tool":"wine","args":[{args}],"prefix":"{}","sandbox":{sandboxed}}}"#,
        json_escape(&path.display().to_string()),
        json_escape(&prefix.display().to_string())
    )
}

fn refuse_json(path: &Path, code: u8, reason: &str) -> String {
    format!(
        r#"{{"file":"{}","action":"refuse","code":{code},"reason":"{}"}}"#,
        json_escape(&path.display().to_string()),
        json_escape(reason)
    )
}

fn json_escape(s: &str) -> String {
    s.replace('\\', "\\\\").replace('"', "\\\"")
}
