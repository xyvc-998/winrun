use std::io::{IsTerminal, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use clap::{Parser, Subcommand};
use winrun::detect::{Report, detect};
use winrun::route::{self, ExtractPlan, Refusal, RunPlan};
use winrun::sandbox::{self, Probe, Sandbox};

const FRIENDLY_HELP: &str = "\
winrun — open Windows programs on Linux, safely.

First time here?      winrun setup
A file in hand?       winrun FILE            asks before running anything
Safest option:        winrun extract FILE    unpacks, never runs
What is this file?    winrun inspect FILE
Drag & drop window:   winrun gui
Something wrong?      winrun doctor

Full options: winrun --help
";

mod gui;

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
    /// One-time setup: register double-click handling, plain-language status
    Setup,
    /// Window with native file picker + drag-and-drop
    Gui {
        /// run under XWayland — enables file drag-and-drop (winit has no Wayland DnD)
        #[arg(long)]
        x11: bool,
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
    let mut args: Vec<String> = std::env::args().collect();
    // No arguments at all → the friendly start-here card (M8), not a wall of
    // clap flags.
    if args.len() <= 1 {
        print!("{}", FRIENDLY_HELP);
        return ExitCode::SUCCESS;
    }
    // binfmt compatibility: the kernel invokes `winrun <file>` (layout from
    // `register --print-binfmt`); rewrite it to the `run` subcommand so the
    // confirm gate and sandbox apply exactly as for an explicit `run`.
    if args.len() >= 2 {
        let known = [
            "inspect", "extract", "run", "register", "setup", "doctor", "gui", "help",
        ];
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
        Cmd::Setup => setup_cmd(),
        Cmd::Gui { x11 } => gui::run(x11),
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
            let code = winrun::exec::extract(tool, &args);
            if code == 0 {
                eprintln!(
                    "winrun: extracted {} file(s) to {}",
                    count_files(&dir),
                    dir.display()
                );
            }
            ExitCode::from(code)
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
            let fresh_prefix = !prefix.join("system.reg").exists();
            if fresh_prefix {
                eprintln!("winrun: preparing a fresh Wine prefix (first time only)…");
            }
            if let Err((code, msg)) = winrun::prefix::ensure(&prefix) {
                eprintln!("winrun: {msg}");
                return ExitCode::from(code);
            }
            eprintln!(
                "winrun: launching {} (a moment please)…",
                if active.is_some() {
                    "in the sandbox"
                } else {
                    "with full access"
                }
            );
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
            if code == 0 {
                eprintln!(
                    "winrun: finished OK in {} ms",
                    started.elapsed().as_millis()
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

fn setup_cmd() -> ExitCode {
    println!("winrun setup — one-time setup\n");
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

    println!("[1/3] double-click handling");
    match winrun::desktop::register(&data, None, &exe) {
        Ok(lines) => {
            for line in &lines {
                println!("      {line}");
            }
        }
        Err((code, msg)) => {
            println!("      failed: {msg}");
            return ExitCode::from(code);
        }
    }

    println!("[2/3] dependencies");
    let deps = winrun::check::deps();
    for d in &deps {
        if d.ok {
            println!("      ✓ {}", d.bin);
        } else {
            println!("      ✗ {} — install: pacman -S {}", d.bin, d.pkg);
        }
    }

    println!("[3/3] double-click check");
    let handler = winrun::check::handler_registered();
    match handler {
        Some(true) => println!("      ✓ .exe/.msi files now open with winrun (sandboxed)"),
        Some(false) => println!("      ✗ not active — see the lines above"),
        None => println!("      ✗ xdg-mime missing — install: pacman -S xdg-utils"),
    }

    if deps.iter().all(|d| d.ok) && handler == Some(true) {
        println!("\nDone. Double-click any .exe or .msi — or try: winrun gui");
        ExitCode::SUCCESS
    } else {
        println!("\nNot ready yet — fix the ✗ lines above, then run: winrun setup");
        ExitCode::from(12)
    }
}

fn count_files(dir: &Path) -> usize {
    let mut n = 0;
    if let Ok(rd) = std::fs::read_dir(dir) {
        for e in rd.flatten() {
            let p = e.path();
            if p.is_dir() {
                n += count_files(&p);
            } else {
                n += 1;
            }
        }
    }
    n
}

fn doctor() -> ExitCode {
    let deps = winrun::check::deps();
    for d in &deps {
        let state = if d.ok { "OK     " } else { "MISSING" };
        println!("{state} {:<12} pacman -S {}", d.bin, d.pkg);
    }
    match winrun::check::handler_registered() {
        Some(true) => println!("OK      double-click   registered — .exe/.msi open with winrun"),
        Some(false) => println!("MISSING double-click   not registered — run: winrun setup"),
        None => println!("MISSING double-click   xdg-mime unavailable — install xdg-utils"),
    }
    ExitCode::SUCCESS
}

fn print_report(path: &Path, size: usize, report: &Report) {
    println!("{}", path.display());
    print!("{}", winrun::detect::describe(report, size));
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
