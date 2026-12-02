//! M8b: the drag-&-drop window (MVP-SPEC §8) — a thin frontend over the
//! same core: detection runs in-process (fast, structured), while
//! extract/run are spawned through the CLI binary so GUI behavior can never
//! drift from the command line the tests already cover.
//!
//! eframe 0.38 API: the required `App` method is `ui(&mut egui::Ui)` — the
//! provided Ui covers the window body; content is laid out directly in it.

use std::io::{BufRead, BufReader};
use std::path::PathBuf;
use std::process::{Command, ExitCode, Stdio};
use std::sync::mpsc::{self, Receiver, Sender};
use std::thread;

use eframe::egui;
use winrun::detect::{Engine, Report, describe, detect};

enum Msg {
    Line(String),
    Done(i32),
}

enum Job {
    Extract,
    Run,
    Doctor,
}

pub fn run() -> ExitCode {
    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_inner_size([540.0, 460.0])
            .with_min_inner_size([400.0, 320.0])
            .with_title("winrun"),
        ..Default::default()
    };
    match eframe::run_native("winrun", options, Box::new(|cc| Ok(Box::new(App::new(cc))))) {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("winrun: cannot open the window: {err}");
            ExitCode::from(30)
        }
    }
}

struct App {
    file: Option<PathBuf>,
    verdict: String,
    details: String,
    path_input: String,
    log: Vec<String>,
    rx: Option<Receiver<Msg>>,
    confirm: bool,
}

impl App {
    fn new(_cc: &eframe::CreationContext<'_>) -> Self {
        Self {
            file: None,
            verdict: String::new(),
            details: String::new(),
            path_input: String::new(),
            log: vec!["Drop a .exe or .msi here — or paste a path below.".into()],
            rx: None,
            confirm: false,
        }
    }

    fn set_file(&mut self, path: PathBuf) {
        self.confirm = false;
        match std::fs::read(&path) {
            Ok(bytes) => match detect(&bytes) {
                Ok(report) => {
                    self.verdict = verdict_line(&report);
                    self.details = describe(&report, bytes.len());
                    self.log
                        .push(format!("{} — {}", path.display(), self.verdict));
                }
                Err(why) => {
                    self.verdict = format!("Cannot use this file: {why}");
                    self.details.clear();
                    self.log.push(format!("✗ {} — {why}", path.display()));
                }
            },
            Err(err) => {
                self.verdict = format!("Cannot read {}: {err}", path.display());
                self.details.clear();
            }
        }
        self.file = Some(path);
    }

    fn spawn_job(&mut self, job: Job) {
        let Some(file) = self.file.clone() else {
            return;
        };
        let exe = match std::env::current_exe() {
            Ok(e) => e,
            Err(err) => {
                self.log.push(format!("✗ cannot locate winrun: {err}"));
                return;
            }
        };
        let (tx, rx) = mpsc::channel();
        self.rx = Some(rx);
        self.confirm = false;
        self.log.push(match &job {
            Job::Extract => format!("> extracting {} …", file.display()),
            Job::Run => format!("> installing {} (sandboxed) …", file.display()),
            Job::Doctor => "> checking dependencies …".to_string(),
        });

        thread::spawn(move || {
            let mut cmd = Command::new(&exe);
            match job {
                Job::Extract => {
                    let out = file.with_file_name(format!(
                        "{}-extracted",
                        file.file_stem()
                            .map(|s| s.to_string_lossy().into_owned())
                            .unwrap_or_default()
                    ));
                    cmd.args(["extract", "-o"]).arg(&out).arg(&file);
                }
                Job::Run => {
                    cmd.args(["run", "--yes"]).arg(&file);
                }
                Job::Doctor => {
                    cmd.arg("doctor");
                }
            }
            let mut child = match cmd
                .stdin(Stdio::null())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .spawn()
            {
                Ok(c) => c,
                Err(err) => {
                    let _ = tx.send(Msg::Line(format!("✗ cannot start winrun: {err}")));
                    let _ = tx.send(Msg::Done(30));
                    return;
                }
            };
            let t1 = {
                let tx = tx.clone();
                let rd = child.stdout.take().expect("piped stdout");
                thread::spawn(move || pump(rd, tx))
            };
            let t2 = {
                let tx = tx.clone();
                let rd = child.stderr.take().expect("piped stderr");
                thread::spawn(move || pump(rd, tx))
            };
            let code = child.wait().map(|s| s.code().unwrap_or(30)).unwrap_or(30);
            let _ = t1.join();
            let _ = t2.join();
            let _ = tx.send(Msg::Done(code));
        });
    }
}

fn pump<R: std::io::Read + Send + 'static>(reader: R, tx: Sender<Msg>) {
    for line in BufReader::new(reader).lines().map_while(Result::ok) {
        if tx.send(Msg::Line(line)).is_err() {
            break;
        }
    }
}

/// One plain-language line for the file card (the details pane keeps the
/// full technical report).
fn verdict_line(report: &Report) -> String {
    if let Some(why) = report.unsafe_import {
        return format!("⚠ Refused: {why}");
    }
    match report.engine {
        Engine::Msi => "Windows Installer package (.msi) — safe to extract or install".into(),
        Engine::Nsis => "NSIS installer — extract (safe) or install (sandboxed)".into(),
        Engine::Inno => "Inno Setup installer — extract (safe) or install (sandboxed)".into(),
        Engine::InstallShield => {
            "InstallShield installer — extraction unverified, install works via Wine".into()
        }
        Engine::Unknown if report.clr => {
            ".NET program — install it; extraction does not apply".into()
        }
        Engine::Unknown => "Windows program (no installer engine) — install only".into(),
    }
}

impl eframe::App for App {
    fn ui(&mut self, ui: &mut egui::Ui, _frame: &mut eframe::Frame) {
        let ctx = ui.ctx().clone();

        // Drain worker messages.
        let mut done = None;
        if let Some(rx) = &self.rx {
            for msg in rx.try_iter() {
                match msg {
                    Msg::Line(line) => self.log.push(line),
                    Msg::Done(code) => done = Some(code),
                }
            }
        }
        if let Some(code) = done {
            self.rx = None;
            self.log.push(if code == 0 {
                "✓ finished".into()
            } else {
                format!("✗ failed (exit {code}) — see the lines above")
            });
        }
        if self.rx.is_some() {
            ctx.request_repaint(); // keep pumping while a job runs
        }

        // Drag & drop.
        let mut dropped = Vec::new();
        ctx.input(|i| {
            for f in &i.raw.dropped_files {
                dropped.push(f.path().to_path_buf());
            }
        });
        for p in dropped {
            self.set_file(p);
        }

        // Header.
        ui.horizontal(|ui| {
            ui.heading("winrun");
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                let busy = self.rx.is_some();
                if ui.add_enabled(!busy, egui::Button::new("doctor")).clicked() {
                    self.spawn_job(Job::Doctor);
                }
            });
        });
        ui.separator();

        let busy = self.rx.is_some();
        if let Some(file) = self.file.clone() {
            ui.strong(file.display().to_string());
            ui.label(&self.verdict);
            if !self.details.is_empty() {
                egui::CollapsingHeader::new("details")
                    .default_open(false)
                    .show(ui, |ui| {
                        ui.monospace(&self.details);
                    });
            }
            ui.add_space(6.0);
            ui.horizontal(|ui| {
                if ui
                    .add_enabled(!busy, egui::Button::new("Extract (safe — never runs it)"))
                    .clicked()
                {
                    self.spawn_job(Job::Extract);
                }
                if ui
                    .add_enabled(!busy, egui::Button::new("Install (sandboxed)"))
                    .clicked()
                {
                    self.confirm = true;
                }
            });
            if self.confirm && !busy {
                ui.horizontal(|ui| {
                    ui.label("Run Windows code in a per-app sandbox?");
                    if ui.button("Cancel").clicked() {
                        self.confirm = false;
                    }
                    if ui.button("Yes, install").clicked() {
                        self.spawn_job(Job::Run);
                    }
                });
            }
        } else {
            ui.add_space(24.0);
            ui.vertical_centered(|ui| {
                ui.heading("Drop a .exe or .msi here");
                ui.add_space(8.0);
                ui.horizontal(|ui| {
                    ui.label("…or path:");
                    ui.add(
                        egui::TextEdit::singleline(&mut self.path_input)
                            .hint_text("/path/to/program.exe")
                            .desired_width(280.0),
                    );
                    if ui.button("Open").clicked() {
                        let p = self.path_input.trim().to_string();
                        if !p.is_empty() {
                            self.set_file(PathBuf::from(p));
                        }
                    }
                });
            });
        }

        ui.separator();
        let log_height = (ui.available_height() * 0.45).clamp(90.0, 260.0);
        egui::ScrollArea::vertical()
            .stick_to_bottom(true)
            .max_height(log_height)
            .show(ui, |ui| {
                for line in &self.log {
                    ui.monospace(line);
                }
            });
    }
}
