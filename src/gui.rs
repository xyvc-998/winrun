//! M8b: the window frontend (MVP-SPEC §8) — detection runs in-process,
//! extract/run are spawned through the CLI binary so behavior can never
//! drift from the tested command line.
//!
//! Platform reality (verified2026-12-02): winit0.30 — eframe's backend —
//! delivers file drag-and-drop **only on X11**, never on Wayland (egui#1563,
//! winit#1881). So the primary path is a native file picker (rfd/gtk3),
//! drag-and-drop is a bonus that works on X11/XWayland (`gui --x11`), and
//! the UI says so honestly instead of pretending.

use std::io::{BufRead, BufReader};
use std::path::PathBuf;
use std::process::{Command, ExitCode, Stdio};
use std::sync::mpsc::{self, Receiver, Sender};
use std::thread;

use eframe::egui::{self, Color32, RichText, Vec2};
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

#[derive(Clone, Copy, PartialEq)]
enum Tone {
    Good,
    Bad,
    Info,
}

/// Strict black-and-white palette: pure-black canvas, white ink, grey
/// hairlines. No hue anywhere — status meaning comes from words and glyphs,
/// never from color.
fn mono_visuals() -> egui::Visuals {
    let black = Color32::BLACK;
    let white = Color32::WHITE;
    let mut v = egui::Visuals::dark();
    v.panel_fill = black;
    v.window_fill = Color32::from_gray(10);
    v.extreme_bg_color = Color32::from_gray(14);
    v.faint_bg_color = Color32::from_gray(18);
    v.code.bg_color = Color32::from_gray(16);
    v.text_edit_bg_color = Some(Color32::from_gray(16));
    v.override_text_color = Some(Color32::from_gray(235));
    v.hyperlink_color = white;
    v.warn_fg_color = Color32::from_gray(200);
    v.error_fg_color = white;
    v.window_stroke = egui::Stroke::new(1.0, Color32::from_gray(70));
    v.selection.bg_fill = Color32::from_gray(210);
    v.selection.stroke = egui::Stroke::new(1.0, white);

    v.widgets.noninteractive.bg_stroke = egui::Stroke::new(1.0, Color32::from_gray(55));
    v.widgets.noninteractive.fg_stroke = egui::Stroke::new(1.0, Color32::from_gray(230));
    v.widgets.inactive.bg_fill = Color32::from_gray(24);
    v.widgets.inactive.weak_bg_fill = Color32::from_gray(24);
    v.widgets.inactive.bg_stroke = egui::Stroke::new(1.0, Color32::from_gray(90));
    v.widgets.inactive.fg_stroke = egui::Stroke::new(1.0, Color32::from_gray(240));
    v.widgets.hovered.bg_fill = Color32::from_gray(40);
    v.widgets.hovered.weak_bg_fill = Color32::from_gray(40);
    v.widgets.hovered.bg_stroke = egui::Stroke::new(1.5, white);
    v.widgets.hovered.fg_stroke = egui::Stroke::new(1.5, white);
    v.widgets.active.bg_fill = white;
    v.widgets.active.weak_bg_fill = white;
    v.widgets.active.bg_stroke = egui::Stroke::new(1.5, white);
    v.widgets.active.fg_stroke = egui::Stroke::new(1.5, black);
    v
}

pub fn run(x11: bool) -> ExitCode {
    if x11 {
        // Edition2024: env mutation is unsafe. Unset before winit picks its
        // backend → XWayland window → file drag-and-drop works.
        unsafe { std::env::remove_var("WAYLAND_DISPLAY") };
    }
    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_inner_size([640.0, 540.0])
            .with_min_inner_size([460.0, 400.0])
            .with_title("winrun"),
        ..Default::default()
    };
    match eframe::run_native(
        "winrun",
        options,
        Box::new(move |cc| Ok(Box::new(App::new(cc, x11)))),
    ) {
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
    tone: Tone,
    details: String,
    path_input: String,
    log: Vec<String>,
    rx: Option<Receiver<Msg>>,
    confirm: bool,
}

impl App {
    fn new(cc: &eframe::CreationContext<'_>, x11: bool) -> Self {
        // Strict monochrome: black canvas, white ink, grey hairlines.
        cc.egui_ctx.set_visuals(mono_visuals());
        // Typographic hierarchy: readable defaults instead of egui's small ones.
        let theme = cc.egui_ctx.theme();
        cc.egui_ctx.style_mut_of(theme, |style| {
            for (text, size) in [
                (egui::TextStyle::Heading, 22.0),
                (egui::TextStyle::Body, 15.0),
                (egui::TextStyle::Button, 15.0),
                (egui::TextStyle::Monospace, 13.0),
            ] {
                if let Some(font) = style.text_styles.get_mut(&text) {
                    font.size = size;
                }
            }
        });
        let wayland = std::env::var("WAYLAND_DISPLAY").is_ok();
        let mut log = vec!["Choose a file below — or paste a path and press Enter.".to_string()];
        if let Some(tip) = wayland_tip(wayland, x11) {
            log.push(tip.to_string());
        }
        Self {
            file: None,
            verdict: String::new(),
            tone: Tone::Info,
            details: String::new(),
            path_input: String::new(),
            log,
            rx: None,
            confirm: false,
        }
    }

    fn set_file(&mut self, path: PathBuf) {
        self.confirm = false;
        if path.as_os_str().is_empty() {
            self.log.push(
                "✗ drop arrived without a path (Wayland limitation) — use Choose file instead"
                    .to_string(),
            );
            return;
        }
        match std::fs::read(&path) {
            Ok(bytes) => match detect(&bytes) {
                Ok(report) => {
                    self.verdict = verdict_line(&report);
                    self.tone = verdict_tone(&report);
                    self.details = describe(&report, bytes.len());
                    self.log.push(format!("✓ selected {}", path.display()));
                }
                Err(why) => {
                    self.verdict = format!("Cannot use this file: {why}");
                    self.tone = Tone::Bad;
                    self.details.clear();
                    self.log.push(format!("✗ {} — {why}", path.display()));
                }
            },
            Err(err) => {
                self.verdict = format!("Cannot read {}: {err}", path.display());
                self.tone = Tone::Bad;
                self.details.clear();
                self.log.push(format!("✗ cannot read {}", path.display()));
            }
        }
        self.file = Some(path);
    }

    fn open_path_input(&mut self) {
        let p = self.path_input.trim().to_string();
        if p.is_empty() {
            self.log.push("✗ type or paste a file path first".into());
            return;
        }
        self.set_file(PathBuf::from(p));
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

fn verdict_line(report: &Report) -> String {
    if let Some(why) = report.unsafe_import {
        return format!("Refused: {why}");
    }
    match report.engine {
        Engine::Msi => "Windows Installer package (.msi) — safe to extract or install".into(),
        Engine::Nsis => "NSIS installer — extract (safe) or install (sandboxed)".into(),
        Engine::Inno => "Inno Setup installer — extract (safe) or install (sandboxed)".into(),
        Engine::InstallShield => {
            "InstallShield installer — extract (7z, verified) or install (sandboxed)".into()
        }
        Engine::Unknown if report.clr => {
            ".NET program — install it; extraction does not apply".into()
        }
        Engine::Unknown => "Windows program (no installer engine) — install only".into(),
    }
}

fn verdict_tone(report: &Report) -> Tone {
    if report.unsafe_import.is_some() {
        return Tone::Bad;
    }
    match report.engine {
        Engine::Msi | Engine::Nsis | Engine::Inno | Engine::InstallShield => Tone::Good,
        Engine::Unknown => Tone::Info,
    }
}

/// Monochrome tone markers: the words ("Refused:", "Cannot…") carry the
/// meaning — brightness alone never does.
fn tone_color(ui: &egui::Ui, tone: Tone) -> Color32 {
    match tone {
        Tone::Good | Tone::Bad => Color32::WHITE,
        Tone::Info => ui.visuals().text_color(),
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
            ctx.request_repaint();
        }

        // Drag & drop (X11/XWayland only — see module docs).
        let mut dropped = Vec::new();
        ctx.input(|i| {
            for f in &i.raw.dropped_files {
                dropped.push(f.path().to_path_buf());
            }
        });
        for p in dropped {
            self.set_file(p);
        }

        let busy = self.rx.is_some();

        // Header.
        ui.horizontal(|ui| {
            ui.label(RichText::new("winrun").heading().strong());
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                if ui
                    .add_enabled(
                        !busy,
                        egui::Button::new("doctor").min_size(Vec2::new(90.0, 30.0)),
                    )
                    .clicked()
                {
                    self.spawn_job(Job::Doctor);
                }
            });
        });
        ui.add_space(6.0);

        if let Some(file) = self.file.clone() {
            // Selected-file card.
            egui::Frame::new()
                .fill(ui.visuals().faint_bg_color)
                .corner_radius(8)
                .stroke(egui::Stroke::new(1.0, ui.visuals().window_stroke.color))
                .inner_margin(14.0)
                .show(ui, |ui| {
                    ui.label(
                        RichText::new(
                            file.file_name()
                                .map(|n| n.to_string_lossy().into_owned())
                                .unwrap_or_else(|| file.display().to_string()),
                        )
                        .strong()
                        .size(17.0),
                    );
                    ui.add_space(4.0);
                    ui.label(RichText::new(&self.verdict).color(tone_color(ui, self.tone)));
                    if !self.details.is_empty() {
                        ui.add_space(4.0);
                        egui::CollapsingHeader::new("technical details")
                            .default_open(false)
                            .show(ui, |ui| {
                                ui.monospace(&self.details);
                            });
                    }
                });
            ui.add_space(10.0);

            // Actions.
            ui.horizontal(|ui| {
                let extract = ui.add(
                    egui::Button::new(
                        RichText::new("Extract — safe, never runs it")
                            .size(15.0)
                            .color(Color32::BLACK),
                    )
                    .min_size(Vec2::new(230.0, 44.0))
                    .fill(Color32::WHITE),
                );
                let install = ui.add(
                    egui::Button::new(RichText::new("Install — sandboxed").size(15.0))
                        .min_size(Vec2::new(190.0, 44.0)),
                );
                if !busy {
                    if extract.clicked() {
                        self.spawn_job(Job::Extract);
                    }
                    if install.clicked() {
                        self.confirm = true;
                    }
                }
            });

            if self.confirm && !busy {
                ui.add_space(6.0);
                egui::Frame::new()
                    .fill(ui.visuals().faint_bg_color)
                    .corner_radius(6)
                    .inner_margin(10.0)
                    .show(ui, |ui| {
                        ui.horizontal(|ui| {
                            ui.label("Run Windows code in a per-app sandbox?");
                            if ui.button("Cancel").clicked() {
                                self.confirm = false;
                            }
                            if ui
                                .add(
                                    egui::Button::new(
                                        RichText::new("Yes, install").color(Color32::BLACK),
                                    )
                                    .fill(Color32::WHITE),
                                )
                                .clicked()
                            {
                                self.spawn_job(Job::Run);
                            }
                        });
                    });
            }
        } else {
            // Start card: the picker is the primary action.
            egui::Frame::new()
                .fill(ui.visuals().faint_bg_color)
                .corner_radius(10)
                .stroke(egui::Stroke::new(1.0, ui.visuals().window_stroke.color))
                .inner_margin(24.0)
                .show(ui, |ui| {
                    ui.vertical_centered(|ui| {
                        ui.label(
                            RichText::new("Start with a Windows file")
                                .size(19.0)
                                .strong(),
                        );
                        ui.add_space(14.0);
                        let choose = ui.add(
                            egui::Button::new(
                                RichText::new("Choose file…")
                                    .size(16.0)
                                    .color(Color32::BLACK),
                            )
                            .min_size(Vec2::new(280.0, 50.0))
                            .fill(Color32::WHITE),
                        );
                        if choose.clicked()
                            && let Some(p) = rfd::FileDialog::new()
                                .set_title("Choose a Windows program")
                                .add_filter(
                                    "Windows programs",
                                    &["exe", "msi", "bat", "cmd", "vbs", "reg", "lnk"],
                                )
                                .add_filter("All files", &["*"])
                                .pick_file()
                        {
                            self.set_file(p);
                        }
                        ui.add_space(12.0);
                        ui.horizontal(|ui| {
                            ui.label("…or paste a path:");
                            let resp = ui.add(
                                egui::TextEdit::singleline(&mut self.path_input)
                                    .hint_text("/path/to/program.exe")
                                    .desired_width(300.0),
                            );
                            let enter =
                                resp.has_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter));
                            if ui.button("Open").clicked() || enter {
                                self.open_path_input();
                            }
                        });
                    });
                });
        }

        // Activity log.
        ui.add_space(8.0);
        ui.separator();
        ui.label(RichText::new("Activity").strong().small());
        let log_height = (ui.available_height() * 0.4).clamp(80.0, 240.0);
        egui::ScrollArea::vertical()
            .stick_to_bottom(true)
            .max_height(log_height)
            .show(ui, |ui| {
                for line in &self.log {
                    let color = if line.starts_with('✗') {
                        Color32::WHITE
                    } else if line.starts_with('✓') {
                        Color32::from_gray(225)
                    } else if line.starts_with('>') {
                        Color32::from_gray(200)
                    } else {
                        Color32::from_gray(150)
                    };
                    ui.label(RichText::new(line).monospace().color(color));
                }
            });
    }
}

/// The drag-and-drop tip applies to a real Wayland session only; in `--x11`
/// mode the window runs through XWayland, where drops do work.
fn wayland_tip(wayland: bool, x11: bool) -> Option<&'static str> {
    (wayland && !x11).then_some(
        "Tip: dragging files from the file manager needs X11 — relaunch with: winrun gui --x11",
    )
}

#[cfg(test)]
mod tests {
    use super::{mono_visuals, wayland_tip};

    #[test]
    fn wayland_tip_hidden_in_x11_mode() {
        assert_eq!(wayland_tip(true, true), None);
        assert!(wayland_tip(true, false).is_some());
        assert_eq!(wayland_tip(false, false), None);
    }

    /// "Black and white" is a contract: nothing in the theme may carry a hue.
    #[test]
    fn mono_visuals_are_grayscale() {
        let v = mono_visuals();
        let mut colors = vec![
            v.panel_fill,
            v.window_fill,
            v.faint_bg_color,
            v.extreme_bg_color,
            v.code.bg_color,
            v.hyperlink_color,
            v.warn_fg_color,
            v.error_fg_color,
            v.window_stroke.color,
            v.widgets.inactive.bg_fill,
            v.widgets.inactive.fg_stroke.color,
            v.widgets.hovered.bg_stroke.color,
            v.widgets.active.bg_fill,
            v.widgets.active.fg_stroke.color,
            v.selection.bg_fill,
        ];
        colors.extend(v.override_text_color);
        for c in colors {
            assert!(
                c.r() == c.g() && c.g() == c.b(),
                "theme color is not grayscale: {c:?}"
            );
        }
    }
}
