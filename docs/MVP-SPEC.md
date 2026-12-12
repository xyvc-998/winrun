# winrun — MVP Spec (M0)

Working name `winrun`. Status: DRAFT for owner approval. Research basis: `../RESEARCH-REPORT.md` (§ refs below).

Purpose: one small Linux tool — user drops a Windows `.exe`/`.msi` → it identifies the file, and either **extracts it without running it** (default) or **runs/installs it in a sandboxed, per-app Wine prefix**, or **refuses with a concrete reason**.

Non-goals (v1): GUI (separate decision later), auto-installing binfmt, Proton/Steam bridging, malware analysis, any interaction with disks/partitions (files only — never block devices).

## 1. Design contract (no-slop rules)

- Every module exists because a research finding demands it; no speculative abstraction.
- Names carry the domain: `engine_of`, `route_for`, `extract_inno`, `refuse_reason`. No `utils`/`helpers`.
- Comments only for non-obvious *why*, citing the finding (e.g. "scan overlay too: Inno markers live in `.data`/overlay").
- Errors say what failed, on what, and what to do next — goblin's standard ("Buffer is too short for 82 sections"), never "an error occurred".
- Dependencies: `goblin`, `clap`, `thiserror`, `sha2` (**stated reason:** content-addressed prefix slugs — two different files named `setup.exe` must never share a Wine prefix, §6), `eframe` (**stated reason:** the `gui` drag-drop window, owner-approved M8 — pure-Rust immediate-mode UI with native file drop; no webview/npm as Tauri needs, no system GTK dev headers as gtk-rs needs). Nothing else without a stated reason in this spec.
- Gate: `cargo fmt --check && cargo clippy -- -D warnings && cargo test` green every milestone.
- Build layout: repo lives on exFAT (WD Elements) — no exec bits there, so every cargo command runs with `export CARGO_TARGET_DIR=/home/xyvc/winrun-target` (root disk). `core.filemode=false` already set in the repo. Only this folder is ever written on that drive — the `ios/` project on the same disk is off-limits.
- Library paths: no `unwrap()`; refusals and failures are values, not panics (proven class: 243 hostile inputs, 0 panics — §5.3).

## 2. CLI surface

```
winrun inspect <FILE>                detect only; print verdict; zero side effects
winrun extract <FILE> [-o DIR]       SAFE MODE (default workflow): extract, never execute
winrun run <FILE> [--prefix NAME] [--no-sandbox] [--yes]
                                     RUN MODE: sandboxed wine in a fresh per-app prefix
winrun register [--print-binfmt]     claim .exe/.msi MIME types via xdg-mime;
                                     --print-binfmt prints the root line, never installs it
winrun doctor                        check deps: wine, innoextract, 7z, msiextract, bwrap
winrun setup                         one-time: register double-click handling + plain-language status
winrun gui [--x11]                  window: native file picker + drag-&-drop (--x11: XWayland, where drops work — winit has no Wayland DnD)
```
Global: `-v` (log to stderr), `--json` (machine-readable output on inspect/route).
Exit codes are the contract; stdout is the human report.

binfmt compatibility: the kernel invokes `winrun <FILE>` (the layout printed by `register --print-binfmt`); `main` rewrites that argv shape to `run <FILE>`, so the confirmation gate and the sandbox apply unchanged.

No arguments at all → a friendly start-here card (first-time guidance with examples), never a wall of clap flags.

## 3. Detection (proven — report §5.2)

1. Not a regular file (`stat` not S_ISREG) → refuse `not-a-file` (never opens block devices).
2. Magic bytes: OLE `D0 CF 11 E0 A1 B1 1A E1` → **MSI** (checked before any PE parsing).
3. `MZ` → `goblin::pe::PE::parse`; parse error → refuse `not-a-windows-executable` (error text included).
4. Engine scan over **whole file bytes** (sections + overlay): exact markers, priority order:
   `"Nullsoft Install System"`/`"Nullsoft"` → NSIS; `"Inno Setup"` → Inno; `"InstallShield"` → InstallShield (verified 2026-12-12 on Oracle JRE 6u45: 7z extract, silent wine run).
   Naive substring false-hits observed (`grep -i wix` matched NSIS/Inno files) → exact, case-sensitive, prioritized matching only.
5. Attributes: CLR data-dir index 14 ≠ 0 → `.NET` flag; machine (i386/amd64) recorded.
6. No engine marker → engine = `unknown` (portable app candidate).

## 4. Routing table

| Detection | `extract` (default) | `run` |
|---|---|---|
| MSI | `msiextract -C DIR` | `wine msiexec /i F /qn /norestart` |
| NSIS | `7z x F -oDIR` | `wine F /S` |
| Inno | `innoextract -d DIR F` | `wine F /VERYSILENT /SUPPRESSMSGBOXES /NORESTART /SP-` |
| InstallShield | `7z x F` — VERIFIED 2026-12-12 (JRE 6u45, LZX cab → core.zip) | `wine F /s /v"/qn"` — VERIFIED 2026-12-12 (JRE 6u45 installs into prefix) |
| `.NET` (CLR) | refuse `extract-not-applicable` → hint `winrun run` | `wine F` (wine-mono path, report §4) |
| unknown engine | refuse `nothing-to-extract` → offer `winrun run` | `wine F` |
| flagged driver/service heuristics* | refuse `unsafe-to-run` | refuse `unsafe-to-run` |
| not MZ/OLE, unparseable | refuse with goblin's reason | same |

\* v1 heuristic: PE imports of `ntoskrnl.exe`/`scapi`-class kernel modules, or service-manager strings — coarse, documented, default-deny when matched. Refusals always state: what the file is, why, and the next step (`--force` does **not** exist for refusals; wrong guesses get filed as detection bugs).

## 5. Exit codes

| Code | Meaning |
|---|---|
| 0 | success (extracted / ran / inspected) |
| 2 | usage error (bad args), or declined / non-interactive confirmation |
| 10 | refused: not a file / not a Windows executable |
| 11 | refused: unsupported/unsafe (reason printed) |
| 12 | refused: missing dependency (`winrun doctor` hint) |
| 13 | refused: sandbox unavailable (userns probe failed and `--no-sandbox` not given) |
| 20 | extraction tool failed (tool's stderr captured to log) |
| 21 | wine run failed (nonzero wine exit) |
| 30 | internal error (bug — should be unreachable; panic hook logs and returns 30, never a raw backtrace to stdout) |

## 6. Run mode policy (spec-level; mechanics land M3/M4)

- Prefix: `$XDG_DATA_HOME/winrun/prefixes/<slug>/` (default `~/.local/share/winrun/…`), slug = `<sanitized-stem>-<sha256[:8]>` — content-addressed: identical bytes reuse one prefix, different bytes never share one; created fresh with headless `wineboot -i`, never shared across files (Polycarbon's shared prefix = its documented weakness). Logs: `<data>/logs/run-<ts>.log` + `last-run.log`. Runs require `--yes` when non-interactive (exit 2 otherwise).
- Sandbox **on by default**, modeled on `confine_setup()` (report §3.5): perm file `ROOT=` defaults off; userns probe cached; base `--ro-bind / /` with rw only for the prefix + program dir; `$BASE` ro (protects perms/quirks); tmpfs-replace `$XDG_RUNTIME_DIR` re-binding wayland/pulse only; `/run/dbus` tmpfs; `/tmp` bind; **PID/IPC shared** (wineserver ptraces); net off unless needed; caps via `systemd-run --user --scope` when available (validated values only; if systemd-run is absent, warn and continue uncapped); `--die-with-parent`; net namespace always empty in v1 (no allow flag). Perm file: `<data>/perms/<prefix-name>.perm` — `ROOT=on` exact-match only, optional `MEMORY_MAX=2G` / `CPU_QUOTA=150%` (regex-validated; unknown/malformed lines fail toward *less* access). Probe: no bwrap → exit 12; user namespaces disabled → exit 13 with a `--no-sandbox` hint; probe success cached at `<data>/cache/bwrap-ok`.
- `--no-sandbox` allowed but logged loudly (one line to stderr + log).
- Logs: `~/.local/share/winrun/logs/last-run.log` (+ timestamped history).
- Shortcuts: after every `run`, harvest the prefix's Start-Menu `.lnk` files → `<data-home>/applications/winrun-<prefix-key>-<name>.desktop` with `Exec=env WINEPREFIX=<prefix> wine <target>`. Target resolution: LinkInfo local path → EnvironmentVariableDataBlock (`%ProgramFiles%`, `%ProgramFiles(x86)%`, `%SystemRoot%`/`%windir%`, `%USERPROFILE%` expanded; unknown `%VAR%` → skip, never guess) → RelativePath (joined against the .lnk's directory); Windows paths map to `drive_<letter>`; unparseable/unmappable/missing targets are skipped and counted. Registration: `winrun register` writes `winrun.desktop` (`Exec=… run --yes %f`, `NoDisplay=true`) and claims **four** MIME types via `xdg-mime` — the two this system's mime db actually reports for the files (`application/vnd.microsoft.portable-executable`, `application/x-msi`; observed 2026-12-02, where `.msi` defaulted to `wine.desktop` whose GUI msiexec hangs silently) plus the legacy aliases `application/x-ms-dos-executable`/`application/x-msdownload`. Hermetic `XDG_*` child env. Registration also refreshes `update-desktop-database` (when present) and, on KDE with default XDG, the `kbuildsycoca6/5` handler cache — without it Dolphin's KIO never sees the new handler (observed 2026-12-02). Wine's own `wine-extension-*.desktop` registrations are contained inside the prefix (`XDG_DATA_HOME=<prefix>/.winexdg` on every wineboot/wine call) so they can never compete with the handler; `--print-binfmt` prints the paste-ready `sudo tee /etc/binfmt.d/winrun.conf` command (MZ + OLE/MSI lines) and is never executed by winrun itself.

## 7. Test plan

- **Unit**: magic routing on byte slices; marker scan incl. synthetic overlay case; exit-code mapping; slug generation.
- **Golden fixtures** (URLs pinned in report §5.1): `nsis.exe`, `inno.exe`, `gh.msi` → `inspect --json` must reproduce §5.2 table exactly (engine, machine, sections, clr).
- **No-panic property**: every fixture truncated at 64/512/4096/half/n-1 bytes must return `Err`, never panic (mirror of §5.3; corkami corpus test opt-in via env var when clone present).
- **Integration** (`#[ignore]` unless dep present, announced — never silently skipped): real extract of all 3 samples (M2); real silent install of `gh.msi` into scratch prefix (M3); sandbox canary tests (M4): restricted run cannot read canary file nor reach session bus; full path works; probe-fail fallback works.
- Fixtures downloaded by `tests/fetch_fixtures.sh` (verified URLs, sha256 recorded on first fetch).

## 8. Milestones → acceptance (unchanged from plan)

M1 `inspect` + detection core reproducing §5.2 · M2 extract mode on 3 samples with logged commands · M3 real silent install in scratch prefix · M4 sandbox canary proofs · M5 MIME registration + Dolphin drop + harvesting · M6 PKGBUILD + doctor + close report §9 gaps · M7 bulletproof audit (exit matrix, path edges, JSON validity, concurrency, shellcheck, log semantics) · M8 usability: `setup` one-shot, friendly no-args card, plain-language summaries ("extracted N files", "launching…", "finished OK"), doctor's double-click row, `gui` drag-drop window (eframe).

## 9. Open decisions for approval

1. **Name**: `winrun` placeholder — veto/replace?
2. **Default mode**: extract-first (spec above) — confirm or flip to run-first?
3. **Refusal philosophy**: no `--force` override (wrong guesses become detection bugs) — confirm?
4. Host root installs at M2/M3/M4 (wine, innoextract, 7zip, bubblewrap) — approve in advance, or per-milestone?

All four approved by the owner on 2026-12-02 ("yes all approved"). Root installs go through pkexec (polkit agent now running: `polkit-kde-authentication-agent-1`) — one owner click each; no password is ever handled by the tooling.

## 10. Known limitations (tracked, not hidden)

- **Inno Setup ≥ 6.1: RESOLVED through 7.1.0.** Distro `innoextract 1.9` (2020) only reads ≤ 6.0.5, so this milestone built `dscharrer/innoextract` PR #219 (through 7.1.0, reports `innoextract 1.10-dev + 34f6574`) with `boost 1.92` into `~/.local/bin` — PATH position 2, wins over `/usr/bin`. Positive test: `inno70_fixture_extracts_with_built_innoextract` (asserts the binary advertises `7.1.0` *before* extracting the official 7.1.0 fixture, so a wrong binary cannot silently pass). Upgrade path: when the distro ships innoextract ≥ 1.11, delete `~/.local/bin/innoextract` and the package takes over.
- **Inno Setup 7.1.1 (released 2026-10-28): tracked gap.** Every available source caps at 7.1.0 — verified 2026-12-02: dscharrer master (≤ 6.4), PR #219 (≤ 7.1.0), PR #221 (unrelated slice fix), crazy-max v1.13 (≤ 7.1.0). winrun behavior: `extract` fails gracefully (exit 20, innoextract's own "Unexpected setup data version: 7.1.1" diagnosis, no panic — test `inno711_fails_gracefully_until_upstream_supports_it`); `winrun run` handles 7.1.1 today via wine's silent flags. Flip the test when upstream catches up.
- **InstallShield: RESOLVED (2026-12-12).** Verified on Oracle JRE 6u45 (`jre-6u45-windows-i586.exe`, sha256 `48c28937…`): `inspect` detects the marker, `extract` yields 4 files / 35 MB via 7z (LZX cab, incl. `core.zip`), `run` installs JRE 6 under `Program Files (x86)/Java/jre6` (silent `/s /v/qn`, 8.2 s) inside the default sandbox. New pinned fixture + extract/run regression tests cover the path.
