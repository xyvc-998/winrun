# winrun — Project Conclusion

Concluded 2026-12-02. Everything below is evidence-backed: test counts, commit hashes, and live demos on the reference machine (CachyOS, KDE Wayland, Intel/AMD host).

---

## 1. What exists now

**winrun** — a Linux tool that identifies, extracts, or safely runs Windows `.exe`/`.msi` files from a dropped/opened file.

- **Extract-first**: the default workflow never executes anything (`7z` / `innoextract` / `msiextract`).
- **Run mode**: silent installer flags per engine, each app in its own **content-addressed Wine prefix** (`<stem>-<sha256[:8]>` — two different `setup.exe` files can never share state), wrapped in a **bubblewrap sandbox by default** (read-only base, rw only prefix + program dir, session bus hidden, empty netns, XAUTHORITY cookie re-bound, PID/IPC shared for wineserver).
- **Refusals with reasons**: drivers/service-installers and unparseable files refused; exit codes are the contract (MVP-SPEC §5). No `--force`.
- **Desktop integration**: `winrun register` claims the four MIME types the system actually uses for these files; double-click runs sandboxed with confirmation suppressed only via the explicit desktop `Exec=… run --yes`; Start-Menu shortcuts are harvested into `.desktop` launchers; binfmt line is printed, never installed.
- **GUI**: `winrun gui` — native GTK file picker (rfd), drag-and-drop under `--x11` (winit has **no Wayland DnD** — upstream), plain-language verdicts, live Activity log.
- **First-run UX**: bare `winrun` prints a start-here card; `winrun setup` does one-shot registration + dependency + handler verification in plain language.

Stack: Rust, deps = `goblin clap thiserror sha2 eframe rfd` — every non-core dep carries a stated reason in `MVP-SPEC §1`. Sources may live on exFAT; artifacts build to `$HOME/winrun-target`.

## 2. The build journey (M0–M8), with the numbers

| Stage | Deliverable | Key evidence |
|---|---|---|
| M0 | `docs/MVP-SPEC.md` (owner-approved: name, extract-first, no `--force`, per-milestone installs) | contract: CLI, routing table, exit codes |
| M1 | detection core (magic→PE→engine→CLR→unsafe-imports) | `inspect` reproduced the research golden table byte-for-byte; truncation property never panics |
| M2 | extract-first mode | NSIS→7z (446 files), Inno→innoextract, MSI→msiextract, real runs, logged commands |
| M3 | run mode | real `gh.msi` silent install (exit 0), content-addressed prefixes, confirmation gate |
| M4 | sandbox | wine-inside-bwrap real install; canaries: write isolation, session-bus hidden, empty netns, probe cache |
| — | innoextract gap | built `dscharrer/innoextract` PR #219 → supports **Inno ≤ 7.1.0**; 7.1.1 (5 days old) tracked as graceful-exit-20 + `run` fallback |
| M5 | desktop integration | `xdg-open` E2E installed `gh.exe`; harvested Inno shortcuts; `.lnk` parser (IDList skip, Unicode fallback) |
| M6 | packaging | `make dist` (128 KB tarball, SHA pinned), PKGBUILD builds via makepkg, **pacman-installed** |
| M7 | bulletproof audit | exit matrix 0/2/10/11/12/20/21 real-proven (13/30 documented untestable-by-design), UTF-8/symlink/dir/device/unreadable paths, JSON via real parser, concurrency, shellcheck clean, **0 `unwrap`/`expect` in non-test src** |
| M8 | usability + GUI | `setup`, friendly card, summaries, doctor handler row; eframe0.38 GUI with picker + `--x11` drops + redesign |

**Final gate:** `make check` = `cargo fmt --check` + `clippy --all-targets -D warnings` + `cargo test` → **76/76 tests,0 failures**. shellcheck clean on `fetch_fixtures.sh` + `PKGBUILD`.

## 3. Real bugs the process caught (the "bulletproof" proof)

Not hypothetical — each was observed failing and fixed:

1. **`wineserver -w` hangs forever** (persistent prefix processes) → removed; installer exit code + file assertions are ground truth.
2. **XAUTHORITY cookie hidden by the sandbox's tmpfs session-dir replacement** → X clients died with "Authorization required" → cookie re-bound read-only (exposed only when a window-creating app ran; msiexec never opened a window, so earlier tests missed it).
3. **`.lnk` parser wrong flag bits** (`0x1` = IDList, not LinkInfo) + IDList size excludes its u16 + Unicode-only LinkInfo → real Inno shortcuts parsed only after fixing against a byte-level dump.
4. **MIME types assumed, not measured**: system reports `.exe → application/vnd.microsoft.portable-executable`, `.msi → application/x-msi` (default was `wine.desktop` → **GUI msiexec hang** — the exact "stuck msiexec" symptom). Now claims4 types (2 measured + 2 legacy).
5. **wine polluted the real applications dir** with `wine-extension-*.desktop` → every wine call now gets `XDG_DATA_HOME=<prefix>/.winexdg` (containment proven:0 pollution).
6. **Failed tests leaked GB-sized prefixes** → `/tmp` (12 GB tmpfs) hit **100%** and broke unrelated runs → `tests/common` `Scratch` Drop-guard; strays cleaned; `/tmp` stable.
7. **`handler_registered` set `stdout(null)` and then read `out.stdout`** → always false → setup/doctor lied until fixed.
8. **winit0.30 has no Wayland drag-and-drop** (upstream egui#1563/winit#1881) → the GUI's primary interaction was dead on arrival → native GTK picker + `--x11` mode + honest in-app tip.
9. **eframe/egui0.38 API drift** (learned from source, not memory): `ui(&mut Ui)` not `update`, `style_mut_of(theme,…)`, `Frame::new` + `corner_radius`, no `success_fg_color`, `DroppedFile.path()` method, `rfd` needs exactly one backend feature.
10. **`last-run.log` appended** (name said "last") → overwrites; history = `run-<ts>.log` (same-second runs share a file — tests count lines, not files).
11. **Exit30 panic hook existed only in the spec** → implemented; **dist** had three bugs (empty because0 commits, self-inclusion, dir-mtime race) → working-tree tar with staged output.
12. **Self-inflicted harness footguns** documented: `pgrep -af` matching its own command (killed the shell once), `sleep2` typos, `/proc/environ` showing exec-time env (invalid for runtime checks).

## 4. FRAPS case study (the "installed one app" detour)

- **winrun's pipeline proved itself**: `~/Downloads/setup.exe` (NSIS) → detected → `wine … /S` silent install, **exit 0 in 24 s** → `drive_c/Fraps/` → harvested `winrun-setup-7213f309-fraps.desktop` + uninstall entry.
- **Rendering problem**: FRAPS3.5.99's owner-drawn GDI skin corrupted under Wine (tab-strip texture bleeding behind every label; black background).
- **Three standard fixes applied, verified live**: Wine virtual desktop (`Explorer\Desktops\Default=1024x768`), per-app `Version=win7`, Tahoma/Tahomabd fonts installed (winetricks; `corefonts` verb hung on a dead MS download — skipped as irrelevant).
- **Outcome: partial** — gradient + watermark + tab strip fixed; label/banner ghosting persisted → **verdict: Wine GDI limitation, not a config issue**; further work = patching Wine itself.
- **Decision: uninstall** (owner) — executed and verified: prefix gone, menu entries 0, processes 0.
- **Standing recommendation** (owner's analysis, confirmed): FRAPS's overlay/recording hooks Windows DX DLLs and cannot hook native Linux/Wayland games → **MangoHud** for overlay, **OBS / GPU Screen Recorder** for capture.

## 5. Host changes inventory (rollback honesty)

| Change | Where | Reversible with |
|---|---|---|
| pacman packages | `wine bubblewrap7zip innoextract msitools boost cabextract winrun` | `pacman -Rs <pkg>` |
| `~/.local/bin/innoextract` (PR #219 build) | PATH position 2 | delete file (distro `innoextract` then wins) |
| double-click registration | `~/.local/share/applications/winrun.desktop` + `mimeapps.list` (4 types) + KDE sycoca | `winrun register` re-do; delete file + remove the4 lines |
| build artifacts | `/home/xyvc/winrun-target` | delete dir |
| winrun data | `/home/xyvc/.local/share/winrun` (prefix `gh-f02309de` demo, logs) | delete dir |
| FRAPS | — | **already removed entirely** |
| winetricks script / samples / scratch | `/tmp` | gone on reboot (already wiped once — remember `/tmp` is ephemeral) |

Nothing was pushed anywhere at conclusion time (no remote existed then). Nothing outside the winrun paths, `~/.local/share/winrun`, and the listed packages was touched. The Windows/NTFS side of the machine was never touched (winrun refuses non-regular files by design).

## 6. File inventory

- **Repository**: `/run/media/xyvc/WD Elements/winrun app for linux/` (exFAT; `core.filemode=false`)
  - `docs/MVP-SPEC.md` — the contract (CLI, routing, exit codes, §10 known gaps)
  - `docs/RESEARCH-REPORT.md` — the pre-project research (language funnel8,945→Rust, Polycarbon/sandwine audits, engine-detection benchmarks, goblin243-input panic-free proof)
  - `docs/CONCLUSION.md` — this file
  - `README.md` · `Makefile` (`check`/`build`/`install`/`dist`) · `packaging/PKGBUILD` (+ built `winrun-0.1.0-4-x86_64.pkg.tar.zst`)
  - `tests/` — fixtures (`fetch_fixtures.sh`, SHA256SUMS: nsis, inno6, inno70, inno7.1.1, gh.msi) +7 integration suites
- **Commits** (local only): `1b9c6b8` M0–M7 → `ca4f381` pkgrel2 → `51a6b47` M8 → `8836579` M8b GUI → `8aead37` pkgrel4 → (+ this docs commit)
- **Installed**: `winrun 0.1.0-4` at `/usr/bin/winrun` — source == installed (M8b verified by string + live window)
- **Research archive**: this repo's `docs/RESEARCH-REPORT.md` (moved from the session cwd)

## 7. Open items (tracked, none blocking)

1. **InstallShield: RESOLVED (2026-12-12)** — verified on Oracle JRE 6u45 (`sha256 48c28937…`): inspect detects, extract yields 4 files / 35 MB (7z, `core.zip`), run installs JRE 6 into the prefix in 8.2 s. Regression tests added.
2. **Inno Setup 7.1.1**: no innoextract supports it yet (checked dscharrer master/PR219/PR221 + crazy-max v1.13 on 2026-12-02); `extract` fails gracefully (exit 20), `run` works; flip the test upstream when caught up.
3. **License**: resolved — dual `MIT OR Apache-2.0` (`LICENSE-MIT`, `LICENSE-APACHE`).
4. **Publish**: resolved — <https://github.com/xyvc-998/winrun>, release `v0.1.0`; AUR package `winrun-installer` prepared (the AUR name `winrun` belongs to an unrelated C++ PE loader).
5. GUI polish nits: Wayland tip may show in `--x11` mode (condition to re-verify); harvest should also refresh `kbuildsycoca` (register does; harvested entries can lag the menu until the next refresh).
6. Optional: retry `corefonts` (dead MS URL at the time), MangoHud/OBS setup if wanted.

## 8. Verify anything in one line

```sh
make check                 # the full gate (fmt + clippy -D +76 tests)
winrun doctor              # deps + double-click registration state
winrun setup               # re-run first-time setup idempotently
sha256sum winrun-0.1.0.tar.gz   # dist integrity (recorded in §6 of the build log)
git log --oneline          # full history above
```
