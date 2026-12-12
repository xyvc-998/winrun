# winrun

Identify, extract, or safely run Windows executables (`.exe`/`.msi`) on Linux — from a dropped file, safely.

- **Extract-first**: the default workflow never executes anything (`7z` / `innoextract` / `msiextract`).
- **Run mode**: silent installer flags per engine inside a **fresh, content-addressed Wine prefix**, wrapped in a **bubblewrap sandbox by default** (read-only base, only prefix + program dir writable, session bus hidden, empty network namespace; PID/IPC shared because wineserver needs them).
- **Refuse with a reason**: drivers/service installers and unparseable files are refused (exit codes are the contract — see `docs/MVP-SPEC.md` §5). There is no `--force`.

Status: milestones M0–M8 implemented and gated (73 tests): detection, extract, run, sandbox, desktop integration, packaging, hardening audit, usability pass (`setup`, friendly help, plain-language summaries, `gui` drag-drop window). Published: [github.com/xyvc-998/winrun](https://github.com/xyvc-998/winrun), release `v0.1.0`; AUR package `winrun-installer`.

## Build & test

```sh
make check    # cargo fmt --check + clippy -D warnings + cargo test (the gate)
make build    # release binary → $HOME/winrun-target/release/winrun
make install  # → /usr/local/bin/winrun (PREFIX=/usr/local, overridable)
```

Sources may live on exFAT (no exec bits) — that is why artifacts default to `$HOME/winrun-target`.

Tests need fixtures once: `sh tests/fetch_fixtures.sh` (5 pinned files: NSIS, Inno 6.0.5, Inno 7.1.0, Inno 7.1.1, GitHub CLI MSI — SHA256SUMS recorded).

## Use

```sh
winrun                             # no args: friendly start-here card
winrun setup                       # ONE-TIME: enable double-click + plain status
winrun gui [--x11]                 # window: native file picker + drag-drop (--x11 = drops work via XWayland)

winrun inspect FILE          # detect engine/imports/markers; no side effects
winrun extract FILE [-o DIR] # SAFE: extract without executing (default workflow)
winrun run FILE [--prefix NAME] [--no-sandbox] [--yes]
                             # install via Wine in a per-app prefix (sandboxed);
                             # non-interactive callers must pass --yes (exit 2 otherwise)
winrun register [--print-binfmt]
                             # claim .exe/.msi double-click for winrun (opt-in);
                             # --print-binfmt prints the privileged command, never runs it
winrun doctor                # deps + double-click registration check (wine,7z, innoextract, msiextract, bwrap, xdg-mime)
```

`winrun FILE` (no subcommand) is the binfmt layout and behaves like `run FILE`.

After `register`, double-clicking an installer in Dolphin/Nautilus runs it **sandboxed** with a per-app prefix; Start-Menu shortcuts created by the installer are harvested into `.desktop` launchers automatically.

## Package

```sh
make dist && cp winrun-*.tar.gz packaging/ && cd packaging && makepkg -si
```

## Layout

- `src/` — `detect` (magic→PE→engine→CLR), `route` (plan/refusal), `exec` (wine/extract subprocesses), `prefix` (content-addressed slugs), `sandbox` (bwrap policy), `lnk`/`harvest` (Start-Menu → `.desktop`), `desktop` (MIME registration), `log`
- `tests/` — golden fixtures, extraction/run/sandbox/registration integration suites
- `docs/MVP-SPEC.md` — the contract: CLI, routing table, exit codes, §10 known gaps

## Known gaps (tracked in MVP-SPEC §10)

- Inno Setup **7.1.1**: no innoextract supports it yet (upstream caps at 7.1.0) — `extract` fails gracefully (exit 20), `run` works via Wine.
- InstallShield: detection only; extract/run paths unverified.

## License

Dual-licensed under either of

- Apache License, Version 2.0 — see [LICENSE-APACHE](LICENSE-APACHE)
- MIT license — see [LICENSE-MIT](LICENSE-MIT)

at your option. Unless you explicitly state otherwise, any contribution
intentionally submitted for inclusion in this project shall be dual-licensed
as above, without any additional terms or conditions.
