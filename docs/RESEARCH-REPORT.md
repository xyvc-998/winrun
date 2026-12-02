# Research Report — .exe-handler app for Linux (the "drop a file" installer runner)

Status: RESEARCH COMPLETE (3 rounds) → decision: **Rust** → next: MVP Milestone 1.
Saved 2026-12-02. All claims marked proven carry the command/evidence; unverified items listed in §9.

---

## 1. The question

Can Linux install/run Windows `.exe` files from a file dropped by the user — and if we build our own tool, which language?

Answer: **yes, proven at three layers** (kernel `binfmt_misc`, XDG MIME, drag-drop handler), and the language survey (8,945 documented languages → 1) lands on **Rust**.

---

## 2. Language funnel (Round 1–2)

### 2.1 Universe
| Source | Count | Meaning |
|---|---|---|
| HOPL | 8,945 | every language ever documented |
| Wikipedia | ~700 | notable, current-or-historical |
| TIOBE | 150+ tracked | monthly search popularity |
| Active general-purpose (PLDB est.) | 500–2,000 | real-world use |

### 2.2 Funnel
| Stage | Filter | Survivors |
|---|---|---|
| 0 | all documented | 8,945 |
| 1 | general-purpose + alive (kills SQL/R/MATLAB/ABAP/COBOL/Solidity/GML/Scratch/Ladder/shaders/dead) | ~100–150 |
| 2 | Linux CLI binary + files + subprocesses | ~40–50 |
| 3 | PE parsing exists (verified per-ecosystem) | ~15 |
| 4 | no runtime bootstrap (single static binary) | ~8 |
| 5 | memory-safe hostile-input parse + ecosystem + GUI path | **4 finalists** |

### 2.3 PE ecosystem (verified)
- **Rust**: `goblin 0.10.7` (MIT, updated May 2026, 1,572★, fuzzed 100M runs, CLR detect), `pelite` (zero-alloc, 2022), `exe-rs`
- **Python**: `pefile` (MIT, 2,090★, de-facto standard), LIEF, `peoxide`
- **Go**: `debug/pe` stdlib — docs verbatim: *"not designed to be hardened against adversarial inputs … may cause panics"*; `saferwall/pe` (393★, fuzzed) is the hardened alternative
- **C++**: LIEF (Apache-2.0), `pe-parse` (Trail of Bits); **C**: `libpe` (GPL-3), radare2; **C#**: PeNet; **Java**: PortEx; **Ruby**: metasm
- **Zig**: `binz` (Codeberg) — author: *"For PE? Almost nothing … you write it yourself"* → thin
- **Shell**: none — filename heuristics only (this is what Polycarbon does)

### 2.4 Finalist scorecard
| Criterion | **Rust** | Go | C++ | C | C# | Zig | Python | Shell |
|---|---|---|---|---|---|---|---|---|
| Safe parse of hostile input | ✅ fuzzed | ⚠ stdlib warns; use saferwall | ❌ CVE surface | ❌ | ✅ | ⚠ | ✅ | n/a |
| Single static binary | ✅ | ✅ | ✅ | ✅ | ⚠ AOT heavy | ✅ | ❌ | ✅ script |
| PE lib maturity 2026 | ✅ active+CLR | ✅ (non-stdlib) | ✅✅ | ✅ | ✅ | ❌ thin | ✅✅ | ❌ |
| GUI later | gtk-rs/Tauri | gotk4 weak | Qt | GTK C | Avalonia | weak | PyGObject | zenity |
| Niche precedent | **none = gap** | none | innoextract/LIEF/7z | Wine/firejail | — | — | Polycarbon/sandwine | Polycarbon main |

### 2.5 Verdict — Rust (8 reasons)
1. Core op = parsing untrusted bytes; memory safety = correctness (goblin fuzzed).
2. Go's stdlib trap documented (panics on malformed input).
3. Zero bootstrap — tool handling `.exe` can't require .NET/JVM/Python present.
4. `goblin` built-in CLR detection → free .NET routing.
5. Thin core + subprocesses = proven architecture (wine/bwrap/innoextract/7z all external).
6. Single musl binary + `.desktop`, clean packaging.
7. GUI path exists (gtk-rs / Tauri) without core changes.
8. Niche census = all C/C++/Python/Bash → Rust version is a gap, and every building block is Rust-ready.

Runners-up: Go #1, C++ #2, C# #3, Python/Shell #4 (prototype only), Zig #5.

TIOBE Nov 2026: Python 20.86%, C, Java, C++, C#, … Go 10 (↑), Rust 11. RedMonk Jan 2026: JS, Python, Java, PHP/C#, … Rust 20. (Popularity did not decide this — noted for completeness.)

---

## 3. Existing solutions (Round 1–2, source read)

### 3.1 Mechanisms for "drop/double-click an .exe"
- **binfmt_misc**: Wine ships `/usr/lib/binfmt.d/wine.conf` (Arch) / `wine-binfmt` (Debian) → kernel routes `MZ` files to Wine. Requires `chmod +x`; system-wide (browser downloads too) → many disable it. One manual root step.
- **XDG MIME**: `.exe` = `application/x-ms-dos-executable`/`x-msdownload`; `.desktop MimeType=` + `xdg-mime default`.
- **Drag-drop handler**: app taking `argv[1]`/DnD (Bottles, our tool).

### 3.2 What works / doesn't
✅ NSIS/Inno/MSI installers (wine / `wine msiexec`), portable exes, .NET Framework ≤4.8.1 via wine-mono, .NET 5+ runtimes inside Wine, DirectX via DXVK/VKD3D, old games via Proton.
❌ kernel drivers, Windows services, kernel anti-cheat, 16-bit (except Wine 11 new wow64), WPF gaps (wine-mono issue #223, Mar 2026).
⚠ Wine is NOT sandboxed (ArchWiki: runs malware with your user's access; `Z:` = `/`).

### 3.3 Tools census (language + maturity)
| Tool | Lang | Notes |
|---|---|---|
| **Polycarbon** (github.com/basement-interactive/polycarbon, GPL-3, Jul 2026) | **Bash 3,190 + Python 1,965** (tray 1,420/tasks 287/config 212/progress 146) | double-click UX, self-downloads Kron4ek wine-staging wow64, shortcut harvesting, sandbox optional; **0★/22 commits, no tests (`bash -n`+`py_compile` only)**, legacy `caelestia` IDs |
| sandwine (hartwork, GPL-3) | Python 1,162 | `--unshare-user --unshare-all`, threat model documented, no GUI |
| Bottles/Lutris/PlayOnLinux | Python | GUI prefix managers |
| CrossOver | commercial Wine | CodeWeavers |
| Proton | games/Steam | |
| firejail | C | Wine profiles; SUID caveat |
| innoextract (MIT) / 7z / msitools `msiextract` / cabextract / unshield | C++ / C | extract-without-running |
| Wine itself | C | |

### 3.4 Polycarbon audit highlights (read verbatim)
- PKGBUILD depends: `bash binutils curl gtk3 python python-gobject shared-mime-info xdg-utils zstd`; **wine deliberately NOT a dep**; bubblewrap/zenity/libnotify/vulkan/gamemode/desktop-file-utils/breakpad = optdepends.
- **No binfmt in package** — double-click via MIME (`xdg-mime default polycarbon.desktop <type>`, one-shot marker, never steals owned types); binfmt = manual root one-liner.
- Runtime: `Kron4ek/Wine-Builds` `staging-amd64-wow64`, tag `^[0-9]+\.[0-9]+$`, verify via release `sha256sums.txt` (not pinned), atomic `.new`/`mv`, daily throttled check, never swap under live wineserver (≤6 s idle wait).
- `fetch()`: curl `--retry 3 --connect-timeout 15 --speed-limit 1024 --speed-time 60` + sha256 check.
- **`is_installer()` = filename heuristic only** (`*setup*|*install*|*inst.exe|*.msi`) → **no PE inspection = our gap**.
- `run_target()` dispatch: `.msi→wine msiexec /i`, `.lnk→wine start /wait /unix`, `.bat/.cmd→wine cmd /c`, `.vbs→wine wscript`, `.reg→wine regedit`, else `wine <file>`; gamemode → sandbox → wine; watchdog via `hyprctl clients -j`, `pkill -9 -x <comm>` (never `wineserver -k`).
- Components (sha256-fetched, atomic, version-stamped): wine-mono (`msiexec /i … /qn`), gecko ×2, **.NET Desktop Runtime ×(x64+x86)** (`/quiet`, scoped `WINEDLLOVERRIDES=msxml*=b`), DXVK+VKD3D copy DLLs + `_dll_native`, dxvk-nvapi iff NVIDIA, font-smoothing `reg add`, DPI mirror. ~150 MB one-time.
- Shortcuts: prefix Start-Menu `.lnk` → `polycarbon-<slug>.desktop` (Exec-escaped, icons, `MimeType=`), `watch_shortcuts` during install.
- Steam trick (verified in code): Wine executes a Unix script named `.exe`.

### 3.5 Sandbox spec — `confine_setup()` (copy-worthy)
- perm file `ROOT` **defaults OFF** (truncated file can't grant full access).
- probe `bwrap --ro-bind / / --unshare-user true` once, cache `.bwrap-ok` → graceful fallback if userns disabled.
- caps: `systemd-run --user --scope -p MemoryMax= -p CPUQuota=` with regex-validated values.
- `bwrap --die-with-parent`; FILES = `full|home|docs|app`; base `--ro-bind / /`, rw only program dir + `$WINEPREFIX` + shader cache.
- `$BASE` ro except prefix → protects `perms/`, `quirks/*.env` (**eval'd unconfined = arbitrary host exec**), `runner/`.
- ro-guards: the tool itself, `~/.config/autostart`, quickshell/hypr config (login-exec vectors).
- **`/run/user/$UID` replaced with `--tmpfs`** (comment: `connect()` ignores `EROFS`; session bus/hyprctl sockets = code exec outside sandbox because `Z:`→`/`) then re-bind only wayland/pipewire/pulse; `/run/dbus` tmpfs; `/tmp` bind (X11+wineserver sockets); optional `--unshare-net`.
- **PID/IPC shared** — wineserver ptraces app processes.
- first-run zenity: Full vs Restricted; dismiss = Restricted; **no display = full access (weakness)**.
- sandwine comparison: `--unshare-all`, tmpfs home default, no X11/Wayland/audio/GPU by default, `--pass` grants, nested X11 via Xephyr/Xpra; threat model: no seccomp, no RAM/CPU caps, *"not for known-malware; use a VM"*.
- Engineering rules: (1) probe userns (Arch unrestricted; Debian/Ubuntu AppArmor-restricted), (2) sockets replaced not ro, (3) assume Windows app can exec native binaries via `Z:`, (4) PID+IPC must stay shared for wineserver.

---

## 4. Wine/install mechanics (Round 2)

- **WineHQ Dec 2026**: stable **11.0** (13 Jan 2026: NTSYNC + new WoW64 complete, single `wine` loader, win32 prefixes deprecated), dev **11.23** (27 Nov 2026, vkd3d 2.2). Distro lag: Ubuntu 24.04=Wine9, 25.10=Wine10 → bundle runtime (Polycarbon/Kron4ek approach) beats distro pkgs.
- Headless prefix: `wineboot -i/-u`; components via `wine msiexec /i x.msi /qn`; `wineserver -w` barriers; per-exe version via registry `AppDefaults`.
- **Silent-install flags** (official docs):
  | Engine | Detect w/o running | Silent |
  |---|---|---|
  | NSIS | "Nullsoft Install System" in properties; sibling `uninstall.exe` | `file /S` (capital S), `/D=` last unquoted |
  | Inno | "Inno Setup" in properties; `{AppId}_is1` uninstall key | `/VERYSILENT /SUPPRESSMSGBOXES /NORESTART /SP-` |
  | MSI | OLE magic / embedded | `msiexec /i x.msi /qn /norestart` (`/l*v log`; 3010=reboot) |
  | InstallShield | `data1.cab` beside | `file /s /v"/qn"` |
  | WiX Burn | multi-MSI bootstrapper | `file /quiet /norestart` |
  | Advanced Installer | — | `file /exenoui /qn` |
- Prior art: **InstallScout** reads EXE/MSI/COM metadata → engine + silent command without executing (feature proven shippable; nobody mainstream bundles it into a double-click handler).
- Inno Setup official site (fetched): current **7.1.1 + 6.7.4 (both 28 Oct 2026)**; used by VS Code, Git for Windows, Delphi; downloads = GitHub `jrsoftware/issrc` release assets.

---

## 5. Round 3 — EMPIRICAL (on this machine, 2026-12-01/02)

### 5.1 Samples obtained (verified URLs)
| File | Size | Source |
|---|---|---|
| `nsis.exe` | 1,567,985 | `https://sourceforge.net/projects/nsis/files/latest/download` |
| `inno.exe` | 14,336,568 | `https://github.com/jrsoftware/issrc/releases/download/is-7_1_1/innosetup-7.1.1-x64.exe` |
| `gh.msi` | 14,241,792 | `https://github.com/cli/cli/releases/download/v2.74.2/gh_2.74.2_windows_amd64.msi` |
| corkami corpus | 234 PE files | `git clone --depth 1 https://github.com/corkami/pocs` |

Note: `jrsoftware.org/download.php/*` and `files.jrsoftware.org/is/7/innosetup-7.1.1.exe` = 404 (stale patterns). `api.github.com` = **permission-rejected by harness**; direct `github.com` assets OK.

### 5.2 Engine detection — FEASIBLE, proven byte-level
| Sample | Magic | file(1) | goblin | Marker → section |
|---|---|---|---|---|
| nsis.exe | MZ | ✅ "Nullsoft Installer self-extracting archive" | ✅ i386,5 sect, clr=false | **"Nullsoft" ×3** → `.rsrc` ×2 + **overlay** |
| inno.exe | MZ | ❌ generic PE | ✅ amd64,11 sect | **"Inno Setup" ×4** → **`.data` ×2** + `.rsrc` + **overlay** |
| gh.msi | **OLE d0cf11e0** | ✅ "Microsoft Installer" + WiX metadata | ❌ clean Err | n/a — not a PE |

**Derived detection rule:**
1. OLE magic → MSI route (before PE parsing);
2. `MZ` → `goblin::pe::PE::parse` → PE;
3. scan **whole file** (sections + overlay — Inno markers live in `.data`, so resource-only scanning misses them): `"Nullsoft"`→NSIS, `"Inno Setup"`→Inno;
4. CLR data-dir index14 (`.virtual_address != 0`) → .NET route;
5. exact, prioritized markers (naive `grep -i wix` false-hits NSIS/Inno files).
- `goblin::Object::parse` on MSI → `Ok(Unknown(16220472316735377360))` (u64 = OLE magic) → confirms magic-first routing.

### 5.3 goblin robustness — 243 hostile inputs, 0 panics
| Corpus | N | Ok | Err | Panic |
|---|---|---|---|---|
| corkami MZ files | 233 | 189 | 44 | **0** |
| truncated real PEs (64 B…n-1) | 10 | 2 | 8 | **0** |

- Errors clean/descriptive: `Buffer is too short for 82 sections`, `cannot map tls callback`, `Cannot find name from rva … (packed binary or malformed sections)`.
- **CLR runtime proof**: corpus `dotnet20.exe` → `clr_header=true`.
- Bench source preserved: `research-pebench/` beside this report (scratch original: `/tmp/opencode/research/pebench`, `CARGO_HOME=/tmp/opencode/research/cargo-home`).

### 5.4 Runtime deps — Arch `extra` (pacman -Si, host CachyOS)
bubblewrap 0.13.1 · innoextract 1.9-17 · 7zip 26.06 · msitools 0.106-3 · **wine 11.22** · python-pefile 2024.8.26 · p7zip NOT-FOUND (replaced by 7zip).

### 5.5 Toolchain
cargo/rustc **1.99.1** present; Go **missing** (saferwall bench impossible locally); no wine/7z/innoextract installed on host (runtime tests need root install = approval).

---

## 6. Security (do not skip in design)
- Wine = no sandbox; dropped `.exe` = arbitrary code as user (ArchWiki explicit).
- Ranked: bubblewrap (strong, unprivileged) > firejail (SUID risk) > dedicated user > **VM = gold standard for malware**.
- binfmt = auto-run incl. browser downloads → register MIME by default, binfmt **opt-in**.

---

## 7. MVP architecture (data-derived)

```
drop/open file
 → magic: OLE→MSI | MZ→PE | else refuse ("not a Windows executable")
 → goblin parse (proven panic-free): machine, sections, CLR dir14
 → engine sniff over whole file: "Nullsoft"→NSIS | "Inno Setup"→Inno | (InstallShield pending)
 → route:
     SAFE MODE (default?): innoextract / 7z / msiextract → extract, no execution
     RUN MODE: fresh per-app Wine prefix → wine / wine msiexec /i … /qn flags (§4)
     .NET: wine-mono path / runtime check (CLR flag)
     driver/service/16b → refuse with reason
 → sandbox layer (confine_setup-style, §3.5): bwrap default-on, perms file ROOT=off,
   userns probe, tmpfs-replace XDG_RUNTIME_DIR, PID/IPC shared, systemd-run caps
 → harvest prefix .desktop shortcuts → ~/.local/share/applications
 → logs: last-run.log; exit codes per route
Integration: .desktop (MimeType) + opt-in binfmt line printed, not installed.
```
CLI surface, exit codes, test plan = to be written as `MVP-SPEC.md` (Milestone 0, before/with M1).

## 8. MVP milestones (tomorrow)
- **M0**: MVP-SPEC.md (CLI, routing table, exit codes, tests) — approved.
- **M1**: cargo project: magic routing + engine sniff + run/extract/refuse decisions on the 3 samples (table must reproduce §5.2).
- **M2**: subprocess layer (wine/innoextract/7z/bwrap stubs → real calls), per-app prefix policy.
- **M3**: sandbox policy (§3.5), .desktop + xdg-mime registration.
- **M4**: shortcut harvesting + logs; then runtime verification (needs root installs: wine/innoextract/7zip/bubblewrap).

## 9. Unverified (honest list)
1. InstallShield detection (no sample) · 2. real `wine` installer run · 3. innoextract/7z behavior · 4. bwrap runtime · 5. saferwall-vs-goblin comparison (no Go) · 6. GUI toolkit pick (gtk-rs vs Tauri — design decision).

## 10. Reproducibility index
- Scratch (wiped on reboot — **already wiped once at the 2026-12-02 restart**): `/tmp/opencode/research/{samples,pocs,pebench,cargo-home,polycarbon,sandwine}` — preserved copy: `research-pebench/` beside this report (src + Cargo.toml; Cargo.lock regenerates on first build).
- Re-fetch: sample URLs §5.1; `git clone --depth1` corkami/pocs, basement-interactive/polycarbon, hartwork/sandwine.
- Bench run: `CARGO_HOME=<scratch>/cargo-home cargo run --release` → output table §5.3.
