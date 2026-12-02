//! Golden tests: `inspect` must reproduce RESEARCH-REPORT §5.2 exactly.
//! Fixtures: `tests/fetch_fixtures.sh` (URLs pinned there, SHA256 recorded).

use winrun::detect::{Engine, detect};

const FIXTURES: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures");

fn load(name: &str) -> Vec<u8> {
    let path = format!("{FIXTURES}/{name}");
    std::fs::read(&path)
        .unwrap_or_else(|e| panic!("fixture {path} unreadable ({e}) — run tests/fetch_fixtures.sh"))
}

#[test]
fn golden_nsis() {
    let bytes = load("nsis.exe");
    let r = detect(&bytes).expect("NSIS sample must parse");
    assert_eq!(r.kind, "pe");
    assert_eq!(r.engine, Engine::Nsis);
    assert_eq!(r.machine, Some(0x14c));
    assert_eq!(r.sections, 5);
    assert!(!r.clr);
    let got: Vec<(&str, usize, &str)> = r
        .markers
        .iter()
        .map(|m| (m.needle, m.offset, m.section.as_str()))
        .collect();
    assert_eq!(
        got,
        vec![
            ("Nullsoft", 0xcb4c, ".rsrc"),
            ("Nullsoft", 0xcb7e, ".rsrc"),
            ("Nullsoft", 0xd008, "overlay/header"),
        ]
    );
}

#[test]
fn golden_inno() {
    let bytes = load("inno.exe");
    let r = detect(&bytes).expect("Inno sample must parse");
    assert_eq!(r.kind, "pe");
    assert_eq!(r.engine, Engine::Inno);
    assert_eq!(r.machine, Some(0x8664));
    assert_eq!(r.sections, 11);
    assert!(!r.clr);
    let got: Vec<(&str, usize, &str)> = r
        .markers
        .iter()
        .map(|m| (m.needle, m.offset, m.section.as_str()))
        .collect();
    assert_eq!(
        got,
        vec![
            ("Inno Setup", 0x11b24c, ".data"),
            ("Inno Setup", 0x11b28c, ".data"),
            ("Inno Setup", 0x1592dc, ".rsrc"),
            ("Inno Setup", 0xbd589f, "overlay/header"),
        ]
    );
}

#[test]
fn golden_msi() {
    let bytes = load("gh.msi");
    let r = detect(&bytes).expect("MSI sample must route on OLE magic");
    assert_eq!(r.kind, "ole");
    assert_eq!(r.engine, Engine::Msi);
    assert_eq!(r.machine, None);
    assert_eq!(r.sections, 0);
    assert!(r.markers.is_empty());
}

#[test]
fn golden_inno6() {
    let bytes = load("inno6.exe");
    let r = detect(&bytes).expect("Inno 6 sample must parse");
    assert_eq!(r.kind, "pe");
    assert_eq!(r.engine, Engine::Inno);
    assert_eq!(r.machine, Some(0x14c));
    assert_eq!(r.sections, 10);
    assert!(!r.clr);
    let got: Vec<(&str, usize, &str)> = r
        .markers
        .iter()
        .map(|m| (m.needle, m.offset, m.section.as_str()))
        .collect();
    assert_eq!(
        got,
        vec![
            ("Inno Setup", 0xb7710, ".data"),
            ("Inno Setup", 0xb7750, ".data"),
            ("Inno Setup", 0xbe21e, ".rsrc"),
            ("Inno Setup", 0x33ac48, "overlay/header"),
        ]
    );
}

/// Property from RESEARCH-REPORT §5.3: hostile/truncated input must return a
/// refusal, never panic.
#[test]
fn truncations_never_panic() {
    use std::panic::{AssertUnwindSafe, catch_unwind};
    for name in ["nsis.exe", "inno.exe", "gh.msi"] {
        let bytes = load(name);
        let n = bytes.len();
        for frac in [64usize, 512, 4096, n / 2, n - 1] {
            if frac == 0 || frac >= n {
                continue;
            }
            let result = catch_unwind(AssertUnwindSafe(|| detect(&bytes[..frac])));
            assert!(
                result.is_ok(),
                "detect panicked on {name} truncated to {frac} bytes"
            );
        }
    }
}
