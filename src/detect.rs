//! File identification for Windows executables: magic → PE → engine markers.
//!
//! Marker scan covers whole-file bytes (sections AND overlay): Inno markers live
//! in `.data`, NSIS in `.rsrc` + overlay — resource-only scanning misses them
//! (RESEARCH-REPORT §5.2).

use thiserror::Error;

pub const OLE_MAGIC: [u8; 8] = [0xd0, 0xcf, 0x11, 0xe0, 0xa1, 0xb1, 0x1a, 0xe1];

/// Exact, case-sensitive needles in priority order. Naive case-insensitive
/// matching false-hits (`wix` matched both the NSIS and Inno samples) — §5.2.
const MARKERS: [(&str, Engine); 3] = [
    ("Nullsoft", Engine::Nsis),
    ("Inno Setup", Engine::Inno),
    ("InstallShield", Engine::InstallShield),
];

const MAX_MARKERS_PER_NEEDLE: usize = 4;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Engine {
    Msi,
    Nsis,
    Inno,
    InstallShield,
    Unknown,
}

impl Engine {
    pub fn as_str(self) -> &'static str {
        match self {
            Engine::Msi => "msi",
            Engine::Nsis => "nsis",
            Engine::Inno => "inno",
            Engine::InstallShield => "installshield",
            Engine::Unknown => "unknown",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Marker {
    pub needle: &'static str,
    pub offset: usize,
    /// PE section name, or `overlay/header` when past all sections.
    pub section: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Report {
    /// `"pe"` or `"ole"`.
    pub kind: &'static str,
    pub engine: Engine,
    pub machine: Option<u16>,
    pub sections: usize,
    /// CLR runtime header present (data directory 14) → .NET binary.
    pub clr: bool,
    /// Coarse default-deny signal (MVP-SPEC §4): set when imports match a
    /// kernel-driver or service-installer pattern; `run` refuses these.
    pub unsafe_import: Option<&'static str>,
    pub markers: Vec<Marker>,
}

#[derive(Debug, Clone, Error, PartialEq, Eq)]
#[error("{0}")]
pub struct Refuse(pub String);

/// Identify `bytes`: OLE magic → MSI, MZ → PE parse → engine marker scan.
///
/// Never panics on hostile input: goblin returned 0 panics across 243
/// malformed/truncated inputs (RESEARCH-REPORT §5.3).
pub fn detect(bytes: &[u8]) -> Result<Report, Refuse> {
    if bytes.len() >= OLE_MAGIC.len() && bytes[..OLE_MAGIC.len()] == OLE_MAGIC {
        return Ok(Report {
            kind: "ole",
            engine: Engine::Msi,
            machine: None,
            sections: 0,
            clr: false,
            unsafe_import: None,
            markers: Vec::new(),
        });
    }
    if bytes.len() < 2 || &bytes[..2] != b"MZ" {
        return Err(Refuse(
            "not a Windows executable: missing MZ and OLE magic".into(),
        ));
    }
    let pe = goblin::pe::PE::parse(bytes)
        .map_err(|e| Refuse(format!("not a Windows executable (PE parse failed): {e}")))?;

    let clr = pe
        .header
        .optional_header
        .as_ref()
        .and_then(|oh| oh.data_directories.data_directories.get(14))
        .and_then(|entry| entry.as_ref())
        .map(|(_, dir)| dir.virtual_address != 0)
        .unwrap_or(false);

    let mut engine = Engine::Unknown;
    let mut markers = Vec::new();
    for (needle, candidate) in MARKERS {
        let offsets = find_offsets(bytes, needle.as_bytes(), MAX_MARKERS_PER_NEEDLE);
        if !offsets.is_empty() && engine == Engine::Unknown {
            engine = candidate;
        }
        for offset in offsets {
            markers.push(Marker {
                needle,
                offset,
                section: section_at(&pe, offset),
            });
        }
    }

    let unsafe_import = if pe
        .imports
        .iter()
        .any(|i| i.dll.eq_ignore_ascii_case("ntoskrnl.exe"))
    {
        Some("imports ntoskrnl.exe (kernel-driver binary)")
    } else if pe
        .imports
        .iter()
        .any(|i| i.name.as_ref() == "CreateService")
    {
        Some("imports CreateService (service installer)")
    } else {
        None
    };

    Ok(Report {
        kind: "pe",
        engine,
        machine: Some(pe.header.coff_header.machine),
        sections: pe.sections.len(),
        clr,
        unsafe_import,
        markers,
    })
}

/// The human report body (everything after the file-name line) — shared by
/// `winrun inspect` and the GUI's details pane, so the two can never drift.
pub fn describe(report: &Report, size: usize) -> String {
    let mut s = format!("  size:   {size} bytes\n");
    match report.machine {
        Some(machine) => s.push_str(&format!(
            "  type:   PE machine=0x{machine:x} sections={} clr={}\n",
            report.sections,
            if report.clr { "yes" } else { "no" }
        )),
        None => s.push_str(&format!("  type:   {}\n", report.kind)),
    }
    s.push_str(&format!("  engine: {}\n", report.engine.as_str()));
    if let Some(why) = report.unsafe_import {
        s.push_str(&format!("  danger: {why}\n"));
    }
    for m in &report.markers {
        s.push_str(&format!(
            "  marker  {:?} @0x{:x} -> {}\n",
            m.needle, m.offset, m.section
        ));
    }
    s
}

fn find_offsets(hay: &[u8], needle: &[u8], max: usize) -> Vec<usize> {
    let mut out = Vec::new();
    if hay.len() < needle.len() {
        return out;
    }
    let mut start = 0usize;
    while out.len() < max {
        match hay[start..].windows(needle.len()).position(|w| w == needle) {
            Some(p) => {
                out.push(start + p);
                start += p + 1;
                if start + needle.len() > hay.len() {
                    break;
                }
            }
            None => break,
        }
    }
    out
}

fn section_at(pe: &goblin::pe::PE, off: usize) -> String {
    for s in &pe.sections {
        let ptr = s.pointer_to_raw_data as usize;
        let sz = s.size_of_raw_data as usize;
        if sz > 0 && off >= ptr && off < ptr + sz {
            return String::from_utf8_lossy(&s.name)
                .trim_end_matches('\0')
                .to_string();
        }
    }
    "overlay/header".to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn plain_text_is_refused() {
        let err = detect(b"hello world, definitely not an executable").unwrap_err();
        assert!(err.0.contains("Windows executable"));
    }

    #[test]
    fn empty_and_mz_stub_are_refused() {
        assert!(detect(b"").is_err());
        assert!(detect(b"MZ").is_err());
    }

    #[test]
    fn ole_magic_routes_to_msi_before_pe() {
        let mut bytes = OLE_MAGIC.to_vec();
        bytes.extend_from_slice(b"and then some MZ-looking tail");
        let r = detect(&bytes).expect("OLE must be accepted");
        assert_eq!(r.kind, "ole");
        assert_eq!(r.engine, Engine::Msi);
        assert_eq!(r.machine, None);
        assert!(r.markers.is_empty());
    }

    #[test]
    fn find_offsets_reports_each_occurrence() {
        let hay = b"xxNullsoftyyNullsoftz";
        assert_eq!(find_offsets(hay, b"Nullsoft", 4), vec![2, 12]);
        assert_eq!(find_offsets(hay, b"Absent", 4), Vec::<usize>::new());
    }
}
