use std::panic::{catch_unwind, AssertUnwindSafe};
use std::path::{Path, PathBuf};

const MARKERS: [&[u8]; 3] = [b"Nullsoft", b"Inno Setup", b"InstallShield"];

fn parse_pe(bytes: &[u8]) -> Result<(u16, usize, bool), String> {
    match goblin::pe::PE::parse(bytes) {
        Ok(pe) => {
            let clr = pe
                .header
                .optional_header
                .as_ref()
                .and_then(|oh| oh.data_directories.data_directories.get(14))
                .and_then(|e| e.as_ref())
                .map(|(_, d)| d.virtual_address != 0)
                .unwrap_or(false);
            Ok((pe.header.coff_header.machine, pe.sections.len(), clr))
        }
        Err(e) => Err(format!("{e}")),
    }
}

fn section_at(pe: &goblin::pe::PE, off: usize) -> String {
    for s in &pe.sections {
        let ptr = s.pointer_to_raw_data as usize;
        let sz = s.size_of_raw_data as usize;
        if sz > 0 && off >= ptr && off < ptr + sz {
            let name = String::from_utf8_lossy(&s.name).trim_end_matches('\0').to_string();
            return name;
        }
    }
    "overlay/header".to_string()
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

fn walk(dir: &Path, out: &mut Vec<PathBuf>) {
    if let Ok(rd) = std::fs::read_dir(dir) {
        for e in rd.flatten() {
            let p = e.path();
            if p.is_dir() {
                walk(&p, out);
            } else if let Some(ext) = p.extension().and_then(|s| s.to_str()) {
                let ext = ext.to_ascii_lowercase();
                if ext == "exe" || ext == "dll" {
                    out.push(p);
                }
            }
        }
    }
}

fn main() {
    let samples = Path::new("/tmp/opencode/research/samples");

    println!("== real samples");
    for name in ["nsis.exe", "inno.exe", "gh.msi"] {
        let path = samples.join(name);
        let bytes = match std::fs::read(&path) {
            Ok(b) => b,
            Err(e) => {
                println!("{name}: READ-FAIL {e}");
                continue;
            }
        };
        let magic_ok = bytes.len() > 2 && &bytes[..2] == b"MZ";
        let ole = bytes.len() > 8 && &bytes[..8] == [0xd0, 0xcf, 0x11, 0xe0, 0xa1, 0xb1, 0x1a, 0xe1];
        println!(
            "{name}: size={} MZ={} OLE={}",
            bytes.len(),
            magic_ok,
            ole
        );
        if magic_ok {
            match parse_pe(&bytes) {
                Ok((machine, nsec, clr)) => {
                    println!("  goblin: machine=0x{machine:x} sections={nsec} clr_header={clr}");
                    let pe = goblin::pe::PE::parse(&bytes).unwrap();
                    for m in MARKERS {
                        for off in find_offsets(&bytes, m, 4) {
                            println!(
                                "  marker {:?} @0x{:x} -> section {}",
                                String::from_utf8_lossy(m),
                                off,
                                section_at(&pe, off)
                            );
                        }
                    }
                }
                Err(e) => println!("  goblin ERR: {e}"),
            }
        } else {
            match parse_pe(&bytes) {
                Ok(_) => println!("  goblin: unexpected Ok on non-MZ"),
                Err(e) => println!("  goblin ERR (expected, not a PE): {e}"),
            }
            let obj = catch_unwind(AssertUnwindSafe(|| goblin::Object::parse(&bytes)));
            match obj {
                Ok(Ok(o)) => println!("  goblin Object: Ok variant={o:?}"),
                Ok(Err(e)) => println!("  goblin Object ERR: {e}"),
                Err(_) => println!("  goblin Object PANIC"),
            }
        }
    }

    println!("== truncation robustness (real PE prefixes)");
    let mut t_ok = 0;
    let mut t_err = 0;
    let mut t_panic = 0;
    for name in ["nsis.exe", "inno.exe"] {
        let bytes = std::fs::read(samples.join(name)).unwrap();
        for frac in [64usize, 512, 4096, bytes.len() / 2, bytes.len() - 1] {
            if frac == 0 || frac >= bytes.len() {
                continue;
            }
            let r = catch_unwind(AssertUnwindSafe(|| parse_pe(&bytes[..frac])));
            match r {
                Ok(Ok(_)) => t_ok += 1,
                Ok(Err(_)) => t_err += 1,
                Err(_) => t_panic += 1,
            }
        }
    }
    println!("  prefixes: ok={t_ok} err={t_err} panic={t_panic}");

    println!("== corkami malformed corpus");
    let mut files = Vec::new();
    walk(Path::new("/tmp/opencode/research/pocs"), &mut files);
    let mut ok = 0;
    let mut err = 0;
    let mut panics: Vec<String> = Vec::new();
    let mut err_samples: Vec<String> = Vec::new();
    let mut clr_files: Vec<String> = Vec::new();
    for f in &files {
        let bytes = match std::fs::read(f) {
            Ok(b) => b,
            Err(_) => continue,
        };
        if bytes.len() > 2 && &bytes[..2] != b"MZ" {
            continue;
        }
        let fname = f.file_name().unwrap().to_string_lossy().to_string();
        let r = catch_unwind(AssertUnwindSafe(|| parse_pe(&bytes)));
        match r {
            Ok(Ok((_, _, clr))) => {
                ok += 1;
                if clr {
                    clr_files.push(fname.clone());
                }
            }
            Ok(Err(e)) => {
                err += 1;
                if err_samples.len() < 5 {
                    err_samples.push(format!("{fname}: {e}"));
                }
            }
            Err(p) => {
                let msg = p
                    .downcast_ref::<&str>()
                    .map(|s| s.to_string())
                    .or_else(|| p.downcast_ref::<String>().cloned())
                    .unwrap_or_else(|| "unknown".into());
                panics.push(format!("{fname}: {msg}"));
            }
        }
    }
    println!("  ok={ok} err={err} panic={}", panics.len());
    println!("  clr_header=true files ({}): {:?}", clr_files.len(), clr_files);
    for p in &panics {
        println!("  PANIC {p}");
    }
    for e in &err_samples {
        println!("  err-sample {e}");
    }
}
