//! Minimal IShellLink (.lnk) reader for Start-Menu harvesting
//! (MVP-SPEC §6). Target priority: LinkInfo (ANSI local path) →
//! EnvironmentVariableDataBlock (`%VAR%` path) → StringData RelativePath.
//! Every read is bounds-checked: hostile .lnk files must return `Err`,
//! never panic (same property as the goblin PE parsing — M7 audit).

pub struct Shortcut {
    /// Absolute Windows path (`C:\...`), if present.
    pub target: Option<String>,
    /// Path relative to the .lnk's own directory, if present.
    pub relative: Option<String>,
    pub icon: Option<String>,
}

fn u32le(b: &[u8], off: usize) -> Option<u32> {
    b.get(off..off + 4)
        .map(|s| u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
}

fn u16le(b: &[u8], off: usize) -> Option<u16> {
    b.get(off..off + 2)
        .map(|s| u16::from_le_bytes([s[0], s[1]]))
}

fn ansi_z(b: &[u8], start: usize, limit: usize) -> Option<String> {
    if start >= limit || limit > b.len() {
        return None;
    }
    let slice = &b[start..limit];
    let end = slice.iter().position(|&c| c == 0).unwrap_or(slice.len());
    // ANSI = cp1252 in the wild; non-ASCII may round-trip lossily, which the
    // existence check downstream converts into a skip, never a wrong entry.
    Some(String::from_utf8_lossy(&slice[..end]).into_owned())
}

fn utf16_z(b: &[u8], start: usize, limit: usize) -> Option<String> {
    if start >= limit || limit > b.len() {
        return None;
    }
    let mut units = Vec::new();
    let mut i = start;
    while i + 1 < limit {
        let u = u16::from_le_bytes([b[i], b[i + 1]]);
        if u == 0 {
            break;
        }
        units.push(u);
        i += 2;
    }
    if units.is_empty() {
        return None;
    }
    Some(String::from_utf16_lossy(&units))
}

pub fn parse(bytes: &[u8]) -> Result<Shortcut, String> {
    if bytes.len() < 0x4C {
        return Err("lnk: too short".into());
    }
    if u32le(bytes, 0) != Some(0x4C) {
        return Err("lnk: bad header size".into());
    }
    let flags = u32le(bytes, 0x14).ok_or("lnk: truncated flags")?;
    let mut off = 0x4Cusize;
    let mut target: Option<String> = None;

    // LinkTargetIDList (flag 0x1) precedes LinkInfo; its u16 size excludes
    // the size field itself — verified against a real Inno Setup 7 .lnk
    // (flags 0xb3, idlist267, LinkInfo at 0x4C +2 +267).
    if flags & 0x1 != 0 {
        let n = u16le(bytes, off).ok_or("lnk: truncated idlist")? as usize;
        off = off.checked_add(2 + n).ok_or("lnk: idlist size overflow")?;
        if off > bytes.len() {
            return Err("lnk: idlist out of bounds".into());
        }
    }

    if flags & 0x2 != 0 {
        // HasLinkInfo
        let li_size = u32le(bytes, off).ok_or("lnk: truncated linkinfo")? as usize;
        if li_size < 0x1C || off + li_size > bytes.len() {
            return Err("lnk: bad linkinfo block".into());
        }
        let li_flags = u32le(bytes, off + 8).unwrap_or(0);
        let lbp = u32le(bytes, off + 0x10).unwrap_or(0) as usize;
        if li_flags & 1 != 0 && lbp >= 0x1C && lbp < li_size {
            target = ansi_z(bytes, off + lbp, off + li_size);
        }
        if target.is_none() {
            // Unicode local base path (LinkInfoHeaderSize > 0x1C).
            let header_size = u32le(bytes, off + 4).unwrap_or(0) as usize;
            if (0x1C..=li_size).contains(&header_size) {
                let ulbp = u32le(bytes, off + 0x1C).unwrap_or(0) as usize;
                if ulbp >= 0x1C && ulbp < li_size {
                    target = utf16_z(bytes, off + ulbp, off + li_size);
                }
            }
        }
        off += li_size;
    }

    // StringData, in LinkFlags order: Name, RelativePath, WorkingDir,
    // Arguments, IconLocation. Each is skipped-or-read even when unused —
    // ExtraData (where the env-block lives) follows them.
    let unicode = flags & 0x80 != 0;
    let mut relative: Option<String> = None;
    let mut icon: Option<String> = None;
    for (bit, slot) in [(0x4u32, 0u8), (0x8, 1), (0x10, 2), (0x20, 3), (0x40, 4)] {
        if flags & bit == 0 {
            continue;
        }
        let count = u16le(bytes, off).ok_or("lnk: truncated stringdata")? as usize;
        off += 2;
        let width = if unicode { 2 } else { 1 };
        let len = count
            .checked_mul(width)
            .ok_or("lnk: stringdata size overflow")?;
        let end = off
            .checked_add(len)
            .ok_or("lnk: stringdata offset overflow")?;
        if end > bytes.len() {
            return Err("lnk: stringdata out of bounds".into());
        }
        if slot == 1 || slot == 4 {
            let s = if unicode {
                let units: Vec<u16> = (0..count)
                    .map(|i| u16le(bytes, off + i * 2).unwrap_or(0))
                    .collect();
                String::from_utf16_lossy(&units)
            } else {
                String::from_utf8_lossy(&bytes[off..end]).into_owned()
            };
            if slot == 1 {
                relative = Some(s);
            } else {
                icon = Some(s);
            }
        }
        off = end;
    }

    // ExtraData block chain: size-prefixed blocks until TerminalBlock (size
    // 0) or anything malformed (stop — never panic).
    let mut env_target: Option<String> = None;
    while off + 4 <= bytes.len() {
        let bs = u32le(bytes, off).unwrap_or(0) as usize;
        if bs < 8 || off + bs > bytes.len() {
            break;
        }
        if bs >= 8 + 520 && u32le(bytes, off + 4) == Some(0xA000_0003) {
            // EnvironmentVariableDataBlock: 260 UTF-16 code units.
            let units: Vec<u16> = (0..260)
                .filter_map(|i| u16le(bytes, off + 8 + i * 2))
                .collect();
            let s = String::from_utf16_lossy(&units);
            let s = s.trim_end_matches('\0').to_string();
            if !s.is_empty() {
                env_target = Some(s);
            }
        }
        off += bs;
    }

    let target = target.or(env_target);
    match (target, relative) {
        (Some(t), r) => Ok(Shortcut {
            target: Some(t),
            relative: r,
            icon,
        }),
        (None, Some(r)) => Ok(Shortcut {
            target: None,
            relative: Some(r),
            icon,
        }),
        (None, None) => Err("lnk: no target found".into()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Build a minimal but structurally valid .lnk: header + LinkInfo with
    /// an ANSI local base path (no IDList).
    fn synthetic_linkinfo(target: &str) -> Vec<u8> {
        let mut li = Vec::new();
        let header_size = 0x1Cusize;
        let lbp_offset = header_size;
        let total = header_size + target.len() + 1;
        li.extend_from_slice(&(total as u32).to_le_bytes()); // size
        li.extend_from_slice(&(header_size as u32).to_le_bytes()); // header size
        li.extend_from_slice(&1u32.to_le_bytes()); // flags: VolumeIDAndLocalBasePath
        li.extend_from_slice(&0u32.to_le_bytes()); // volume id offset (unused)
        li.extend_from_slice(&(lbp_offset as u32).to_le_bytes()); // local base path
        li.extend_from_slice(&0u32.to_le_bytes()); // network offset
        li.extend_from_slice(&(total as u32).to_le_bytes()); // common suffix offset
        li.extend_from_slice(target.as_bytes());
        li.push(0);

        let mut b = vec![0u8; 0x4C];
        b[0..4].copy_from_slice(&0x4Cu32.to_le_bytes());
        b[0x14..0x18].copy_from_slice(&0x2u32.to_le_bytes()); // HasLinkInfo
        b.extend_from_slice(&li);
        // No StringData, no ExtraData: TerminalBlock = size 0.
        b.extend_from_slice(&0u32.to_le_bytes());
        b
    }

    /// Same, but with a LinkTargetIDList between header and LinkInfo — the
    /// layout real Inno Setup shortcuts use (flags 0x3).
    fn synthetic_with_idlist(target: &str) -> Vec<u8> {
        let mut b = synthetic_linkinfo(target);
        b[0x14..0x18].copy_from_slice(&0x3u32.to_le_bytes()); // IDList + LinkInfo
        let idlist: Vec<u8> = vec![0u8; 40]; // dummy items (size excludes the u16)
        let mut out = vec![0u8; 0x4C];
        out[0..4].copy_from_slice(&0x4Cu32.to_le_bytes());
        out[0x14..0x18].copy_from_slice(&0x3u32.to_le_bytes());
        out.extend_from_slice(&(idlist.len() as u16).to_le_bytes());
        out.extend_from_slice(&idlist);
        out.extend_from_slice(&b[0x4C..]); // the LinkInfo + terminal block
        out
    }

    /// LinkInfo carrying only the Unicode local base path (header size0x24).
    fn synthetic_linkinfo_unicode(target: &str) -> Vec<u8> {
        let utf16: Vec<u8> = target
            .encode_utf16()
            .chain(std::iter::once(0))
            .flat_map(|u| u.to_le_bytes())
            .collect();
        let header_size = 0x24usize;
        let ulbp = header_size;
        let total = header_size + utf16.len();
        let mut li = Vec::new();
        li.extend_from_slice(&(total as u32).to_le_bytes()); // size
        li.extend_from_slice(&(header_size as u32).to_le_bytes()); // header size (>0x1C)
        li.extend_from_slice(&1u32.to_le_bytes()); // flags: VolumeIDAndLocalBasePath
        li.extend_from_slice(&0u32.to_le_bytes()); // volume id offset
        li.extend_from_slice(&0u32.to_le_bytes()); // ANSI local base path: absent
        li.extend_from_slice(&0u32.to_le_bytes()); // network offset
        li.extend_from_slice(&0u32.to_le_bytes()); // common suffix offset
        li.extend_from_slice(&(ulbp as u32).to_le_bytes()); // unicode local base path
        li.extend_from_slice(&(total as u32).to_le_bytes()); // unicode suffix offset
        li.extend_from_slice(&utf16);

        let mut b = vec![0u8; 0x4C];
        b[0..4].copy_from_slice(&0x4Cu32.to_le_bytes());
        b[0x14..0x18].copy_from_slice(&0x2u32.to_le_bytes()); // HasLinkInfo
        b.extend_from_slice(&li);
        b.extend_from_slice(&0u32.to_le_bytes());
        b
    }

    #[test]
    fn parses_linkinfo_absolute_target() {
        let b = synthetic_linkinfo(r"C:\Program Files\App\app.exe");
        let sc = parse(&b).expect("synthetic lnk must parse");
        assert_eq!(sc.target.as_deref(), Some(r"C:\Program Files\App\app.exe"));
        assert_eq!(sc.relative, None);
    }

    #[test]
    fn parses_through_idlist_prefix() {
        let b = synthetic_with_idlist(r"C:\Program Files\Inno Setup 7\ISIDE.exe");
        let sc = parse(&b).expect("idlist-prefixed lnk must parse");
        assert_eq!(
            sc.target.as_deref(),
            Some(r"C:\Program Files\Inno Setup 7\ISIDE.exe")
        );
    }

    #[test]
    fn parses_unicode_only_linkinfo() {
        let b = synthetic_linkinfo_unicode(r"D:\Wörfel\App\app.exe");
        let sc = parse(&b).expect("unicode lnk must parse");
        assert_eq!(sc.target.as_deref(), Some(r"D:\Wörfel\App\app.exe"));
    }

    #[test]
    fn truncations_never_panic() {
        use std::panic::{AssertUnwindSafe, catch_unwind};
        let full = synthetic_linkinfo(r"C:\x\y.exe");
        for cut in 0..full.len() {
            let r = catch_unwind(AssertUnwindSafe(|| parse(&full[..cut])));
            assert!(r.is_ok(), "parse panicked at cut {cut}");
        }
        // Garbage after a valid header must be an Err, not a panic.
        let mut garbage = synthetic_linkinfo(r"C:\x\y.exe");
        garbage[0x14..0x18].copy_from_slice(&0xFFFFu32.to_le_bytes());
        assert!(parse(&garbage).is_err());
        assert!(parse(b"not a lnk at all").is_err());
        assert!(parse(b"").is_err());
    }

    #[test]
    fn rejects_wrong_header_size() {
        let mut b = synthetic_linkinfo(r"C:\x.exe");
        b[0..4].copy_from_slice(&0x40u32.to_le_bytes());
        assert!(parse(&b).is_err());
    }
}
