//! Shared test scratch space: created (and pre-cleaned) on `new`, removed on
//! `Drop` — so a *failing* test can never leak multi-hundred-MB Wine
//! prefixes into `/tmp` again (the2026-12-02 incident: a12 GB tmpfs filled
//! to100% by leftover prefixes from failed runs).

use std::path::{Path, PathBuf};

pub struct Scratch {
    dir: PathBuf,
}

impl Scratch {
    pub fn new(tag: &str) -> Self {
        let dir = std::env::temp_dir().join(format!("winrun-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let _ = std::fs::create_dir_all(&dir);
        Scratch { dir }
    }

    pub fn path(&self) -> &Path {
        &self.dir
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}
