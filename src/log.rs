//! Run history (MVP-SPEC §6): one timestamped line per run plus
//! `last-run.log`. Logging failures warn — they never flip a run's exit code.

use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

pub fn record(data: &Path, file: &Path, prefix: &Path, argv: &[String], exit: u8, ms: u128) {
    let ts = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let line = format!(
        "ts={ts} file={} prefix={} argv={argv:?} exit={exit} duration_ms={ms}\n",
        file.display(),
        prefix.display()
    );
    let dir = data.join("logs");
    if let Err(e) = std::fs::create_dir_all(&dir) {
        eprintln!(
            "winrun: warning: cannot create log dir {}: {e}",
            dir.display()
        );
        return;
    }
    append(&dir.join(format!("run-{ts}.log")), &line);
    // last-run.log holds the LAST run only; the timestamped file keeps the
    // history (names must mean what they say).
    if let Err(e) = std::fs::write(dir.join("last-run.log"), &line) {
        eprintln!("winrun: warning: cannot write last-run.log: {e}");
    }
}

fn append(path: &PathBuf, line: &str) {
    use std::fs::OpenOptions;
    match OpenOptions::new().create(true).append(true).open(path) {
        Ok(mut f) => {
            if let Err(e) = f.write_all(line.as_bytes()) {
                eprintln!("winrun: warning: cannot write {}: {e}", path.display());
            }
        }
        Err(e) => eprintln!("winrun: warning: cannot open {}: {e}", path.display()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn last_run_overwrites_while_history_appends() {
        let dir = std::env::temp_dir().join(format!("winrun-log-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        record(
            &dir,
            Path::new("/f/a.msi"),
            Path::new("/p"),
            &["x".into()],
            0,
            1,
        );
        std::thread::sleep(std::time::Duration::from_secs(1)); // distinct run-<ts>.log
        record(
            &dir,
            Path::new("/f/b.msi"),
            Path::new("/p"),
            &["y".into()],
            1,
            2,
        );

        let last = std::fs::read_to_string(dir.join("logs/last-run.log")).expect("last-run.log");
        assert_eq!(
            last.lines().count(),
            1,
            "last-run.log must hold exactly the last run"
        );
        assert!(last.contains("b.msi"), "must be the *last* run: {last}");

        let history = std::fs::read_dir(dir.join("logs"))
            .expect("logs dir")
            .flatten()
            .filter(|e| e.file_name().to_string_lossy().starts_with("run-"))
            .count();
        assert_eq!(history, 2, "timestamped history keeps both runs");

        let _ = std::fs::remove_dir_all(&dir);
    }
}
