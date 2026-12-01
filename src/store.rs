//! Small file-store helpers shared by the worker, timers, approvals and attention: an exclusive lock file, JSON read/write, slugs.

use serde::Serialize;
use serde::de::DeserializeOwned;
use std::fs;
use std::path::Path;

/// An exclusive `flock` on a lock file, across threads (each call opens its own descriptor) and processes.
/// Released when dropped.
pub struct Lock(#[allow(dead_code)] fs::File);

pub fn lock(path: &Path) -> Result<Lock, String> {
    use std::os::fd::AsRawFd;
    if let Some(d) = path.parent() {
        fs::create_dir_all(d).map_err(|e| format!("{}: {e}", d.display()))?;
    }
    let f = fs::OpenOptions::new().create(true).truncate(false).write(true).open(path).map_err(|e| format!("{}: {e}", path.display()))?;
    // SAFETY: flock on a descriptor this function owns; the lock goes with the file when Lock drops.
    if unsafe { libc::flock(f.as_raw_fd(), libc::LOCK_EX) } != 0 {
        return Err(format!("lock {}: {}", path.display(), std::io::Error::last_os_error()));
    }
    Ok(Lock(f))
}

/// Every `*.json` file directly in a folder, parsed (unreadable ones are skipped).
pub fn read_dir_json<T: DeserializeOwned>(dir: &Path) -> Vec<T> {
    fs::read_dir(dir)
        .into_iter()
        .flatten()
        .flatten()
        .map(|e| e.path())
        .filter(|p| p.extension().is_some_and(|x| x == "json"))
        .filter_map(|p| read_json(&p))
        .collect()
}

pub fn read_lines(path: &Path) -> Vec<String> {
    fs::read_to_string(path).map(|s| s.lines().map(String::from).collect()).unwrap_or_default()
}

/// Write the last `keep` lines (mode 600).
pub fn write_tail(path: &Path, mut lines: Vec<String>, keep: usize) -> Result<(), String> {
    if lines.len() > keep {
        lines.drain(..lines.len() - keep);
    }
    write_private(path, (lines.join("\n") + "\n").as_bytes())
}

pub fn read_json<T: DeserializeOwned>(path: &Path) -> Option<T> {
    fs::read_to_string(path).ok().and_then(|s| serde_json::from_str(&s).ok())
}

/// Written atomically, mode 600 (these files carry message text).
pub fn write_json<T: Serialize>(path: &Path, v: &T) -> Result<(), String> {
    write_private(path, serde_json::to_string_pretty(v).map_err(|e| e.to_string())?.as_bytes())
}

pub fn write_private(path: &Path, data: &[u8]) -> Result<(), String> {
    use std::os::unix::fs::PermissionsExt;
    crate::write_atomic_mode(path, data, Some(0o600)).map_err(|e| format!("{}: {e}", path.display()))?;
    fs::set_permissions(path, fs::Permissions::from_mode(0o600)).map_err(|e| format!("{}: {e}", path.display()))
}

/// A file-name-safe form of a thread key: `[a-z0-9._-]`, at most 64 characters, plus 64 bits of the original's
/// hash, so two keys that clean to the same text stay apart (and a peer can't aim one thread's name at another's
/// session and notes).
pub fn slug(s: &str) -> String {
    use sha2::{Digest, Sha256};
    let mut out: String = s
        .to_lowercase()
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() || c == '.' || c == '_' || c == '-' { c } else { '-' })
        .collect();
    while out.contains("--") {
        out = out.replace("--", "-");
    }
    let out = out.trim_matches('-');
    let base: String = out.chars().take(64).collect();
    let h = hex::encode(&Sha256::digest(s.as_bytes())[..8]);
    if base.is_empty() { h } else { format!("{base}-{h}") }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn slugs_are_safe_and_distinct() {
        let a = slug("ISSUE-262 meshy 1.0");
        assert!(a.starts_with("issue-262-meshy-1.0-"), "{a}");
        assert!(a.chars().all(|c| c.is_ascii_alphanumeric() || "._-".contains(c)));
        assert_ne!(slug("a/b"), slug("a b"));
        assert!(!slug("../../etc").contains('/'));
        assert_eq!(slug("").len(), 16);
    }
}
