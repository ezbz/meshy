//! The outbox to you: `~/.local/state/attention.jsonl`, one JSON line per thing that needs you. Other tools may
//! append to the same file, and an app can read it through an `attention` export. Lines: `id, ts, type, of, text` plus `workspace, tier, key, thread,
//! deliver_after`. Interrupts in the quiet window wait (`deliver_after`); the same key is sent once per
//! `dedupe_hours`. The worker's runs are shown what was sent in the last 48 h (`sent_since`).

use crate::clock::Window;
use crate::{audit, clip, home, iso, new_id, now, store};
use serde::Deserialize;
use serde_json::{Value, json};
use std::fs;
use std::path::{Path, PathBuf};

#[derive(Deserialize, Clone)]
pub struct Cfg {
    /// Default `~/.local/state/attention.jsonl`.
    pub file: Option<PathBuf>,
    /// Local-time window when interrupts wait: "HH:MM-HH:MM", empty = never.
    #[serde(default = "default_quiet")]
    pub quiet: String,
    #[serde(default = "default_quiet_days")]
    pub quiet_days: String,
    #[serde(default = "default_dedupe")]
    pub dedupe_hours: u64,
}
impl Default for Cfg {
    fn default() -> Self {
        Cfg { file: None, quiet: default_quiet(), quiet_days: default_quiet_days(), dedupe_hours: default_dedupe() }
    }
}
fn default_quiet() -> String {
    String::new()
}
fn default_quiet_days() -> String {
    "weekdays".into()
}
fn default_dedupe() -> u64 {
    12
}

/// Lines kept.
const KEEP: usize = 200;

impl Cfg {
    pub fn path(&self) -> PathBuf {
        self.file.clone().unwrap_or_else(|| home().join(".local/state/attention.jsonl"))
    }
    /// None when `quiet` is empty (or unreadable): never quiet.
    fn window(&self) -> Option<Window> {
        Window::parse(&self.quiet, &self.quiet_days).ok()
    }
}

#[derive(Clone, Copy, PartialEq, Debug)]
pub enum Tier {
    Interrupt,
    Digest,
    Silent,
}
impl Tier {
    pub fn parse(s: &str) -> Tier {
        match s {
            "interrupt" => Tier::Interrupt,
            "silent" => Tier::Silent,
            _ => Tier::Digest,
        }
    }
    fn as_str(self) -> &'static str {
        match self {
            Tier::Interrupt => "interrupt",
            Tier::Digest => "digest",
            Tier::Silent => "silent",
        }
    }
}

/// One thing for you.
pub struct Note<'a> {
    /// `type` in the file: mesh-approval, mesh-chat-needed, mesh-reply, pulse-late, peer-down, worker-failed, ...
    pub kind: &'a str,
    pub tier: Tier,
    /// Dedupe key; empty = never deduplicated.
    pub key: String,
    pub text: String,
    pub thread: String,
    /// Skips the quiet window.
    pub critical: bool,
    /// Extra fields (an approval's id, hash and call).
    pub extra: Value,
}

/// Write a note; returns its id, or None when it was a duplicate (or the write failed: telemetry never fails the
/// caller).
pub fn note(cfg: &Cfg, me: &str, n: Note) -> Option<String> {
    note_at(cfg, me, n, now())
}

pub fn note_at(cfg: &Cfg, me: &str, n: Note, t: u64) -> Option<String> {
    let path = cfg.path();
    let _l = store::lock(&lock_path(&path)).ok()?;
    let old = store::read_lines(&path);
    if !n.key.is_empty() && is_duplicate(&old, &n.key, t, cfg.dedupe_hours * 3600) {
        audit("attention_duplicate", json!({"key": n.key, "type": n.kind}));
        return None;
    }
    let id = new_id()[..16].to_string();
    let mut line = json!({"id": id, "ts": t, "type": n.kind, "of": "", "text": clip(&n.text, 600),
                          "workspace": me, "tier": n.tier.as_str(), "key": n.key, "thread": n.thread});
    if n.tier == Tier::Interrupt && !n.critical {
        if let Some(end) = cfg.window().and_then(|w| w.end_if_inside(t as i64)) {
            line["deliver_after"] = json!(end);
        }
    }
    if let Value::Object(extra) = n.extra {
        for (k, v) in extra {
            line[k] = v;
        }
    }
    append(&path, old, line)?;
    audit("attention_written", json!({"id": id, "type": n.kind, "tier": n.tier.as_str(), "key": n.key}));
    Some(id)
}

/// Mark an earlier line resolved (`type: resolved, of: <id>`).
pub fn resolve(cfg: &Cfg, me: &str, of: &str, text: &str) {
    let path = cfg.path();
    let Ok(_l) = store::lock(&lock_path(&path)) else { return };
    let line = json!({"id": new_id()[..16].to_string(), "ts": now(), "type": "resolved", "of": of, "text": clip(text, 300), "workspace": me});
    let _ = append(&path, store::read_lines(&path), line);
}

/// What this workspace put on the list since `t0` (not the silent records), as lines for a worker run.
pub fn sent_since(path: &Path, me: &str, t0: u64) -> Vec<String> {
    store::read_lines(path)
        .iter()
        .filter_map(|l| serde_json::from_str::<Value>(l).ok())
        .filter(|e| e["workspace"] == me && e["ts"].as_u64().unwrap_or(0) >= t0 && e["tier"].as_str().is_some_and(|t| t != "silent"))
        .map(|e| format!("- {} attention {} [{}] {}", iso(e["ts"].as_u64().unwrap_or(0)), e["tier"].as_str().unwrap_or(""), e["type"].as_str().unwrap_or(""),
                         clip(e["text"].as_str().unwrap_or(""), 200)))
        .collect()
}

fn lock_path(path: &Path) -> PathBuf {
    path.with_file_name(format!(".{}.lock", path.file_name().map(|f| f.to_string_lossy().into_owned()).unwrap_or_default()))
}

fn append(path: &Path, mut lines: Vec<String>, line: Value) -> Option<()> {
    lines.push(line.to_string());
    store::write_tail(path, trim(lines, KEEP), KEEP).ok()
}

/// Past `keep` lines the oldest go, but not an approval that still waits for its answer (up to half the file): a
/// flood of other lines, such as a peer's failing pulses, must not take it away from the approver.
fn trim(lines: Vec<String>, keep: usize) -> Vec<String> {
    if lines.len() <= keep {
        return lines;
    }
    let parsed: Vec<Value> = lines.iter().map(|l| serde_json::from_str(l).unwrap_or(Value::Null)).collect();
    let resolved: std::collections::HashSet<&str> = parsed.iter().filter(|e| e["type"] == "resolved").filter_map(|e| e["of"].as_str()).collect();
    let open: Vec<bool> = parsed.iter().map(|e| e["type"] == "mesh-approval" && e["id"].as_str().is_some_and(|id| !resolved.contains(id))).collect();
    let mut open_left = open.iter().filter(|o| **o).count().min(keep / 2);
    let mut others_left = keep - open_left;
    let mut kept = vec![false; lines.len()];
    for i in (0..lines.len()).rev() {
        if open[i] && open_left > 0 {
            open_left -= 1;
            kept[i] = true;
        } else if others_left > 0 {
            others_left -= 1;
            kept[i] = true;
        }
    }
    lines.into_iter().zip(kept).filter_map(|(l, k)| k.then_some(l)).collect()
}

fn is_duplicate(lines: &[String], key: &str, t: u64, window: u64) -> bool {
    lines.iter().rev().filter_map(|l| serde_json::from_str::<Value>(l).ok()).any(|e| {
        e["key"].as_str() == Some(key) && t.saturating_sub(e["ts"].as_u64().unwrap_or(0)) < window
    })
}

/// For `meshy attention`: the last lines, readable.
pub fn show(cfg: &Cfg, n: usize) -> String {
    let text = fs::read_to_string(cfg.path()).unwrap_or_default();
    let rows: Vec<String> = text
        .lines()
        .filter_map(|l| serde_json::from_str::<Value>(l).ok())
        .map(|e| {
            let g = |k: &str| e[k].as_str().unwrap_or("").to_string();
            let wait = e["deliver_after"].as_u64().map(|d| format!(" (after {})", iso(d))).unwrap_or_default();
            format!("{} {:<9} {:<18} {}{}{}", iso(e["ts"].as_u64().unwrap_or(0)), g("tier"), g("type"),
                    if g("of").is_empty() { String::new() } else { format!("of {} ", g("of")) }, g("text"), wait)
        })
        .collect();
    rows[rows.len().saturating_sub(n)..].join("\n")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cfg(dir: &Path) -> Cfg {
        Cfg { file: Some(dir.join("attention.jsonl")), quiet: "08:30-16:00".into(), ..Default::default() }
    }

    fn n(key: &str, tier: Tier) -> Note<'static> {
        Note { kind: "test", tier, key: key.into(), text: "hello".into(), thread: "t".into(), critical: false, extra: json!({"approval": "a1"}) }
    }

    #[test]
    fn a_flood_does_not_push_out_an_open_approval() {
        let line = |id: &str, kind: &str, of: &str| json!({"id": id, "type": kind, "of": of}).to_string();
        let mut lines = vec![line("a1", "mesh-approval", ""), line("a2", "mesh-approval", ""), line("r2", "resolved", "a2")];
        lines.extend((0..300).map(|i| line(&format!("p{i}"), "pulse-failed", "")));
        let kept = trim(lines, KEEP);
        assert_eq!(kept.len(), KEEP);
        assert!(kept[0].contains("\"a1\""), "the open approval stays, oldest first");
        assert!(!kept.iter().any(|l| l.contains("\"a2\"")), "an answered one goes as usual");
        assert!(kept.last().unwrap().contains("p299"));
    }

    #[test]
    fn dedupe_quiet_and_keep() {
        let dir = crate::tests_support::tmp("attention");
        let c = cfg(&dir);
        // Sunday 2026-11-22 15:00 UTC: not quiet
        let sun = 1_795_359_600;
        assert!(note_at(&c, "me", n("k1", Tier::Interrupt), sun).is_some());
        assert!(note_at(&c, "me", n("k1", Tier::Interrupt), sun + 3600).is_none(), "same key within 12 h");
        assert!(note_at(&c, "me", n("k1", Tier::Interrupt), sun + 13 * 3600).is_some(), "after 12 h again");
        assert!(note_at(&c, "me", n("", Tier::Digest), sun).is_some());
        assert!(note_at(&c, "me", n("", Tier::Digest), sun).is_some(), "empty key is never deduplicated");
        // Monday 2026-11-23 10:00 EST = 15:00 UTC: quiet until 16:00 EST = 21:00 UTC
        let mon = sun + 86_400;
        note_at(&c, "me", n("k2", Tier::Interrupt), mon).unwrap();
        let mut crit = n("k3", Tier::Interrupt);
        crit.critical = true;
        note_at(&c, "me", crit, mon).unwrap();
        let lines: Vec<Value> = fs::read_to_string(c.path()).unwrap().lines().map(|l| serde_json::from_str(l).unwrap()).collect();
        let by = |k: &str| lines.iter().find(|e| e["key"] == k).unwrap().clone();
        assert_eq!(by("k2")["deliver_after"], json!(mon + 6 * 3600));
        assert!(by("k3").get("deliver_after").is_none());
        assert_eq!(by("k2")["approval"], "a1", "extra fields are kept");
        assert_eq!(by("k2")["of"], "", "the base fields are present");
        for i in 0..250 {
            note_at(&c, "me", n(&format!("x{i}"), Tier::Silent), sun).unwrap();
        }
        assert_eq!(fs::read_to_string(c.path()).unwrap().lines().count(), KEEP);
        let _ = fs::remove_dir_all(&dir);
    }
}
