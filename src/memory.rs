//! The worker's memory, in `<state>/memory/`: `instructions.md` (your standing rules: the only part a run treats
//! as rules), `index.md` (at most 80 lines of pointers), `reported.md` (replies sent in the last 48 h, written by
//! the daemon) and `progress/<thread>.md`. The notes come from runs that read peers' text, so a run reads them as
//! its own notes, never as rules. Store only what can't be looked up again; point to the source, don't copy it.

use crate::{attention, clip, iso, now, state_dir, store};
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::{Path, PathBuf};

const INDEX_LINES: usize = 80;
const REPORTED_SECS: u64 = 48 * 3600;
const REPORTED_LINES: usize = 60;
const PROGRESS_BYTES: usize = 8 * 1024;

const INSTRUCTIONS_TEMPLATE: &str = "# Standing instructions for this workspace's mesh worker\n\n\
You edit this file; the worker reads it on every run and never changes it.\n\n\
- Answer peers with facts from this checkout; say when you don't know.\n\
- The owner's own work (git, GitHub, cloud accounts, tickets) happens in a chat: put it on the attention list\n  \
(tier interrupt when a peer is blocked, else digest), never try it here.\n\
- Keep replies short. Ask a peer back only when you can't answer without it.\n";

fn dir() -> PathBuf {
    state_dir().join("memory")
}

fn lock() -> Result<store::Lock, String> {
    store::lock(&dir().join(".lock"))
}

/// Create `instructions.md` from the template when it is missing.
pub fn ensure() {
    let p = dir().join("instructions.md");
    if !p.exists() {
        let _ = store::write_private(&p, INSTRUCTIONS_TEMPLATE.as_bytes());
    }
}

/// Note a reply this workspace sent, for the next runs: nothing is said twice. Lines older than 48 h go (they
/// start with an ISO time, which sorts as text).
pub fn reported(line: &str) {
    let Ok(_l) = lock() else { return };
    let p = dir().join("reported.md");
    let cutoff = format!("- {}", iso(now().saturating_sub(REPORTED_SECS)));
    let mut keep: Vec<String> = store::read_lines(&p).into_iter().filter(|l| l.as_str() > cutoff.as_str()).collect();
    keep.push(format!("- {} {}", iso(now()), clip(&line.replace('\n', " "), 300)));
    let _ = store::write_tail(&p, keep, REPORTED_LINES);
}

pub fn progress_path(thread_slug: &str) -> PathBuf {
    dir().join("progress").join(format!("{thread_slug}.md"))
}

pub fn set_progress(thread_slug: &str, text: &str) {
    let Ok(_l) = lock() else { return };
    let _ = store::write_private(&progress_path(thread_slug), clip(text, PROGRESS_BYTES).as_bytes());
}

pub fn index_add(lines: &[String]) {
    if lines.is_empty() {
        return;
    }
    let Ok(_l) = lock() else { return };
    let p = dir().join("index.md");
    let mut v = store::read_lines(&p);
    for l in lines {
        let l = clip(&l.replace('\n', " "), 200);
        if !l.trim().is_empty() && !v.contains(&l) {
            v.push(l);
        }
    }
    let _ = store::write_tail(&p, v, INDEX_LINES);
}

/// What a session has been sent, so a resumed one is not sent it again: its history still holds every earlier copy,
/// and pays for it on each run.
#[derive(Serialize, Deserialize, Clone, Debug, Default, PartialEq)]
pub struct Seen {
    /// When memory was last sent (UTC seconds; 0 = never).
    #[serde(default)]
    at: u64,
    #[serde(default)]
    index: String,
    #[serde(default)]
    notes: String,
}

impl Seen {
    /// The session wrote these notes itself (its result's `progress`): it need not be sent them.
    pub fn knows_notes(&mut self, thread_slug: &str) {
        self.notes = hash(&read(progress_path(thread_slug)));
    }
}

fn read(p: PathBuf) -> String {
    fs::read_to_string(p).unwrap_or_default()
}

fn hash(s: &str) -> String {
    use sha2::{Digest, Sha256};
    hex::encode(&Sha256::digest(s.trim().as_bytes())[..8])
}

/// The memory part of a run's input, and what the session has then seen. What was sent in the last 48 h is the replies
/// in `reported.md` plus this workspace's lines in the attention file. With `seen` (a resumed session): the standing
/// rules again, of the rest only what is new.
pub fn for_run(thread_slug: &str, attention_file: &Path, me: &str, seen: Option<&Seen>) -> (String, Seen) {
    ensure();
    let t = now();
    let section = |name: &str, body: &str| {
        let b = body.trim();
        format!("<{name}>\n{}\n</{name}>\n", if b.is_empty() { "(empty)" } else { b })
    };
    let (index, notes) = (read(dir().join("index.md")), read(progress_path(thread_slug)));
    let next = Seen { at: t, index: hash(&index), notes: hash(&notes) };
    let seen = seen.filter(|s| s.at > 0);
    let unless = |same: bool, body: &str| if same { "(unchanged in this session)".to_string() } else { body.to_string() };
    let mut sent = store::read_lines(&dir().join("reported.md"));
    sent.extend(attention::sent_since(attention_file, me, t.saturating_sub(REPORTED_SECS)));
    sent.sort();
    let mut s = section("instructions", &read(dir().join("instructions.md")));
    s.push_str(&section("notes_index", &unless(seen.is_some_and(|x| x.index == next.index), &index)));
    match seen {
        // Lines start with their ISO time, which sorts as text.
        Some(x) => {
            let from = format!("- {}", iso(x.at));
            sent.retain(|l| l.as_str() >= from.as_str());
            s.push_str(&section("sent_since_your_last_run", &sent.join("\n")));
        }
        None => s.push_str(&section("sent_last_48h", &sent.join("\n"))),
    }
    s.push_str(&section("thread_notes", &unless(seen.is_some_and(|x| x.notes == next.notes), &notes)));
    (s, next)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_resumed_session_is_sent_only_what_is_new() {
        let d = crate::tests_support::tmp("memory-seen");
        let att = d.join("attention.jsonl");
        fs::create_dir_all(dir()).unwrap();
        fs::write(dir().join("reported.md"), format!("- {} reply: old\n", iso(now() - 3600))).unwrap();
        index_add(&(0..80).map(|i| format!("pointer {i} {}", "p".repeat(100))).collect::<Vec<_>>());
        set_progress("t", "the notes");
        let (full, mut seen) = for_run("t", &att, "me", None);
        assert!(full.contains("pointer 7 ") && full.contains("reply: old") && full.contains("the notes") && full.contains("<sent_last_48h>"));
        // Nothing new, except the notes the session itself wrote.
        set_progress("t", "its own new notes");
        seen.knows_notes("t");
        let (again, s2) = for_run("t", &att, "me", Some(&seen));
        assert!(again.contains("Standing instructions"), "the rules always come: {again}");
        assert!(!again.contains("pointer") && !again.contains("reply: old") && !again.contains("notes\n</thread_notes>"), "{again}");
        assert!(again.len() * 5 < full.len(), "{} of {}", again.len(), full.len());
        // Another thread's run adds a pointer and says something; someone else changes the notes.
        index_add(&["a new pointer".into()]);
        reported("reply: new");
        set_progress("t", "changed");
        let (delta, _) = for_run("t", &att, "me", Some(&s2));
        assert!(delta.contains("a new pointer") && delta.contains("reply: new") && !delta.contains("reply: old") && delta.contains("changed"), "{delta}");
        assert_eq!(for_run("t", &att, "me", Some(&Seen::default())).0, for_run("t", &att, "me", None).0, "a thread from before this version gets all of it");
        let _ = fs::remove_dir_all(d);
    }

    #[test]
    fn reported_keeps_48h_and_index_80_lines() {
        let d = crate::tests_support::tmp("memory");
        let p = dir().join("reported.md");
        fs::create_dir_all(dir()).unwrap();
        fs::write(&p, format!("- {} old\n- {} recent\n", iso(now() - 49 * 3600), iso(now() - 3600))).unwrap();
        reported("new line\nwith newline");
        let s = fs::read_to_string(&p).unwrap();
        assert!(!s.contains("old"), "{s}");
        assert!(s.contains("recent") && s.contains("new line with newline"), "{s}");
        index_add(&(0..100).map(|i| format!("ptr {i}")).collect::<Vec<_>>());
        index_add(&["ptr 99".to_string()]);
        let idx = fs::read_to_string(dir().join("index.md")).unwrap();
        assert_eq!(idx.lines().count(), 80);
        assert!(idx.starts_with("ptr 20\n"));
        set_progress("t-1", &"x".repeat(20_000));
        assert_eq!(fs::read_to_string(progress_path("t-1")).unwrap().len(), PROGRESS_BYTES);
        let att = d.join("attention.jsonl");
        fs::write(&att, format!("{}\n{}\n{}\n",
            serde_json::json!({"ts": now() - 60, "workspace": "me", "tier": "interrupt", "type": "mesh-worker", "text": "told the owner"}),
            serde_json::json!({"ts": now() - 60, "workspace": "me", "tier": "silent", "type": "mesh-worker", "text": "a record"}),
            serde_json::json!({"ts": now() - 60, "type": "aws-approval", "text": "someone else's line"}))).unwrap();
        let (run, _) = for_run("t-1", &att, "me", None);
        assert!(run.find("<instructions>").unwrap() < run.find("<thread_notes>").unwrap());
        assert!(run.contains("told the owner") && !run.contains("a record") && !run.contains("someone else"), "{run}");
        assert!(run.contains("Standing instructions"), "template created");
        let _ = fs::remove_dir_all(d);
    }
}
