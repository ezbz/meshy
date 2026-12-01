//! Reading the audit back: the entries of a time window, over the live file and the rolled ones, oldest first.
//! By default only work shows (messages, questions, actions, worker runs, approvals, timers); `all` adds the
//! routine entries. Work is whatever is not listed as routine here, so a new kind of entry is never hidden by default.

use crate::{audit_path, iso, state_dir, store};
use serde::Deserialize;
use serde_json::Value;
use std::collections::BTreeMap;
use std::fs;
use std::io::{BufRead, BufReader, Read};
use std::process::{Child, Command, Stdio};

/// Entries in one reply over the mesh, at most (and by default), and their size (a reply is at most 4 MiB).
pub const PAGE_MAX: usize = 1000;
pub const PAGE_DEFAULT: usize = 500;
pub const PAGE_BYTES: usize = 1024 * 1024;

#[derive(Deserialize, Clone, Default)]
pub struct Cfg {
    /// Who may read this workspace's audit over the mesh: caller name = its public key (hex). Empty: nobody.
    #[serde(default)]
    pub readers: BTreeMap<String, String>,
}

pub struct Query {
    /// `since <= ts < until` (UTC seconds).
    pub since: u64,
    pub until: u64,
    /// Skip this many matching entries: the previous page's `next`. The files are append-only and never deleted,
    /// so a position stays valid for the same window.
    pub after: usize,
    pub limit: usize,
    pub bytes: usize,
    pub all: bool,
}

#[derive(Default)]
pub struct Page {
    pub entries: Vec<Value>,
    pub next: Option<usize>,
    /// Lines that are not an audit entry. Not 0 means the record is damaged: a reader should say so.
    pub bad_lines: usize,
}

/// An entry that is the mesh running itself, not work an agent or a caller did.
pub fn routine(e: &Value) -> bool {
    let s = |v: &Value| v.as_str().unwrap_or("").to_string();
    let ok = e["ok"].as_bool() == Some(true);
    let (op, kind) = (s(&e["op"]), s(&e["kind"]));
    match op.as_str() {
        "serve_start" | "identity_created" | "peer_learned" | "peer_pinned" | "peer_up" | "peer_down" | "rx_rejected" | "watch_alert"
        | "event_queued" | "event_duplicate" | "inbox_written" | "inbox_duplicate_ignored" | "attention_duplicate" | "worker_budget"
        | "worker_capped" => true,
        "attention_written" => {
            matches!(s(&e["type"]).as_str(), "peer-down" | "pulse-late" | "pulse-failed" | "recovered" | "mesh-budget" | "mesh-thread-capped")
        }
        "rx" | "tx" => match kind.as_str() {
            "hello" | "ping" | "job" | "exports" => true,
            // Who read the audit shows (each read's first page); its further pages are routine.
            "audit" => e["detail"]["after"].as_u64().unwrap_or(0) > 0,
            // An app polling the attention list; and discovery.
            "get" => ok && e["detail"]["name"] == "attention",
            "act" => e["detail"]["action"] == "list",
            _ => false,
        },
        "cli" => match s(&e["cmd"]).as_str() {
            "whoami" | "identity" | "autostart" | "serve" | "start" | "peers" | "pulse" | "approvals" | "attention" | "worker" | "hook"
            | "exports" | "inbox" | "outbox" | "log" | "audit" => true,
            // These leave their own entries (tx, peer_trust) when they worked.
            "sync" | "ask" | "get" | "trust" => ok,
            // So does an act on a peer; one on this workspace has only this entry.
            "act" => e["args"]["action"] == "list" || ok && e["args"]["to"] != "self" && e["args"]["to"] != e["name"],
            "timer" => e["args"]["op"] == "list",
            _ => false,
        },
        _ => false,
    }
}

/// A rolled or live audit file, opened.
enum Source {
    Plain(fs::File),
    Gz(fs::File),
}

/// The audit files that can hold entries from `since` on, oldest first. Opened under the lock a roll takes, so the
/// live file can't be rolled away between listing and opening; an open file stays readable while `gzip` replaces it.
fn open_files(since: u64) -> Result<Vec<Source>, String> {
    let dir = state_dir();
    let _l = store::lock(&dir.join("audit.lock"))?;
    // A rolled file's stamp is the time of the roll: everything in it is older (with some slack for a writer that
    // had the file open).
    let from: String = iso(since.saturating_sub(60)).chars().filter(|c| c.is_ascii_digit() || *c == 'T').collect();
    // Name without `.gz` -> is the uncompressed file there? (Both exist while gzip runs; the .gz is then partial.)
    let mut rolled: BTreeMap<String, bool> = BTreeMap::new();
    for e in fs::read_dir(&dir).map_err(|e| format!("{}: {e}", dir.display()))?.flatten() {
        let n = e.file_name().to_string_lossy().into_owned();
        let base = n.strip_suffix(".gz").unwrap_or(&n);
        let Some(stamp) = base.strip_prefix("audit.").and_then(|b| b.strip_suffix(".jsonl")) else { continue };
        if stamp.get(..15).is_some_and(|s| s >= from.as_str()) {
            *rolled.entry(base.to_string()).or_default() |= base == n;
        }
    }
    let mut v = Vec::new();
    for (base, plain) in rolled {
        let gz = dir.join(format!("{base}.gz"));
        let open = |p: &std::path::Path| fs::File::open(p).map_err(|e| format!("{}: {e}", p.display()));
        // The uncompressed file may go while we look: gzip is then done.
        match plain.then(|| fs::File::open(dir.join(&base))) {
            Some(Ok(f)) => v.push(Source::Plain(f)),
            _ => v.push(Source::Gz(open(&gz)?)),
        }
    }
    match fs::File::open(audit_path()) {
        Ok(f) => v.push(Source::Plain(f)),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(format!("{}: {e}", audit_path().display())),
    }
    Ok(v)
}

/// The page of a query. An unreadable file is an error, never a silent gap.
pub fn read(q: &Query) -> Result<Page, String> {
    let mut page = Page::default();
    let (mut seen, mut size) = (0, 0);
    for src in open_files(q.since)? {
        let mut child: Option<Child> = None;
        let reader: Box<dyn Read> = match src {
            Source::Plain(f) => Box::new(f),
            Source::Gz(f) => {
                let mut c = Command::new("gzip").arg("-dc").stdin(f).stdout(Stdio::piped()).stderr(Stdio::null()).spawn().map_err(|e| format!("gzip: {e}"))?;
                let out = c.stdout.take().ok_or("gzip: no output")?;
                child = Some(c);
                Box::new(out)
            }
        };
        let done = scan(BufReader::new(reader), q, &mut page, &mut seen, &mut size);
        if let Some(mut c) = child {
            if !matches!(done, Ok(false)) {
                let _ = c.kill(); // stopped early: the page is full, or reading failed
            }
            let st = c.wait().map_err(|e| format!("gzip: {e}"))?;
            if matches!(done, Ok(false)) && !st.success() {
                return Err("a rolled audit file could not be decompressed".into());
            }
        }
        if done? {
            break;
        }
    }
    Ok(page)
}

/// Read one file into the page; true = the page is full.
fn scan(mut r: impl BufRead, q: &Query, page: &mut Page, seen: &mut usize, size: &mut usize) -> Result<bool, String> {
    let mut line = Vec::new();
    loop {
        line.clear();
        if r.read_until(b'\n', &mut line).map_err(|e| format!("audit: {e}"))? == 0 {
            return Ok(false);
        }
        if line.trim_ascii().is_empty() {
            continue;
        }
        let parsed = serde_json::from_slice::<Value>(&line).ok().and_then(|e| e["ts"].as_u64().map(|ts| (ts, e)));
        let Some((ts, e)) = parsed else {
            page.bad_lines += 1;
            continue;
        };
        if ts < q.since || ts >= q.until || (!q.all && routine(&e)) {
            continue;
        }
        if *seen >= q.after {
            if page.entries.len() >= q.limit || (!page.entries.is_empty() && *size + line.len() > q.bytes) {
                page.next = Some(*seen);
                return Ok(true);
            }
            *size += line.len();
            page.entries.push(e);
        }
        *seen += 1;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn q(since: u64, until: u64) -> Query {
        Query { since, until, after: 0, limit: 100, bytes: PAGE_BYTES, all: false }
    }
    fn lines(v: &[Value]) -> String {
        v.iter().map(|e| format!("{e}\n")).collect()
    }
    fn sync(ts: u64) -> Value {
        json!({"ts": ts, "op": "tx", "kind": "sync", "ok": true})
    }
    fn times(p: &Page) -> Vec<u64> {
        p.entries.iter().map(|e| e["ts"].as_u64().unwrap()).collect()
    }

    #[test]
    fn routine_entries_are_told_from_work() {
        let r = |v: Value| routine(&v);
        for k in ["hello", "ping", "job", "exports"] {
            assert!(r(json!({"op": "rx", "kind": k, "ok": true})) && r(json!({"op": "tx", "kind": k, "ok": false})), "{k}");
        }
        assert!(!r(json!({"op": "rx", "kind": "audit", "ok": true, "detail": {"since": 1, "after": null}})), "who read the audit shows");
        assert!(r(json!({"op": "rx", "kind": "audit", "ok": true, "detail": {"since": 1, "after": 4096}})), "its further pages don't");
        for k in ["sync", "ask", "act", "approve"] {
            assert!(!r(json!({"op": "rx", "kind": k, "ok": true, "detail": {"action": "status"}})), "{k}");
        }
        assert!(r(json!({"op": "rx", "kind": "get", "ok": true, "detail": {"name": "attention"}})));
        assert!(!r(json!({"op": "rx", "kind": "get", "ok": true, "detail": {"name": "git-head"}})));
        assert!(r(json!({"op": "rx", "kind": "act", "ok": true, "detail": {"action": "list"}})));
        for op in ["serve_start", "peer_up", "peer_down", "watch_alert", "event_queued", "inbox_written", "rx_rejected"] {
            assert!(r(json!({"op": op})), "{op}");
        }
        for op in ["worker_run", "worker_done", "worker_reply", "worker_followup", "hook_allow", "hook_never", "approve", "approve_refused",
                   "audit_refused", "act_start", "act_done", "timer_fired", "peer_trust", "some_future_op"] {
            assert!(!r(json!({"op": op})), "{op}");
        }
        let cli = |cmd: &str, ok: bool, args: Value| r(json!({"op": "cli", "name": "me", "cmd": cmd, "ok": ok, "args": args}));
        assert!(cli("inbox", true, json!({})) && cli("peers", true, json!({})) && cli("log", true, json!({})));
        assert!(cli("sync", true, json!({})), "its tx entry is the record");
        assert!(!cli("sync", false, json!({})), "a failure may have no tx");
        assert!(cli("act", true, json!({"to": "api", "action": "status"})));
        assert!(!cli("act", true, json!({"to": "self", "action": "status"})) && !cli("act", true, json!({"to": "me", "action": "status"})));
        assert!(!cli("timer", true, json!({"op": "add"})) && cli("timer", true, json!({"op": "list"})));
        assert!(!cli("some-future-command", true, json!({})));
        assert!(r(json!({"op": "attention_written", "type": "peer-down"})) && !r(json!({"op": "attention_written", "type": "mesh-worker"})));
    }

    #[test]
    fn a_window_spans_rolled_files_and_pages() {
        let d = crate::tests_support::tmp("auditlog");
        let t0 = 1_800_000_000u64;
        let stamp = |t: u64| iso(t).chars().filter(|c| c.is_ascii_digit() || *c == 'T').collect::<String>();
        // An old gz, a rolled file with its half-written .gz beside it, and the live file.
        let old = d.join(format!("audit.{}.jsonl", stamp(t0 + 100)));
        fs::write(&old, lines(&[sync(t0 + 10), json!({"ts": t0 + 20, "op": "rx", "kind": "ping", "ok": true}), sync(t0 + 30)])).unwrap();
        assert!(Command::new("gzip").arg(&old).status().unwrap().success());
        let mid = d.join(format!("audit.{}.jsonl", stamp(t0 + 200)));
        fs::write(&mid, lines(&[sync(t0 + 110), sync(t0 + 120)])).unwrap();
        fs::write(d.join(format!("audit.{}.jsonl.gz", stamp(t0 + 200))), b"half a gzip").unwrap();
        fs::write(audit_path(), lines(&[sync(t0 + 210), sync(t0 + 220)]) + "not json\n").unwrap();

        let p = read(&q(t0, t0 + 1000)).unwrap();
        assert_eq!(times(&p), [10, 30, 110, 120, 210, 220].map(|x| t0 + x));
        assert_eq!((p.next, p.bad_lines), (None, 1));
        assert_eq!(read(&Query { all: true, ..q(t0, t0 + 1000) }).unwrap().entries.len(), 7);
        assert_eq!(times(&read(&q(t0 + 30, t0 + 120)).unwrap()), [30, 110].map(|x| t0 + x), "since is inclusive, until is not");
        // Pages: no gaps, no repeats, also when a roll and new entries come in between.
        let p1 = read(&Query { limit: 4, ..q(t0, t0 + 1000) }).unwrap();
        assert_eq!((times(&p1).len(), p1.next), (4, Some(4)));
        fs::rename(audit_path(), d.join(format!("audit.{}.jsonl", stamp(t0 + 300)))).unwrap();
        fs::write(audit_path(), lines(&[sync(t0 + 310)])).unwrap();
        let p2 = read(&Query { limit: 4, after: 4, ..q(t0, t0 + 1000) }).unwrap();
        assert_eq!(times(&p2), [210, 220, 310].map(|x| t0 + x));
        assert_eq!(p2.next, None);
        let small = read(&Query { bytes: 1, ..q(t0, t0 + 1000) }).unwrap();
        assert_eq!((small.entries.len(), small.next), (1, Some(1)), "an entry larger than the limit still gets through");
        let _ = fs::remove_dir_all(d);
    }

    #[test]
    fn a_damaged_rolled_file_is_an_error_and_an_empty_audit_is_not() {
        let d = crate::tests_support::tmp("auditlog-bad");
        assert!(read(&q(0, u64::MAX)).unwrap().entries.is_empty());
        fs::write(d.join("audit.20270115T080000.jsonl.gz"), b"not gzip at all").unwrap();
        assert!(read(&q(0, u64::MAX)).is_err());
        let _ = fs::remove_dir_all(d);
    }
}
