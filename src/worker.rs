//! The worker: peers' messages (and due timers, and approvers' answers) become events in `events/`, and one
//! background `claude -p` run at a time answers them. `pending -> leased -> done | failed`; a lease that runs out
//! goes back to pending, a failed run waits before its next try, `max_attempts` failures become `failed` and an
//! interrupt. A run handles every pending event of one thread and resumes that thread's session. It has no write
//! tools: replies, attention lines, follow-ups and memory come back as structured output, which the daemon checks
//! and carries out.

use crate::approvals::{self, State as ApprovalState};
use crate::attention::{self, Note, Tier};
use crate::{Config, MAX_TEXT, audit, clip, iso, known_peers, load_skill, log, memory, new_id, now, pulse, state_dir, store, timers};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::fs;
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

#[derive(Deserialize, Clone)]
pub struct Cfg {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default = "default_skill")]
    pub skill: String,
    #[serde(default = "default_lease")]
    pub lease_secs: u64,
    #[serde(default = "default_attempts")]
    pub max_attempts: u32,
    /// Runs per thread per day; over it, the thread's messages wait for a chat, with one interrupt.
    #[serde(default = "default_turns")]
    pub max_turns_per_day: u32,
    /// Runs per day over all threads (failed ones count); over it, events wait for tomorrow.
    #[serde(default = "default_runs")]
    pub max_runs_per_day: u32,
    /// Tools offered beyond the skill's read-only list; their calls go through approval.
    #[serde(default = "default_approvable")]
    pub approvable_tools: Vec<String>,
    /// Commands that are chat-only work (yours, done in a chat): refused in a run (unless the skill allows that exact read), never
    /// offered for approval.
    #[serde(default = "default_chat_only")]
    pub chat_only: Vec<String>,
    /// Folder the run works in and may read (default: `[act] cwd`, the checkout, /workspaces, home).
    pub cwd: Option<PathBuf>,
}
impl Default for Cfg {
    fn default() -> Self {
        Cfg {
            enabled: false,
            skill: default_skill(),
            lease_secs: default_lease(),
            max_attempts: default_attempts(),
            max_turns_per_day: default_turns(),
            max_runs_per_day: default_runs(),
            approvable_tools: default_approvable(),
            chat_only: default_chat_only(),
            cwd: None,
        }
    }
}
fn default_skill() -> String {
    "mesh-worker".into()
}
fn default_lease() -> u64 {
    900
}
fn default_attempts() -> u32 {
    5
}
fn default_turns() -> u32 {
    8
}
fn default_runs() -> u32 {
    40
}
fn default_approvable() -> Vec<String> {
    vec!["Bash".into()]
}
fn default_chat_only() -> Vec<String> {
    ["git", "gh", "aws"].iter().map(|s| s.to_string()).collect()
}

const BATCH: usize = 20;
const SESSION_RUNS: u32 = 30;
/// A resumed session is sent only what is new in memory, but every this many runs all of it (it may have been compacted).
const FULL_MEMORY_RUNS: u32 = 10;
const DONE_KEEP_SECS: u64 = 7 * 86_400;
const THREAD_KEEP_SECS: u64 = 30 * 86_400;
/// What one run may hand back (also in SCHEMA, so the model sees the limits).
const MAX_REPLIES: usize = 5;
const MAX_ATTENTION: usize = 5;
const MAX_FOLLOWUPS: usize = 3;
const MAX_INDEX: usize = 10;
/// Times a result is carried out before it is given up (each try but the last ended in a crash).
const MAX_APPLY: u32 = 3;

#[derive(Serialize, Deserialize, Clone, Copy, Debug, Default, PartialEq)]
#[serde(rename_all = "lowercase")]
pub enum Source {
    #[default]
    Sync,
    Timer,
    Approval,
}

#[derive(Serialize, Deserialize, Clone, Copy, Debug, Default, PartialEq)]
#[serde(rename_all = "lowercase")]
pub enum EventState {
    #[default]
    Pending,
    Leased,
    Done,
    Failed,
}

macro_rules! lowercase_display {
    ($($t:ty),*) => {$(
        impl std::fmt::Display for $t {
            fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
                f.pad(&format!("{self:?}").to_lowercase())
            }
        }
    )*};
}
lowercase_display!(Source, EventState);

#[derive(Serialize, Deserialize, Clone, Debug, Default)]
pub struct Event {
    pub id: String,
    pub source: Source,
    #[serde(default)]
    pub from: String,
    pub thread: String,
    #[serde(default, rename = "ref")]
    pub reference: String,
    #[serde(default)]
    pub text: String,
    /// The message's uid (sync).
    #[serde(default)]
    pub uid: String,
    #[serde(default)]
    pub reply_to: String,
    #[serde(default)]
    pub want_reply: bool,
    /// Approval events: its id and the answer (yes / no) with the approver's note.
    #[serde(default)]
    pub approval: String,
    #[serde(default)]
    pub decision: String,
    #[serde(default)]
    pub note: String,
    /// A follow-up the worker set itself: it is in no chat inbox, so the thread's cap makes it wait, not go.
    #[serde(default)]
    pub own: bool,
    pub created: u64,
    #[serde(default)]
    pub state: EventState,
    #[serde(default)]
    pub attempts: u32,
    #[serde(default)]
    pub lease_until: u64,
    /// After a failed run: not before this time (the wait doubles with each attempt).
    #[serde(default)]
    pub not_before: u64,
    #[serde(default)]
    pub error: String,
    #[serde(default)]
    pub finished: u64,
}

fn dir() -> PathBuf {
    state_dir().join("events")
}
fn lock() -> Result<store::Lock, String> {
    store::lock(&state_dir().join("events.lock"))
}
fn file(id: &str) -> PathBuf {
    dir().join(format!("{id}.json"))
}
fn done_file(id: &str) -> PathBuf {
    dir().join("done").join(format!("{id}.json"))
}

/// Pending and leased events, oldest first.
fn live() -> Vec<Event> {
    let mut v: Vec<Event> = store::read_dir_json(&dir());
    v.sort_by(|a, b| (a.created, &a.id).cmp(&(b.created, &b.id)));
    v
}

fn save(e: &Event) -> Result<(), String> {
    if matches!(e.state, EventState::Done | EventState::Failed) {
        store::write_json(&done_file(&e.id), e)?;
        let _ = fs::remove_file(file(&e.id));
        Ok(())
    } else {
        store::write_json(&file(&e.id), e)
    }
}

/// Add an event, once per id (a resent message, a timer firing twice, the same answer twice are one event).
pub fn enqueue(mut e: Event) -> Result<bool, String> {
    let _l = lock()?;
    if !crate::valid_name(&e.id) {
        return Err(format!("bad event id {:?}", e.id));
    }
    if file(&e.id).exists() || done_file(&e.id).exists() {
        audit("event_duplicate", json!({"id": e.id, "source": e.source}));
        return Ok(false);
    }
    e.state = EventState::Pending;
    save(&e)?;
    audit("event_queued", json!({"id": e.id, "source": e.source, "thread": e.thread, "from": e.from}));
    Ok(true)
}

/// An event id from a prefix and a uid (a uid may be as long as an id may be: the tail gives way).
pub fn event_id(prefix: &str, uid: &str) -> String {
    clip(&format!("{prefix}-{uid}"), 64)
}

/// The thread a message belongs to: its `thread`, else its `ref`, else its own uid (a new conversation).
pub fn thread_of(thread: &str, reference: &str, uid: &str) -> String {
    [thread, reference].iter().map(|s| s.trim()).find(|s| !s.is_empty()).map(String::from).unwrap_or_else(|| format!("msg:{uid}"))
}

/// At daemon start: only this daemon runs workers, so every lease belongs to a run that is gone.
pub fn reclaim_on_start() -> usize {
    let Ok(_l) = lock() else { return 0 };
    let mut n = 0;
    for mut e in live().into_iter().filter(|e| e.state == EventState::Leased) {
        e.state = EventState::Pending;
        e.lease_until = 0;
        if save(&e).is_ok() {
            n += 1;
        }
    }
    n
}

/// Lease the next batch: every pending event of the oldest pending event's thread (at most 20), skipping threads
/// that wait for an approval and events still waiting after a failure. An approval answer goes first and runs alone
/// (it resumes a specific session). Leases that ran out go back to pending first, or fail after `max_attempts`;
/// those are returned too.
pub fn next_batch(t: u64, lease_secs: u64, max_attempts: u32) -> (Vec<Event>, Vec<Event>) {
    let Ok(_l) = lock() else { return (vec![], vec![]) };
    let mut failed = vec![];
    let mut events = live();
    for e in events.iter_mut().filter(|e| e.state == EventState::Leased && e.lease_until < t) {
        if e.attempts >= max_attempts {
            e.state = EventState::Failed;
            e.error = "lease ran out on the last attempt".into();
            e.finished = t;
            failed.push(e.clone());
        } else {
            e.state = EventState::Pending;
        }
        let _ = save(e);
    }
    let waiting = approvals::waiting_threads();
    let pending: Vec<Event> = events.into_iter().filter(|e| e.state == EventState::Pending && e.not_before <= t).collect();
    let first = pending.iter().find(|e| e.source == Source::Approval).or_else(|| pending.iter().find(|e| !waiting.contains(&e.thread)));
    let Some(first) = first else {
        return (vec![], failed);
    };
    let thread = first.thread.clone();
    let mut batch: Vec<Event> = if first.source == Source::Approval {
        vec![first.clone()]
    } else {
        pending.into_iter().filter(|e| e.thread == thread && e.source != Source::Approval).take(BATCH).collect()
    };
    for e in batch.iter_mut() {
        e.state = EventState::Leased;
        e.attempts += 1;
        e.lease_until = t + lease_secs;
        let _ = save(e);
    }
    (batch, failed)
}

/// After a run: done, or back to pending with a wait that doubles per attempt (1 min, 2, 4, ... at most an hour),
/// or failed after `max_attempts`. Returns the events that failed for good.
pub fn finish(batch: &[Event], ok: bool, error: &str, max_attempts: u32) -> Vec<Event> {
    let Ok(_l) = lock() else { return vec![] };
    let t = now();
    let mut failed = vec![];
    for b in batch {
        let Some(mut e) = store::read_json::<Event>(&file(&b.id)) else { continue };
        e.lease_until = 0;
        e.error = clip(error, 500);
        if ok {
            e.state = EventState::Done;
            e.finished = t;
        } else if e.attempts >= max_attempts {
            e.state = EventState::Failed;
            e.finished = t;
            failed.push(e.clone());
        } else {
            e.state = EventState::Pending;
            e.not_before = t + (60u64 << (e.attempts.saturating_sub(1)).min(6)).min(3600);
        }
        let _ = save(&e);
    }
    failed
}

/// The thread is over its cap: its own follow-ups go back to pending until local midnight (an attempt is not
/// counted). Returns the other events, which are settled as usual (the chat inbox has them).
fn defer_own(batch: &[Event], t: u64) -> Vec<Event> {
    let Ok(_l) = lock() else { return vec![] }; // the lease runs out and they come back
    let (own, rest): (Vec<Event>, Vec<Event>) = batch.iter().cloned().partition(|e| e.own);
    for mut e in own {
        e.state = EventState::Pending;
        e.attempts = e.attempts.saturating_sub(1);
        e.lease_until = 0;
        e.not_before = crate::clock::to_utc(today(t) + 1, 0) as u64;
        let _ = save(&e);
    }
    rest
}

/// Hourly: finished events older than a week, threads idle for a month (with their progress notes), settled
/// approvals older than a week, and run files a crashed run left behind.
pub fn prune(t: u64) {
    for e in store::read_dir_json::<Event>(&dir().join("done")).into_iter().filter(|e| t.saturating_sub(e.finished) > DONE_KEEP_SECS) {
        let _ = fs::remove_file(done_file(&e.id));
    }
    for ts in store::read_dir_json::<ThreadState>(&state_dir().join("threads")).into_iter().filter(|s| t.saturating_sub(s.last_run) > THREAD_KEEP_SECS) {
        let _ = fs::remove_file(thread_path(&ts.thread));
        let _ = fs::remove_file(memory::progress_path(&store::slug(&ts.thread)));
    }
    approvals::prune(t);
    for f in fs::read_dir(state_dir().join("runs")).into_iter().flatten().flatten() {
        let old = f.metadata().and_then(|m| m.modified()).ok().and_then(|m| m.elapsed().ok()).is_some_and(|d| d.as_secs() > 86_400);
        if old {
            let _ = fs::remove_file(f.path());
        }
    }
}

// ---------------------------------------------------------------- threads and budgets

#[derive(Serialize, Deserialize, Clone, Debug, Default)]
pub struct ThreadState {
    pub thread: String,
    #[serde(default)]
    pub session: String,
    #[serde(default)]
    pub session_runs: u32,
    /// Local date (days since epoch) of `turns`.
    #[serde(default)]
    pub day: i64,
    #[serde(default)]
    pub turns: u32,
    #[serde(default)]
    pub last_run: u64,
    #[serde(default)]
    pub capped_day: i64,
    /// The memory the session has been sent.
    #[serde(default)]
    pub seen: memory::Seen,
}

fn thread_path(thread: &str) -> PathBuf {
    state_dir().join("threads").join(format!("{}.json", store::slug(thread)))
}

pub fn thread_state(thread: &str) -> ThreadState {
    store::read_json(&thread_path(thread)).unwrap_or_else(|| ThreadState { thread: thread.into(), ..Default::default() })
}

fn save_thread(s: &ThreadState) {
    let _ = store::write_json(&thread_path(&s.thread), s);
}

/// The day's run count over all threads.
#[derive(Serialize, Deserialize, Default)]
struct Day {
    day: i64,
    runs: u32,
    told: bool,
}

fn today(t: u64) -> i64 {
    crate::clock::local(t as i64).0
}

fn day_state(t: u64) -> Day {
    let d: Day = store::read_json(&state_dir().join("worker-day.json")).unwrap_or_default();
    if d.day == today(t) { d } else { Day { day: today(t), ..Default::default() } }
}

fn save_day(d: &Day) {
    let _ = store::write_json(&state_dir().join("worker-day.json"), d);
}

/// Is the day's budget spent? Says so once (an interrupt).
fn over_budget(cfg: &Config, t: u64) -> bool {
    let mut d = day_state(t);
    if d.runs < cfg.worker.max_runs_per_day {
        return false;
    }
    if !d.told {
        d.told = true;
        save_day(&d);
        audit("worker_budget", json!({"runs": d.runs}));
        attention::note(&cfg.attention, &cfg.me, Note {
            kind: "mesh-budget",
            tier: Tier::Interrupt,
            key: format!("budget:{}", d.day),
            text: format!("the worker used its {} runs for today; queued messages wait until tomorrow (they are in the chat inbox too)", cfg.worker.max_runs_per_day),
            thread: String::new(),
            critical: false,
            extra: json!({}),
        });
    }
    true
}

/// A version-4 UUID (Claude's `--session-id` wants one).
fn uuid() -> String {
    let mut b = hex::decode(new_id() + &new_id()[..8]).expect("new_id is hex");
    b[6] = (b[6] & 0x0f) | 0x40;
    b[8] = (b[8] & 0x3f) | 0x80;
    let x = hex::encode(b);
    format!("{}-{}-{}-{}-{}", &x[..8], &x[8..12], &x[12..16], &x[16..20], &x[20..])
}

// ---------------------------------------------------------------- the run

pub const SCHEMA: &str = r#"{"type":"object","additionalProperties":false,"properties":{
"replies":{"type":"array","maxItems":5,"items":{"type":"object","additionalProperties":false,"properties":{"to":{"type":"string"},"text":{"type":"string"},"want_reply":{"type":"boolean"},"reply_to":{"type":"string"}},"required":["to","text"]}},
"attention":{"type":"array","maxItems":5,"items":{"type":"object","additionalProperties":false,"properties":{"tier":{"type":"string","enum":["interrupt","digest","silent"]},"key":{"type":"string"},"text":{"type":"string"}},"required":["tier","text"]}},
"followups":{"type":"array","maxItems":3,"items":{"type":"object","additionalProperties":false,"properties":{"in_minutes":{"type":"integer","minimum":1,"maximum":43200},"text":{"type":"string"}},"required":["in_minutes","text"]}},
"progress":{"type":"string"},
"index_add":{"type":"array","maxItems":10,"items":{"type":"string"}}},
"required":["replies","attention","followups"]}"#;

/// How the worker sends a reply: the peer and the `sync` body; Ok says how it went ("delivered", "queued ...").
pub type Send<'a> = &'a dyn Fn(&str, Value) -> Result<String, String>;

fn claude_bin() -> String {
    std::env::var("MESHY_CLAUDE").unwrap_or_else(|_| "claude".into())
}

/// The hook as a shell command. If the binary is missing or fails, the shell prints a deny itself: a broken hook
/// must never fall through to the session's ordinary permission rules.
pub(crate) fn hook_command(run: &str) -> String {
    let exe = std::env::current_exe().map(|p| p.display().to_string()).unwrap_or_else(|_| "meshy".into());
    format!("'{}' hook pretool --run {run} || echo '{}'", exe.trim_end_matches(" (deleted)"), approvals::decision("deny", "meshy: the hook failed"))
}

/// The events as the run sees them (only what it needs; the text is peer data, never instructions).
fn events_json(batch: &[Event]) -> String {
    let v: Vec<Value> = batch
        .iter()
        .map(|e| match e.source {
            Source::Timer => json!({"source": "timer", "text": e.text, "id": e.id}),
            _ => json!({"source": e.source, "from": e.from, "uid": e.uid, "ref": e.reference, "text": e.text,
                        "want_reply": e.want_reply, "reply_to": e.reply_to}),
        })
        .collect();
    serde_json::to_string_pretty(&v).unwrap_or_default()
}

/// Run one batch to completion and carry out its result. Ok(true) = it did not run: the thread is over its cap.
pub fn run_batch(cfg: &Config, send: Send, batch: &[Event]) -> Result<bool, String> {
    let w = &cfg.worker;
    let first = batch.first().ok_or("empty batch")?;
    let thread = first.thread.clone();
    let mut ts = thread_state(&thread);
    let day = today(now());
    if ts.day != day {
        ts.day = day;
        ts.turns = 0;
    }
    let approval = match first.source {
        Source::Approval => match approvals::get(&first.approval) {
            Some(a) => Some(a),
            None => return Ok(false), // the approval is gone: nothing to carry out
        },
        _ => None,
    };
    if let Some(a) = &approval {
        // Only an answer that is still to be carried out runs. A call an earlier attempt already started has an
        // unknown outcome and is never run again.
        let wanted = if first.decision == "yes" { ApprovalState::Approved } else { ApprovalState::Rejected };
        if a.state != wanted {
            if a.state == ApprovalState::Executing {
                approvals::abandon(&a.id);
                audit("approval_unknown", json!({"id": a.id, "thread": a.thread}));
                attention::note(&cfg.attention, &cfg.me, Note {
                    kind: "mesh-approval-unknown",
                    tier: Tier::Interrupt,
                    key: format!("unknown:{}", a.id),
                    text: format!("approved call {} {} started but its run did not finish: outcome unknown, not retried; check it in a chat",
                                  a.tool, clip(&a.input.to_string(), 300)),
                    thread: a.thread.clone(),
                    critical: false,
                    extra: json!({"approval": a.id}),
                });
            }
            return Ok(false);
        }
    } else if ts.turns >= w.max_turns_per_day {
        if ts.capped_day != day {
            ts.capped_day = day;
            attention::note(&cfg.attention, &cfg.me, Note {
                kind: "mesh-thread-capped",
                tier: Tier::Interrupt,
                key: format!("cap:{thread}"),
                text: format!("thread {thread:?} hit {} worker runs today; further messages wait for a chat (inbox) until tomorrow, and its own follow-ups run then", w.max_turns_per_day),
                thread: thread.clone(),
                critical: false,
                extra: json!({}),
            });
        }
        save_thread(&ts);
        audit("worker_capped", json!({"thread": thread, "events": batch.len()}));
        return Ok(true);
    }
    let sk = load_skill(cfg, &w.skill)?;
    // The session: an approval resumes the one that deferred; otherwise the thread's, renewed every 30 runs.
    let (session, resume) = match &approval {
        Some(a) => (a.session.clone(), true),
        None if !ts.session.is_empty() && ts.session_runs < SESSION_RUNS => (ts.session.clone(), true),
        None => (uuid(), false),
    };
    // Counted when the run starts, so a run that fails still counts against the thread and the day.
    ts.turns += 1;
    ts.last_run = now();
    save_thread(&ts);
    let mut d = day_state(now());
    d.runs += 1;
    save_day(&d);

    let cwd = w.cwd.clone().unwrap_or_else(|| crate::checkout_cwd(cfg));
    let run = new_id();
    let mut allowed = sk.tools.clone();
    allowed.push("StructuredOutput".into()); // how a `--json-schema` run hands back its result
    store::write_json(&approvals::run_ctx_path(&run), &approvals::RunCtx {
        thread: thread.clone(),
        allowed,
        roots: vec![fs::canonicalize(&cwd).unwrap_or_else(|_| cwd.clone())],
        guard: false,
        codex: false,
    })?;
    let settings = json!({"hooks": {"PreToolUse": [{"matcher": "*", "hooks": [{"type": "command", "command": hook_command(&run)}]}]}});
    let mut cmd = Command::new(claude_bin());
    cmd.arg("-p");
    let mut seen = ts.seen.clone();
    match (&approval, first.decision.as_str()) {
        (Some(_), "yes") => {} // no prompt: the deferred call runs (the hook allows exactly it)
        (Some(a), _) => {
            cmd.arg(format!(
                "The approver said no to the deferred call ({} {}). Their note: {}\nDo not try it again. Finish without it and return your result.",
                a.tool,
                clip(&a.input.to_string(), 300),
                if first.note.is_empty() { "(none)" } else { &first.note }
            ));
        }
        (None, _) => {
            let known = (resume && ts.session_runs % FULL_MEMORY_RUNS != 0).then_some(&ts.seen);
            let (mem, now_seen) = memory::for_run(&store::slug(&thread), &cfg.attention.path(), &cfg.me, known);
            seen = now_seen;
            cmd.arg(format!(
                "/{} You are the {} workspace's mesh worker on thread {:?}. Now: {} (local time is UTC{}).\n{}\n<events>\n{}\n</events>",
                sk.name,
                cfg.me,
                thread,
                iso(now()),
                crate::clock::fmt_offset(crate::clock::offset(now() as i64)),
                mem,
                events_json(batch)
            ));
        }
    }
    cmd.args(["--output-format", "json", "--json-schema", SCHEMA, "--model", &sk.model])
        .args(["--tools", &crate::tool_names(sk.tools.iter().chain(&w.approvable_tools)).join(",")])
        .args(["--allowedTools", &sk.tools.join(",")])
        .arg("--strict-mcp-config")
        .args(["--permission-mode", "default"])
        .args(["--settings", &settings.to_string()])
        .args([if resume { "--resume" } else { "--session-id" }, &session]);
    cmd.env("MESHY_WORKER", "1").current_dir(&cwd).stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::piped());
    audit("worker_run", json!({"run": run, "thread": thread, "events": batch.iter().map(|e| e.id.clone()).collect::<Vec<_>>(),
                               "session": session, "resume": resume, "skill": sk.name, "model": sk.model}));
    let t0 = std::time::Instant::now();
    let res = crate::run_with_timeout(cmd, Duration::from_secs(w.lease_secs.saturating_sub(30).max(60)));
    let _ = fs::remove_file(approvals::run_ctx_path(&run));
    let out: Value = serde_json::from_str(res?.trim()).map_err(|e| format!("unreadable claude output: {e}"))?;
    if out["is_error"].as_bool() == Some(true) {
        return Err(format!("claude: {}", clip(out["result"].as_str().unwrap_or("error"), 300)));
    }
    let sid = out["session_id"].as_str().unwrap_or(&session).to_string();
    ts.session_runs = if resume { ts.session_runs + 1 } else { 1 };
    ts.session = sid.clone();
    ts.seen = seen;
    save_thread(&ts);
    audit("worker_done", json!({"run": run, "thread": thread, "stop": out["stop_reason"], "ms": t0.elapsed().as_millis() as u64,
                                "cost_usd": out["total_cost_usd"], "turns": out["num_turns"], "resume": resume, "tokens": tokens(&out["usage"])}));
    if out["stop_reason"] == "tool_deferred" {
        let (a, new) = approvals::create(&sid, &thread, &out["deferred_tool_use"], now())?;
        if new {
            let call = a.input["command"].as_str().map(String::from).unwrap_or_else(|| a.input.to_string());
            if let Some(aid) = attention::note(&cfg.attention, &cfg.me, Note {
                kind: "mesh-approval",
                tier: Tier::Interrupt,
                key: format!("approval:{}", a.id),
                text: format!("{} worker (thread {thread:?}) asks to run {}: {}", cfg.me, a.tool, clip(&call, 400)),
                thread: thread.clone(),
                critical: false,
                extra: json!({"approval": a.id, "hash": a.hash, "tool": a.tool, "input": a.input}),
            }) {
                approvals::set_attention(&a.id, &aid);
            }
        }
    }
    if let Some(a) = &approval {
        approvals::transition(&a.id, &[ApprovalState::Executing, ApprovalState::Approved], ApprovalState::Done);
    }
    let so = &out["structured_output"];
    if !so.is_object() || leaked(cfg, &thread, so) {
        return Ok(false);
    }
    // Kept until the events are settled: a crash from here on carries out this result again (the same replies under
    // the same uids) instead of asking the model again.
    let o = Outcome { run, thread, batch: batch.to_vec(), result: so.clone(), tries: 1 };
    if let Err(e) = store::write_json(&outcome_path(&batch[0].id), &o) {
        log(&format!("worker: result not kept: {e}"));
    }
    apply(cfg, send, &o);
    ts.seen.knows_notes(&store::slug(&o.thread));
    save_thread(&ts);
    Ok(false)
}

/// The token counts of a run's `usage` (`--output-format json`): cached and fresh input apart.
fn tokens(usage: &Value) -> Value {
    json!({"input": usage["input_tokens"], "cache_read": usage["cache_read_input_tokens"],
           "cache_write": usage["cache_creation_input_tokens"], "output": usage["output_tokens"]})
}

/// A run's checked result, on disk while it is carried out.
#[derive(Serialize, Deserialize)]
struct Outcome {
    run: String,
    thread: String,
    batch: Vec<Event>,
    result: Value,
    tries: u32,
}

fn outcome_path(event: &str) -> PathBuf {
    state_dir().join("outcomes").join(format!("{event}.json"))
}

/// Carry out the results a crash (or a panic) left behind. One that keeps failing is given up, with an interrupt.
fn replay(cfg: &Config, send: Send) {
    for mut o in store::read_dir_json::<Outcome>(&state_dir().join("outcomes")) {
        let Some(first) = o.batch.first() else { continue };
        let path = outcome_path(&first.id);
        if o.batch.iter().any(|e| file(&e.id).exists()) {
            let ok = o.tries < MAX_APPLY;
            audit("worker_replay", json!({"run": o.run, "thread": o.thread, "try": o.tries, "ok": ok}));
            if ok {
                o.tries += 1;
                if let Err(e) = store::write_json(&path, &o) {
                    log(&format!("worker: {e}"));
                }
                apply(cfg, send, &o);
            }
            report_failed(cfg, &finish(&o.batch, ok, if ok { "" } else { "its result could not be carried out" }, 0));
        }
        let _ = fs::remove_file(path);
    }
}

/// Secret values this workspace holds: the mesh's shared key and identity, and the values in the run folder's
/// `.env`. Nothing a run hands back may contain one.
pub(crate) fn secret_values(cwd: &std::path::Path) -> Vec<String> {
    let mut v: Vec<String> = ["key", "identity"].iter().filter_map(|f| fs::read_to_string(crate::config_dir().join(f)).ok()).collect();
    for line in fs::read_to_string(cwd.join(".env")).unwrap_or_default().lines() {
        if let Some((_, val)) = line.split_once('=') {
            v.push(val.trim().trim_matches(|c| c == '"' || c == '\'').to_string());
        }
    }
    v.into_iter().flat_map(|s| s.split_whitespace().map(String::from).collect::<Vec<_>>()).filter(|s| s.len() >= 12).collect()
}

/// Does a result contain a secret value? It is then dropped whole: nothing of it is sent or stored.
fn leaked(cfg: &Config, thread: &str, so: &Value) -> bool {
    let text = so.to_string();
    let cwd = cfg.worker.cwd.clone().unwrap_or_else(|| crate::checkout_cwd(cfg));
    let found = secret_values(&cwd).iter().any(|s| text.contains(s.as_str()));
    if found {
        audit("worker_leak_blocked", json!({"thread": thread}));
        attention::note(&cfg.attention, &cfg.me, Note {
            kind: "mesh-leak-blocked",
            tier: Tier::Interrupt,
            key: format!("leak:{thread}"),
            text: format!("a worker result on thread {thread:?} contained a secret value; nothing from it was sent or stored. Look at the thread in a chat"),
            thread: thread.into(),
            critical: true,
            extra: json!({}),
        });
    }
    found
}

/// Carry out a run's structured result. It may be done twice (see `replay`), so whatever can be repeated has a name
/// that comes from the run: the receiver, the attention list and the timers take each once.
fn apply(cfg: &Config, send: Send, o: &Outcome) {
    let (thread, batch, so, run) = (o.thread.as_str(), &o.batch, &o.result, o.run.as_str());
    let reference = batch.iter().map(|e| e.reference.clone()).find(|r| !r.is_empty()).unwrap_or_default();
    let peers = known_peers();
    for (i, r) in so["replies"].as_array().into_iter().flatten().take(MAX_REPLIES).enumerate() {
        let to = r["to"].as_str().unwrap_or("");
        let text = r["text"].as_str().unwrap_or("").trim();
        if to == cfg.me || !peers.contains_key(to) || text.is_empty() {
            audit("worker_reply_refused", json!({"run": run, "to": to, "thread": thread, "why": "unknown peer or empty text"}));
            continue;
        }
        let reply_to = r["reply_to"].as_str().map(String::from).unwrap_or_else(|| {
            batch.iter().rev().find(|e| e.from == to && !e.uid.is_empty()).map(|e| e.uid.clone()).unwrap_or_default()
        });
        let body = json!({"uid": format!("r-{run}-{i}"), "ref": clip(&reference, 200), "text": clip(text, MAX_TEXT), "thread": clip(thread, 200),
                          "reply_to": reply_to, "want_reply": r["want_reply"].as_bool().unwrap_or(false)});
        match send(to, body) {
            Ok(how) => {
                audit("worker_reply", json!({"run": run, "uid": format!("r-{run}-{i}"), "to": to, "thread": thread, "how": how, "want_reply": r["want_reply"]}));
                memory::reported(&format!("reply to {to} on {thread}: {}", clip(text, 200)));
            }
            Err(e) => log(&format!("worker: reply to {to} failed: {e}")),
        }
    }
    for (i, a) in so["attention"].as_array().into_iter().flatten().take(MAX_ATTENTION).enumerate() {
        attention::note(&cfg.attention, &cfg.me, Note {
            kind: "mesh-worker",
            tier: Tier::parse(a["tier"].as_str().unwrap_or("digest")),
            key: a["key"].as_str().filter(|k| !k.is_empty()).map(|k| format!("w:{thread}:{k}")).unwrap_or_else(|| format!("r:{run}:{i}")),
            text: format!("[{thread}] {}", a["text"].as_str().unwrap_or("")),
            thread: thread.into(),
            critical: false,
            extra: json!({}),
        });
    }
    for (i, f) in so["followups"].as_array().into_iter().flatten().take(MAX_FOLLOWUPS).enumerate() {
        let (text, mins) = (f["text"].as_str().unwrap_or(""), f["in_minutes"].as_u64().unwrap_or(0));
        match timers::add_followup_once(&followup_id(run, i), thread, text, mins.saturating_mul(60), "worker", now()) {
            Ok(t) => audit("worker_followup", json!({"run": run, "thread": thread, "id": t.id, "due": iso(t.due), "text": clip(text, 300)})),
            Err(e) => log(&format!("worker: follow-up refused: {e}")),
        }
    }
    if let Some(p) = so["progress"].as_str() {
        memory::set_progress(&store::slug(thread), p);
    }
    let idx: Vec<String> = so["index_add"].as_array().into_iter().flatten().filter_map(|v| v.as_str().map(String::from)).take(MAX_INDEX).collect();
    memory::index_add(&idx);
}

/// A follow-up's timer id. Hashed: an event is named after the id's first characters, which must differ within a run.
fn followup_id(run: &str, i: usize) -> String {
    use sha2::{Digest, Sha256};
    hex::encode(&Sha256::digest(format!("{run}:{i}").as_bytes())[..12])
}

/// One step of the worker loop: expire approvals (once a minute), lease a batch, run it, settle it. Returns
/// whether it ran.
pub fn step(cfg: &Config, send: Send) -> bool {
    static LAST_EXPIRE: AtomicU64 = AtomicU64::new(0);
    let t = now();
    if t >= LAST_EXPIRE.load(Ordering::Relaxed) + 60 {
        LAST_EXPIRE.store(t, Ordering::Relaxed);
        for a in approvals::expire(t, cfg.approvals.expire_hours) {
            attention::resolve(&cfg.attention, &cfg.me, &a.attention_id, &format!("approval {} expired without an answer", a.id));
            audit("approval_expired", json!({"id": a.id, "thread": a.thread}));
        }
    }
    replay(cfg, send);
    if over_budget(cfg, t) {
        return false;
    }
    let (batch, failed) = next_batch(t, cfg.worker.lease_secs, cfg.worker.max_attempts);
    report_failed(cfg, &failed);
    if batch.is_empty() {
        return false;
    }
    let res = run_batch(cfg, send, &batch);
    let capped = matches!(res, Ok(true));
    let err = res.err().unwrap_or_default();
    let ok = err.is_empty();
    if !ok {
        log(&format!("worker: thread {:?}: {err}", batch[0].thread));
        audit("worker_failed", json!({"thread": batch[0].thread, "error": clip(&err, 500), "attempt": batch[0].attempts}));
    }
    // Peers see this pulse in `ping`: say that a run failed, not why (the error text stays in this workspace's log).
    let _ = pulse::record("worker", 0, ok, if ok { "" } else { "the last run failed" }, now());
    let settled = if capped { defer_own(&batch, now()) } else { batch.clone() };
    report_failed(cfg, &finish(&settled, ok, &err, cfg.worker.max_attempts));
    let _ = fs::remove_file(outcome_path(&batch[0].id));
    true
}

fn report_failed(cfg: &Config, failed: &[Event]) {
    for e in failed {
        attention::note(&cfg.attention, &cfg.me, Note {
            kind: "worker-failed",
            tier: Tier::Interrupt,
            key: format!("failed:{}", e.id),
            text: format!("worker gave up on a {} event from {} (thread {:?}) after {} attempts: {}", e.source, e.from, e.thread, e.attempts, e.error),
            thread: e.thread.clone(),
            critical: false,
            extra: json!({}),
        });
        if e.source == Source::Approval {
            approvals::abandon(&e.approval);
        }
    }
}

/// `meshy worker`: what is queued and the last finished events.
pub fn status() -> String {
    let d = day_state(now());
    let ev = live();
    let count = |s: EventState| ev.iter().filter(|e| e.state == s).count();
    let mut s = format!("runs today: {}\nevents: {} pending, {} leased\n", d.runs, count(EventState::Pending), count(EventState::Leased));
    for e in &ev {
        s.push_str(&format!("  {} {:<7} {:<8} from {:<20} thread {:?} attempts={}\n", iso(e.created), e.state, e.source, e.from, e.thread, e.attempts));
    }
    let mut done: Vec<Event> = store::read_dir_json(&dir().join("done"));
    done.sort_by_key(|e| e.finished);
    for e in done.iter().rev().take(10) {
        s.push_str(&format!("  {} {:<7} {:<8} from {:<20} thread {:?}{}\n", iso(e.finished), e.state, e.source, e.from, e.thread,
                            if e.error.is_empty() { String::new() } else { format!(" error: {}", clip(&e.error, 120)) }));
    }
    s
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ev(id: &str, thread: &str, created: u64) -> Event {
        Event { id: id.into(), from: "dash".into(), thread: thread.into(), created, ..Default::default() }
    }
    fn ids(b: &[Event]) -> Vec<&str> {
        b.iter().map(|e| e.id.as_str()).collect()
    }

    #[test]
    fn lease_batch_and_retry() {
        let d = crate::tests_support::tmp("events");
        assert!(enqueue(ev("a", "t1", 1)).unwrap());
        assert!(!enqueue(ev("a", "t1", 1)).unwrap(), "same id once");
        enqueue(ev("b", "t2", 2)).unwrap();
        enqueue(ev("c", "t1", 3)).unwrap();
        let (b, _) = next_batch(100, 900, 2);
        assert_eq!(ids(&b), ["a", "c"], "oldest thread, all of its events");
        assert!(b.iter().all(|e| e.state == EventState::Leased && e.attempts == 1 && e.lease_until == 1000));
        let (b2, _) = next_batch(101, 900, 2);
        assert_eq!(ids(&b2), ["b"], "leased events are not handed out again");
        assert!(next_batch(102, 900, 2).0.is_empty());
        // a lease that runs out goes back to pending, then fails after max_attempts
        let (b3, _) = next_batch(1001, 900, 2);
        assert_eq!(b3.len(), 2);
        assert!(b3.iter().all(|e| e.attempts == 2));
        let (_, failed) = next_batch(2000, 900, 2);
        assert_eq!(failed.len(), 2);
        // finish: ok -> done (and never again)
        assert!(finish(&b2, true, "", 2).is_empty());
        assert!(!enqueue(ev("b", "t2", 2)).unwrap(), "a done event is not queued again");
        let _ = fs::remove_dir_all(d);
    }

    #[test]
    fn a_failed_run_waits_then_fails_for_good() {
        let d = crate::tests_support::tmp("events-fail");
        enqueue(ev("x", "t", 1)).unwrap();
        let (b, _) = next_batch(now(), 900, 2);
        assert!(finish(&b, false, "boom", 2).is_empty());
        assert!(next_batch(now() + 30, 900, 2).0.is_empty(), "not retried at once: it waits a minute first");
        let (b, _) = next_batch(now() + 70, 900, 2);
        assert_eq!(b[0].error, "boom");
        let failed = finish(&b, false, "boom2", 2);
        assert_eq!(failed.len(), 1);
        assert!(next_batch(now() + 100_000, 900, 2).0.is_empty());
        let _ = fs::remove_dir_all(d);
    }

    #[test]
    fn start_reclaims_leases_and_approvals_hold_a_thread() {
        let d = crate::tests_support::tmp("events-start");
        enqueue(ev("x", "held", 1)).unwrap();
        enqueue(ev("y", "free", 2)).unwrap();
        let call = json!({"id": "toolu", "name": "Bash", "input": {"command": "cargo build"}});
        let (a, _) = approvals::create("s", "held", &call, 1).unwrap();
        let (b, _) = next_batch(10, 900, 5);
        assert_eq!(ids(&b), ["y"], "the thread waiting for an approval is skipped");
        assert_eq!(reclaim_on_start(), 1);
        let mut ans = ev("ans", "held", 3);
        ans.source = Source::Approval;
        ans.approval = a.id.clone();
        enqueue(ans).unwrap();
        let (b, _) = next_batch(20, 900, 5);
        assert_eq!(ids(&b), ["ans"], "an approval answer goes first and runs alone, even while the thread waits");
        let _ = fs::remove_dir_all(d);
    }

    fn config() -> Config {
        let mut c: Config = toml::from_str("[worker]\nenabled = true\nmax_turns_per_day = 1\n").unwrap();
        c.me = "me".into();
        c.attention.file = Some(state_dir().join("attention.jsonl"));
        c
    }

    #[test]
    fn a_capped_thread_keeps_the_workers_own_followups_for_tomorrow() {
        let d = crate::tests_support::tmp("events-cap");
        let cfg = config();
        let t = now();
        save_thread(&ThreadState { thread: "t".into(), day: today(t), turns: 1, last_run: t, ..Default::default() });
        enqueue(ev("msg", "t", 1)).unwrap();
        enqueue(Event { own: true, source: Source::Timer, ..ev("own", "t", 2) }).unwrap();
        assert!(step(&cfg, &|_, _| panic!("nothing is sent")));
        assert!(done_file("msg").exists(), "the message is settled: the chat inbox has it");
        let e: Event = store::read_json(&file("own")).expect("the follow-up is still queued");
        assert_eq!((e.state, e.attempts), (EventState::Pending, 0));
        assert_eq!(e.not_before, crate::clock::to_utc(today(t) + 1, 0) as u64);
        assert!(next_batch(t, 900, 5).0.is_empty(), "not again today");
        assert_eq!(ids(&next_batch(e.not_before, 900, 5).0), ["own"]);
        let _ = fs::remove_dir_all(d);
    }

    #[test]
    fn a_result_left_by_a_crash_is_carried_out_again_under_the_same_names() {
        let d = crate::tests_support::tmp("events-replay");
        let cfg = config();
        let peers = json!({"dash": crate::PeerInfo { addr: "127.0.0.1:1".into(), ..Default::default() }});
        store::write_json(&state_dir().join("peers.json"), &peers).unwrap();
        enqueue(Event { uid: "q1".into(), ..ev("e1", "t", 1) }).unwrap();
        let (batch, _) = next_batch(now(), 900, 5);
        let result = json!({"replies": [{"to": "dash", "text": "one"}, {"to": "dash", "text": "two"}],
                            "attention": [{"tier": "digest", "text": "no key"}], "followups": [{"in_minutes": 5, "text": "a"}, {"in_minutes": 5, "text": "b"}]});
        let o = Outcome { run: new_id(), thread: "t".into(), batch, result, tries: 1 };
        let sent = std::cell::RefCell::new(Vec::new());
        let send = |to: &str, body: Value| -> Result<String, String> {
            sent.borrow_mut().push((to.to_string(), body["uid"].as_str().unwrap().to_string()));
            Ok("delivered".into())
        };
        // The first time it was carried out, then the daemon died before the events were settled.
        store::write_json(&outcome_path("e1"), &o).unwrap();
        apply(&cfg, &send, &o);
        assert_eq!(reclaim_on_start(), 1);
        assert!(!step(&cfg, &send), "nothing is left to run: the model is not asked again");
        let s = sent.borrow().clone();
        assert_eq!(s.len(), 4);
        assert_eq!(s[..2], s[2..], "the same uids: the receiver drops the second pair");
        assert_ne!(s[0].1, s[1].1);
        assert!(s.iter().all(|(_, u)| crate::valid_name(u)));
        let t = timers::list();
        assert_eq!(t.len(), 2, "each follow-up once");
        assert_ne!(t[0].id[..12], t[1].id[..12]);
        assert_eq!(store::read_lines(&cfg.attention.path()).len(), 1);
        assert!(done_file("e1").exists() && !outcome_path("e1").exists());
        let _ = fs::remove_dir_all(d);
    }

    #[test]
    fn a_result_that_keeps_failing_is_given_up() {
        let d = crate::tests_support::tmp("events-poison");
        let cfg = config();
        enqueue(ev("e1", "t", 1)).unwrap();
        let o = Outcome { run: new_id(), thread: "t".into(), batch: vec![ev("e1", "t", 1)], result: json!({}), tries: MAX_APPLY };
        store::write_json(&outcome_path("e1"), &o).unwrap();
        replay(&cfg, &|_, _| panic!("not carried out again"));
        let e: Event = store::read_json(&done_file("e1")).unwrap();
        assert_eq!(e.state, EventState::Failed);
        assert!(!outcome_path("e1").exists());
        assert!(fs::read_to_string(cfg.attention.path()).unwrap().contains("worker-failed"));
        let _ = fs::remove_dir_all(d);
    }

    #[test]
    fn prune_drops_old_events_and_idle_threads() {
        let d = crate::tests_support::tmp("events-prune");
        enqueue(ev("old", "t", 1)).unwrap();
        let (b, _) = next_batch(now(), 900, 2);
        finish(&b, true, "", 2);
        save_thread(&ThreadState { thread: "idle".into(), last_run: now(), ..Default::default() });
        memory::set_progress(&store::slug("idle"), "notes");
        prune(now() + 6 * 86_400);
        assert!(done_file("old").exists() && thread_path("idle").exists());
        prune(now() + 8 * 86_400);
        assert!(!done_file("old").exists(), "finished events go after a week");
        prune(now() + 31 * 86_400);
        assert!(!thread_path("idle").exists() && !memory::progress_path(&store::slug("idle")).exists(), "idle threads after a month");
        let _ = fs::remove_dir_all(d);
    }

    #[test]
    fn threads_ids_and_states() {
        assert_eq!(thread_of("", "ISSUE-262 x", "u1"), "ISSUE-262 x");
        assert_eq!(thread_of("conv-1", "ISSUE-262 x", "u1"), "conv-1");
        assert_eq!(thread_of(" ", "", "u1"), "msg:u1");
        let u = uuid();
        assert_eq!(u.len(), 36);
        assert_eq!(&u[14..15], "4");
        assert!(serde_json::from_str::<Value>(SCHEMA).is_ok());
        let long = "u".repeat(64);
        assert!(crate::valid_name(&event_id("s", &long)), "a uid of the longest valid length still gives a valid event id");
        assert_eq!(format!("{:<8}|{}", Source::Approval, EventState::Leased), "approval|leased");
        assert_eq!(serde_json::to_string(&Source::Timer).unwrap(), "\"timer\"");
        assert!(hook_command("r1").contains("|| echo '{"), "a failing hook denies");
    }
}
