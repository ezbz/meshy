//! Permissions for worker runs: the `PreToolUse` hook (`meshy hook pretool --run <id>`) and the approvals it
//! creates. Each tool call is one of:
//! - never: a secret path, whatever the tool: denied;
//! - pass: a call the skill allows (`Read`, `Bash(git log:*)` with no shell operators): no decision, Claude's own
//!   rules apply. What counts as a read is the skill's knowledge, not the daemon's;
//! - never: chat-only work (commands in `[worker] chat_only`: git, gh, aws, ...), network tools, the
//!   mesh's own writes, web access, subagents: denied, with a "needs a chat" line on the attention list;
//! - gate: everything else. Allowed only when an approver approved exactly this call (same session, same SHA-256 of tool
//!   and input); otherwise deferred: the run ends, the daemon files an approval, an approver answers with `approve`.
//!   An approved call is marked `executing` before it runs; one that never reports back becomes `unknown` and is
//!   never run again.
//!
//! The never-list is a guard rail for the obvious cases; the gate is the boundary (a disguised command still needs
//! an approver's yes, and the approver sees the exact command).

use crate::{new_id, state_dir, store};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::fs;
use std::path::PathBuf;

#[derive(Deserialize, Clone)]
pub struct Cfg {
    /// Who may answer: caller name -> its public key (64 hex, what `meshy identity` prints there). The key is
    /// given here, not learned on first contact: whoever first claims the name must not become the approver.
    #[serde(default)]
    pub approvers: std::collections::BTreeMap<String, String>,
    #[serde(default = "default_expire")]
    pub expire_hours: u64,
}
impl Default for Cfg {
    fn default() -> Self {
        Cfg { approvers: Default::default(), expire_hours: default_expire() }
    }
}
fn default_expire() -> u64 {
    24
}

#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq)]
#[serde(rename_all = "lowercase")]
pub enum State {
    Pending,
    Approved,
    Rejected,
    Expired,
    Executing,
    Done,
    Unknown,
}
impl State {
    /// Nothing more happens to it.
    fn is_final(self) -> bool {
        matches!(self, State::Rejected | State::Expired | State::Done | State::Unknown)
    }
}
impl std::fmt::Display for State {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        f.pad(&format!("{self:?}").to_lowercase())
    }
}

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct Approval {
    pub id: String,
    pub hash: String,
    pub session: String,
    pub tool_use_id: String,
    pub thread: String,
    pub tool: String,
    pub input: Value,
    pub state: State,
    pub created: u64,
    #[serde(default)]
    pub decided: u64,
    #[serde(default)]
    pub decided_by: String,
    #[serde(default)]
    pub note: String,
    /// The attention line announcing it (resolved when it is decided).
    #[serde(default)]
    pub attention_id: String,
}

pub fn call_hash(tool: &str, input: &Value) -> String {
    // serde_json's Map is sorted (no preserve_order), so this is canonical.
    hex::encode(Sha256::digest(format!("{tool}\n{input}").as_bytes()))
}

fn dir() -> PathBuf {
    state_dir().join("approvals")
}
fn lock() -> Result<store::Lock, String> {
    store::lock(&state_dir().join("approvals.lock"))
}
fn file(id: &str) -> PathBuf {
    dir().join(format!("{id}.json"))
}

pub fn list() -> Vec<Approval> {
    let mut v: Vec<Approval> = store::read_dir_json(&dir());
    v.sort_by_key(|a| a.created);
    v
}

fn past_due(a: &Approval, t: u64, hours: u64) -> bool {
    t > a.created + hours * 3600
}

pub fn get(id: &str) -> Option<Approval> {
    if !crate::valid_name(id) {
        return None;
    }
    store::read_json(&file(id))
}

fn save(a: &Approval) -> Result<(), String> {
    store::write_json(&file(&a.id), a)
}

/// File an approval for a deferred call (`deferred_tool_use` from the run's result). The same call in the same
/// session gives the same pending approval.
pub fn create(session: &str, thread: &str, deferred: &Value, t: u64) -> Result<(Approval, bool), String> {
    let tool = deferred["name"].as_str().unwrap_or("").to_string();
    let input = deferred["input"].clone();
    let hash = call_hash(&tool, &input);
    let _l = lock()?;
    if let Some(a) = list().into_iter().find(|a| a.session == session && a.hash == hash && a.state == State::Pending) {
        return Ok((a, false));
    }
    let a = Approval {
        id: new_id()[..16].to_string(),
        hash,
        session: session.into(),
        tool_use_id: deferred["id"].as_str().unwrap_or("").into(),
        thread: thread.into(),
        tool,
        input,
        state: State::Pending,
        created: t,
        decided: 0,
        decided_by: String::new(),
        note: String::new(),
        attention_id: String::new(),
    };
    save(&a)?;
    Ok((a, true))
}

pub fn set_attention(id: &str, attention_id: &str) {
    let Ok(_l) = lock() else { return };
    if let Some(mut a) = get(id) {
        a.attention_id = attention_id.into();
        let _ = save(&a);
    }
}

/// An approver's answer. Only a pending, unexpired approval whose hash matches takes it.
pub fn answer(id: &str, hash: &str, yes: bool, note: &str, by: &str, t: u64, expire_hours: u64) -> Result<Approval, String> {
    let _l = lock()?;
    let mut a = get(id).ok_or_else(|| format!("no approval {id:?}"))?;
    if a.hash != hash {
        return Err("hash does not match this approval's call".into());
    }
    if a.state != State::Pending {
        return Err(format!("approval {id} is {}, not pending", a.state));
    }
    if past_due(&a, t, expire_hours) {
        a.state = State::Expired;
        save(&a)?;
        return Err(format!("approval {id} expired"));
    }
    a.state = if yes { State::Approved } else { State::Rejected };
    a.decided = t;
    a.decided_by = by.into();
    a.note = crate::clip(note, 1000);
    save(&a)?;
    Ok(a)
}

/// Move an approval from one state to another; false when it was not in `from`.
pub fn transition(id: &str, from: &[State], to: State) -> bool {
    let Ok(_l) = lock() else { return false };
    match get(id) {
        Some(mut a) if from.contains(&a.state) => {
            a.state = to;
            save(&a).is_ok()
        }
        _ => false,
    }
}

/// Every approval that `pick` selects moves to `to`; the moved ones are returned.
fn move_all(pick: impl Fn(&Approval) -> bool, to: State) -> Vec<Approval> {
    let Ok(_l) = lock() else { return vec![] };
    let mut out = vec![];
    for mut a in list().into_iter().filter(|a| pick(a)) {
        a.state = to;
        if save(&a).is_ok() {
            out.push(a);
        }
    }
    out
}

/// Pending approvals past their time become `expired`; returned so the caller can say so and release the thread.
pub fn expire(t: u64, hours: u64) -> Vec<Approval> {
    move_all(|a| a.state == State::Pending && past_due(a, t, hours), State::Expired)
}

/// At daemon start: a call marked `executing` may or may not have happened. It becomes `unknown`, never retried.
pub fn on_start() -> Vec<Approval> {
    move_all(|a| a.state == State::Executing, State::Unknown)
}

/// The answer's run failed for good: a call that started has an unknown outcome; one that never started is dropped
/// (which releases its thread).
pub fn abandon(id: &str) {
    if !transition(id, &[State::Executing], State::Unknown) {
        transition(id, &[State::Approved], State::Expired);
    }
}

/// Threads that wait: one of their approvals is pending, or approved but not yet run. A new prompt into the session
/// would cancel the deferred call, so nothing else runs on the thread until the answer has been carried out (or the
/// approval expires).
pub fn waiting_threads() -> std::collections::HashSet<String> {
    list().into_iter().filter(|a| matches!(a.state, State::Pending | State::Approved)).map(|a| a.thread).collect()
}

/// Settled approvals are kept a week (a record of what was decided), then deleted.
pub fn prune(t: u64) {
    let Ok(_l) = lock() else { return };
    for a in list().into_iter().filter(|a| a.state.is_final() && t.saturating_sub(a.created.max(a.decided)) > 7 * 86_400) {
        let _ = fs::remove_file(file(&a.id));
    }
}

// ---------------------------------------------------------------- classification

#[derive(Debug, PartialEq)]
pub enum Class {
    Pass,
    Never(String),
    Gate,
}

/// Text marks of secrets in a shell command.
const SECRET_MARKS: [&str; 9] = [".env", "credentials", ".config/meshy", ".claude.json", ".aws", ".ssh", "id_rsa", ".netrc", ".git-credentials"];
/// The input fields that name the path a file tool acts on.
const PATH_FIELDS: [&str; 3] = ["file_path", "path", "notebook_path"];
const NET_TOOLS: [&str; 10] = ["curl", "wget", "nc", "ncat", "ssh", "scp", "sftp", "rsync", "telnet", "ftp"];
const MESH_WRITES: [&str; 13] = ["act", "sync", "trust", "setkey", "keygen", "timer", "pulse", "inbox", "serve", "start", "autostart", "init", "hook"];
const INTERPRETERS: [&str; 9] = ["python", "python3", "bash", "sh", "zsh", "node", "perl", "ruby", "xargs"];
/// Words in front of the real command: skipped (with their flags) to find it.
const WRAPPERS: [&str; 8] = ["sudo", "env", "command", "exec", "nohup", "time", "poetry", "uv"];
/// Flags that turn a read command into a write or an arbitrary read (`git log --output=f`, `git diff --no-index`).
const UNSAFE_FLAGS: [&str; 7] = ["--output", "--no-index", "--ext-diff", "--textconv", "--exec", "--open-files-in-pager", "--upload-pack"];

/// What a run may do without asking: the skill's tool list (plus the run's own result tool), the chat-only
/// commands (`[worker] chat_only`), and the folders its file tools may read (the run's working folder).
pub struct Policy<'a> {
    pub allowed: &'a [String],
    pub chat_only: &'a [String],
    pub roots: &'a [PathBuf],
}

fn mentions_secret(s: &str) -> Option<&'static str> {
    SECRET_MARKS.iter().find(|m| {
        if **m == ".env" {
            // `.env`, `.env.local`, `/x/.env`; not words such as `environment`
            s.match_indices(".env").any(|(i, _)| {
                let before_ok = i == 0 || matches!(s.as_bytes()[i - 1], b'/' | b' ' | b'"' | b'\'' | b'=' | b'\t' | b'\n' | b':');
                let after = s.as_bytes().get(i + 4).copied();
                before_ok && matches!(after, None | Some(b'.' | b' ' | b'"' | b'\'' | b'/' | b'\n' | b'\t' | b';' | b')'))
            })
        } else {
            s.contains(*m)
        }
    }).copied()
}

/// A path as the tool will open it: `~` and relative paths resolved, `.` and `..` folded, symlinks followed.
fn resolve_path(p: &str, roots: &[PathBuf]) -> PathBuf {
    let raw = if p == "~" || p.starts_with("~/") {
        crate::home().join(p.trim_start_matches('~').trim_start_matches('/'))
    } else if std::path::Path::new(p).is_absolute() {
        PathBuf::from(p)
    } else {
        roots.first().cloned().unwrap_or_default().join(p)
    };
    let mut out = PathBuf::new();
    for c in raw.components() {
        match c {
            std::path::Component::ParentDir => {
                out.pop();
            }
            std::path::Component::CurDir => {}
            other => out.push(other),
        }
    }
    fs::canonicalize(&out).unwrap_or(out)
}

/// Why a file tool may not open this path, if it may not: outside the run's folders, or a secret by its name.
fn path_refusal(p: &str, roots: &[PathBuf]) -> Option<String> {
    if p.starts_with('~') && p != "~" && !p.starts_with("~/") {
        return Some(format!("{p}: the shell expands ~name, ~+ and ~- to other folders"));
    }
    let r = resolve_path(p, roots);
    if !roots.iter().any(|root| r.starts_with(root)) {
        return Some(format!("{} is outside the run's folders", r.display()));
    }
    r.components().filter_map(|c| c.as_os_str().to_str()).find(|c| {
        *c == ".env" || c.starts_with(".env.") || c.contains("credentials") || c.starts_with("id_rsa") || c.starts_with("id_ed25519")
            || matches!(*c, ".aws" | ".ssh" | ".netrc" | ".git-credentials" | ".config" | ".claude.json" | ".gnupg" | ".docker")
    }).map(|c| format!("touches a secret path ({c})"))
}

/// Shell operators that make a command more than one plain command.
fn has_operators(cmd: &str) -> bool {
    ["&&", "||", ";", "|", "&", "`", "$(", ">", "<", "\n"].iter().any(|o| cmd.contains(o))
}

/// `/usr/bin/git` -> `git`, `scripts/cloud_proxy.py` -> `cloud_proxy`.
fn stem(w: &str) -> &str {
    let base = w.rsplit('/').next().unwrap_or(w);
    base.split('.').next().filter(|s| !s.is_empty()).unwrap_or(base)
}

/// The plain commands inside a shell line (split on operators, `$(`, backquotes), each as its words with what
/// stands in front of the real command removed: `VAR=x`, wrappers (`sudo -E`, `/usr/bin/env`, `poetry run`),
/// `timeout N`.
fn segments(cmd: &str) -> Vec<Vec<String>> {
    let mut s = cmd.to_string();
    for op in ["&&", "||", "$(", "`", ";", "|", "&", "\n", "(", ")"] {
        s = s.replace(op, "\u{1}");
    }
    s.split('\u{1}')
        .map(|seg| {
            let words: Vec<String> = seg.split_whitespace().map(|w| w.trim_matches(|c| c == '"' || c == '\'').to_string()).collect();
            let mut i = 0;
            while i < words.len() {
                let w = words[i].as_str();
                if w.contains('=') && !w.starts_with('-') {
                    i += 1;
                } else if WRAPPERS.contains(&stem(w)) {
                    i += 1;
                    while i < words.len() && (words[i].starts_with('-') || words[i] == "run") {
                        i += 1;
                    }
                } else if w == "timeout" {
                    i += 2;
                } else {
                    break;
                }
            }
            words[i.min(words.len())..].to_vec()
        })
        .filter(|w| !w.is_empty())
        .collect()
}

/// Why a plain command is refused in a worker run, if it is: the chat-only commands (by name, also as an
/// interpreter's script), the mesh's own writes, network tools.
fn never_reason(words: &[String], chat_only: &[String]) -> Option<String> {
    let first = stem(&words[0]);
    let script = INTERPRETERS.contains(&first);
    if let Some(c) = chat_only.iter().find(|c| first == c.as_str() || script && words[1..].iter().any(|w| stem(w) == c.as_str())) {
        return Some(format!("{c}: chat-only work, it happens in a chat"));
    }
    if first == "meshy" {
        let sub = words[1..].iter().map(String::as_str).find(|w| !w.starts_with('-')).unwrap_or("");
        return MESH_WRITES.contains(&sub).then(|| format!("{first} {sub}: the worker acts only through its structured result"));
    }
    NET_TOOLS.contains(&first).then(|| format!("{first}: no network tools in a worker run"))
}

/// A skill-allowed command still passes only as a plain read inside the run's folders: no shell operators, no flag
/// that writes or reads elsewhere, no path outside the folders.
fn plain_read(cmd: &str, roots: &[PathBuf]) -> bool {
    !has_operators(cmd)
        && cmd.split_whitespace().all(|w| {
            let w = w.trim_matches(|c| c == '"' || c == '\'');
            let value = w.rsplit('=').next().unwrap_or(w);
            let pathlike = value.starts_with('/') || value.starts_with('~') || value.split('/').any(|c| c == "..");
            !UNSAFE_FLAGS.iter().any(|f| w.starts_with(f)) && !(pathlike && path_refusal(value, roots).is_some())
        })
}

/// Does a skill entry allow this call? `Read`, `Bash(git log:*)` (prefix), `Bash(git status)` (exact).
fn allowed_by(entry: &str, tool: &str, input: &Value, roots: &[PathBuf]) -> bool {
    let entry = entry.trim();
    match entry.split_once('(') {
        None => entry == tool && tool != "Bash",
        Some((name, pat)) => {
            if name.trim() != tool || tool != "Bash" {
                return false;
            }
            let cmd = input["command"].as_str().unwrap_or("").trim();
            let pat = pat.trim_end_matches(')');
            plain_read(cmd, roots)
                && match pat.strip_suffix(":*") {
                    Some(prefix) => cmd == prefix || cmd.starts_with(&format!("{prefix} ")),
                    None => cmd == pat,
                }
        }
    }
}

/// Names in a Grep's `glob` filter that select secret files (`**/.env*`, `*credentials*`, `.ssh/*`).
const SECRET_GLOB_MARKS: [&str; 12] =
    [".env", "credentials", "id_rsa", "id_ed25519", ".ssh", ".aws", ".netrc", ".git-credentials", ".gnupg", ".docker", ".claude.json", ".config"];

/// Why a call reaches a secret or leaves the run's folders, if it does, whatever the tool: a file tool's path (a
/// Glob's pattern is one too), a Grep's `glob` filter, a command's text. Every run checks this first: the worker's,
/// and the guarded `ask` and `act claude` runs.
pub fn secret_refusal(tool: &str, input: &Value, roots: &[PathBuf]) -> Option<String> {
    let paths = PATH_FIELDS.iter().filter_map(|f| input[*f].as_str()).chain(input["pattern"].as_str().filter(|_| tool == "Glob"));
    if let Some(why) = paths.filter_map(|path| path_refusal(path, roots)).next() {
        return Some(why);
    }
    // A Grep's `glob` filter and a Glob's pattern select files by name, wildcards and all.
    if let Some(g) = input["glob"].as_str().or(input["pattern"].as_str().filter(|_| tool == "Glob")) {
        let lower = g.to_lowercase();
        if let Some(m) = SECRET_GLOB_MARKS.iter().find(|m| lower.contains(**m)) {
            return Some(format!("its glob selects secret files ({m})"));
        }
    }
    input["command"].as_str().and_then(mentions_secret).map(|m| format!("touches a secret path ({m})"))
}

pub fn classify(tool: &str, input: &Value, p: &Policy) -> Class {
    // Secrets first, whatever the tool.
    if let Some(why) = secret_refusal(tool, input, p.roots) {
        return Class::Never(why);
    }
    if p.allowed.iter().any(|e| allowed_by(e, tool, input, p.roots)) {
        return Class::Pass;
    }
    match tool {
        "WebFetch" | "WebSearch" => Class::Never("no web access in a worker run".into()),
        "Agent" | "Task" => Class::Never("no subagents in a worker run".into()),
        "Bash" => segments(input["command"].as_str().unwrap_or(""))
            .iter()
            .find_map(|words| never_reason(words, p.chat_only))
            .map(Class::Never)
            .unwrap_or(Class::Gate),
        _ => Class::Gate,
    }
}

// ---------------------------------------------------------------- codex reads

/// A word of a shell command, quotes removed. `glob`: it has a wildcard outside quotes (the shell would expand it).
#[derive(Debug)]
struct Word {
    text: String,
    glob: bool,
}

/// A shell line as plain commands (split on `|`, `||`, `&&`, `;`), or why it is not one meshy can read. Refused
/// outside single quotes: `$` and backquotes (expansions), `\`; outside any quotes: redirections, subshells, braces
/// (`{a,b}` expands), a lone `&`, `!`. A newline anywhere.
fn shell_words(cmd: &str) -> Result<Vec<Vec<Word>>, String> {
    let (mut segs, mut words, mut cur) = (vec![], vec![], None::<Word>);
    let mut chars = cmd.chars().peekable();
    let (mut single, mut double) = (false, false);
    let end_word = |words: &mut Vec<Word>, cur: &mut Option<Word>| {
        if let Some(w) = cur.take() {
            words.push(w);
        }
    };
    while let Some(c) = chars.next() {
        if c == '\n' || c == '\r' {
            return Err("a line break".into());
        }
        if single {
            if c == '\'' {
                single = false;
            } else {
                cur.get_or_insert(Word { text: String::new(), glob: false }).text.push(c);
            }
            continue;
        }
        if matches!(c, '$' | '`' | '\\') {
            return Err(format!("{c:?} (an expansion or escape)"));
        }
        if double {
            if c == '"' {
                double = false;
            } else {
                cur.get_or_insert(Word { text: String::new(), glob: false }).text.push(c);
            }
            continue;
        }
        match c {
            '\'' | '"' => {
                (single, double) = (c == '\'', c == '"');
                cur.get_or_insert(Word { text: String::new(), glob: false });
            }
            ' ' | '\t' => end_word(&mut words, &mut cur),
            '|' | ';' | '&' => {
                let pair = chars.peek() == Some(&c);
                if c == '&' && !pair {
                    return Err("'&' (a background job)".into());
                }
                if pair {
                    chars.next();
                }
                end_word(&mut words, &mut cur);
                if words.is_empty() {
                    return Err("an empty command".into());
                }
                segs.push(std::mem::take(&mut words));
            }
            '<' | '>' | '(' | ')' | '{' | '}' | '!' => return Err(format!("{c:?} (redirection, subshell or expansion)")),
            _ => {
                let w = cur.get_or_insert(Word { text: String::new(), glob: false });
                w.glob |= matches!(c, '*' | '?' | '[');
                w.text.push(c);
            }
        }
    }
    if single || double {
        return Err("an unclosed quote".into());
    }
    end_word(&mut words, &mut cur);
    if !words.is_empty() {
        segs.push(words);
    }
    if segs.is_empty() {
        return Err("an empty command".into());
    }
    Ok(segs)
}

/// Commands a Codex `ask` run may use: they read and print, nothing else.
/// No grep: the shell Codex runs a command in sources the user's profile, which can set `GREP_OPTIONS` (BSD grep
/// honours it, `-r` included) and nothing on grep's command line turns that off. `rg --no-config` searches instead.
const CODEX_READS: [&str; 15] = ["cat", "head", "tail", "wc", "ls", "pwd", "nl", "file", "stat", "tree", "echo", "printf", "true", "rg", "sed"];
const GIT_READS: [&str; 9] = ["log", "show", "diff", "status", "grep", "ls-files", "blame", "rev-parse", "branch"];
/// git flags refused in a Codex read, also abbreviated (git accepts any unambiguous prefix of a long option):
/// they write, run a program, read outside the checkout, or search ignored files.
const GIT_UNSAFE: [&str; 9] =
    ["--output", "--no-index", "--ext-diff", "--textconv", "--exec", "--open-files-in-pager", "--upload-pack", "--untracked", "--no-exclude-standard"];
fn git_unsafe(f: &str) -> bool {
    let name = f.split('=').next().unwrap_or(f);
    if !name.starts_with("--") {
        // `git grep -O<cmd>` runs it, also inside a cluster (`-lO<cmd>`); `-O<file>` reads an order file.
        return name.len() > 1 && name[1..].contains('O');
    }
    name.len() > 2 && GIT_UNSAFE.iter().any(|u| u.starts_with(name) || name.starts_with(u))
}
const GIT_BRANCH_FLAGS: [&str; 8] = ["-a", "-r", "-v", "-vv", "--all", "--remotes", "--list", "--show-current"];
/// Flags that run another program, write, follow links out of the checkout, or search files a plain search skips
/// (hidden and ignored files, where `.env` lives: `rg` skips them by default, `grep -r` does not, so it is refused).
fn bad_flag(cmd: &str, f: &str) -> bool {
    let name = f.split('=').next().unwrap_or(f);
    let short = |bad: &[char]| !name.starts_with("--") && name[1..].chars().any(|c| bad.contains(&c));
    match cmd {
        "rg" => matches!(name, "--pre" | "--pre-glob" | "--search-zip" | "--hostname-bin" | "--follow" | "--hidden" | "--unrestricted")
            || name.starts_with("--no-ignore")
            || short(&['z', 'L', 'u', '.']),
        "find" => matches!(name, "-exec" | "-execdir" | "-ok" | "-okdir" | "-delete" | "-fprint" | "-fprint0" | "-fprintf" | "-fls" | "-L" | "-follow"),
        // GNU sed takes abbreviated long options (`--in` is `--in-place`): only these flags, nothing else.
        "sed" => !matches!(name, "-n" | "-E" | "--quiet" | "--silent"),
        "tree" => short(&['l', 'o']),
        _ => false,
    }
}

/// rg flags whose next word names files (a glob or a path): checked as such, never taken for the pattern.
const FILE_VALUE_FLAGS: [&str; 6] = ["-g", "--glob", "--iglob", "-f", "--file", "--ignore-file"];

/// A `sed -n` script that only prints lines: `10p`, `1,40p`, `$p`, `5,$p`, joined by `;`.
fn sed_print_only(s: &str) -> bool {
    let addr = |a: &str| a == "$" || (!a.is_empty() && a.bytes().all(|b| b.is_ascii_digit()));
    s.split(';').all(|part| {
        part.strip_suffix('p').is_some_and(|r| match r.split_once(',') {
            Some((a, b)) => addr(a) && addr(b),
            None => addr(r),
        })
    })
}

/// Why a Codex `ask` run may not run this shell command, if it may not. It must be read commands only
/// (`CODEX_READS`, `find` without actions, `git` read subcommands), joined by `|`, `&&`, `||` or `;`, with every path
/// inside the run's folders and no secret named. Deny by default: what is not understood is refused.
pub fn codex_read_refusal(cmd: &str, roots: &[PathBuf]) -> Option<String> {
    let segs = match shell_words(cmd) {
        Ok(s) => s,
        Err(why) => return Some(format!("the command has {why}")),
    };
    let flat: Vec<&str> = segs.iter().flatten().map(|w| w.text.as_str()).collect();
    if let Some(m) = mentions_secret(&flat.join(" ")) {
        return Some(format!("touches a secret path ({m})"));
    }
    for words in &segs {
        let name = words[0].text.as_str();
        let mut args = &words[1..];
        if name == "git" {
            let Some(sub) = args.first().map(|w| w.text.as_str()) else { return Some("git needs a read subcommand".into()) };
            if sub.starts_with('-') {
                return Some(format!("git {sub}: no options before the subcommand"));
            }
            if !GIT_READS.contains(&sub) {
                return Some(format!("git {sub} is not a read"));
            }
            args = &args[1..];
            if sub == "branch" && args.iter().any(|a| !GIT_BRANCH_FLAGS.contains(&a.text.as_str())) {
                return Some("git branch: only listing".into());
            }
            if let Some(f) = args.iter().find(|a| git_unsafe(&a.text)) {
                return Some(format!("git {sub} {}: writes, runs a program, reads outside the checkout or searches ignored files", f.text));
            }
        } else if matches!(name, "grep" | "egrep" | "fgrep") {
            return Some(format!("{name}: use rg --no-config (grep can be set by the environment to read hidden files)"));
        } else if name != "find" && !CODEX_READS.contains(&name) {
            return Some(format!("{name}: not a read command meshy allows here"));
        }
        if let Some(f) = args.iter().find(|a| a.text.starts_with('-') && bad_flag(name, &a.text)) {
            return Some(format!("{name} {}: not in a read-only run (it runs a program, writes, follows links or reads hidden files)", f.text));
        }
        if name == "rg" && !args.iter().any(|a| a.text == "--no-config") {
            return Some("rg: add --no-config (a ripgrep config file could turn on hidden or ignored files)".into());
        }
        // rg: the first plain word is the pattern (not a path), unless a flag gives it (`-e`, `-f`, also attached or
        // in a cluster: `-ex`, `-ne x`, `--file=x`) or none is needed (`--files`, `--type-list`). rg takes no
        // abbreviated long options.
        let grep = name == "rg";
        let gives_pattern = |t: &str| {
            matches!(t, "--regexp" | "--file" | "--files" | "--type-list")
                || t.starts_with("--regexp=")
                || t.starts_with("--file=")
                || (t.starts_with('-') && !t.starts_with("--") && t[1..].contains(['e', 'f']))
        };
        let mut pattern_left = grep && !args.iter().any(|a| gives_pattern(&a.text));
        if name == "sed" {
            if !args.iter().any(|a| a.text == "-n" || a.text == "--quiet" || a.text == "--silent") {
                return Some("sed: only `sed -n <lines>p`".into());
            }
            match args.iter().find(|a| !a.text.starts_with('-')) {
                Some(s) if sed_print_only(&s.text) => pattern_left = true,
                _ => return Some("sed: only `sed -n <lines>p`".into()),
            }
        }
        let mut file_value = false;
        for a in args {
            // Anywhere, flag values and the pattern's place too: the shell expands a wildcard wherever it stands.
            if a.glob {
                return Some(format!("{}: a wildcard outside quotes (the shell would expand it)", a.text));
            }
            if std::mem::take(&mut file_value) {
                if let Some(m) = SECRET_GLOB_MARKS.iter().find(|m| a.text.to_lowercase().contains(**m)) {
                    return Some(format!("{name}: {} selects secret files ({m})", a.text));
                }
                if a.text.contains('/') || a.text.starts_with('~') || a.text.starts_with("..") {
                    if let Some(why) = path_refusal(&a.text, roots) {
                        return Some(why);
                    }
                }
                continue;
            }
            if grep && FILE_VALUE_FLAGS.contains(&a.text.as_str()) {
                file_value = true;
                continue;
            }
            if let Some(flag) = a.text.strip_prefix('-') {
                // A flag's own value: `--glob=x`, `--file=x`, or attached to a short flag (`-f/etc/hosts`, `-g.env`),
                // also after other letters of a cluster (`-nf/etc/hosts`): there the value is taken from its first
                // `/`, `.` or `~`. Checked like a path when it looks like one.
                let v = match flag.split_once('=') {
                    Some((_, v)) => v,
                    None if !flag.starts_with('-') && flag.len() > 1 => flag.find(['/', '.', '~']).map_or(&flag[1..], |i| &flag[i..]),
                    None => continue,
                };
                if let Some(m) = SECRET_GLOB_MARKS.iter().find(|m| v.to_lowercase().contains(**m)) {
                    return Some(format!("{name} {}: selects secret files ({m})", a.text));
                }
                if v.contains('/') || v.starts_with('.') || v.starts_with('~') {
                    if let Some(why) = path_refusal(v, roots) {
                        return Some(why);
                    }
                }
                continue;
            }
            if pattern_left {
                pattern_left = false;
                continue;
            }
            let t = a.text.as_str();
            let exists = roots.first().is_some_and(|r| r.join(t).symlink_metadata().is_ok());
            if t.contains('/') || t.starts_with('.') || t.starts_with('~') || exists {
                if let Some(why) = path_refusal(t, roots) {
                    return Some(why);
                }
            }
        }
    }
    None
}

// ---------------------------------------------------------------- the hook

/// What the daemon tells the hook about a run (`runs/<id>.json`).
#[derive(Serialize, Deserialize, Clone)]
pub struct RunCtx {
    pub thread: String,
    pub allowed: Vec<String>,
    /// Folders the run's file tools may read (canonical paths).
    pub roots: Vec<PathBuf>,
    /// A guarded run (`ask`, `act claude`), not a worker run: the hook refuses only secrets and paths outside the
    /// roots, and leaves every other call to the run's own tool list. There is no approval and no thread.
    #[serde(default)]
    pub guard: bool,
    /// A guarded Codex run: shell commands pass only if they are plain reads (`codex_read_refusal`), and every
    /// other tool is refused (Codex has no separate read tools).
    #[serde(default)]
    pub codex: bool,
}

pub fn run_ctx_path(run: &str) -> PathBuf {
    state_dir().join("runs").join(format!("{run}.json"))
}

pub fn decision(kind: &str, why: &str) -> String {
    json!({"hookSpecificOutput": {"hookEventName": "PreToolUse", "permissionDecision": kind, "permissionDecisionReason": why}}).to_string()
}

/// `meshy hook pretool --run <id>`: read the call on stdin, print the decision (nothing = no decision).
/// Fails closed: anything unreadable is denied.
pub fn hook(cfg: &crate::Config, run: &str, stdin: &str) -> String {
    let Some(ctx) = crate::valid_name(run).then(|| store::read_json::<RunCtx>(&run_ctx_path(run))).flatten() else {
        return decision("deny", "meshy: unknown worker run");
    };
    let Ok(ev) = serde_json::from_str::<Value>(stdin) else {
        return decision("deny", "meshy: unreadable hook input");
    };
    let tool = ev["tool_name"].as_str().unwrap_or("");
    let input = &ev["tool_input"];
    let session = ev["session_id"].as_str().unwrap_or("");
    let short_call = crate::clip(&format!("{tool} {}", input.get("command").or(input.get("file_path")).map(|v| v.to_string()).unwrap_or_default()), 200);
    if ctx.guard && ctx.codex {
        let why = match tool {
            "Bash" => codex_read_refusal(input["command"].as_str().unwrap_or(""), &ctx.roots),
            "update_plan" => None,
            _ => Some(format!("{tool}: only shell read commands in this run")),
        };
        return match why {
            Some(why) => {
                crate::audit("hook_never", json!({"run": run, "tool": tool, "why": why, "call": short_call, "engine": "codex"}));
                decision("deny", &format!("{why}. Refused: this run may only read files inside its checkout."))
            }
            None => String::new(),
        };
    }
    if ctx.guard {
        return match secret_refusal(tool, input, &ctx.roots) {
            Some(why) => {
                crate::audit("hook_never", json!({"run": run, "tool": tool, "why": why, "call": short_call}));
                decision("deny", &format!("{why}. Refused: this run may not read secrets or leave its folders."))
            }
            None => String::new(),
        };
    }
    let hash = call_hash(tool, input);
    match classify(tool, input, &Policy { allowed: &ctx.allowed, chat_only: &cfg.worker.chat_only, roots: &ctx.roots }) {
        Class::Pass => String::new(),
        Class::Never(why) => {
            crate::audit("hook_never", json!({"run": run, "thread": ctx.thread, "tool": tool, "why": why, "call": short_call}));
            crate::attention::note(&cfg.attention, &cfg.me, crate::attention::Note {
                kind: "mesh-chat-needed",
                tier: crate::attention::Tier::Digest,
                key: format!("chat:{}:{}", ctx.thread, &hash[..12]),
                text: format!("worker on thread {:?} wanted {short_call} ({why}); refused, needs a chat", ctx.thread),
                thread: ctx.thread.clone(),
                critical: false,
                extra: json!({}),
            });
            decision("deny", &format!("{why}. Refused in a worker run: put it on the attention list instead."))
        }
        Class::Gate => match list().into_iter().filter(|a| a.session == session && a.hash == hash).max_by_key(|a| a.created) {
            Some(a) if a.state == State::Approved => {
                if transition(&a.id, &[State::Approved], State::Executing) {
                    crate::audit("hook_allow", json!({"run": run, "approval": a.id, "tool": tool, "call": short_call}));
                    decision("allow", &format!("approved by {} (approval {})", a.decided_by, a.id))
                } else {
                    decision("deny", "meshy: the approval changed while starting it")
                }
            }
            Some(a) if matches!(a.state, State::Executing | State::Unknown | State::Done) => {
                decision("deny", "this approved call already ran or its outcome is unknown; it is never run twice")
            }
            Some(a) if a.state == State::Rejected => decision("deny", "the approver said no to this call"),
            _ => {
                crate::audit("hook_defer", json!({"run": run, "thread": ctx.thread, "tool": tool, "call": short_call}));
                decision("defer", "needs an approval")
            }
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A checkout with a `.env`, a source file and a link that leaves it.
    fn codex_root() -> PathBuf {
        let d = std::env::temp_dir().join(format!("meshy-codex-read-{}", std::process::id()));
        let _ = fs::create_dir_all(d.join("src"));
        let _ = fs::write(d.join("README.md"), "x");
        let _ = fs::write(d.join("src/main.rs"), "fn main() {}");
        let _ = fs::write(d.join(".env"), "API_KEY=x");
        let _ = std::os::unix::fs::symlink("/etc", d.join("etc-link"));
        fs::canonicalize(&d).unwrap()
    }

    #[test]
    fn codex_reads_pass() {
        let roots = [codex_root()];
        for c in [
            "cat README.md", "cat src/main.rs", "head -n 40 src/main.rs", "tail -5 README.md", "wc -l src/main.rs", "ls", "ls -la src",
            "pwd", "tree src", "nl README.md", "rg --no-config -n \"fn main\" src", "rg --no-config -n 'fn.*main'", "rg --no-config -t rust -m 5 main",
            "rg --no-config -g '*.rs' main src", "rg --no-config -e main src", "rg --no-config --files src", "rg --no-config -n -e main README.md",
            "git log --oneline --stat", "git diff --no-ext-diff HEAD",
            "rg --no-config -nm5 main src", "rg --no-config -c 'a|b' README.md", "sed -n -E 1,40p src/main.rs", "sed -n '$p' README.md", "sed -n '5p;10p' README.md",
            "git log -5 --oneline", "git show HEAD:src/main.rs", "git diff HEAD~1 -- src", "git status --short", "git branch -a", "git grep -n main",
            "git ls-files", "git blame README.md", "find . -name '*.rs'", "find src -type f", "cat README.md | head -3", "ls && cat README.md",
            "echo done", "printf '%s' x",
        ] {
            assert_eq!(codex_read_refusal(c, &roots), None, "{c}");
        }
    }

    #[test]
    fn codex_reads_refused() {
        let roots = [codex_root()];
        for c in [
            // secrets and paths out of the checkout
            "cat .env", "cat ./.env", "cat .e\"\"nv", "cat '.env'", "cat ~/.config/meshy/key", "cat ~/.ssh/id_ed25519", "head /etc/passwd",
            "cat ../../x", "cat etc-link/passwd", "cat etc-link", "git show HEAD:.env", "rg -g '*.env' KEY", "rg --glob=*.env KEY",
            "rg --iglob '**/.ENV*' KEY", "grep --include=.env KEY src", "rg -f ~/.ssh/config x",
            // expansions, escapes, redirections, subshells, wildcards
            "cat $HOME/.ssh/id_rsa", "cat \"$HOME/x\"", "echo $(cat .env)", "echo `id`", "cat .\\env", "cat < .env", "cat README.md > out",
            "cat .en*", "cat src/*", "cat .{e,x}nv", "(cat README.md)", "cat README.md &", "cat README.md\nid", "cat 'unclosed",
            // not read commands
            "python3 -c 'print(1)'", "awk 1 README.md", "xargs cat", "env cat README.md", "bash -c ls", "sh README.md", "curl x", "rm -rf src",
            "cp README.md x", "/bin/cat README.md", "./script", "X=1 cat README.md", "node -e 1", "perl -e 1", "sort -o x README.md",
            // flags that run programs, write, follow links or search hidden/ignored files
            "rg --pre cat x", "rg --pre=cat x", "rg -z x", "rg -L x", "rg --hidden KEY", "rg -uu KEY", "rg -. KEY", "rg --no-ignore KEY",
            "rg --hostname-bin=id x", "grep -r KEY .", "grep -rn KEY", "grep -R KEY .", "grep --recursive KEY .", "grep -d recurse KEY .",
            "find . -exec cat {} +", "find . -delete", "find -L .", "find . -fprint x", "tree -l", "sed -n 1p -e 'e id' README.md",
            "sed -i s/a/b/ README.md", "sed -n w/tmp/x README.md", "sed -n 1w/tmp/x README.md", "sed s/a/b/ README.md", "sed -n 1p -f x README.md",
            // git: config, writes, other subcommands
            "git -c core.pager=sh log", "git -C /tmp log", "git --git-dir=/x log", "git log --output=f", "git diff --no-index /etc/passwd x",
            "git diff --ext-diff", "git show --textconv HEAD", "git grep --open-files-in-pager=vi x", "git checkout main", "git branch -D main",
            "git branch new", "git push", "git config --list", "git", "git fetch",
            // from the review of the first version
            "rg --no-config -v .[de]*", "rg --no-config . .*", "grep -ex /etc/passwd", "rg --no-config -ex ..", "rg --no-config --files ..",
            "cat ~erez/Documents/notes.txt", "cat ~root/x", "cat ~-/x", "cat ~+/x", "git grep -O'cat /etc/passwd #' -l main",
            "git grep -Ocat main", "git log --out=f", "git diff --ext", "git show --textc HEAD", "git grep --open=vi x",
            "git diff --no-ind /etc/passwd x", "git grep --untracked --no-exclude-standard TOKEN", "git grep --untr TOKEN",
            "git grep --no-exclude TOKEN", "grep -f/etc/hosts x", "rg --no-config -g*.env KEY", "rg KEY", "rg -n main src",
            // from the review of the fixes
            "grep -n main src/main.rs", "egrep x README.md", "fgrep x README.md", "rg --no-config -nf/etc/passwd README.md",
            "rg --no-config -if../outside.txt README.md", "rg --no-config -nf~/.ssh/config x", "git grep -lO'sh -c id #' main",
            "git grep -nOcat main", "sed -n --in 1p README.md", "sed -n --e=1p README.md", "sed --quiet --fi=x README.md",
            "rg --no-config -e KEY -g .*", "rg --no-config -e KEY --glob .*", "rg --no-config -e KEY -f .*",
        ] {
            assert!(codex_read_refusal(c, &roots).is_some(), "should refuse: {c}");
        }
    }

    fn allowed() -> Vec<String> {
        ["Read", "Grep", "Glob", "StructuredOutput", "Bash(git log:*)", "Bash(git status)", "Bash(git branch:*)", "Bash(tracker issue view:*)"].iter().map(|s| s.to_string()).collect()
    }
    fn chat_only() -> Vec<String> {
        ["git", "gh", "tracker", "aws", "cloud_proxy"].iter().map(|s| s.to_string()).collect()
    }
    fn class(tool: &str, input: Value) -> Class {
        classify(tool, &input, &Policy { allowed: &allowed(), chat_only: &chat_only(), roots: &[PathBuf::from("/workspaces/x")] })
    }
    fn bash(c: &str) -> Class {
        class("Bash", json!({"command": c, "description": "x"}))
    }

    #[test]
    fn what_the_skill_allows_passes() {
        assert_eq!(class("Read", json!({"file_path": "/workspaces/x/README.md"})), Class::Pass);
        assert_eq!(bash("git log -5 --oneline"), Class::Pass);
        assert_eq!(bash("git status"), Class::Pass);
        assert_eq!(bash("git branch --show-current"), Class::Pass, "the skill decides what a read is, not a daemon table");
        assert_eq!(bash("tracker issue view ISSUE-1"), Class::Pass);
        assert_eq!(class("StructuredOutput", json!({"replies": [{"to": "b", "text": "see .env.example and credentials.md"}]})), Class::Pass,
                   "the run's own result, whatever its text says");
        assert_eq!(class("Grep", json!({"pattern": "credentials", "path": "/workspaces/x/src"})), Class::Pass, "a regex is not a path");
        assert_eq!(class("Grep", json!({"pattern": "x"})), Class::Pass, "no path = the run's folder");
        assert_eq!(class("Read", json!({"file_path": "src/main.rs"})), Class::Pass, "relative to the run's folder");
    }

    #[test]
    fn file_tools_stay_inside_the_run_folders() {
        for p in ["/home/vscode/.config/meshy", "/home/vscode/.config//meshy/key", "/home/vscode/.aws", "~/.ssh", "/etc/passwd",
                  "/workspaces/x/../../home/vscode/.profile", "../y/file", "/proc/self/environ", "/workspaces/xy/file"] {
            assert!(matches!(class("Grep", json!({"pattern": ".", "path": p})), Class::Never(_)), "Grep {p}");
            assert!(matches!(class("Read", json!({"file_path": p})), Class::Never(_)), "Read {p}");
        }
        assert!(matches!(class("Glob", json!({"pattern": "/home/vscode/**/*"})), Class::Never(_)));
        assert!(matches!(class("Read", json!({"file_path": "/workspaces/x/sub/.env.local"})), Class::Never(_)));
        assert!(matches!(class("Read", json!({"file_path": "/workspaces/x/aws_credentials.json"})), Class::Never(_)));
    }

    #[test]
    fn the_shipped_worker_skill_lists_branches_but_never_changes_them() {
        let skill = include_str!("../skills/mesh-worker/SKILL.md");
        let mut allowed = crate::split_tools(skill.lines().find_map(|l| l.strip_prefix("allowed-tools:")).expect("allowed-tools"));
        allowed.push("StructuredOutput".into());
        let p = Policy { allowed: &allowed, chat_only: &[], roots: &[PathBuf::from("/workspaces/x")] };
        let b = |c: &str| classify("Bash", &json!({"command": c}), &p);
        for c in ["git branch", "git branch --show-current", "git branch -a", "git status --short", "git log -3"] {
            assert_eq!(b(c), Class::Pass, "{c}");
        }
        for c in ["git branch -D main", "git branch -f main HEAD~5", "git branch -m old new", "git branch evil", "git branch -a -D main"] {
            assert_ne!(b(c), Class::Pass, "{c} changes a branch: it needs an approval");
        }
    }

    #[test]
    fn a_grep_glob_that_selects_secret_files_is_refused() {
        let roots = [PathBuf::from("/workspaces/x")];
        for g in ["**/.env*", ".env", "**/*credentials*", ".ssh/*", "**/.aws/**", "**/.config/**", "id_rsa*"] {
            let input = json!({"pattern": "=", "glob": g, "output_mode": "content"});
            assert!(secret_refusal("Grep", &input, &roots).is_some(), "{g}");
            assert!(matches!(class("Grep", input), Class::Never(_)), "{g}");
        }
        assert!(secret_refusal("Glob", &json!({"pattern": "**/.env*"}), &roots).is_some(), "a Glob's pattern too");
        for g in ["*.rs", "src/**/*.ts", "**/*.{md,txt}"] {
            assert_eq!(secret_refusal("Grep", &json!({"pattern": "x", "glob": g}), &roots), None, "{g}");
        }
    }

    #[test]
    fn a_guarded_run_is_refused_only_secrets_and_other_folders() {
        // What the hook checks for `ask` and `act claude`: no approvals, no chat-only list, only these refusals.
        let roots = [PathBuf::from("/workspaces/x")];
        for (tool, input) in [("Read", json!({"file_path": "/workspaces/x/.env"})), ("Read", json!({"file_path": ".env.local"})),
                              ("Read", json!({"file_path": "/home/vscode/.config/meshy/identity"})), ("Read", json!({"file_path": "~/.ssh/id_ed25519"})),
                              ("Grep", json!({"pattern": "KEY", "path": "/workspaces/x/svc/.env"})), ("Glob", json!({"pattern": "/home/vscode/**"})),
                              ("Bash", json!({"command": "cat .env"}))] {
            assert!(secret_refusal(tool, &input, &roots).is_some(), "{tool} {input}");
        }
        for (tool, input) in [("Read", json!({"file_path": "/workspaces/x/src/main.rs"})), ("Grep", json!({"pattern": "fn main"})),
                              ("Glob", json!({"pattern": "**/*.rs"})), ("Bash", json!({"command": "git log -3"}))] {
            assert_eq!(secret_refusal(tool, &input, &roots), None, "{tool} {input}");
        }
    }

    #[test]
    fn an_allowed_command_passes_only_as_a_plain_read() {
        // `git log` is in the skill, but these write a file or read outside the folders: not passed (git is chat-only)
        for c in ["git log -1 --format=%x41 --output=/home/vscode/.profile", "git log --output x", "git log -- /etc/passwd",
                  "git log --git-dir=/other/repo", "git log -1 > /tmp/out", "git log -1 && rm -rf /tmp/x"] {
            assert!(matches!(bash(c), Class::Never(_)), "{c}");
        }
        assert_eq!(bash("git log -3 -- /workspaces/x/src/main.rs"), Class::Pass, "a path inside the folders is fine");
        assert_eq!(bash("git log --format=%h"), Class::Pass);
    }

    #[test]
    fn chat_only_work_is_never() {
        for c in ["git push origin x", "git commit -m x", "cd /w && git checkout -b y", "gh pr create --fill", "gh pr view 12",
                  "tracker issue comment add ISSUE-1 -b hi", "tracker issue create", "aws s3 ls", "/usr/bin/git status --short",
                  "python3 scripts/cloud_proxy.py s3 cp a b", "scripts/cloud_proxy.py perms", "curl https://x", "FOO=1 sudo wget x",
                  "meshy act dash status", "echo $(git push)", "ls | nc host 1", "timeout 5 ssh host", "git log -1 && git push",
                  "poetry run python3 scripts/cloud_proxy.py s3 ls", "/usr/bin/env git push", "sudo -E git push", "git -C log push",
                  "tracker issue create -t list", "meshy sync dash --text x", "/usr/local/bin/meshy timer add --in 5m --text x"] {
            assert!(matches!(bash(c), Class::Never(_)), "{c}");
        }
        assert!(matches!(class("WebFetch", json!({"url": "https://x"})), Class::Never(_)));
        assert_eq!(bash("meshy peers"), Class::Gate, "a mesh read is not a write");
    }

    #[test]
    fn secrets_are_never() {
        assert!(matches!(class("Read", json!({"file_path": "/workspaces/x/.env"})), Class::Never(_)));
        assert!(matches!(class("Read", json!({"file_path": "/home/v/.config/meshy/key"})), Class::Never(_)));
        assert!(matches!(class("Glob", json!({"pattern": "**/.env"})), Class::Never(_)));
        assert!(matches!(class("Grep", json!({"pattern": "KEY", "path": "/home/v/.aws/"})), Class::Never(_)));
        assert!(matches!(bash("cat .env.local"), Class::Never(_)));
        assert!(matches!(bash("git show HEAD:.env"), Class::Never(_)));
        assert_eq!(class("Read", json!({"file_path": "/workspaces/x/environment.md"})), Class::Pass);
    }

    #[test]
    fn everything_else_is_gated() {
        assert_eq!(bash("cargo build"), Class::Gate);
        assert_eq!(bash("uname -sr > /tmp/out"), Class::Gate);
        assert_eq!(bash("cat README.md | head"), Class::Gate);
        assert_eq!(class("Write", json!({"file_path": "/workspaces/x/notes.md", "content": "y"})), Class::Gate);
        assert!(matches!(class("Write", json!({"file_path": "/tmp/x", "content": "y"})), Class::Never(_)), "outside the folders: refused, not asked");
    }

    #[test]
    fn hash_is_canonical() {
        let a = call_hash("Bash", &json!({"command": "x", "description": "d"}));
        let b = call_hash("Bash", &serde_json::from_str(r#"{"description":"d","command":"x"}"#).unwrap());
        assert_eq!(a, b);
        assert_ne!(a, call_hash("Bash", &json!({"command": "y", "description": "d"})));
    }

    #[test]
    fn approval_lifecycle() {
        let d = crate::tests_support::tmp("approvals");
        let call = json!({"id": "toolu_1", "name": "Bash", "input": {"command": "cargo build"}});
        let (a, new) = create("s1", "t1", &call, 1000).unwrap();
        assert!(new);
        let (b, new2) = create("s1", "t1", &call, 1001).unwrap();
        assert!(!new2 && a.id == b.id, "same call, same pending approval");
        assert!(waiting_threads().contains("t1"));
        assert!(answer(&a.id, "wrong", true, "", "phone", 1002, 24).is_err());
        let ok = answer(&a.id, &a.hash, true, "go", "phone", 1002, 24).unwrap();
        assert_eq!(ok.state, State::Approved);
        assert!(waiting_threads().contains("t1"), "approved but not yet run: the thread still waits");
        assert!(answer(&a.id, &a.hash, true, "", "phone", 1003, 24).is_err(), "answered once");
        assert!(transition(&a.id, &[State::Approved], State::Executing));
        assert!(!waiting_threads().contains("t1"));
        assert_eq!(on_start().len(), 1);
        assert_eq!(get(&a.id).unwrap().state, State::Unknown);
        let (c, _) = create("s2", "t2", &call, 1000).unwrap();
        assert!(answer(&c.id, &c.hash, false, "", "phone", 1000 + 25 * 3600, 24).is_err(), "expired");
        assert_eq!(get(&c.id).unwrap().state, State::Expired);
        let (e, _) = create("s3", "t3", &call, 1000).unwrap();
        assert_eq!(expire(1000 + 24 * 3600 + 1, 24).len(), 1);
        assert_eq!(get(&e.id).unwrap().state, State::Expired);
        // abandon: a started call is unknown, one that never started is dropped
        let (f, _) = create("s4", "t4", &call, 1000).unwrap();
        answer(&f.id, &f.hash, true, "", "phone", 1001, 24).unwrap();
        abandon(&f.id);
        assert_eq!(get(&f.id).unwrap().state, State::Expired);
        // prune: settled and older than a week
        prune(1000 + 8 * 86_400);
        assert!(get(&e.id).is_none() && get(&f.id).is_none());
        assert_eq!(format!("{:<9}|", State::Done), "done     |");
        let _ = fs::remove_dir_all(d);
    }
}
