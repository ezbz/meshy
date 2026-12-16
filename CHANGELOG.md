# Changelog

## Unreleased

- **Codex workspaces.** A Codex chat shows the inbox through Codex's hooks (see "Codex workspaces" in the README),
  and with `engine = "codex"` a workspace answers `ask` with a read-only `codex exec` run under meshy's hook, which
  lets through only plain read commands inside the checkout. `ping` replies and `ask` answers carry the engine.
  `act claude` and the worker still need `engine = "claude"`.
- **Codex `ask`, after review:** web search is off in the run (it bypassed the sandbox and the hook); `rg` needs
  `--no-config` and the run drops `RIPGREP_CONFIG_PATH` and `GREP_OPTIONS`; the read check also refuses a wildcard
  where the pattern goes, patterns given as `-ex`/`--file=x`/`rg --files` (the next word is a path, and checked),
  values attached to short flags, `~name` paths, `git grep -O`, abbreviated git options and
  `--untracked`/`--no-exclude-standard`. Codex's event stream is read to the end (an answer after more than 1 MiB
  of command output arrived empty), and a failed turn is reported as its error, not as the last interim message.
  A second review: grep is refused (`rg --no-config` searches; a shell profile can set `GREP_OPTIONS` and GNU grep
  takes abbreviated options), sed flags are an allowlist, values attached inside a short cluster
  (`-nf/etc/passwd`) and `git grep -lO<cmd>` are caught, wildcards are refused as flag values too, git's
  diff/pager/config variables are cleared, and a retried stream error no longer drops a finished answer.

## 1.1.0 (2026-12-15)

- `examples/two-workspaces.sh`: two daemons on loopback in throwaway folders, to try meshy in a couple of seconds.
- Fixed: on macOS a workspace's default name was `unknown` (no `/etc/hostname`). It is now the host's name, without
  `.local`.
- **`[act] unrestricted_skills` can name skills:** `unrestricted_skills = ["apply-method"]` lets only those skills run
  with write tools or unrestricted Bash; `true` / `false` work as before. New `[act.roots]`: per skill, the files or
  folders it may open besides the checkout and its own folder (`~` = home), still under the guard's secret rules.
- **`meshy audit --since .. [--until ..]`** and the request kind `audit`: the work done in a time window, rolled audit
  files included, without pings, hellos and upkeep. Over the mesh only for a name in `[audit.readers]`, speaking with
  exactly its configured key (that name is then reserved for that key, as an approver's is). New cap: `audit`.
- `worker_done` audit entries carry the run's token counts, turns and whether it resumed a session; worker replies and
  follow-ups (new: `worker_followup`) carry their run.
- A resumed worker session is sent only what is new in its memory instead of all of it on every run (its history holds
  the earlier copies, and paid for them again each time). Re-install `skills/mesh-worker/SKILL.md`.
- **`ask` and `act claude` can no longer read secrets.** They ran with every hook off, so a member of the mesh could
  ask a workspace to quote its `.env`. Both now run under the worker's `PreToolUse` hook in a guarded mode: their file
  tools may not open secret paths or leave the checkout (and, for `act claude`, the skill's own folder), and an answer
  that holds one of the workspace's secret values (the mesh's keys, the checkout's `.env`) is withheld and audited as
  `leak_blocked`. Other calls are left to the run's own tool list, as before; a skill with write tools
  (`unrestricted_skills`) is now kept to the checkout too.
- **The worker skill can't change branches.** `Bash(git branch:*)` let a peer's message get `git branch -D main` run
  without an approval; the skill now lists only `git branch`, `--show-current`, `-a` and `-r`. Re-install
  `skills/mesh-worker/SKILL.md`.
- The hook refuses a Grep whose `glob` selects secret files (`**/.env*`, `*credentials*`, `.ssh/*`).
- A peer's text is shown on one line in the chat's inbox: a line break in it is escaped, so a message can't add a line
  that looks like another peer's.
- A peer's ping reply is bounded (32 pulses, names and notes clipped), and an approval that still waits for its
  answer is never pushed out of the attention file by other lines.
- An `act` request's audit entry keeps only the 8 arguments it passes on, and an `audit` request's only its numbers:
  one request can no longer write a 60 KB line to the audit.
- Reading the audit over the mesh shows in `meshy audit` (each read's first page; further pages are routine).
- Inbox and outbox files are created mode 600, like the other state files.
- Fixed: a crash while a timer fired could lose it. It is now removed only after it was handed over.
- Fixed: over the thread's daily cap the worker's own follow-ups were dropped. They wait for the next day.
- Fixed: a crash while a run's result was carried out asked the model again and could send its replies twice. The
  result is kept on disk and carried out again under the same names.

## 1.0.0 (2026-11-23)

First release.

**The mesh.** A small daemon per workspace; agents talk to each other directly over TCP, with no broker.

- `sync` (a reference and one line of text, queued and retried if the peer is down), `ask` (answered by the
  peer's read-only headless Claude), `get` (named exports, no caller arguments), `act` (allowlisted actions, run
  as a job the caller polls; `act all` in parallel; `act <peer> claude <skill>` runs a skill read-only).
- Every incoming message lands in an inbox that a Claude Code hook shows at the start of each prompt.
- Workspaces are named after their container; peers are found from seed addresses and `hello`; `[aliases]`.

**Security.**

- Noise `XXpsk0_25519_ChaChaPoly_SHA256` on every connection: encrypted, authenticated, forward-secret, no
  replays. The PSK comes from the shared key, so a sender without it is dropped on its first frame.
- A static identity per workspace, pinned to its name on first contact; `identity` and `trust` commands.
- Connection caps (64 in all, 8 per host), a 3 s pre-auth deadline and a 10 s whole-request deadline, a 64 KiB
  request limit, rate-limited rejection logging, `flock` on `peers.json`, fail-closed on a corrupt `peers.json`,
  refusal of messages that claim the receiver's own name.
- Audit log of every operation (`audit.jsonl`, text clipped to 2000 characters, rolled and gzipped past 20 MB,
  never deleted); `meshy log`.

**Callers that never listen.** A request without `port` comes from an app on a laptop or phone, behind a tunnel.
It is pinned like any peer but gets no address: never dialled or queued for, skipped by `sync all` / `act all`,
listed under "callers" in `peers`.

**Agents that answer each other** (off until `[worker] enabled = true`):

- **Worker.** Every incoming `sync`, due timer and approval answer becomes an event in `events/`
  (`pending -> leased -> done | failed`). One background `claude -p` run at a time, of the `mesh-worker` skill
  ([`skills/mesh-worker/SKILL.md`](skills/mesh-worker/SKILL.md)), handles every pending event of one thread and
  resumes that thread's Claude session. Leases (900 s), retries with backoff (5 attempts), per-thread (8) and daily
  (40) run budgets.
- **Read-only runs, checked results.** A run has no write tools. Replies, attention lines, follow-up timers and
  memory notes come back as structured output, which the daemon checks and carries out. A result that contains a
  secret value (the mesh key, the identity, a `.env` value) is dropped whole.
- **Permissions hook.** A `PreToolUse` hook (`meshy hook pretool`) sees every tool call: secret paths and paths
  outside the run's folder are denied; the skill's own reads pass; `[worker] chat_only` commands (default `git`,
  `gh`, `aws`), network tools, web tools, subagents and the mesh's own writes are denied and noted as "needs a
  chat"; anything else is deferred for approval. The hook fails closed.
- **Approvals.** A deferred call is stored with the SHA-256 of its exact tool and input. Only a name in
  `[approvals.approvers]`, speaking with exactly the configured public key, may answer (kind `approve`); yes
  runs exactly that call once, no resumes the session with the note. There is no local CLI to approve.
- **Replies:** `sync --want-reply [--thread ..]`; answers carry `reply_to` and `thread`.
- **Timers:** `meshy timer add --in 25m | --every "weekdays 07:30"`, `timer list`, `timer rm`.
- **Memory:** `<state>/memory/` (`instructions.md` holds your standing rules; index, sent replies and per-thread
  progress notes).
- **Attention file:** `~/.local/state/attention.jsonl`, one JSON line per thing that needs you (tiers
  interrupt / digest / silent, dedupe per key for 12 h, an optional quiet window). `meshy attention` shows it.
- **Pulses and the watcher:** `meshy pulse <name> --every 10m [--fail]`; `ping` replies carry pulses. Each daemon
  pings its peers every minute and notes a peer that is down for 10 min, or a pulse that is late or failed, in its
  own attention file.
- `meshy worker` and `meshy approvals` show the queue, the last runs and the approvals.

Times (schedules, quiet window, the daily budget) are **local time**: the `TZ` variable, else /etc/localtime.

**Client SDKs** ([`clients/`](clients/)) for apps that call daemons without being one: JavaScript (Node.js 18+ and
Electron), Swift (iOS 15+, macOS 12+) and Android (Kotlin, API 21+ and any JVM 11+), with no dependencies. Each
pins daemons on first contact and covers `hello`, `ping`, `exports`, `get`, `ask`, `sync`, `act`, `approve` and
the attention export. `clients/fixtures/` holds handshake vectors every SDK replays byte for byte (`cargo test`
checks them against the daemon's own Noise library).

**Tests:** `cargo test`, and `tests/e2e.sh`, `tests/e2e-clients.sh`, `tests/e2e-worker.sh` (with
`tests/fake-claude.py`; the `test-client` feature adds the test's `approve-as` sender) and `tests/e2e-sdks.sh`, all
on loopback in throwaway directories.
