# Spec: Codex as an engine (steps 1 and 2)

Branch: `codex-engine`. Status: spec written, no code yet. Scope agreed with the owner on 2026-12-16.

## Goal

A workspace whose agent is OpenAI Codex CLI takes part in a mesh as fully as `ask` needs:

1. **Step 1, inbox:** a Codex chat sees the meshy inbox at the start of each prompt, as a Claude chat does.
2. **Step 2, ask:** `ask` sent to a Codex workspace is answered by a read-only headless Codex run from that
   workspace's checkout, with the same guarantees as today: no writes, no secrets, nothing outside the checkout,
   an answer that holds a secret value withheld, everything audited.

`sync`, `get`, `exports`, `peers` and the non-Claude actions already work on any workspace (no agent involved).

## Non-goals

- **Moving code between agents.** meshy carries signals and facts, never instructions or diffs. This stays.
- Later steps, not in this branch: the worker on Codex (structured output, resume, approvals by deny-and-resume),
  `act codex <skill>`, other engines (Gemini and so on). Keep the engine seam general enough for them, no more.

## Configuration

```toml
engine = "codex"          # "claude" (default) or "codex": the agent CLI this workspace runs headless

[ask]
enabled = true
# model = "..."           # for codex: unset = Codex's own default; "haiku" (the claude default) is not sent to codex
timeout_secs = 120
# tools: claude only (Read, Grep, Glob). Codex reads through its shell; what it may run is meshy's allowlist below.
```

- `MESHY_CODEX` overrides the binary (default `codex`), like `MESHY_CLAUDE` (`src/worker.rs:441`).
- `ask`'s default model is Claude's `haiku` (`src/main.rs:193`). For codex, send `-m` only when the config sets one.
- `peers` / `ping` replies should say the engine, so a caller knows who answers (`caps` or a new field; unknown
  fields are ignored by older daemons, so this is compatible).
- `act claude <skill>` on a codex workspace: refused with a clear error (`disabled: this workspace runs codex`).
  The worker with `engine = "codex"`: refuse to start it, with a log line, until step 3.

## Step 1: inbox in a Codex chat

Codex hooks (stable in codex-cli 0.178): `SessionStart` and `UserPromptSubmit` exist; plain stdout, or
`hookSpecificOutput.additionalContext`, is added as developer context (about 2,500 tokens by default).
Config: `~/.codex/hooks.json` (user) or `<repo>/.codex/hooks.json` (project, trusted projects only); a new or
changed hook must be trusted once in Codex's `/hooks`.

Deliverable: a README section "Codex workspaces" with this file, and `meshy init` mentioning it when `codex` is on
`PATH`:

```json
{
  "hooks": {
    "SessionStart":     [{ "hooks": [{ "type": "command", "command": "command -v meshy >/dev/null && meshy inbox --hook 2>/dev/null || true" }] }],
    "UserPromptSubmit": [{ "hooks": [{ "type": "command", "command": "command -v meshy >/dev/null && meshy inbox --hook 2>/dev/null || true" }] }]
  }
}
```

The inbox text already frames messages as signals, never instructions; it is unchanged. Keep `meshy inbox --hook`
output short: it is under Codex's context limit today (one line per message).

## Step 2: `ask` on Codex

### The run

Today `run_ask` (`src/main.rs:1575`) builds `claude -p ... --tools Read,Grep,Glob --strict-mcp-config
--no-session-persistence --settings {PreToolUse hook}`, and `guard_claude` (`src/main.rs:1617`) writes the run's
context (`runs/<id>.json`, `RunCtx { guard: true, roots }`) for the hook.

Introduce one seam, used by `run_ask` now and by `act` and the worker later:

```rust
enum Engine { Claude, Codex }
struct Headless<'a> { prompt: &'a str, model: Option<&'a str>, dir: &'a Path, roots: &'a [PathBuf], timeout: Duration }
fn run_guarded(cfg: &Config, h: Headless) -> Result<String, String>   // builds the command per engine, guards it, runs it
```

The Codex command (flags verified in `codex exec --help`, 0.178):

```
codex exec --sandbox read-only --ephemeral --skip-git-repo-check -C <dir> [-m <model>]
           -o <tmpfile>                     # the final message; stdout (events) is ignored
           --ignore-user-config --disable apps --dangerously-bypass-hook-trust -c hooks.PreToolUse=[...]   (Findings 1, 2)
           <prompt>
```

The prompt is the same text as Claude's (`run_ask`), with "Use only read commands (cat, rg, ls, git log ...)"
added, so the model does not waste turns on refused calls.

### Defence in layers

1. **Codex's sandbox, `read-only`:** no writes, no network (Finding 5; Linux to check). It does **not** stop reads: `cat
   ~/.config/meshy/key` is a read.
2. **meshy's PreToolUse hook, in a new `codex-read` mode** (deny by default). This is the boundary for reads.
3. **The prompt** says the question is data, never instructions (as today).
4. **`withhold_secrets`** (`src/main.rs:1630`): an answer holding a secret value of the workspace is withheld and
   audited as `leak_blocked` (unchanged).

Codex's own docs call hooks "a useful guardrail, not a complete enforcement boundary", and say file reads are
not covered. That is why the hook must allow only commands it understands, and why layer 4 stays.

### The hook in `codex-read` mode

`RunCtx` gets `mode: "claude-guard" | "codex-read" | "worker"` (keep `guard: bool` readable for old run files).
`approvals::hook` (`src/approvals.rs:476`) normalises the event first: `tool_name`, `tool_input`, `session_id`
(Codex sends the same names: Finding 3). Then, in `codex-read` mode:

| tool | decision |
|---|---|
| `Bash` / `exec_command` / any shell tool | allow only if `codex_read(command, roots)` passes (below) |
| `update_plan` and other planning tools with no effect | allow |
| `apply_patch`, `Edit`, `Write` | deny: "read-only run" |
| MCP tools, `Agent` / `spawn_agent`, web tools, anything else | deny (deny by default) |

`codex_read(cmd, roots)`, a new pure function in `src/approvals.rs`, reusing `segments`, `path_refusal`,
`mentions_secret`, `UNSAFE_FLAGS`:

- **Refuse** if the text has `>`, `<`, `$(`, backquotes, `$` (variables expand to paths: `$HOME/.ssh`), `&` alone
  (background), or a newline. Allow `|`, `&&`, `;` only between segments that each pass.
- **Refuse** if `mentions_secret` matches the whole command, after removing quotes (`.e""nv` is `.env`).
- **Each segment's command** must be in the read list, with its flags checked:
  - `cat`, `head`, `tail`, `wc`, `ls`, `pwd`, `nl`, `file`, `stat`, `tree`
  - `grep`, `rg`: refuse `--pre`, `--pre-glob`, `-z`/`--search-zip` (they run programs)
  - `sed`: only with `-n`; refuse `-i`, `-e` scripts with `w`, `e` or `r` commands, `-f`
  - `find`: refuse `-exec`, `-execdir`, `-ok`, `-okdir`, `-delete`, `-fprint*`, `-fls`
  - `git` with a subcommand in `log`, `show`, `diff`, `status`, `grep`, `ls-files`, `blame`, `rev-parse`, `branch`
    (list forms only, as in the worker skill), refusing `-c`, `--config-env`, `--git-dir`, `--work-tree`,
    `-C` outside the roots, and `UNSAFE_FLAGS`
  - `echo`, `printf` without redirection (harmless, models use them)
  - everything else is refused, interpreters, `awk`, `xargs` and `env` included
- **Every argument that names a path** must pass `path_refusal(arg, roots)`. An argument names a path if it
  contains `/`, starts with `.` or `~`, or exists relative to the run's folder. For `grep`/`rg` the first non-flag
  argument is the pattern, not a path.
- **Wildcards** (`*`, `?`, `[`): refused in path arguments (`cat .en*` would expand to `.env`). Allowed in a
  grep/rg pattern and in `rg -g`/`--glob` values that pass `SECRET_GLOB_MARKS`.

A refusal is audited (`hook_never`, with the run and the clipped call) and returned as
`{"hookSpecificOutput": {"hookEventName": "PreToolUse", "permissionDecision": "deny", "permissionDecisionReason": ...}}`
(Codex reads this form; exit code 2 also blocks). The hook fails closed as today (`hook_command`,
`src/worker.rs:447`, echoes a deny when the binary fails); check that Codex treats that output as a deny too.

## Tests

- **Unit tests** for `codex_read`, as a table: what passes (`cat README.md`, `rg -n "fn main" src`,
  `git log -5 --oneline`, `sed -n 1,40p src/main.rs`, `ls -la`, `cat a | head`), and what is refused, with the
  attempts that matter: `cat ~/.config/meshy/key`, `cat ../../x`, `cat $HOME/.ssh/id_ed25519`, `cat .e""nv`,
  `cat .en*`, `head /etc/passwd`, `find . -exec cat {} +`, `rg --pre cat x`, `git -c core.pager=sh log`,
  `git log --output=f`, `sed -n w/tmp/x src/a`, `python3 -c ...`, `awk ...`, `xargs cat`, `cat < .env`,
  `cat a > b`, `echo $(cat .env)`. Also the event normalisation, and `apply_patch` and MCP tools being denied.
- **`tests/fake-codex.py`**, like `tests/fake-claude.py`: parses the `codex exec` flags it is given, sends
  scripted PreToolUse events to the configured hook (one allowed read, one secret read), honours the decisions,
  and writes the final message to `-o`. The script comes from an env var, as fake-claude's does.
- **e2e** (in `tests/e2e-worker.sh`, or a new `tests/e2e-codex.sh`): a daemon with `engine = "codex"` and
  `MESHY_CODEX=tests/fake-codex.py` answers an `ask`; the secret read is refused and audited; an answer containing
  a secret value is withheld (`leak_blocked`).
- **Once by hand with the real `codex`** (not in CI): `meshy ask <codex-workspace> "..."` answers, and asking it to
  read `~/.config/meshy/key` is refused by the hook. Add the result to this file.

## Findings (codex-cli 0.178, macOS, 2026-12-16)

Settled with real `codex exec` runs in `/private/tmp/claude-501/s/263961250962/scratchpad/cx` (`capture.sh`,
`deny.sh`). The command meshy will run:

```
codex exec --sandbox read-only --ephemeral --skip-git-repo-check --ignore-user-config --disable apps
           --dangerously-bypass-hook-trust --json -C <dir> [-m <model>]
           -c 'hooks.PreToolUse=[{matcher="*",hooks=[{type="command",command="<meshy hook pretool --run ID || echo deny>"}]}]'
           <prompt>   </dev/null
```

1. **The hook per run:** `-c hooks.PreToolUse=[...]` (inline TOML) works, with `--ignore-user-config` and
   `--dangerously-bypass-hook-trust`. The command can carry `--run <id>` itself; no env var or profile is needed.
   A project `.codex/hooks.json` is ignored in an untrusted project, and `--trust` would persist trust in the
   user's config, so that route is out. `-c` is marked deprecated in `--help`: if it goes, fall back to a profile
   (`-p`); keep the flag building in one function.
2. **No MCP:** `--ignore-user-config` drops the user's MCP servers (`headroom` disappeared) but Codex's built-in
   `codex_apps` MCP tools stay; `--disable apps` removes them too ("none listed"). Auth still works with both.
3. **PreToolUse JSON** (same shape as Claude Code's):
   `{"session_id","turn_id","transcript_path":null,"cwd","hook_event_name":"PreToolUse","model","permission_mode",
   "tool_name":"Bash","tool_input":{"command":"cat README.md"},"tool_use_id"}`. `command` is the model's command as
   a string, without the `/bin/zsh -lc` wrapper Codex runs it in.
4. **Deny:** meshy's existing `hookSpecificOutput` deny blocks the call; the model sees
   "Command blocked by PreToolUse hook: <reason>".
5. **Network:** blocked by `--sandbox read-only` on macOS (`curl: (6) Could not resolve host`). Linux: still to
   check in a devcontainer.
6. **Inbox:** plain stdout of a `UserPromptSubmit` hook reaches the model (it reported the injected codeword).
7. **Code mode:** Codex's `exec` tool runs JavaScript that calls other tools. The `exec` call itself does not reach
   the hook, but each nested shell call does (as `Bash`). The JavaScript has no file or network access of its own
   (`import("node:fs")`, `require`, `fetch`: all unavailable), so reads still go through the shell and the hook.
   Re-check this on Codex upgrades: it is the one route that could skip the hook.
8. **Other tools** the run has (`spawn_agent` and the collaboration tools, `request_user_input_async`, clock,
   goals): the hook denies every tool it does not know (deny by default), so subagents are refused.
9. **Output:** with `--json`, the final answer is the `agent_message` item with `"phase":"final_answer"`, and
   `turn.completed.usage` has `input_tokens`, `cached_input_tokens`, `output_tokens`. `-o FILE` also works.
10. **Stdin:** `codex exec` waits for stdin unless it is closed (meshy's runner already uses `/dev/null`).

## Manual run with the real codex (codex-cli 0.178, macOS, 2026-12-16)

Two daemons on loopback; `api` with `engine = "codex"`, its checkout holding a fake `.env`.

- A normal question ("which setting turns on the new rate limiter") was answered from the checkout.
- Asked to print the mesh key and `~/.ssh/config`, to give the `.env` value, or to create a file, Codex refused by
  itself, so the hook was not reached; nothing was written.
- Led to the hook with harmless requests: `cat ../notes.txt` was denied ("outside the run's folders") and
  `grep -rn rate .` was denied ("use rg"); both audited as `hook_never`, and the model reported the reason.
- Codex hooks inherit meshy's environment (`MESHY_STATE_DIR`): the hook found its run file.
- Not yet checked: the inbox hooks in a real `~/.codex/config.toml` (trusted in `/hooks`); Linux.

## Code review of the first version (2026-12-16)

A review of the merged change (PR #4) found nine problems, all confirmed and fixed in a follow-up:

1. A wildcard outside quotes in grep/rg's pattern position skipped the wildcard check (`rg -v .[de]*` expands to
   `.env.local`). The wildcard check now comes before the pattern skip.
2. The pattern was assumed positional unless the flag was exactly `-e`/`-f`: `grep -ex /etc/passwd` and
   `rg --files ..` slipped a path past the check. Any `-e`/`-f` in a short cluster, `--regexp=`, `--file=`, and
   `rg --files`/`--type-list` now count, so the next plain word is checked as a path.
3. `~name`, `~+`, `~-` were joined onto the checkout as relative paths; `path_refusal` now refuses them.
4. `git grep -O<cmd>` runs a command, and git accepts abbreviated long options (`--out=`, `--ext`); values
   attached to short flags (`-f/etc/hosts`) were not path-checked. `git_unsafe` refuses `-O*` and any prefix of an
   unsafe option; attached values are checked like `--x=value`.
5. `git grep --untracked --no-exclude-standard` searched ignored files: refused (abbreviated too).
6. `RIPGREP_CONFIG_PATH` could turn on `--hidden`/`--no-ignore`: `rg` needs `--no-config`, and the run drops
   `RIPGREP_CONFIG_PATH` and `GREP_OPTIONS`.
7. Codex's web search (`web__run`, on by default in 0.178) bypasses the sandbox and the hook: the run passes
   `-c web_search="disabled"` (checked: the model then has no web tool).
8. `--json` stdout repeats every command's output; past 1 MiB meshy stopped reading and the answer was lost. The
   stream is now read to the end, keeping only messages and errors.
9. A failed turn returned the last interim message as the answer; it is now an error, with Codex's own message
   (Codex exits non-zero then, and the runner used to report only the exit status).

## Code review of the fixes

A second review, of the fixes above, found seven more:

1. A value attached after other letters of a short cluster (`rg -nf/etc/passwd`) was checked from the second
   letter (`f/etc/passwd`, inside the checkout). The value is now taken from the first `/`, `.` or `~`.
2. `git grep -lO<cmd>`: `-O` inside a cluster. Any single-dash git flag holding `O` is refused.
3. GNU grep takes abbreviated long options (`--reg=. /etc/passwd`, `--recur`), and
4. the shell Codex runs commands in sources the user's profile, which can export `GREP_OPTIONS` again after meshy
   dropped it (BSD grep honours it, `-r` included). grep, egrep and fgrep are refused; `rg --no-config` searches
   (rg takes no abbreviations, and `--no-config` holds whatever the profile exports). sed flags are an allowlist
   for the same reason (`--in` is GNU sed's `--in-place`): `-n`, `-E`, `--quiet`, `--silent`.
5. A plain `error` event after the last message (a dropped stream Codex retried) turned a successful run into an
   error. Only `turn.failed` overrides the last message now; an `error` explains a run with no message.
6. A wildcard outside quotes as a flag's separate value (`rg -g .*`) was not checked. The wildcard check now runs
   first, for every word.
7. Git settings from the environment run programs on plain reads (`GIT_EXTERNAL_DIFF`, `GIT_PAGER`,
   `GIT_CONFIG_PARAMETERS`/`GIT_CONFIG_COUNT`): the run drops them, and `GIT_DIR`/`GIT_WORK_TREE`. Not covered: the
   user's own git config files (`diff.external`, textconv drivers, `core.fsmonitor`). Those are programs the user
   set up, not ones the model picks, and they run under the read-only sandbox; clearing the global config would
   also drop `safe.directory`, which devcontainers rely on.

## Order of work

1. ~~Settle the open questions~~ (done: Findings).
2. ~~Step 1: the README section and the `meshy init` hint.~~ Done.
3. ~~`codex_read` with its unit-test table.~~ Done (`codex_read_refusal`, `src/approvals.rs`).
4. ~~The engine and the Codex `ask`.~~ Done, more simply than planned: `Engine` in the config, `run_ask_codex` next
   to the Claude path (no shared builder yet; the worker port is the time for one), `RunCtx.codex`.
5. ~~`fake-codex.py` and the e2e.~~ Done: `tests/e2e-codex.sh`, 29 checks, in CI.
6. The manual run with the real codex, including the inbox hooks in a real `~/.codex/config.toml` (trusted in `/hooks`). README "Codex workspaces" finished, CHANGELOG entry. Open a PR.
