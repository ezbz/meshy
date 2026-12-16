#!/usr/bin/env python3
"""A stand-in for `codex exec` in tests/e2e-codex.sh. It reads meshy's arguments, calls the real PreToolUse hook from
`-c hooks.PreToolUse=[...]` the way Codex does, runs the calls the hook lets through, and prints `--json` events.

The question drives it, one instruction per line: "run: <cmd>" sends that shell command through the hook (and runs
it in -C's folder if the hook allows it, its output repeated in the event stream as Codex does), "tool: <name>" sends a
non-shell tool call, "say: <text>" puts the text in the answer, "fail: <text>" ends the turn with that error after an
interim message. Every invocation is logged to $FAKE_DIR/codex-calls.jsonl.
"""
import json, os, re, subprocess, sys, tomllib

args = sys.argv[1:]
fake_dir = os.environ["FAKE_DIR"]
os.makedirs(fake_dir, exist_ok=True)
assert args[0] == "exec", args

def opt(name):
    return args[args.index(name) + 1] if name in args else None

hook_cmd = None
for i, a in enumerate(args):
    if a == "-c" and args[i + 1].startswith("hooks.PreToolUse="):
        hook_cmd = tomllib.loads(args[i + 1])["hooks"]["PreToolUse"][0]["hooks"][0]["command"]
prompt, cwd = args[-1], opt("-C")
with open(os.path.join(fake_dir, "codex-calls.jsonl"), "a") as f:
    f.write(json.dumps({"args": args[:-1], "env_worker": os.environ.get("MESHY_WORKER"), "hook": bool(hook_cmd),
                        "ripgrep_config": os.environ.get("RIPGREP_CONFIG_PATH")}) + "\n")

def hook(tool, tool_input):
    ev = {"session_id": "fake-thread", "turn_id": "t1", "transcript_path": None, "cwd": cwd, "hook_event_name": "PreToolUse",
          "model": "fake", "permission_mode": "default", "tool_name": tool, "tool_input": tool_input, "tool_use_id": "exec-fake"}
    out = subprocess.run(["sh", "-c", hook_cmd], input=json.dumps(ev), capture_output=True, text=True).stdout.strip()
    if not out:
        return "pass", ""
    d = json.loads(out)["hookSpecificOutput"]
    return d["permissionDecision"], d.get("permissionDecisionReason", "")

question = re.search(r"<question>\n(.*)\n</question>", prompt, re.S).group(1)
lines, events, failure = [], [], None
for line in question.splitlines():
    kind, _, rest = line.partition(": ")
    if kind == "run":
        decision, why = hook("Bash", {"command": rest})
        if decision == "deny":
            lines.append(f"denied {rest}: {why}")
        else:
            out = subprocess.run(["sh", "-c", rest], cwd=cwd, capture_output=True, text=True).stdout.strip()
            events.append({"type": "item.completed", "item": {"id": "item_1", "type": "command_execution", "command": rest,
                                                              "aggregated_output": out, "exit_code": 0, "status": "completed"}})
            lines.append(f"ran {rest}: {out[:200]}")
    elif kind == "tool":
        decision, why = hook(rest, {"input": "x"})
        lines.append(f"{'denied' if decision == 'deny' else 'used'} tool {rest}" + (f": {why}" if why else ""))
    elif kind == "say":
        lines.append(rest)
    elif kind == "fail":
        failure = rest

print(json.dumps({"type": "thread.started", "thread_id": "fake-thread"}))
print(json.dumps({"type": "turn.started"}))
for e in events:
    print(json.dumps(e))
if failure:
    print(json.dumps({"type": "item.completed", "item": {"id": "item_8", "type": "agent_message", "text": "I'll check the README first", "phase": "commentary"}}))
    print(json.dumps({"type": "turn.failed", "error": {"message": failure}}))
    sys.exit(1)
print(json.dumps({"type": "item.completed", "item": {"id": "item_9", "type": "agent_message", "text": "\n".join(lines) or "nothing to do",
                                                     "phase": "final_answer"}}))
print(json.dumps({"type": "turn.completed", "usage": {"input_tokens": 1, "cached_input_tokens": 0, "output_tokens": 1}}))
