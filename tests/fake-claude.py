#!/usr/bin/env python3
"""A stand-in for `claude -p` in tests/e2e-worker.sh. It reads the worker's arguments, calls the real PreToolUse
hook from --settings the way Claude Code does, and prints a result shaped like `--output-format json`.

Event text drives it: "defer: <cmd>" makes it try that Bash command (the hook decides), anything else gets
"answer: <text>" back to the sender; a timer event becomes a digest line. Every call is logged to $FAKE_DIR/calls.jsonl.
"""
import json, os, re, subprocess, sys

args = sys.argv[1:]
fake_dir = os.environ["FAKE_DIR"]
os.makedirs(fake_dir, exist_ok=True)

def opt(name):
    return args[args.index(name) + 1] if name in args else None

prompt = args[1] if len(args) > 1 and not args[1].startswith("--") else None
session = opt("--resume") or opt("--session-id")
settings = json.loads(opt("--settings"))
hook_cmd = settings["hooks"]["PreToolUse"][0]["hooks"][0]["command"]
with open(os.path.join(fake_dir, "calls.jsonl"), "a") as f:
    f.write(json.dumps({"session": session, "resume": "--resume" in args, "prompt": (prompt or "")[:300],
                        "bytes": len(prompt or ""), "unchanged": (prompt or "").count("(unchanged in this session)"),
                        "tools": opt("--tools"), "allowed": opt("--allowedTools"), "env_worker": os.environ.get("MESHY_WORKER")}) + "\n")
state_file = os.path.join(fake_dir, f"session-{session}.json")

def hook(cmd):
    ev = {"session_id": session, "hook_event_name": "PreToolUse", "tool_name": "Bash",
          "tool_input": {"command": cmd, "description": "fake"}, "tool_use_id": "toolu_fake_" + str(abs(hash(cmd)) % 10**6)}
    out = subprocess.run(["sh", "-c", hook_cmd], input=json.dumps(ev), capture_output=True, text=True).stdout.strip()
    if not out:
        return "pass", ev
    return json.loads(out)["hookSpecificOutput"]["permissionDecision"], ev

def result(so, stop="end_turn", deferred=None):
    r = {"type": "result", "is_error": False, "stop_reason": stop, "session_id": session, "total_cost_usd": 0.0, "num_turns": 1,
         "usage": {"input_tokens": 11, "cache_read_input_tokens": 22, "cache_creation_input_tokens": 33, "output_tokens": 44},
         "result": "fake", "structured_output": so}
    if deferred:
        r["deferred_tool_use"] = deferred
    print(json.dumps(r))
    sys.exit(0)

empty = lambda **kw: {"replies": [], "attention": [], "followups": [], **kw}

if prompt is None:  # resumed after an approval: the deferred call runs again through the hook
    st = json.load(open(state_file))
    decision, _ = hook(st["cmd"])
    result(empty(replies=[{"to": st["from"], "text": f"ran {st['cmd']} ({decision})"}], progress=f"ran {st['cmd']}"))
if prompt.startswith("The approver said no"):
    st = json.load(open(state_file))
    result(empty(replies=[{"to": st["from"], "text": f"skipped {st['cmd']}: the approver said no"}]))

events = json.loads(re.search(r"<events>\n(.*)\n</events>", prompt, re.S).group(1))
so = empty(progress="seen " + ",".join(e.get("uid") or e.get("id", "") for e in events), index_add=["fake index line"])
for e in events:
    text = e.get("text", "")
    if e["source"] == "timer":
        so["attention"].append({"tier": "digest", "key": "timer", "text": "timer: " + text})
    elif text.startswith("defer: "):
        cmd = text[len("defer: "):]
        decision, ev = hook(cmd)
        if decision == "defer":
            json.dump({"cmd": cmd, "from": e["from"]}, open(state_file, "w"))
            result(None, stop="tool_deferred", deferred={"id": ev["tool_use_id"], "name": "Bash", "input": ev["tool_input"]})
        so["replies"].append({"to": e["from"], "text": f"{cmd}: {decision}"})
    elif text.startswith("followup: "):
        so["followups"].append({"in_minutes": 1, "text": text})
    else:
        so["replies"].append({"to": e["from"], "text": "answer: " + text})
result(so)
