#!/usr/bin/env bash
# End-to-end test of the worker on loopback, in throwaway dirs, with tests/fake-claude.py in place of `claude`
# (it calls the real PreToolUse hook). Usage: tests/e2e-worker.sh (it builds its own test binary).
# a: worker on, phone is its approver. b: worker off. phone: a caller.
# Never touches the real config, key, state or the daemon on :7480.
set -uo pipefail
cd "$(dirname "$0")/.."
cargo build --release --quiet --features test-client --target-dir target/test-client || exit 1
NEW=$PWD/target/test-client/release/meshy
FAKE=$PWD/tests/fake-claude.py
SKILL=${SKILL:-$PWD/skills/mesh-worker/SKILL.md}
T=$(mktemp -d "${TMPDIR:-/tmp}/meshy-e2e-worker.XXXX")
KEY=$(python3 -c "import os;print(os.urandom(32).hex())")
PASS=0; FAIL=0; PIDS=()
ok()   { PASS=$((PASS+1)); echo "  PASS $*"; }
bad()  { FAIL=$((FAIL+1)); echo "  FAIL $*"; }
check(){ local name=$1; shift; if "$@" >/dev/null 2>&1; then ok "$name"; else bad "$name"; fi; }
# waitfor <name> <shell condition>: up to 20 s
waitfor(){ local name=$1 cond=$2; for _ in $(seq 1 40); do if bash -c "$cond" >/dev/null 2>&1; then ok "$name"; return; fi; sleep 0.5; done; bad "$name"; }
cleanup(){ for p in "${PIDS[@]}"; do kill "$p" 2>/dev/null; done; }
trap cleanup EXIT

mk() {
  local n=$1 port=$2 peer=$3 extra=${4:-}
  mkdir -p "$T/$n/cfg" "$T/$n/state" "$T/$n/home"
  printf '%s\n' "$KEY" > "$T/$n/cfg/key"; chmod 600 "$T/$n/cfg/key"
  cat > "$T/$n/cfg/config.toml" <<EOF
name = "$n"
listen = "127.0.0.1:$port"
workdir = "$T/$n/home"
seeds = ["127.0.0.1:$peer"]
[attention]
file = "$T/$n/attention.jsonl"
quiet = ""
$extra
EOF
}
E()      { echo "HOME=$T/$1/home MESHY_CONFIG_DIR=$T/$1/cfg MESHY_STATE_DIR=$T/$1/state MESHY_CLAUDE=$FAKE FAKE_DIR=$T/$1/fake MESHY_FAST=1"; }
run()    { local n=$1; shift; env $(E "$n") "$NEW" "$@"; }
client() { local n=$1; shift; env $(E "$n") MESHY_NO_LISTEN=1 "$NEW" "$@"; }
start()  { local n=$1; ( exec env $(E "$n") "$NEW" serve >>"$T/$n.serve.log" 2>&1 ) & PIDS+=($!); eval "PID_$n=$!"; }
att()    { cat "$T/$1/attention.jsonl" 2>/dev/null; }
inbox()  { cat "$T/$1"/state/inbox/*.json "$T/$1"/state/inbox/read/*.json 2>/dev/null; }

mk phone 17599 17591
PHONE_KEY=$(client phone identity | awk '{print $2}')
mk a 17591 17592 "[worker]
enabled = true
max_turns_per_day = 3
[approvals.approvers]
phone = \"$PHONE_KEY\"
[audit.readers]
phone = \"$PHONE_KEY\"
[watch]
peers = [\"b\"]
down_after_secs = 3"
mk b 17592 17591 '[watch]
enabled = false'
mkdir -p "$T/a/home/.claude/skills/mesh-worker"; cp "$SKILL" "$T/a/home/.claude/skills/mesh-worker/SKILL.md"
start a; start b; sleep 2

echo "== a question gets a background answer"
run b sync a --ref ISSUE-1 --want-reply --text "what is X" >/dev/null
waitfor "b receives a's answer" "grep -q 'answer: what is X' $T/b/state/inbox/*.json"
check "the answer names the question it answers" bash -c "python3 -c \"
import json,glob,sys
q=[json.load(open(f)) for f in glob.glob('$T/a/state/inbox/*.json') if 'what is X' in open(f).read()][0]
r=[json.load(open(f)) for f in glob.glob('$T/b/state/inbox/*.json') if 'answer: what is X' in open(f).read()][0]
sys.exit(0 if r['reply_to']==q['uid'] and r['thread']=='ISSUE-1' and r['ref']=='ISSUE-1' else 1)\""
check "a's chat inbox still has the question (option A)" bash -c "ls $T/a/state/inbox/*.json | xargs grep -l 'what is X'"
check "the run is read-only + Bash" bash -c "grep -q '\"tools\": \"Bash,Glob,Grep,Read\"' $T/a/fake/calls.jsonl"
check "the run sees MESHY_WORKER" bash -c "grep -q '\"env_worker\": \"1\"' $T/a/fake/calls.jsonl"
check "the thread keeps its session" bash -c "ls $T/a/state/threads/ | grep -q issue-1"
check "memory: progress and index written" bash -c "grep -q seen $T/a/state/memory/progress/*.md && grep -q 'fake index line' $T/a/state/memory/index.md"
check "memory: the reply is in reported.md" bash -c "grep -q 'reply to b on ISSUE-1' $T/a/state/memory/reported.md"
run b sync a --ref ISSUE-1 --text "second" >/dev/null
waitfor "the second message resumes the same session" "[ \$(grep -c '\"resume\": true' $T/a/fake/calls.jsonl) -ge 1 ]"
check "and is not sent the notes it wrote itself again" bash -c "grep '\"resume\": true' $T/a/fake/calls.jsonl | head -1 | grep -q '\"unchanged\": 1'"

echo "== chat-only work is refused, not deferred"
run b sync a --ref ISSUE-2 --text "defer: git push origin main" >/dev/null
waitfor "b is told it was denied" "grep -q 'git push origin main: deny' $T/b/state/inbox/*.json"
check "a's attention: needs a chat" bash -c "grep -q mesh-chat-needed $T/a/attention.jsonl"

echo "== a gated call waits for the phone"
run b sync a --ref ISSUE-3 --text "defer: cargo build" >/dev/null
waitfor "an approval is filed" "grep -q mesh-approval $T/a/attention.jsonl"
ID=$(python3 -c "import json;print([json.loads(l) for l in open('$T/a/attention.jsonl') if 'mesh-approval' in l][0]['approval'])")
HASH=$(python3 -c "import json;print([json.loads(l) for l in open('$T/a/attention.jsonl') if 'mesh-approval' in l][0]['hash'])")
check "the attention line carries the call" bash -c "grep mesh-approval $T/a/attention.jsonl | grep -q 'cargo build'"
run b sync a --ref ISSUE-3 --text "meanwhile" >/dev/null
sleep 3
check "the thread is held while the approval is open" bash -c "run() { env $(E a) $NEW \"\$@\"; }; run worker | grep -q 'pending.*ISSUE-3'"
out=$(run b approve-as a "$ID" "$HASH" yes 2>&1); echo "    b: $out"
check "a workspace that is not an approver is refused" grep -q 'may not approve' <<<"$out"
mk imp 17598 17591; sed 's/^name = "imp"/name = "phone"/' "$T/imp/cfg/config.toml" > "$T/imp/cfg/c.tmp" && mv "$T/imp/cfg/c.tmp" "$T/imp/cfg/config.toml"
out=$(client imp approve-as a "$ID" "$HASH" yes 2>&1); echo "    another key under the phone's name: $out"
check "the approver's name with another key is dropped" bash -c "! grep -q approved <<<'$out' && grep -q '\"state\": \"pending\"' $T/a/state/approvals/$ID.json"
check "and it did not take the name" bash -c "! grep -q '\"phone\"' $T/a/state/peers.json"
out=$(client phone approve-as a "$ID" "0000" yes 2>&1); echo "    phone, wrong hash: $out"
check "a wrong hash is refused" grep -q 'hash does not match' <<<"$out"
out=$(client phone approve-as a "$ID" "$HASH" yes 2>&1); echo "    phone: $out"
check "the phone's yes is accepted" grep -q approved <<<"$out"
waitfor "the approved call runs once, through the hook" "grep -q 'ran cargo build (allow)' $T/b/state/inbox/*.json"
waitfor "the held message runs after it" "grep -q 'answer: meanwhile' $T/b/state/inbox/*.json"
check "the approval is done" bash -c "grep -q '\"state\": \"done\"' $T/a/state/approvals/$ID.json"
check "the attention line is resolved" bash -c "grep '\"resolved\"' $T/a/attention.jsonl | grep -q $ID"
out=$(client phone approve-as a "$ID" "$HASH" yes 2>&1)
check "a second yes is refused" grep -q 'not pending' <<<"$out"

echo "== a no comes back to the session"
run b sync a --ref ISSUE-4 --text "defer: make deploy" >/dev/null
waitfor "second approval filed" "[ \$(grep -c mesh-approval $T/a/attention.jsonl) -ge 2 ]"
ID2=$(python3 -c "import json;print([json.loads(l) for l in open('$T/a/attention.jsonl') if 'mesh-approval' in l][-1]['approval'])")
HASH2=$(python3 -c "import json;print([json.loads(l) for l in open('$T/a/attention.jsonl') if 'mesh-approval' in l][-1]['hash'])")
client phone approve-as a "$ID2" "$HASH2" no --note "not today" >/dev/null
waitfor "the run is told no" "grep -q 'skipped make deploy: the approver said no' $T/b/state/inbox/*.json"
check "the no carries the approver's note into the prompt" bash -c "grep -q 'not today' $T/a/fake/calls.jsonl"

echo "== a hook that fails denies"
out=$(echo '{"tool_name":"Bash","tool_input":{"command":"ls"},"session_id":"s"}' | run a hook pretool --run nosuchrun)
check "an unknown run is denied" grep -q '"permissionDecision":"deny"' <<<"$out"
out=$(echo 'not json' | run a hook pretool --run nosuchrun)
check "unreadable input is denied" grep -q '"permissionDecision":"deny"' <<<"$out"

echo "== timers"
run a timer add --in 1m --thread ISSUE-5 --text "check dashboard" >/dev/null
check "timer list" bash -c "env $(E a) $NEW timer list | grep -q 'check dashboard'"
python3 - "$T/a/state/timers.json" <<'EOF'
import json,sys,time
p=sys.argv[1]; v=json.load(open(p))
for t in v: t["due"]=int(time.time())-1
json.dump(v,open(p,"w"))
EOF
waitfor "a due timer lands in the chat inbox" "grep -l '\"kind\": \"timer\"' $T/a/state/inbox/*.json"
waitfor "and reaches the worker" "grep -q 'timer: check dashboard' $T/a/attention.jsonl"
check "a follow-up fires once" bash -c "! env $(E a) $NEW timer list | grep -q 'check dashboard'"
run b sync a --ref ISSUE-6 --text "followup: later" >/dev/null
waitfor "the worker sets a follow-up" "env $(E a) $NEW timer list | grep -q 'followup: later'"
python3 - "$T/a/state/timers.json" <<'EOF2'
import json,sys,time
p=sys.argv[1]; v=json.load(open(p))
for t in v: t["due"]=int(time.time())-1
json.dump(v,open(p,"w"))
EOF2
waitfor "the worker's own follow-up reaches the worker" "grep -q 'timer: followup: later' $T/a/attention.jsonl"
check "but not the chat inbox" bash -c "! grep -l 'followup: later' $T/a/state/inbox/*.json 2>/dev/null | xargs -r grep -l '\"kind\": \"timer\"' | grep -q ."
out=$(run a timer add --every "weekdays 07:30" --text brief 2>&1)
check "a schedule" grep -q 'weekdays 07:30' <<<"$out"

echo "== the turn cap"
for i in 1 2 3 4; do run b sync a --ref CAP --text "q$i" >/dev/null; sleep 2.5; done
waitfor "over the cap: one interrupt" "grep -q mesh-thread-capped $T/a/attention.jsonl"
check "the 4th question is not answered" bash -c "! grep -q 'answer: q4' $T/b/state/inbox/*.json"
python3 - "$T/a/state/timers.json" <<'EOF3'
import json,sys,time
p=sys.argv[1]; v=json.load(open(p))
v.append({"id":"c"*24,"thread":"CAP","text":"own follow-up","due":int(time.time())-1,"every":"","by":"worker"})
json.dump(v,open(p,"w"))
EOF3
waitfor "the worker's own follow-up on a capped thread waits for tomorrow" "grep -l 'own follow-up' $T/a/state/events/*.json | xargs python3 -c 'import json,sys,time; e=json.load(open(sys.argv[1])); sys.exit(0 if e[\"state\"]==\"pending\" and e[\"not_before\"]>time.time() else 1)'"

echo "== the audit of a time window"
check "a run's tokens are audited" bash -c "grep '\"op\":\"worker_done\"' $T/a/state/audit.jsonl | grep -q '\"cache_read\":22'"
run a audit --since 1h --json > "$T/audit.local" 2>"$T/audit.err"
check "it holds the work" bash -c "grep -q '\"op\":\"worker_reply\"' $T/audit.local && grep -q '\"op\":\"hook_allow\"' $T/audit.local && grep -q '\"op\":\"approve\"' $T/audit.local && grep -q 'what is X' $T/audit.local"
check "and no pings, hellos or upkeep" bash -c "! grep -qE '\"kind\":\"(ping|hello|job)\"|\"op\":\"(serve_start|peer_up|peer_down|event_queued|inbox_written)\"' $T/audit.local"
check "--all has them" bash -c "env $(E a) $NEW audit --since 1h --all --json | grep -q serve_start"
check "a window before everything is empty" bash -c "[ -z \"\$(env $(E a) $NEW audit --since 2d --until 1d --json)\" ]"
out=$(run b audit --of a --since 1h 2>&1); echo "    b: $out"
check "a workspace that is not a reader is refused" grep -q 'may not read the audit' <<<"$out"
check "and the refusal is in the audit" bash -c "env $(E a) $NEW audit --since 1h --json | grep -q audit_refused"
UNTIL=$(python3 -c "import time;print(int(time.time())-1)")
run a audit --since 1h --until "$UNTIL" --json > "$T/audit.a"
client phone audit --of a --since 1h --until "$UNTIL" --json > "$T/audit.phone" 2>"$T/audit.err"; cat "$T/audit.err"
check "a reader gets the same entries over the mesh" bash -c "[ -s $T/audit.a ] && diff -q $T/audit.a $T/audit.phone"

echo "== pulses and the watcher"
run b pulse watch_ecs --every 90s
check "b's ping carries its pulses" bash -c "env $(E a) $NEW peers b >/dev/null"
python3 - "$T/b/state/pulses.json" <<'EOF'
import json,sys
p=sys.argv[1]; d=json.load(open(p)); d["watch_ecs"]["last"]-=1000; json.dump(d,open(p,"w"))
EOF
waitfor "a late pulse on b is reported by a" "grep -q 'pulse-late' $T/a/attention.jsonl"
run b pulse watch_ecs --every 90s
waitfor "its recovery too" "grep -q 'pulse b watch_ecs is fine again' $T/a/attention.jsonl"
kill "$PID_b"
waitfor "b down for longer than down_after_secs" "grep -q peer-down $T/a/attention.jsonl"

echo "== a restart: leases back, executing approvals unknown"
kill "$PID_a"; sleep 0.5
python3 - "$T/a/state/approvals/$ID2.json" <<'EOF'
import json,sys
p=sys.argv[1]; d=json.load(open(p)); d["state"]="executing"; json.dump(d,open(p,"w"))
EOF
start a; sleep 2
check "an executing call becomes unknown" bash -c "grep -q '\"state\": \"unknown\"' $T/a/state/approvals/$ID2.json"
check "and the attention list says so" bash -c "grep -q mesh-approval-unknown $T/a/attention.jsonl"

echo "== no secrets in the audit"
check "the key is not in any audit or attention file" bash -c "! grep -rq $KEY $T/a/state $T/b/state $T/a/attention.jsonl"

echo "== $PASS passed, $FAIL failed (logs: $T)"
[ "$FAIL" = 0 ] && rm -rf "$T"
[ "$FAIL" = 0 ]
