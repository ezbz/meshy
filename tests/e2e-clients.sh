#!/usr/bin/env bash
# End-to-end test of callers that never listen: a peer whose requests carry no `port` (an app on a laptop or phone).
# Usage: cargo build --release && tests/e2e-clients.sh
# On loopback, in throwaway dirs; never touches the real config, key, state or the daemon on :7480.
# Such a caller here is this binary run with MESHY_NO_LISTEN=1: its requests leave `port` out.
set -uo pipefail
NEW=${NEW:-$(cd "$(dirname "$0")/.." && pwd)/target/release/meshy}
T=$(mktemp -d "${TMPDIR:-/tmp}/meshy-e2e-clients.XXXX")
KEY=$(python3 -c "import os;print(os.urandom(32).hex())")
PASS=0; FAIL=0; PIDS=()
ok()   { PASS=$((PASS+1)); echo "  PASS $*"; }
bad()  { FAIL=$((FAIL+1)); echo "  FAIL $*"; }
check(){ local name=$1; shift; if "$@" >/dev/null 2>&1; then ok "$name"; else bad "$name"; fi; }
cleanup(){ for p in "${PIDS[@]}"; do kill "$p" 2>/dev/null; done; }
trap cleanup EXIT

# mk <name> <port> <seed ports...>
mk() {
  local n=$1 port=$2; shift 2
  mkdir -p "$T/$n/cfg" "$T/$n/state" "$T/$n/home"
  printf '%s\n' "$KEY" > "$T/$n/cfg/key"; chmod 600 "$T/$n/cfg/key"
  local seeds=""; for p in "$@"; do seeds+="\"127.0.0.1:$p\", "; done
  cat > "$T/$n/cfg/config.toml" <<EOF
name = "$n"
listen = "127.0.0.1:$port"
workdir = "$T/$n/home"
seeds = [${seeds%, }]
[ask]
enabled = false
[exports.small]
cmd = ["echo", "hello from $n"]
[actions.hello]
cmd = ["echo", "acted by $n"]
EOF
}
E()      { echo "HOME=$T/$1/home MESHY_CONFIG_DIR=$T/$1/cfg MESHY_STATE_DIR=$T/$1/state MESHY_ACT_DRY_RUN=1"; }
run()    { local n=$1; shift; env $(E "$n") "$NEW" "$@"; }
client() { local n=$1; shift; env $(E "$n") MESHY_NO_LISTEN=1 "$NEW" "$@"; }
start()  { local n=$1; ( exec env $(E "$n") "$NEW" serve >/dev/null 2>&1 ) & PIDS+=($!); }

mk a 17491 17492; mk b 17492 17491; mk phone 17499 17491
start a; start b; sleep 2

echo "== a caller talks to a workspace"
out=$(client phone sync a --ref C-1 --text "from the phone" 2>&1); echo "    $out"
check "caller sync delivered"            grep -q delivered <<<"$out"
check "a inbox has it"                   bash -c "grep -l C-1 $T/a/state/inbox/*.json"
check "get from a caller"                bash -c "env $(E phone) MESHY_NO_LISTEN=1 $NEW get a small | grep -q 'hello from a'"
out=$(client phone act a hello 2>&1)
check "act + job polling from a caller"  grep -q 'a: hello exit=0' <<<"$out"

echo "== the workspace pins it, never routes to it"
addr() { python3 -c "import json,sys; d=json.load(open(sys.argv[1])); p=d.get(sys.argv[2]); print('MISSING' if p is None else repr(p['addr'])+(' pinned' if p.get('pubkey') else ''))" "$T/$1/state/peers.json" "$2"; }
check "pinned, with no address"         bash -c "[ \"$(addr a phone)\" = \"'' pinned\" ]"
out=$(run a sync all --ref C-2 --text everyone 2>&1); echo "$out" | sed 's/^/    /'
check "sync all skips it"                bash -c "! grep -q phone <<<'$out' && grep -q 'b: delivered' <<<'$out'"
out=$(run a act all hello 2>&1)
check "act all skips it"                 bash -c "! grep -q phone <<<'$out' && grep -q 'b: hello exit=0' <<<'$out'"
out=$(run a sync phone --text x 2>&1); echo "    $out"
check "sync <caller> fails at once"      grep -q "phone doesn't listen" <<<"$out"
check "nothing queued for it"            test ! -e "$T/a/state/outbox/phone"
out=$(run a peers 2>&1); echo "$out" | sed 's/^/    /'
check "peers lists callers separately"   bash -c "grep -q '^callers ' <<<'$out' && grep -q '^  phone ' <<<'$out'"
check "a caller is never shown DOWN"     bash -c "! grep -q '^phone .*DOWN' <<<'$out'"
sleep 61   # one minute loop: the daemon must not greet the client
check "the minute loop never greets it"  bash -c "! grep '\"op\":\"tx\"' $T/a/state/audit.jsonl | grep -q '\"peer\":\"phone\"'"

echo "== a stale address heals"
python3 - "$T/a/state/peers.json" <<'PY2'
import json,sys; p=sys.argv[1]; d=json.load(open(p)); d['phone']['addr']='127.0.0.1:17491'; json.dump(d,open(p,'w'))
PY2
check "stale state: phone at a's own address" bash -c "[ \"$(addr a phone)\" = \"'127.0.0.1:17491' pinned\" ]"
client phone get a small >/dev/null 2>&1
check "the next call clears it"          bash -c "[ \"$(addr a phone)\" = \"'' pinned\" ]"
check "a's own address isn't a peer"     bash -c "! grep -q '127.0.0.1:17491' $T/a/state/peers.json"

echo "== identity"
mkdir -p "$T/evil"; cp -r "$T/phone/cfg" "$T/evil/cfg"; rm -f "$T/evil/cfg/identity"; mkdir -p "$T/evil/state" "$T/evil/home"
out=$(client evil sync a --ref EVIL --text spoof 2>&1); echo "    $out"
check "caller impostor (new key) refused" bash -c "! grep -rq EVIL $T/a/state/inbox/"
check "a audited the key mismatch"       bash -c "grep rx_rejected $T/a/state/audit.jsonl | grep -q 'phone presented key'"
mkdir -p "$T/bc"; cp -r "$T/phone/cfg" "$T/bc/cfg"; rm -f "$T/bc/cfg/identity"; mkdir -p "$T/bc/state" "$T/bc/home"
sed 's/^name = .*/name = "b"/' "$T/bc/cfg/config.toml" > "$T/bc/cfg/c.tmp" && mv "$T/bc/cfg/c.tmp" "$T/bc/cfg/config.toml"; sleep 10
out=$(client bc sync a --ref BCL --text x 2>&1)
check "a caller can't take a workspace's name" bash -c "! grep -rq BCL $T/a/state/inbox/"
check "trust <caller> unpins it"         bash -c "env $(E a) $NEW trust phone | grep -q 'pin removed'"
out=$(client evil sync a --ref EVIL2 --text "re-created phone" 2>&1)
check "after trust, the new key pins"    grep -q delivered <<<"$out"

echo; echo "PASS=$PASS FAIL=$FAIL  (dirs: $T)"
[ $FAIL = 0 ]
