#!/usr/bin/env bash
# End-to-end test of the client SDKs (clients/): each one walks every request kind against a real daemon.
# Usage: cargo build --release && tests/e2e-sdks.sh
# Needs node (JS SDK, and to derive the clients' public keys). Swift runs where `swift` is (macOS); Kotlin where
# `gradle` or `kotlinc` is. An SDK whose toolchain is missing is skipped, and says so.
# On loopback, in throwaway dirs; never touches the real config, key, state or the daemon on :7480.
set -uo pipefail
ROOT=$(cd "$(dirname "$0")/.." && pwd)
NEW=${NEW:-$ROOT/target/release/meshy}
T=$(mktemp -d "${TMPDIR:-/tmp}/meshy-e2e-sdks.XXXX")
KEY=$(python3 -c "import os;print(os.urandom(32).hex())")
PORT=17521
PASS=0; FAIL=0; SKIP=0; PIDS=()
ok()   { PASS=$((PASS+1)); echo "  PASS $*"; }
bad()  { FAIL=$((FAIL+1)); echo "  FAIL $*"; }
check(){ local name=$1; shift; if "$@" >/dev/null 2>&1; then ok "$name"; else bad "$name"; fi; }
cleanup(){ for p in "${PIDS[@]}"; do kill "$p" 2>/dev/null; done; }
trap cleanup EXIT
command -v node >/dev/null || { echo "node is required"; exit 1; }

# One identity per SDK, each an approver on the daemon.
# (plain variables, not an associative array: macOS still ships bash 3.2)
for s in js swift kotlin; do
  eval "PRIV_$s=$(python3 -c "import os;print(os.urandom(32).hex())")"
  priv=PRIV_$s
  eval "PUB_$s=$(node --input-type=module -e "import {publicFromPrivate} from '$ROOT/clients/js/src/index.js'; console.log(publicFromPrivate(Buffer.from('${!priv}','hex')).toString('hex'))")"
done

mkdir -p "$T/ws/cfg" "$T/ws/state" "$T/ws/home"
printf '%s\n' "$KEY" > "$T/ws/cfg/key"; chmod 600 "$T/ws/cfg/key"
echo '{"id":"x1","ts":1800000000,"type":"note","text":"from the e2e","tier":"interrupt"}' > "$T/ws/attention.jsonl"
cat > "$T/ws/cfg/config.toml" <<EOF
name = "ws"
listen = "127.0.0.1:$PORT"
workdir = "$T/ws/home"
seeds = []
[ask]
enabled = false
[exports.small]
cmd = ["echo", "hello from ws"]
[exports.attention]
file = "$T/ws/attention.jsonl"
[actions.hello]
cmd = ["echo", "acted by ws"]
[attention]
file = "$T/ws/attention.jsonl"
[watch]
enabled = false
[approvals.approvers]
sdk-js = "$PUB_js"
sdk-swift = "$PUB_swift"
sdk-kotlin = "$PUB_kotlin"
EOF
E="HOME=$T/ws/home MESHY_CONFIG_DIR=$T/ws/cfg MESHY_STATE_DIR=$T/ws/state MESHY_ACT_DRY_RUN=1"
( exec env $E "$NEW" serve >"$T/ws/serve.log" 2>&1 ) & PIDS+=($!)
sleep 2

smoke_env() { local v=PRIV_$1; echo "MESHY_SMOKE_ADDR=127.0.0.1:$PORT MESHY_SMOKE_KEY=$KEY MESHY_SMOKE_NAME=sdk-$1 MESHY_SMOKE_PRIVATE=${!v} MESHY_SMOKE_REF=SDK-$1"; }

# assess <sdk> <output file>: every step said ok, and the daemon saw this client.
assess() {
  local s=$1 out=$2 pub=PUB_$1
  sed 's/^/    /' "$out"
  for step in connect ping exports get sync actions act ask approve attention pinning; do
    check "$s: $step" grep -q "^ok $step" "$out"
  done
  check "$s: attention has the open line" grep -q "^ok attention items=1" "$out"
  check "$s: the sync is in ws's inbox" bash -c "grep -l '\"SDK-$s\"' $T/ws/state/inbox/*.json"
  check "$s: ws pinned it as a caller (no address)" python3 -c "
import json,sys; d=json.load(open('$T/ws/state/peers.json')); p=d['sdk-$s']
sys.exit(0 if p['addr']=='' and p.get('pubkey')=='${!pub}' else 1)"
}

echo "== js"
env $(smoke_env js) node "$ROOT/clients/js/examples/smoke.js" >"$T/js.out" 2>&1
assess js "$T/js.out"

echo "== swift"
if command -v swift >/dev/null && [ "$(uname)" = Darwin ]; then
  swift build -c release --package-path "$ROOT/clients/swift" --product meshy-swift-smoke >"$T/swift-build.log" 2>&1 \
    || { tail -20 "$T/swift-build.log"; bad "swift: build"; }
  env $(smoke_env swift) "$(swift build -c release --package-path "$ROOT/clients/swift" --show-bin-path)/meshy-swift-smoke" >"$T/swift.out" 2>&1
  assess swift "$T/swift.out"
else
  SKIP=$((SKIP+1)); echo "  SKIP swift (needs swift on macOS)"
fi

echo "== kotlin"
if command -v gradle >/dev/null; then
  env $(smoke_env kotlin) gradle -q -p "$ROOT/clients/android" smoke >"$T/kotlin.out" 2>&1
  assess kotlin "$T/kotlin.out"
elif command -v kotlinc >/dev/null; then
  kotlinc -include-runtime -jvm-target 11 "$ROOT/clients/android/src/main/kotlin" "$ROOT/clients/android/src/test/kotlin/meshy/client/Smoke.kt" \
    -d "$T/smoke.jar" >"$T/kotlin-build.log" 2>&1 || { tail -20 "$T/kotlin-build.log"; bad "kotlin: build"; }
  env $(smoke_env kotlin) java -cp "$T/smoke.jar" meshy.client.SmokeKt >"$T/kotlin.out" 2>&1
  assess kotlin "$T/kotlin.out"
else
  SKIP=$((SKIP+1)); echo "  SKIP kotlin (needs gradle or kotlinc)"
fi

echo "== the daemon's view"
out=$(env $E "$NEW" peers 2>&1); echo "$out" | sed 's/^/    /'
check "peers lists the SDKs as callers" bash -c "grep -q '^callers ' <<<'$out' && grep -q '^  sdk-js ' <<<'$out'"
check "approvals from the SDKs were taken as approvers'" bash -c "! grep -q approve_refused $T/ws/state/audit.jsonl"

echo; echo "PASS=$PASS FAIL=$FAIL SKIP=$SKIP  (dirs: $T)"
[ $FAIL = 0 ]
