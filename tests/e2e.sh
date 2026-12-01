#!/usr/bin/env bash
# End-to-end test of meshy daemons against each other, on loopback, in throwaway dirs.
# Never touches the real config, key, state or the daemon on :7480.
# Usage: cargo build --release && tests/e2e.sh
set -uo pipefail
NEW=${NEW:-$(cd "$(dirname "$0")/.." && pwd)/target/release/meshy}
T=$(mktemp -d "${TMPDIR:-/tmp}/meshy-e2e.XXXX")
KEY=$(python3 -c "import os;print(os.urandom(32).hex())")
PASS=0; FAIL=0; PIDS=()
ok()   { PASS=$((PASS+1)); echo "  PASS $*"; }
bad()  { FAIL=$((FAIL+1)); echo "  FAIL $*"; }
check(){ local name=$1; shift; if "$@" >/dev/null 2>&1; then ok "$name"; else bad "$name"; fi; }
cleanup(){ for p in "${PIDS[@]}"; do kill "$p" 2>/dev/null; done; }
trap cleanup EXIT

# sed -i that works with GNU and BSD sed
sedi() { sed -i.bak "$@" && rm -f "${@: -1}.bak"; }
# node <name> <port> [extra toml]
mk() {
  local n=$1 port=$2 extra=${3:-}
  mkdir -p "$T/$n/cfg" "$T/$n/state" "$T/$n/home"
  printf '%s\n' "$KEY" > "$T/$n/cfg/key"; chmod 600 "$T/$n/cfg/key"
  local seeds=""; for p in 17481 17482; do [ $p = $port ] || seeds+="\"127.0.0.1:$p\", "; done
  cat > "$T/$n/cfg/config.toml" <<EOF
name = "$n"
listen = "127.0.0.1:$port"
workdir = "$T/$n/home"
seeds = [${seeds%, }]
[ask]
enabled = false
[exports.small]
cmd = ["echo", "hello from $n"]
description = "a line"
[exports.big]
file = "$T/big.txt"
[actions.hello]
cmd = ["echo", "acted by $n"]
$extra
EOF
}
# Environment for node <name>.
nodeenv() { local n=$1; echo "HOME=$T/$n/home MESHY_CONFIG_DIR=$T/$n/cfg MESHY_STATE_DIR=$T/$n/state MESHY_ACT_DRY_RUN=1"; }
# run <name> <bin> <args...>
run() { local n=$1 bin=$2; shift 2; env $(nodeenv "$n") "$bin" "$@"; }
start() { local n=$1 bin=$2; ( exec env $(nodeenv "$n") "$bin" serve >/dev/null 2>&1 ) & PIDS+=($!); eval "PID_$n=$!"; }
audit() { cat "$T/$1/state/audit.jsonl" 2>/dev/null; }

python3 -c "print('x'*900_000)" > "$T/big.txt"
mk a 17481; mk b 17482
start a "$NEW"; start b "$NEW"
sleep 2

echo "== discovery and pinning"
out=$(run a "$NEW" peers); echo "$out" | sed 's/^/    /'
check "a reaches b, key pinned"        grep -q '^b .*up .* key [0-9a-f]' <<<"$out"
check "b pinned a's key"               grep -q '"a"' "$T/b/state/peers.json"
apub=$(run a "$NEW" identity | awk '{print $2}')
check "the pin is a's identity"        grep -q "$apub" "$T/b/state/peers.json"

echo "== traffic"
check "sync a->b delivered"            bash -c "$(declare -f run nodeenv); T=$T; run a $NEW sync b --ref X-1 --text hi | grep -q delivered"
check "b inbox has it"                 bash -c "grep -l X-1 $T/b/state/inbox/*.json"
check "b audited the rx"               bash -c "grep '\"kind\":\"sync\"' $T/b/state/audit.jsonl | grep -q '\"op\":\"rx\"'"
check "get small"                      bash -c "$(declare -f run nodeenv); T=$T; run a $NEW get b small | grep -q 'hello from b'"
n=$(run a "$NEW" get b big | wc -c | tr -d " "); [ "$n" = 900001 ] && ok "get big (900 KB, chunked): $n bytes" || bad "get big: $n bytes"
out=$(run a "$NEW" act b hello 2>&1); echo "$out" | head -2 | sed 's/^/    /'
check "act b status via a job"         grep -q 'b: hello exit=0' <<<"$out"
check "b audited act_done"             grep -q '"op":"act_done"' "$T/b/state/audit.jsonl"
check "a log --act shows the result"   bash -c "$(declare -f run nodeenv); T=$T; run a $NEW log --act | grep -q 'tx   asked of b: hello exit=0'"
check "unknown export -> not_found"    bash -c "$(declare -f run nodeenv); T=$T; run a $NEW get b nope 2>&1 | grep -q 'not_found'"

echo "== impersonation"
# an impostor named b: same shared key, its own (new) identity
mkdir -p "$T/evil"; cp -r "$T/b/cfg" "$T/evil/cfg"; rm -f "$T/evil/cfg/identity"; mkdir -p "$T/evil/state" "$T/evil/home"
sedi 's/^listen = .*/listen = "127.0.0.1:17489"/' "$T/evil/cfg/config.toml"
cp "$T/b/state/peers.json" "$T/evil/state/peers.json" 2>/dev/null; python3 - "$T/evil/state/peers.json" <<'PY'
import json,sys; p=sys.argv[1]; d=json.load(open(p))
for v in d.values(): v.pop('pubkey',None)   # the impostor does not know the pins
json.dump(d,open(p,'w'))
PY
out=$(run evil "$NEW" sync a --ref EVIL1 --text spoof 2>&1); echo "    $out"
check "impostor b (new key) refused"   bash -c "! grep -rq EVIL1 $T/a/state/inbox/"
check "a audited key mismatch"         grep -q 'presented key' "$T/a/state/audit.jsonl"
# wrong shared key
mkdir -p "$T/stranger"; cp -r "$T/a/cfg" "$T/stranger/cfg"; rm -f "$T/stranger/cfg/identity"; mkdir -p "$T/stranger/state"
python3 -c "import os;print(os.urandom(32).hex())" > "$T/stranger/cfg/key"
sedi 's/^name = .*/name = "stranger"/; s/^listen = .*/listen = "127.0.0.1:17487"/' "$T/stranger/cfg/config.toml"
cp "$T/a/state/peers.json" "$T/stranger/state/" 2>/dev/null
out=$(run stranger "$NEW" sync b --ref STRANGE --text x 2>&1); echo "    $out"
check "wrong shared key refused at handshake" grep -q 'wrong key (not a mesh peer)' "$T/b/state/audit.jsonl"

echo "== trust"
bpub=$(run b "$NEW" identity | awk '{print $2}')
check "trust b (unpin)"                bash -c "$(declare -f run nodeenv); T=$T; run a $NEW trust b | grep -q 'pin removed'"
check "trust b --key (re-pin)"         bash -c "$(declare -f run nodeenv); T=$T; run a $NEW trust b --key $bpub | grep -q pinned"
check "b reachable again"              bash -c "$(declare -f run nodeenv); T=$T; run a $NEW sync b --ref X-3 --text back | grep -q delivered"

echo "== hardening"
# a signed JSON line instead of the magic line: dropped without a word
r=$(python3 - "$KEY" <<'PY'
import hmac,hashlib,json,socket,sys,time,os
key=bytes.fromhex(sys.argv[1])
m=json.dumps({"v":1,"id":os.urandom(12).hex(),"from":"ghost","to":"a","ts":int(time.time()),"kind":"sync","body":{"ref":"NOMAGIC","text":"t"}},separators=(',',':'))
f=json.dumps({"msg":m,"mac":hmac.new(key,m.encode(),hashlib.sha256).hexdigest()})+"\n"
s=socket.create_connection(("127.0.0.1",17481)); s.sendall(f.encode()); s.settimeout(5)
try: r=s.recv(100)
except ConnectionResetError: r=b""
print("reply" if r else "dropped")
PY
)
[ "$r" = dropped ] && ok "a connection without the magic line: dropped" || bad "no magic line: $r"
check "nothing from it in the inbox"   bash -c "! grep -rq NOMAGIC $T/a/state/inbox/"
# slowloris: a good start (the magic line, the length of a 48-byte frame), then a byte every 0.2 s, must be cut at
# the 3 s pre-auth deadline: not sooner (that would be another refusal) and not much later
dt=$(python3 - <<'PY'
import socket,time
s=socket.create_connection(("127.0.0.1",17481))
t0=time.monotonic()
try:
    s.sendall(b"MSH1\n\x00\x30")
    for _ in range(47):
        s.sendall(b"M"); time.sleep(0.2)
except OSError: pass
print(f"{time.monotonic()-t0:.1f}")
PY
)
python3 -c "import sys; sys.exit(not 2.5 <= float(sys.argv[1]) <= 5)" "$dt" && ok "dribbling client cut after ${dt}s (pre-auth deadline 3 s)" || bad "dribbling client held ${dt}s"
# 60 garbage connections: rejections are audited at most once per IP per 10 s
before=$(grep -c '"op":"rx_rejected"' "$T/a/state/audit.jsonl")
python3 - <<'PY'
import socket
for _ in range(60):
    s=socket.create_connection(("127.0.0.1",17481)); s.sendall(b"MSH1\n"+bytes(50)); s.close()
PY
sleep 1; after=$(grep -c '"op":"rx_rejected"' "$T/a/state/audit.jsonl")
[ $((after-before)) -le 1 ] && ok "60 garbage connections -> $((after-before)) audit entries" || bad "60 garbage connections -> $((after-before)) audit entries"
# a key holder claiming to be a itself
mkdir -p "$T/selfie"; cp -r "$T/b/cfg" "$T/selfie/cfg"; rm -f "$T/selfie/cfg/identity"; mkdir -p "$T/selfie/state"
sedi 's/^name = .*/name = "a"/; s/^listen = .*/listen = "127.0.0.1:17486"/' "$T/selfie/cfg/config.toml"
python3 -c "import json;json.dump({'b':{'addr':'127.0.0.1:17481','seen':0,'version':''}},open('$T/selfie/state/peers.json','w'))"
sleep 10  # let the per-IP reject window pass, so this one is audited
run selfie "$NEW" sync b --ref SELFIE --text x >/dev/null 2>&1
mkdir -p "$T/selfie2"; cp -r "$T/selfie/cfg" "$T/selfie2/"; mkdir -p "$T/selfie2/state"
python3 -c "import json;json.dump({'x':{'addr':'127.0.0.1:17481','seen':0,'version':''}},open('$T/selfie2/state/peers.json','w'))"
check "a refuses a message claiming its own name" bash -c "$(declare -f run nodeenv); T=$T; run selfie2 $NEW get x small 2>&1 | grep -qv 'hello from a'; grep -q 'claiming to be this workspace' $T/a/state/audit.jsonl"
# corrupt peers.json on a: fail closed (request refused, file not overwritten)
cp "$T/a/state/peers.json" "$T/a/state/peers.json.good"; echo '{broken' > "$T/a/state/peers.json"; sleep 10
out=$(run b "$NEW" get a small 2>&1); echo "    $out"
check "corrupt peers.json: request refused"     bash -c '! grep -q "hello from a" <<<"$1"' _ "$out"
check "corrupt peers.json: a audited it"        grep -q '"op":"rx_rejected"' "$T/a/state/audit.jsonl"
check "corrupt peers.json: file left as it was" grep -q '{broken' "$T/a/state/peers.json"
cp "$T/a/state/peers.json.good" "$T/a/state/peers.json"
# connection cap: restart a with max_conns = 4, hold 10 idle connections
kill $PID_a; sleep 1; printf '[security]\nmax_conns_per_ip = 3\n' >> "$T/a/cfg/config.toml"; start a "$NEW"; sleep 1
python3 - <<'PY' &
import socket,time
ss=[socket.create_connection(("127.0.0.1",17481)) for _ in range(10)]
time.sleep(4)
PY
HOLD=$!; sleep 1
out=$(run b "$NEW" sync a --ref CAP --text x 2>&1)
check "over the cap: request refused"  grep -qv delivered <<<"$out"
check "a audited the per-IP cap"       grep -q 'over 3 connections from 127.0.0.1' "$T/a/state/audit.jsonl"
wait $HOLD; sleep 1
check "slots freed afterwards"         bash -c "$(declare -f run nodeenv); T=$T; run b $NEW sync a --ref CAP2 --text y | grep -q delivered"
echo "== performance (loopback)"
python3 - "$T" "$NEW" <<'PY' || bad "performance: a benchmarked command failed"
import os,subprocess,sys,time
T,NEW=sys.argv[1:]
def env(n): return dict(os.environ,HOME=f"{T}/{n}/home",MESHY_CONFIG_DIR=f"{T}/{n}/cfg",MESHY_STATE_DIR=f"{T}/{n}/state")
def bench(label,n,bin,args,k=30):
    t=time.perf_counter()
    for _ in range(k): subprocess.run([bin,*args],env=env(n),capture_output=True,check=True)
    print(f"    {label:<40} {(time.perf_counter()-t)/k*1000:6.1f} ms per CLI call")
bench("get small (b -> a)","b",NEW,["get","a","small"])
bench("get 900 KB (b -> a)","b",NEW,["get","a","big"],10)
PY

echo; echo "PASS=$PASS FAIL=$FAIL  (dirs: $T)"
[ "$FAIL" = 0 ]
