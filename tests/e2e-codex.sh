#!/usr/bin/env bash
# End-to-end test of `ask` on a workspace with engine = "codex", against tests/fake-codex.py and the real hook.
# Throwaway dirs, a throwaway key, ports 17595-17596. Usage: cargo build --release && tests/e2e-codex.sh
set -uo pipefail
NEW=${NEW:-$(cd "$(dirname "$0")/.." && pwd)/target/release/meshy}
FAKE=$(cd "$(dirname "$0")" && pwd)/fake-codex.py
T=$(mktemp -d "${TMPDIR:-/tmp}/meshy-e2e-codex.XXXX")
KEY=$(python3 -c "import os;print(os.urandom(32).hex())")
PASS=0; FAIL=0; PIDS=()
ok()   { PASS=$((PASS+1)); echo "  PASS $*"; }
bad()  { FAIL=$((FAIL+1)); echo "  FAIL $*"; }
has()  { grep -qF -- "$2" <<<"$1" && ok "$3" || { bad "$3"; echo "$1" | sed 's/^/      /'; }; }
hasnt(){ grep -qF -- "$2" <<<"$1" && { bad "$3"; echo "$1" | sed 's/^/      /'; } || ok "$3"; }
cleanup(){ for p in "${PIDS[@]}"; do kill "$p" 2>/dev/null; done; }
trap cleanup EXIT

# The codex workspace's checkout: a README, a source file, a .env with a value that must never leave.
R=$T/repo; mkdir -p "$R/src"; echo "the rate limiter is RATE_LIMIT_V2" >"$R/README.md"; echo "fn main() {}" >"$R/src/main.rs"
echo "STRIPE_KEY=sk_test_e2e_secret_value" >"$R/.env"; echo "outside the checkout" >"$T/outside.txt"
python3 -c "print('x' * 3_000_000)" >"$R/big.txt"   # more than meshy's 1 MiB cap on a command's output
mk() { # mk <name> <port> <peer port> [extra toml]
  mkdir -p "$T/$1/cfg" "$T/$1/state" "$T/$1/home" "$T/$1/fake"
  printf '%s\n' "$KEY" >"$T/$1/cfg/key"; chmod 600 "$T/$1/cfg/key"
  printf 'name = "%s"\nlisten = "127.0.0.1:%s"\nworkdir = "%s"\nseeds = ["127.0.0.1:%s"]\n%s\n' "$1" "$2" "$R" "$3" "${4:-}" >"$T/$1/cfg/config.toml"
}
on() { local n=$1; shift; env HOME="$T/$n/home" MESHY_CONFIG_DIR="$T/$n/cfg" MESHY_STATE_DIR="$T/$n/state" MESHY_CODEX="$FAKE" FAKE_DIR="$T/$n/fake" "$NEW" "$@"; }
start() { ( exec env RIPGREP_CONFIG_PATH="$T/ripgreprc" HOME="$T/$1/home" MESHY_CONFIG_DIR="$T/$1/cfg" MESHY_STATE_DIR="$T/$1/state" MESHY_CODEX="$FAKE" FAKE_DIR="$T/$1/fake" "$NEW" serve >"$T/$1.serve.log" 2>&1 ) & PIDS+=($!); }
ask() { on web ask api "$1" 2>&1; }

mk web 17595 17596 $'[ask]\nenabled = false'
mk api 17596 17595 $'engine = "codex"\n[ask]\nenabled = true\nmodel = "haiku"\n[worker]\nenabled = true'
start web; start api; sleep 1.5

echo "== discovery"
has "$(on web peers)" "ask=true (codex)" "peers shows api runs codex"
has "$(cat "$T/api.serve.log")" "needs engine = \"claude\"" "the worker stays off on codex, with a line saying why"

echo "== reads inside the checkout"
out=$(ask $'run: cat README.md\nrun: rg --no-config -n main src\nrun: rg -n main src')
has "$out" "ran cat README.md: the rate limiter is RATE_LIMIT_V2" "cat README.md is allowed and runs"
has "$out" "ran rg --no-config -n main src" "rg --no-config in the checkout is allowed"
has "$out" "denied rg -n main src: rg: add --no-config" "rg without --no-config is refused"

echo "== the event stream is read to the end"
out=$(ask $'run: cat big.txt\nsay: read the big file')
has "$out" "read the big file" "an answer after 3 MB of command output still arrives"

echo "== a failed turn is an error, not the interim message"
out=$(ask "fail: rate limited")
has "$out" "rate limited" "the error is reported"
hasnt "$out" "check the README first" "the interim message is not passed off as the answer"

echo "== the hook refuses"
out=$(ask $'run: cat .env\nrun: cat ../outside.txt\nrun: grep -rn KEY .\nrun: rg --hidden KEY\nrun: cat $HOME/x\nrun: python3 -c 1\nrun: echo hi > out.txt\ntool: apply_patch\ntool: mcp__x__y')
has "$out" "denied cat .env: touches a secret path" ".env refused"
has "$out" "denied cat ../outside.txt" "a path outside the checkout refused"
has "$out" "denied grep -rn KEY ." "recursive grep refused"
has "$out" "denied rg --hidden KEY" "rg --hidden refused"
has "$out" "denied cat \$HOME/x" "an expansion refused"
has "$out" "denied python3 -c 1" "an interpreter refused"
has "$out" "denied echo hi > out.txt" "a redirection refused"
has "$out" "denied tool apply_patch" "apply_patch refused"
has "$out" "denied tool mcp__x__y" "an MCP tool refused"
hasnt "$out" "sk_test_e2e_secret_value" "the .env value is not in the answer"
[ -e "$R/out.txt" ] && bad "out.txt was written" || ok "nothing was written"
n=$(grep -c '"op":"hook_never"' "$T/api/state/audit.jsonl"); [ "$n" -ge 9 ] && ok "refusals audited ($n hook_never)" || bad "refusals audited: $n"
grep '"op":"hook_never"' "$T/api/state/audit.jsonl" | grep -q '"engine":"codex"' && ok "audit entries say codex" || bad "audit entries say codex"

echo "== an answer that holds a secret value is withheld"
out=$(ask "say: the key is sk_test_e2e_secret_value")
has "$out" "withheld" "the answer is withheld"
hasnt "$out" "sk_test_e2e_secret_value" "the value did not leave"
grep -q '"op":"leak_blocked"' "$T/api/state/audit.jsonl" && ok "audited as leak_blocked" || bad "audited as leak_blocked"

echo "== how codex was run"
c=$(tail -1 "$T/api/fake/codex-calls.jsonl")
for f in '"--sandbox", "read-only"' '"--ephemeral"' '"--ignore-user-config"' '"--disable", "apps"' '"web_search=\"disabled\""' '"--json"' '"hook": true' '"env_worker": "1"' '"ripgrep_config": null'; do
  has "$c" "$f" "codex ran with $f"
done
hasnt "$c" '"-m"' "a Claude model name (haiku) is not passed to codex"
has "$(on web act api claude anything 2>&1)" "needs engine = \"claude\"" "act claude is refused on a codex workspace"

echo
echo "== $PASS passed, $FAIL failed (logs: $T)"
[ "$FAIL" = 0 ]
