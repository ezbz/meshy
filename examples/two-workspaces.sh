#!/usr/bin/env bash
# Two meshy workspaces, "web" and "api", on this machine, talking over loopback.
# Throwaway folders and a throwaway key; never touches ~/.config/meshy or a daemon on :7480.
# Usage: examples/two-workspaces.sh            (meshy on PATH)
#        MESHY=target/release/meshy examples/two-workspaces.sh
set -euo pipefail
M=${MESHY:-meshy}
command -v "$M" >/dev/null || { echo "meshy not found: install it or set MESHY=path/to/meshy" >&2; exit 1; }
D=$(mktemp -d "${TMPDIR:-/tmp}/meshy-demo.XXXX")
KEY=$(od -An -N32 -tx1 /dev/urandom | tr -d ' \n')

node() { # node <name> <port> <peer's port>
  mkdir -p "$D/$1/cfg" "$D/$1/state" "$D/$1/repo"
  echo "$KEY" >"$D/$1/cfg/key"; chmod 600 "$D/$1/cfg/key"
  cat >"$D/$1/cfg/config.toml" <<TOML
name = "$1"
listen = "127.0.0.1:$2"
workdir = "$D/$1/repo"
seeds = ["127.0.0.1:$3"]
[ask]
enabled = false
[exports.git-head]
cmd = ["echo", "a1b2c3d (main) rate limiter now behind RATE_LIMIT_V2"]
description = "current commit"
TOML
}
on() { local n=$1; shift; MESHY_CONFIG_DIR="$D/$n/cfg" MESHY_STATE_DIR="$D/$n/state" HOME="$D/$n" "$M" "$@"; }
say() { printf '\n\033[1m%s\033[0m\n' "$*"; }

node web 17580 17581
node api 17581 17580
on web serve >/dev/null 2>&1 & P1=$!
on api serve >/dev/null 2>&1 & P2=$!
trap 'kill $P1 $P2 2>/dev/null; rm -rf "$D"' EXIT
sleep 1

say "web\$ meshy peers                      # Noise handshake, api's key pinned on first contact"
on web peers
say "api\$ meshy sync web --ref \"PR #412\" --text \"the auth contract changed; re-read openapi.yaml\""
on api sync web --ref "PR #412" --text "the auth contract changed; re-read openapi.yaml"
say "web's Claude Code sees this at the start of its next prompt (meshy inbox --hook):"
on web inbox --hook
say "web\$ meshy get api git-head           # an export api chose to expose"
on web get api git-head
say "web\$ meshy log -n 4                   # everything is audited"
on web log -n 4
