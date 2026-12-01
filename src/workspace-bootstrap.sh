#!/usr/bin/env bash
# workspace-bootstrap: put back what a container restart wipes (system packages, node), from a login shell.
# Written for Coder workspaces on Debian/Ubuntu (apt); adjust APT_DEFAULT for your own image.
#
#   workspace-bootstrap.sh --install   copy to ~/.local/bin/workspace-bootstrap, add the ~/.profile block, run once now
#   workspace-bootstrap                what ~/.profile runs: check, install what is missing, quietly, in the background
#   workspace-bootstrap --now          check and install in the foreground, printing the log
#   workspace-bootstrap --status       what is missing, and the last log lines
#   add --dry-run to any of them to change nothing
#
# Why: a restart resets everything outside /workspaces and the home folder (apt packages such as tmux, rustc,
# python3-dev vanish; ~/.local survives). The home folder keeps this script and ~/.profile, so each login repairs
# the workspace. It never blocks a login (the profile line backgrounds it), holds a lock so parallel logins do not
# collide, and logs to ~/.local/state/workspace-bootstrap/bootstrap.log. Needs passwordless sudo; without it, it
# only logs what is missing.
#
# Extra packages for one workspace: one name per line in ~/.config/workspace-bootstrap/apt-extra.txt (# comments ok).
# Node: the pinned version below is unpacked into ~/.local/opt when `node` is missing (it normally survives).
set -uo pipefail

APT_DEFAULT=(tmux netcat-openbsd build-essential python3-dev rustc cargo socat jq curl git)
NODE_VERSION="${WB_NODE_VERSION:-22.11.0}"

STATE="$HOME/.local/state/workspace-bootstrap"
LOG="$STATE/bootstrap.log"
CONF="$HOME/.config/workspace-bootstrap"
BEGIN='# >>> workspace-bootstrap (managed by `workspace-bootstrap --install`) >>>'
END='# <<< workspace-bootstrap <<<'

MODE="run"; DRY=0
for a in "$@"; do
  case "$a" in
    --install|--now|--status) MODE="${a#--}" ;;
    --dry-run) DRY=1 ;;
    -h|--help) sed -n '2,18p' "$0"; exit 0 ;;
    *) echo "unknown argument: $a" >&2; exit 2 ;;
  esac
done

mkdir -p "$STATE"
log() { printf '%s %s\n' "$(date -u +%FT%TZ)" "$*" >> "$LOG"; [ "$MODE" = "now" ] || [ "$MODE" = "install" ] && printf '%s\n' "$*"; return 0; }

wanted_apt() {
  printf '%s\n' "${APT_DEFAULT[@]}"
  [ -f "$CONF/apt-extra.txt" ] && sed -e 's/#.*//' -e 's/[[:space:]]//g' "$CONF/apt-extra.txt" | grep -v '^$'
}

missing_apt() {
  local p
  while IFS= read -r p; do
    dpkg-query -W -f='${Status}' "$p" 2>/dev/null | grep -q 'install ok installed' || echo "$p"
  done < <(wanted_apt | sort -u)
}

apt_install() {   # install the missing packages; fall back to one by one so one bad name blocks nothing
  local miss=("$@")
  if [ "$DRY" = 1 ]; then log "dry run: would install ${miss[*]}"; return 0; fi
  if ! sudo -n true 2>/dev/null; then log "no passwordless sudo; missing: ${miss[*]}"; return 1; fi
  log "installing: ${miss[*]}"
  sudo -n apt-get update -qq >> "$LOG" 2>&1 || log "apt-get update failed (offline?); trying anyway"
  local inst=(sudo -n env DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends -o DPkg::Lock::Timeout=120)
  if "${inst[@]}" "${miss[@]}" >> "$LOG" 2>&1; then log "installed: ${miss[*]}"; return 0; fi
  local p rc=0
  for p in "${miss[@]}"; do
    if "${inst[@]}" "$p" >> "$LOG" 2>&1; then log "installed: $p"; else log "FAILED: $p"; rc=1; fi
  done
  return $rc
}

ensure_node() {
  command -v node >/dev/null 2>&1 && return 0
  local base="node-v$NODE_VERSION-linux-x64" url="https://nodejs.org/dist/v$NODE_VERSION"
  if [ "$DRY" = 1 ]; then log "dry run: would install node $NODE_VERSION"; return 0; fi
  command -v curl >/dev/null 2>&1 || { log "node missing and curl missing; skipping node"; return 1; }
  local tmp; tmp=$(mktemp -d) || return 1
  log "installing node $NODE_VERSION"
  if curl -fsSL "$url/$base.tar.xz" -o "$tmp/$base.tar.xz" && curl -fsSL "$url/SHASUMS256.txt" -o "$tmp/SHASUMS256.txt" \
     && (cd "$tmp" && grep " $base.tar.xz\$" SHASUMS256.txt | sha256sum -c - >/dev/null 2>&1); then
    mkdir -p "$HOME/.local/opt" "$HOME/.local/bin"
    tar -xJf "$tmp/$base.tar.xz" -C "$HOME/.local/opt" \
      && for b in node npm npx; do ln -sf "$HOME/.local/opt/$base/bin/$b" "$HOME/.local/bin/$b"; done \
      && log "installed node $NODE_VERSION (checksum verified)"
  else
    log "FAILED: node $NODE_VERSION (download or checksum)"; rm -rf "$tmp"; return 1
  fi
  rm -rf "$tmp"
}

profile_file() {
  local f
  for f in .bash_profile .bash_login .profile; do [ -e "$HOME/$f" ] && { echo "$HOME/$f"; return; }; done
  echo "$HOME/.profile"
}

install_profile_block() {
  local t; t=$(profile_file)
  if grep -qF "$BEGIN" "$t" 2>/dev/null; then log "profile block already in $t"; return 0; fi
  [ "$DRY" = 1 ] && { log "dry run: would add the block to $t"; return 0; }
  { [ -s "$t" ] && [ "$(tail -c1 "$t")" != "" ] && echo; printf '%s\n%s\n%s\n' "$BEGIN" \
      'command -v workspace-bootstrap >/dev/null 2>&1 && { workspace-bootstrap >/dev/null 2>&1 & }' "$END"; } >> "$t"
  log "added the block to $t"
}

check_and_fix() {
  exec 9> "$STATE/lock"
  flock -n 9 || { [ "$MODE" = "run" ] || echo "another bootstrap is running"; return 0; }
  local miss; mapfile -t miss < <(missing_apt)
  local rc=0
  [ "${#miss[@]}" -gt 0 ] && { apt_install "${miss[@]}" || rc=1; }
  ensure_node || rc=1
  if [ "$rc" = 0 ] && [ "$DRY" = 0 ]; then date -u +%FT%TZ > "$STATE/last-ok"; [ "${#miss[@]}" -gt 0 ] && log "workspace repaired"; fi
  return $rc
}

case "$MODE" in
  run|now) check_and_fix ;;
  status)
    mapfile -t m < <(missing_apt)
    echo "apt missing: ${m[*]:-none}"
    echo "node: $(command -v node >/dev/null 2>&1 && node --version || echo MISSING)"
    echo "last ok: $(cat "$STATE/last-ok" 2>/dev/null || echo never)"
    echo "--- log"; tail -n 8 "$LOG" 2>/dev/null || echo "(no log yet)"; true ;;
  install)
    mkdir -p "$HOME/.local/bin"
    if [ "$(readlink -f "$0")" != "$(readlink -f "$HOME/.local/bin/workspace-bootstrap")" ]; then
      if [ "$DRY" = 1 ]; then log "dry run: would install ~/.local/bin/workspace-bootstrap"
      else install -m 755 "$0" "$HOME/.local/bin/workspace-bootstrap" && log "installed ~/.local/bin/workspace-bootstrap"; fi
    fi
    install_profile_block
    check_and_fix ;;
esac
