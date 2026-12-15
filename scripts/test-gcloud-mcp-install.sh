#!/usr/bin/env bash
# Tests scripts/gcloud-mcp-install.sh in a scratch HOME with a fake npm: the install, running
# twice, a changed version, a failed install, and no npm.
set -euo pipefail
cd "$(dirname "$0")/.."

tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
fail() { echo "FAIL: $*" >&2; exit 1; }

mkdir "$tmp/bin"
cat > "$tmp/bin/npm" <<'FAKE'
#!/usr/bin/env bash
echo "$*" >> "$NPM_LOG"
[ -z "${NPM_FAIL:-}" ] || exit 1
prefix=""
while [ $# -gt 0 ]; do
  [ "$1" = --prefix ] && prefix=$2
  shift
done
mkdir -p "$prefix/bin"
printf '#!/bin/sh\n' > "$prefix/bin/gcloud-mcp"
chmod +x "$prefix/bin/gcloud-mcp"
FAKE
chmod +x "$tmp/bin/npm"
export NPM_LOG="$tmp/npm.log"
path="$tmp/bin:$PATH"
export HOME="$tmp/home"
mkdir -p "$HOME"
bin="$HOME/.local/lid/gcloud-mcp/bin/gcloud-mcp"

PATH="$path" bash scripts/gcloud-mcp-install.sh
[ -x "$bin" ] || fail "no binary"
grep -q -- "--ignore-scripts" "$NPM_LOG" || fail "scripts not ignored"
grep -q -- "@google-cloud/gcloud-mcp@0.5.3" "$NPM_LOG" || fail "not pinned"
[ "$(wc -l < "$NPM_LOG")" = 1 ] || fail "npm ran more than once"
[ "$(find "$HOME/.local/lid" -mindepth 1 -maxdepth 1 | wc -l)" = 1 ] || fail "temporary directory left"

# Twice: nothing is installed again.
PATH="$path" bash scripts/gcloud-mcp-install.sh
[ "$(wc -l < "$NPM_LOG")" = 1 ] || fail "reinstalled"

# A different installed version is replaced.
echo 0.0.1 > "$HOME/.local/lid/gcloud-mcp/.version"
PATH="$path" bash scripts/gcloud-mcp-install.sh
[ "$(wc -l < "$NPM_LOG")" = 2 ] || fail "old version kept"

# A failed install leaves the working one alone and fails.
echo 0.0.1 > "$HOME/.local/lid/gcloud-mcp/.version"
if NPM_FAIL=1 PATH="$path" bash scripts/gcloud-mcp-install.sh 2> /dev/null; then fail "ignored a failed install"; fi
[ -x "$bin" ] || fail "failed install removed the old one"
[ "$(find "$HOME/.local/lid" -mindepth 1 -maxdepth 1 | wc -l)" = 1 ] || fail "temporary directory left after a failure"

# No npm.
rm -rf "$HOME/.local"
mkdir "$tmp/nonpm"
if PATH="$tmp/nonpm" "$(command -v bash)" scripts/gcloud-mcp-install.sh 2> "$tmp/err"; then fail "ran without npm"; fi
grep -q "npm is not installed" "$tmp/err" || fail "no npm message"

echo "gcloud-mcp-install tests passed"
