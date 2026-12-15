#!/usr/bin/env bash
# Shell lint of the scripts an integration runs. The scripts are templates, so the
# `{{ ... }}` references are replaced by a quoted word before shellcheck reads them.
set -euo pipefail
cd "$(dirname "$0")/.."

status=0
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
for f in scripts/gcloud-setup.sh scripts/gcloud-mcp-install.sh files/lid-gcloud-profile.sh; do
  out="$tmp/$(basename "$f")"
  sed -E "s/\{\{[^}]*\}\}/'x'/g" "$f" > "$out"
  shellcheck --shell=bash "$out" || status=1
done
shellcheck scripts/lint-scripts.sh scripts/test-gcloud-setup.sh scripts/test-gcloud-mcp-install.sh || status=1
exit "$status"
