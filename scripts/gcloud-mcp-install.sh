#!/usr/bin/env bash
# Runs on every boot while the `mcp` parameter is on, so running it twice changes nothing.
#
# Installs the pinned gcloud MCP server ahead of time. Started cold, `npx -y` fetches the
# dependency tree through the egress proxy at about a second a package, which is longer than the
# handshake a session allows a local server (120 s). Installed here, in boot, the server starts
# in seconds. The MCP entry runs the installed binary and falls back to `npx` if it is missing.
#
# The version below must equal the one in integrations/gcloud.yaml (scripts/validate-manifests.py
# checks). `--ignore-scripts`: the registry package ships its built bundle; its `prepare` script
# would only matter for a git install.
set -euo pipefail

version=0.5.3
prefix="$HOME/.local/lid/gcloud-mcp"

if [ -x "$prefix/bin/gcloud-mcp" ] && [ "$(cat "$prefix/.version" 2>/dev/null || true)" = "$version" ]; then
  exit 0
fi
if ! command -v npm >/dev/null 2>&1; then
  echo "npm is not installed in this image" >&2
  exit 1
fi

# Install beside the final place and move it in, so an interrupted install leaves nothing that
# looks complete.
tmp="$prefix.tmp.$$"
trap 'rm -rf "$tmp"' EXIT
mkdir -p "$tmp"
npm install --global --prefix "$tmp" --ignore-scripts --no-audit --no-fund --loglevel=error \
  "@google-cloud/gcloud-mcp@$version"
[ -x "$tmp/bin/gcloud-mcp" ] || { echo "the package did not install a gcloud-mcp binary" >&2; exit 1; }
echo "$version" >"$tmp/.version"
rm -rf "$prefix"
mv "$tmp" "$prefix"
