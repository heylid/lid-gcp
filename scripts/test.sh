#!/usr/bin/env bash
# Builds the components, then runs every test (the harness loads dist/gcp-service-account.wasm).
#   scripts/test.sh [cargo test args...]      CARGO_CMD picks the cargo (default `cargo`).
set -euo pipefail
root=$(cd "$(dirname "$0")/.." && pwd)
cd "$root"
cargo=${CARGO_CMD:-cargo}
scripts/build.sh
LID_GCP_WASM="$root/dist/gcp-service-account.wasm" $cargo test --locked --workspace "$@"
