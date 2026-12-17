#!/usr/bin/env bash
# Runs on every boot, so running it twice changes nothing.
#
# Signs gcloud in with the key file Lid wrote (a placeholder: the egress proxy swaps in the real
# token), makes gcloud trust Lid's egress CA, and sets the default project and region. The
# project is the `project` parameter, or the key file's own project_id when it is empty.
# Environment variables are not part of the manifest format: /etc/profile.d/lid-gcloud.sh (a
# static file of this integration) sets them for login shells.
set -euo pipefail

key="$HOME/.config/lid/gcp-key.json"
project={{params.project | shell}}
region={{params.region | shell}}

if ! command -v gcloud >/dev/null 2>&1; then
  echo "gcloud is not installed in this image" >&2
  exit 1
fi
if [ ! -s "$key" ]; then
  echo "the key file $key is missing" >&2
  exit 1
fi

if [ -z "$project" ]; then
  if command -v jq >/dev/null 2>&1; then
    project=$(jq -r '.project_id // empty' "$key")
  else
    project=$(sed -n 's/.*"project_id"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p' "$key" | head -n 1)
  fi
fi

# The system bundle holds Lid's egress CA (the sandbox image installs it there); gcloud ships its
# own bundle unless told otherwise.
gcloud config set core/custom_ca_certs_file /etc/ssl/certs/ca-certificates.crt --quiet
gcloud auth activate-service-account --key-file="$key" --quiet
if [ -n "$project" ]; then
  gcloud config set project "$project" --quiet
fi
if [ -n "$region" ]; then
  gcloud config set compute/region "$region" --quiet
  gcloud config set run/region "$region" --quiet
fi
