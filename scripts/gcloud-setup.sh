#!/usr/bin/env bash
# Runs on every boot, so running it twice changes nothing.
#
# Signs gcloud in with the key file Lid wrote (a placeholder: the egress proxy swaps in the real
# token), sets the default project and region, and writes the variables a login shell sources.
# The project is the `project` parameter, or the key file's own project_id when it is empty.
# Environment variables are not part of the manifest format, so the variables go to
# ~/.config/lid/gcp-env.sh, which /etc/profile.d/lid-gcloud.sh (a file of this integration)
# sources.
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

gcloud auth activate-service-account --key-file="$key" --quiet
if [ -n "$project" ]; then
  gcloud config set project "$project" --quiet
fi
if [ -n "$region" ]; then
  gcloud config set compute/region "$region" --quiet
  gcloud config set run/region "$region" --quiet
fi

env_file="$HOME/.config/lid/gcp-env.sh"
tmp="$env_file.tmp.$$"
{
  echo "# Written by Lid's Google Cloud integration on every boot; do not edit."
  printf 'export GOOGLE_APPLICATION_CREDENTIALS=%q\n' "$key"
  if [ -n "$project" ]; then
    printf 'export CLOUDSDK_CORE_PROJECT=%q\n' "$project"
    printf 'export GOOGLE_CLOUD_PROJECT=%q\n' "$project"
  fi
  if [ -n "$region" ]; then
    printf 'export CLOUDSDK_COMPUTE_REGION=%q\n' "$region"
    printf 'export GOOGLE_CLOUD_REGION=%q\n' "$region"
  fi
} >"$tmp"
chmod 0644 "$tmp"
mv -f "$tmp" "$env_file"
