#!/usr/bin/env bash
# Tests scripts/gcloud-setup.sh in a scratch HOME with a fake gcloud: the project from the
# parameter or from the key's project_id, the region, the CA setting, the profile.d file, running twice, and the
# failures (no gcloud, no key file).
set -euo pipefail
cd "$(dirname "$0")/.."

tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
fail() { echo "FAIL: $*" >&2; exit 1; }

# The script is a template; fill it in the way Lid does ('' quoting for POSIX sh).
render() {
  sed -e "s/{{params.project | shell}}/'$1'/" -e "s/{{params.region | shell}}/'$2'/" scripts/gcloud-setup.sh > "$tmp/run.sh"
}

mkdir "$tmp/bin"
cat > "$tmp/bin/gcloud" <<'FAKE'
#!/usr/bin/env bash
echo "$*" >> "$GCLOUD_LOG"
FAKE
chmod +x "$tmp/bin/gcloud"

fresh() {
  export HOME="$tmp/h$1" GCLOUD_LOG="$tmp/log$1"
  mkdir -p "$HOME/.config/lid"
  : > "$GCLOUD_LOG"
  printf '{"type":"service_account","project_id":"%s"}\n' "${2:-key-project-1}" > "$HOME/.config/lid/gcp-key.json"
}
path="$tmp/bin:$PATH"

# The project comes from the key when the parameter is empty.
fresh 1
render "" ""
PATH="$path" bash "$tmp/run.sh"
grep -qx "auth activate-service-account --key-file=$HOME/.config/lid/gcp-key.json --quiet" "$GCLOUD_LOG" || fail "activate"
grep -qx "config set project key-project-1 --quiet" "$GCLOUD_LOG" || fail "project from the key"
grep -q "region" "$GCLOUD_LOG" && fail "a region was set"
grep -qx "config set core/custom_ca_certs_file /etc/ssl/certs/ca-certificates.crt --quiet" "$GCLOUD_LOG" || fail "ca bundle"

# Twice: the same calls, nothing else.
cp "$GCLOUD_LOG" "$tmp/first.log"
: > "$GCLOUD_LOG"
PATH="$path" bash "$tmp/run.sh"
cmp "$GCLOUD_LOG" "$tmp/first.log" || fail "not idempotent"
for f in "$HOME"/.config/lid/*tmp*; do [ -e "$f" ] && fail "temp file left"; done

# The parameter wins, and a region is set.
fresh 2
render "my-project-9" "europe-west4"
PATH="$path" bash "$tmp/run.sh"
grep -qx "config set project my-project-9 --quiet" "$GCLOUD_LOG" || fail "project parameter"
grep -qx "config set compute/region europe-west4 --quiet" "$GCLOUD_LOG" || fail "compute region"
grep -qx "config set run/region europe-west4 --quiet" "$GCLOUD_LOG" || fail "run region"

# A key without a project_id and no parameter: no project is set, and the script still succeeds.
fresh 3
printf '{"type":"service_account"}\n' > "$HOME/.config/lid/gcp-key.json"
render "" ""
PATH="$path" bash "$tmp/run.sh"
grep -q "config set project" "$GCLOUD_LOG" && fail "a project was invented"

# The profile.d file, filled in the way Lid does: static, and the project only when set.
profile() {
  sed "s/{{params.project | shell}}/'$1'/" files/lid-gcloud-profile.sh > "$tmp/profile.sh"
  env -i PATH=/usr/bin:/bin bash -c ". $tmp/profile.sh; echo \"\$GOOGLE_APPLICATION_CREDENTIALS|\${CLOUDSDK_CORE_PROJECT:-unset}|\${project:-nounset}\""
}
[ "$(profile "")" = "/home/lid/.config/lid/gcp-key.json|unset|nounset" ] || fail "profile.d without a project"
[ "$(profile "p-12345")" = "/home/lid/.config/lid/gcp-key.json|p-12345|nounset" ] || fail "profile.d with a project"
grep -q "gcp-env\|\. /" files/lid-gcloud-profile.sh && fail "profile.d sources a file"

# Failures.
fresh 5
render "" ""
# A PATH with what the script needs but no gcloud (the host may have a real one).
mkdir "$tmp/nogcloud"
for t in jq sed head chmod mv; do ln -s "$(command -v "$t")" "$tmp/nogcloud/$t"; done
if PATH="$tmp/nogcloud" "$(command -v bash)" "$tmp/run.sh" 2> "$tmp/err"; then fail "ran without gcloud"; fi
grep -q "gcloud is not installed" "$tmp/err" || fail "no gcloud message"
rm "$HOME/.config/lid/gcp-key.json"
if PATH="$path" bash "$tmp/run.sh" 2> "$tmp/err"; then fail "ran without the key"; fi
grep -q "is missing" "$tmp/err" || fail "no key message"

echo "gcloud-setup tests passed"
