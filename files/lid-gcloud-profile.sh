# Written by Lid's Google Cloud integration (lid-gcp), filled in when the integration is applied.
# Static on purpose: nothing here reads a file the sandbox user can write. Nothing secret.
export GOOGLE_APPLICATION_CREDENTIALS=/home/lid/.config/lid/gcp-key.json
project={{params.project | shell}}
if [ -n "$project" ]; then
  export CLOUDSDK_CORE_PROJECT="$project"
fi
unset project
