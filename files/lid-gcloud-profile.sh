# Written by Lid's Google Cloud integration (lid-gcp). Login shells read the variables its boot
# script resolved (the project, the region); nothing secret is in them.
if [ -r /home/lid/.config/lid/gcp-env.sh ]; then
  # shellcheck disable=SC1091
  . /home/lid/.config/lid/gcp-env.sh
fi
