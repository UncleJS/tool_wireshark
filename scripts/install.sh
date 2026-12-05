#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 UncleJS
source "$(dirname "${BASH_SOURCE[0]}")/common.sh"

usage() { cat <<USAGE
Usage: [VT_API_KEY=...] [ABUSEIPDB_API_KEY=...] [ABUSECH_AUTH_KEY=...] [APP_PASSWORD=...] scripts/install.sh
Check rootless podman and the systemd user session, create the Podman secrets
(random DB passwords; API keys from the environment, or "none" if never set;
the web login password from APP_PASSWORD, or a random one that is printed once),
build the images, copy the Quadlet units to $UNIT_DIR and reload systemd.
Set keys or a new password later with the same variables, then scripts/restart.sh.
Only the variables you give change; everything else is kept.
Remove a key by setting it to none, e.g. VT_API_KEY=none scripts/install.sh.
Where to get each key: see "API keys" in README.md.
Refuses to run when the database volume was kept by uninstall.sh but its password
secret is gone (the old database could not be opened); see the message it prints.
USAGE
}
case "${1:-}" in -h|--help) usage; exit 0;; "") ;; *) usage >&2; exit 2;; esac
check_prereqs

random_secret() { head -c 24 /dev/urandom | base64 | tr -dc 'A-Za-z0-9' | head -c 32; }
secret_exists() { podman secret exists "$1" 2>/dev/null; }

# A kept database volume only opens with the password it was created with.
if podman volume exists wireshark-db 2>/dev/null && ! secret_exists wireshark-db-password; then
  cat >&2 <<MSG
$(date -u '+%Y-%m-%d %H:%M:%S') ERROR: the database volume wireshark-db still exists, but its password secret
(wireshark-db-password) was removed, so a new install could not open the old database.
Choose one:
  - Start fresh (deletes all captures, reports and the database):
      scripts/uninstall.sh --purge   then   scripts/install.sh
  - Keep the data: recreate the secrets with the old passwords, if you still have them:
      printf '%s' 'OLD_PASSWORD' | podman secret create --label $LABEL wireshark-db-password -
      printf '%s' 'OLD_ROOT_PASSWORD' | podman secret create --label $LABEL wireshark-db-root-password -
    then run scripts/install.sh again.
MSG
  exit 1
fi

for s in wireshark-db-password wireshark-db-root-password; do
  if secret_exists "$s"; then
    log "Secret $s exists, kept"
  else
    random_secret | podman secret create --label "$LABEL" "$s" - >/dev/null
    log "Secret $s created"
  fi
done

# name env-var-name
api_key_secret() {
  local name=$1 value=${!2:-}
  if [ -n "$value" ]; then
    printf '%s' "$value" | podman secret create --replace --label "$LABEL" "$name" - >/dev/null
    log "Secret $name set from $2"
  elif secret_exists "$name"; then
    log "Secret $name exists, kept"
  else
    printf '%s' none | podman secret create --label "$LABEL" "$name" - >/dev/null
    log "Secret $name created with value none (no key)"
  fi
}
api_key_secret wireshark-vt-key VT_API_KEY
api_key_secret wireshark-abuseipdb-key ABUSEIPDB_API_KEY
api_key_secret wireshark-abusech-key ABUSECH_AUTH_KEY

# Web login password: from APP_PASSWORD, else kept, else generated and shown once.
if [ -n "${APP_PASSWORD:-}" ]; then
  printf '%s' "$APP_PASSWORD" | podman secret create --replace --label "$LABEL" wireshark-app-password - >/dev/null
  log "Secret wireshark-app-password set from APP_PASSWORD"
elif secret_exists wireshark-app-password; then
  log "Secret wireshark-app-password exists, kept"
else
  pw=$(random_secret | head -c 20)
  printf '%s' "$pw" | podman secret create --label "$LABEL" wireshark-app-password - >/dev/null
  log "Web login password (shown only now, write it down): $pw"
  log "Change it later with: APP_PASSWORD=... scripts/install.sh, then scripts/restart.sh"
fi

"$REPO_ROOT/scripts/build.sh"

log "Installing Quadlet units to $UNIT_DIR"
mkdir -p "$UNIT_DIR"
for u in "${SRC_UNITS[@]}"; do install -m 0644 "quadlet/$u" "$UNIT_DIR/$u"; done
systemctl --user daemon-reload

log "Installed. Next: scripts/start.sh"
log "Set API keys later: VT_API_KEY=... ABUSEIPDB_API_KEY=... ABUSECH_AUTH_KEY=... scripts/install.sh, then scripts/restart.sh"
