#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 UncleJS
source "$(dirname "${BASH_SOURCE[0]}")/common.sh"

usage() { cat <<USAGE
Usage: scripts/start.sh
Start the pod and its containers, wait until $HEALTH_URL answers and print the URLs.
USAGE
}
case "${1:-}" in -h|--help) usage; exit 0;; "") ;; *) usage >&2; exit 2;; esac
check_prereqs
[ -f "$UNIT_DIR/wireshark.pod" ] || die "units are not installed; run scripts/install.sh first"
systemctl --user start "${START_SERVICES[@]}"
if command -v curl >/dev/null; then
  log "Waiting for the app (up to 60s)"
  ok=0
  for _ in $(seq 1 60); do
    if curl -sf "$HEALTH_URL" >/dev/null 2>&1; then ok=1; break; fi
    sleep 1
  done
  [ "$ok" = 1 ] || die "the app did not become healthy; see: journalctl --user -u $APP_SERVICE"
else
  log "curl not found, skipping the health check"
fi
log "tool_wireshark is running:"
print_urls
