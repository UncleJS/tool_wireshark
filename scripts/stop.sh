#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 UncleJS
source "$(dirname "${BASH_SOURCE[0]}")/common.sh"

usage() { cat <<USAGE
Usage: scripts/stop.sh
Stop the container services (app, suricata, db), then the pod service.
USAGE
}
case "${1:-}" in -h|--help) usage; exit 0;; "") ;; *) usage >&2; exit 2;; esac
command -v systemctl >/dev/null || die "systemctl not found"
for s in "${STOP_SERVICES[@]}"; do systemctl --user stop "$s" 2>/dev/null || true; done
log "Stopped ${STOP_SERVICES[*]}"
