#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 UncleJS
source "$(dirname "${BASH_SOURCE[0]}")/common.sh"

usage() { cat <<USAGE
Usage: scripts/restart.sh
Run scripts/stop.sh, then scripts/start.sh.
USAGE
}
case "${1:-}" in -h|--help) usage; exit 0;; "") ;; *) usage >&2; exit 2;; esac
"$REPO_ROOT/scripts/stop.sh"
"$REPO_ROOT/scripts/start.sh"
