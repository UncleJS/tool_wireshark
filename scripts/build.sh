#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 UncleJS
source "$(dirname "${BASH_SOURCE[0]}")/common.sh"

usage() { cat <<USAGE
Usage: scripts/build.sh [app|suricata]
Pull the base images if missing and build the container images
($APP_IMAGE, $SURICATA_IMAGE). With an argument, build only that image.
USAGE
}
WHAT=all
case "${1:-}" in
  -h|--help) usage; exit 0;;
  "") ;;
  app|suricata) WHAT=$1;;
  *) usage >&2; exit 2;;
esac
[ $# -le 1 ] || { usage >&2; exit 2; }
check_podman

for img in "${BASE_IMAGES[@]}"; do
  podman image exists "$img" || { log "Pulling $img"; podman pull "$img"; }
done
if [ "$WHAT" = all ] || [ "$WHAT" = app ]; then
  log "Building $APP_IMAGE"
  podman build --label "$LABEL" -t "$APP_IMAGE" -f app/Containerfile app
fi
if [ "$WHAT" = all ] || [ "$WHAT" = suricata ]; then
  log "Building $SURICATA_IMAGE"
  podman build --label "$LABEL" -t "$SURICATA_IMAGE" -f suricata/Containerfile suricata
fi
log "Build done"
