#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 UncleJS
source "$(dirname "${BASH_SOURCE[0]}")/common.sh"

usage() { cat <<USAGE
Usage: scripts/uninstall.sh [--purge] [--remove-quadlets]
Stop the services and remove the pod, containers, built and pulled images,
dangling labelled images and the Podman secrets of tool_wireshark.
  --purge            also remove the volumes (${VOLUMES[*]}) and their data,
                     and the database password secrets (${DB_SECRETS[*]})
  --remove-quadlets  also remove the units from $UNIT_DIR
Without the flags, the volumes, the database password secrets and the Quadlet units are kept,
so a later scripts/install.sh can open the kept database again.
Base images still used by another container are kept.
The throwaway test stack (wireshark-test*, see scripts/test.sh) follows the same rules: its
containers, pod, images (incl. wireshark-app-e2e) and secrets are always removed; its volumes
only with --purge and its units only with --remove-quadlets.
USAGE
}
PURGE=0; RMQ=0
for a in "$@"; do case "$a" in
  -h|--help) usage; exit 0;;
  --purge) PURGE=1;;
  --remove-quadlets) RMQ=1;;
  *) usage >&2; exit 2;;
esac; done
command -v podman >/dev/null || die "podman is not installed"

log "Stopping services"
for s in "${STOP_SERVICES[@]}"; do systemctl --user stop "$s" 2>/dev/null || true; done
systemctl --user reset-failed "${SERVICES[@]}" 2>/dev/null || true

log "Removing pod and containers"
podman pod rm -f "$POD" >/dev/null 2>&1 || true
for c in "${CONTAINERS[@]}"; do podman rm -f "$c" >/dev/null 2>&1 || true; done
ids=$(podman ps -aq --filter "label=$LABEL"); [ -z "$ids" ] || podman rm -f $ids >/dev/null 2>&1 || true

log "Removing the test stack (wireshark-test*; runner and e2e images before the production images)"
for s in "${TEST_SERVICES[@]}"; do systemctl --user stop "$s" 2>/dev/null || true; done
systemctl --user stop 'wireshark-test-runner@*.service' 2>/dev/null || true
systemctl --user reset-failed "${TEST_SERVICES[@]}" 'wireshark-test-runner@*.service' 2>/dev/null || true
podman pod rm -f "$TEST_POD" >/dev/null 2>&1 || true
ids=$(podman ps -aq --filter "label=$TEST_LABEL"); [ -z "$ids" ] || podman rm -f $ids >/dev/null 2>&1 || true
podman rm -f "$TEST_MUTATION_CONTAINER" >/dev/null 2>&1 || true
for img in "${TEST_IMAGES[@]}"; do podman rmi -f "$img" >/dev/null 2>&1 || true; done
ids=$(podman images -aq --filter "label=$TEST_LABEL" | sort -u); [ -z "$ids" ] || podman rmi -f $ids >/dev/null 2>&1 || true
for s in "${TEST_SECRETS[@]}"; do podman secret rm "$s" >/dev/null 2>&1 || true; done
if [ "$PURGE" = 1 ]; then
  for v in "${TEST_VOLUMES[@]}"; do podman volume rm -f "$v" >/dev/null 2>&1 || true; done
  log "Test volumes removed"
else
  log "Kept test volumes ${TEST_VOLUMES[*]} (use --purge to remove their data)"
fi
if [ "$RMQ" = 1 ]; then
  for u in "${TEST_UNITS[@]}"; do rm -f "$UNIT_DIR/$u"; done
  systemctl --user daemon-reload
  systemctl --user reset-failed "${TEST_SERVICES[@]}" 'wireshark-test-runner@*.service' 2>/dev/null || true
  log "Test Quadlet units removed"
else
  log "Kept test Quadlet units in $UNIT_DIR (use --remove-quadlets to remove)"
fi

log "Removing images and build cache"
for _ in 1 2 3; do
  ids=$(podman images -aq --filter "label=$LABEL" | sort -u); [ -n "$ids" ] || break
  podman rmi -f $ids >/dev/null 2>&1 || true
done
for img in "${BUILT_IMAGES[@]}"; do podman rmi -f "$img" >/dev/null 2>&1 || true; done
podman image prune -f --filter "label=$LABEL" >/dev/null 2>&1 || true
for img in "${BASE_IMAGES[@]}"; do
  if podman image exists "$img"; then
    if [ -n "$(podman ps -aq --filter "ancestor=$img")" ]; then
      log "Kept base image $img (still used by a container)"
    else
      podman rmi "$img" >/dev/null 2>&1 || log "Kept base image $img (still used by another image)"
    fi
  fi
done

log "Removing networks and secrets"
ids=$(podman network ls -q --filter "label=$LABEL"); [ -z "$ids" ] || podman network rm -f $ids >/dev/null 2>&1 || true
is_db_secret() { local d; for d in "${DB_SECRETS[@]}"; do [ "$1" = "$d" ] && return 0; done; return 1; }
for s in "${SECRETS[@]}"; do
  [ "$PURGE" = 0 ] && is_db_secret "$s" && continue
  podman secret rm "$s" >/dev/null 2>&1 || true
done
[ "$PURGE" = 1 ] || log "Kept database secrets ${DB_SECRETS[*]} (use --purge to remove them with the volumes)"

if [ "$PURGE" = 1 ]; then
  for v in "${VOLUMES[@]}"; do podman volume rm -f "$v" >/dev/null 2>&1 || true; done
  ids=$(podman volume ls -q --filter "label=$LABEL"); [ -z "$ids" ] || podman volume rm -f $ids >/dev/null 2>&1 || true
  log "Volumes removed"
else
  log "Kept volumes ${VOLUMES[*]} (use --purge to remove their data)"
fi

if [ "$RMQ" = 1 ]; then
  for u in "${SRC_UNITS[@]}"; do rm -f "$UNIT_DIR/$u"; done
  systemctl --user daemon-reload
  systemctl --user reset-failed "${SERVICES[@]}" 2>/dev/null || true
  log "Quadlet units removed"
else
  log "Kept Quadlet units in $UNIT_DIR (use --remove-quadlets to remove)"
fi

log "Checking for leftovers"
left=""
add() { [ -z "$2" ] || left+="$1: $(echo $2)"$'\n'; }
add containers "$(podman ps -a --format '{{.Names}}' | grep -E "$NAME_RE" || true)$(podman ps -aq --filter "label=$LABEL")"
add pods "$(podman pod ls --format '{{.Name}}' | grep -E "$NAME_RE" || true)"
add images "$(podman images -a --format '{{.Repository}}:{{.Tag}}' | grep -E "$NAME_RE" || true)$(podman images -aq --filter "label=$LABEL")"
add networks "$(podman network ls --format '{{.Name}}' | grep -E "$NAME_RE" || true)"
left_secrets=$(podman secret ls --format '{{.Name}}' | grep -E "$NAME_RE" || true)
[ "$PURGE" = 1 ] || left_secrets=$(printf '%s\n' "$left_secrets" | grep -vxF -f <(printf '%s\n' "${DB_SECRETS[@]}") || true)
add secrets "$left_secrets"
[ "$PURGE" = 0 ] || add volumes "$(podman volume ls --format '{{.Name}}' | grep -E "$NAME_RE" || true)"
[ "$RMQ" = 0 ] || add units "$(ls "$UNIT_DIR" 2>/dev/null | grep -E "$UNIT_RE" || true)"
if [ -n "$left" ]; then
  printf 'Leftovers found:\n%s' "$left" >&2
  exit 1
fi
kept=""
[ "$PURGE" = 1 ] || kept+=" the volumes, the database secrets"
[ "$RMQ" = 1 ] || kept+="${kept:+ and} the Quadlet units"
log "Clean: nothing from tool_wireshark remains${kept:+ except$kept}"
