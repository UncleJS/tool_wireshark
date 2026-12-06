#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 UncleJS
# Shared names for the lifecycle scripts. Sourced, not executed.
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$REPO_ROOT"

APP=wireshark
LABEL="app=$APP"
POD=wireshark
POD_SERVICE=wireshark-pod.service
DB_SERVICE=wireshark-db.service
SURICATA_SERVICE=wireshark-suricata.service
APP_SERVICE=wireshark-app.service
# Start: the pod service plus the containers. Stop order: app, suricata, db, pod.
START_SERVICES=("$POD_SERVICE" "$DB_SERVICE" "$SURICATA_SERVICE" "$APP_SERVICE")
STOP_SERVICES=("$APP_SERVICE" "$SURICATA_SERVICE" "$DB_SERVICE" "$POD_SERVICE")
SERVICES=("${STOP_SERVICES[@]}")
CONTAINERS=(wireshark-app wireshark-suricata wireshark-db)

APP_IMAGE=localhost/wireshark-app:latest
SURICATA_IMAGE=localhost/wireshark-suricata:latest
BUILT_IMAGES=("$APP_IMAGE" "$SURICATA_IMAGE")
BASE_IMAGES=(docker.io/library/node:24-trixie-slim docker.io/library/debian:trixie-slim docker.io/library/mariadb:12.3)

SECRETS=(wireshark-db-password wireshark-db-root-password wireshark-vt-key wireshark-abuseipdb-key wireshark-abusech-key wireshark-app-password)
VOLUMES=(wireshark-data wireshark-db)
# Kept by uninstall.sh unless --purge: without them the kept wireshark-db volume could not be opened.
DB_SECRETS=(wireshark-db-password wireshark-db-root-password)

# Registered range 10350-10359; the app is published on the first port.
PORT=10350
HEALTH_URL="http://127.0.0.1:$PORT/api/health"

UNIT_DIR="${XDG_CONFIG_HOME:-$HOME/.config}/containers/systemd"
SRC_UNITS=(wireshark.pod wireshark-db.container wireshark-suricata.container wireshark-app.container wireshark-data.volume wireshark-db.volume)

# Throwaway end-to-end test stack (scripts/test.sh): everything is named wireshark-test*.
TEST_LABEL="app=wireshark-test"
TEST_POD=wireshark-test
TEST_POD_SERVICE=wireshark-test-pod.service
TEST_DB_SERVICE=wireshark-test-db.service
TEST_APP_SERVICE=wireshark-test-app.service
TEST_SERVICES=("$TEST_APP_SERVICE" "$TEST_DB_SERVICE" "$TEST_POD_SERVICE")
TEST_PORT=10352
TEST_HEALTH_URL="http://127.0.0.1:$TEST_PORT/api/health"
TEST_RUNNER_IMAGE=localhost/wireshark-test-runner:latest
TEST_UNIT_IMAGE=localhost/wireshark-app-test:latest
TEST_APP_IMAGE=localhost/wireshark-app-e2e:latest
TEST_MUTATION_IMAGE=localhost/wireshark-app-mutation:latest
TEST_MUTATION_CONTAINER=wireshark-test-mutation
TEST_IMAGES=("$TEST_RUNNER_IMAGE" "$TEST_APP_IMAGE" "$TEST_UNIT_IMAGE" "$TEST_MUTATION_IMAGE")  # runner first: it is built FROM the e2e image
TEST_SECRETS=(wireshark-test-db-password wireshark-test-db-root-password wireshark-test-vt-key wireshark-test-abuseipdb-key wireshark-test-abusech-key wireshark-test-app-password)
TEST_VOLUMES=(wireshark-test-data wireshark-test-db)
TEST_UNITS=(wireshark-test.pod wireshark-test-db.container wireshark-test-app.container "wireshark-test-runner@.container" wireshark-test-data.volume wireshark-test-db.volume)
# Scenario letters, in run order (b first: it needs an empty database).
TEST_SCENARIOS=(b a c d e f)

# Exact names of everything this repo creates (pod + infra, containers, volumes, images, secrets),
# including the test stack (wireshark-test*, wireshark-app-test, wireshark-app-mutation, runner containers wireshark-test-runner-<phase>).
NAME_RE='^(localhost/)?(wireshark|wireshark-app|wireshark-suricata|wireshark-db|wireshark-data|wireshark-db-password|wireshark-db-root-password|wireshark-vt-key|wireshark-abuseipdb-key|wireshark-abusech-key|wireshark-app-password|wireshark-app-test|wireshark-app-e2e|wireshark-app-mutation|wireshark-test(-[a-z0-9-]+)?)(-infra)?(:latest)?$'
UNIT_RE='^(wireshark\.pod|wireshark-(app|db|suricata)\.container|wireshark-(data|db)\.volume|wireshark-test\.pod|wireshark-test-(app|db)\.container|wireshark-test-runner@\.container|wireshark-test-(data|db)\.volume)$'

# Exact names of everything this repo creates (pod + infra, containers, volumes, images, secrets).

log() { printf '%s %s\n' "$(date -u '+%Y-%m-%d %H:%M:%S')" "$*"; }
die() { log "ERROR: $*" >&2; exit 1; }

check_podman() {
  command -v podman >/dev/null || die "podman is not installed"
  [ "$(id -u)" -ne 0 ] || die "run as a normal user (rootless podman), not root"
  [ "$(podman info --format '{{.Host.Security.Rootless}}')" = "true" ] || die "podman is not rootless"
}

check_prereqs() {
  check_podman
  [ -n "${XDG_RUNTIME_DIR:-}" ] || die "XDG_RUNTIME_DIR is not set (no systemd user session)"
  systemctl --user show-environment >/dev/null 2>&1 || die "no systemd user session"
}

# Print the URLs the app can be reached on.
print_urls() {
  local ip
  log "  http://127.0.0.1:$PORT"
  ip=$(hostname -I 2>/dev/null | awk '{print $1}' || true)
  [ -z "$ip" ] || log "  http://$ip:$PORT"
}
