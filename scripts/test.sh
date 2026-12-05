#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 UncleJS
source "$(dirname "${BASH_SOURCE[0]}")/common.sh"

usage() { cat <<USAGE
Usage: scripts/test.sh [--unit-only | --e2e-only | --mutation] [--keep]
Run the tests, all in containers:
  1. unit tests: builds the "test" stage of app/Containerfile (image removed afterwards)
     (the e2e tests build their own image $TEST_APP_IMAGE from the working tree every run;
     the real $APP_IMAGE is never replaced)
  2. end-to-end tests: starts a throwaway pod "$TEST_POD" (own DB, data volume and random
     secrets, published on 127.0.0.1:$TEST_PORT only) and, per scenario (${TEST_SCENARIOS[*]}), runs a
     setup step, restarts the test app, then runs a verify step.
The real pod, volumes and secrets are never touched: everything test-related is named wireshark-test*.
The e2e stack is removed at the end (also on failure or Ctrl-C); --unit-only never touches it.
  --unit-only  only the unit tests
  --e2e-only   only the end-to-end tests
  --mutation   only mutation testing (Stryker on the compiled cleanup module, in a container built from
               the "mutation" stage of app/Containerfile; takes about 13 minutes). The HTML report is
               copied to reports/mutation/mutation.html and the score is printed; there is no pass/fail
               threshold, the exit code is non-zero only if Stryker fails. Exclusive with --unit-only
               and --e2e-only.
  --keep       keep the e2e pod, volumes, secrets, images and units (or the mutation container and
               image) for debugging
               (remove them later with scripts/uninstall.sh)
Exit code 0 = everything passed.
USAGE
}
UNIT=1; E2E=1; KEEP=0; MUT=0; ONLY=0
for a in "$@"; do case "$a" in
  -h|--help) usage; exit 0;;
  --unit-only) E2E=0; ONLY=1;;
  --e2e-only) UNIT=0; ONLY=1;;
  --mutation) MUT=1;;
  --keep) KEEP=1;;
  *) usage >&2; exit 2;;
esac; done
[ "$UNIT" = 1 ] || [ "$E2E" = 1 ] || { usage >&2; exit 2; }
[ "$MUT" = 0 ] || [ "$ONLY" = 0 ] || { echo "--mutation cannot be combined with --unit-only or --e2e-only" >&2; usage >&2; exit 2; }
check_prereqs
command -v curl >/dev/null || die "curl is required to wait for the test app"

RUNNER_UNIT="wireshark-test-runner@"
STACK_STARTED=0
FAILS=0; PASSES=0; UNIT_RESULT=skipped
FAILED_LINES=()

teardown() {
  local u s v
  log "Removing the test stack"
  for s in "${TEST_SERVICES[@]}"; do systemctl --user stop "$s" 2>/dev/null || true; done
  systemctl --user stop "${RUNNER_UNIT}*.service" 2>/dev/null || true
  podman pod rm -f "$TEST_POD" >/dev/null 2>&1 || true
  ids=$(podman ps -aq --filter "label=$TEST_LABEL"); [ -z "$ids" ] || podman rm -f $ids >/dev/null 2>&1 || true
  for s in "${TEST_IMAGES[@]}"; do podman rmi -f "$s" >/dev/null 2>&1 || true; done
  ids=$(podman images -aq --filter "label=$TEST_LABEL" | sort -u); [ -z "$ids" ] || podman rmi -f $ids >/dev/null 2>&1 || true
  for s in "${TEST_SECRETS[@]}"; do podman secret rm "$s" >/dev/null 2>&1 || true; done
  for v in "${TEST_VOLUMES[@]}"; do podman volume rm -f "$v" >/dev/null 2>&1 || true; done
  for u in "${TEST_UNITS[@]}"; do rm -f "$UNIT_DIR/$u"; done
  systemctl --user daemon-reload
  systemctl --user reset-failed "${TEST_SERVICES[@]}" "${RUNNER_UNIT}*.service" 2>/dev/null || true
}
on_exit() {
  local rc=$?
  trap - EXIT INT TERM
  if [ "$STACK_STARTED" = 1 ]; then
    if [ "$KEEP" = 1 ]; then log "Kept the test stack (--keep); remove it with scripts/uninstall.sh"
    else teardown || true; fi
  fi
  exit "$rc"
}
trap on_exit EXIT
trap 'exit 130' INT TERM

wait_health() {
  local n=${1:-90} i
  for i in $(seq 1 "$n"); do
    curl -sf "$TEST_HEALTH_URL" >/dev/null 2>&1 && return 0
    sleep 1
  done
  return 1
}

# ---------------------------------------------------------------- mutation testing (--mutation only)
if [ "$MUT" = 1 ]; then
  grep -qiE '^FROM .* AS mutation[[:space:]]*$' app/Containerfile \
    || die "app/Containerfile has no 'mutation' stage (FROM ... AS mutation)"
  REPORT_DIR="$REPO_ROOT/reports/mutation"
  MUT_LOG="$REPORT_DIR/stryker.log"
  mkdir -p "$REPORT_DIR"
  mutation_cleanup() {
    podman rm -f "$TEST_MUTATION_CONTAINER" >/dev/null 2>&1 || true
    podman rmi -f "$TEST_MUTATION_IMAGE" >/dev/null 2>&1 || true
    ids=$(podman images -aq --filter "label=$TEST_LABEL" | sort -u); [ -z "$ids" ] || podman rmi -f $ids >/dev/null 2>&1 || true
  }
  if [ "$KEEP" = 1 ]; then trap 'exit 130' INT TERM
  else trap 'mutation_cleanup; exit 130' INT TERM; trap 'rc=$?; trap - EXIT; mutation_cleanup; exit $rc' EXIT; fi
  log "Mutation testing: building the mutation stage of app/Containerfile"
  podman build --target mutation --label "$TEST_LABEL" -t "$TEST_MUTATION_IMAGE" -f app/Containerfile app \
    || die "building the mutation image failed"
  podman rm -f "$TEST_MUTATION_CONTAINER" >/dev/null 2>&1 || true
  log "Mutation testing: running Stryker (about 13 minutes)"
  rc=0
  podman run --name "$TEST_MUTATION_CONTAINER" --label "$TEST_LABEL" "$TEST_MUTATION_IMAGE" 2>&1 | tee "$MUT_LOG" || rc=${PIPESTATUS[0]}
  mkdir -p "$REPORT_DIR"
  if podman cp "$TEST_MUTATION_CONTAINER:/src/reports/mutation/mutation.html" "$REPORT_DIR/mutation.html" >/dev/null 2>&1; then
    log "Mutation report: $REPORT_DIR/mutation.html"
  else
    log "No mutation report was produced"
  fi
  score=$(grep -E '^ *All files' "$MUT_LOG" | head -1 || true)
  [ -z "$score" ] || log "Mutation score: $score"
  if [ "$rc" != 0 ]; then log "FAILED: Stryker exited with code $rc"; exit "$rc"; fi
  log "Mutation testing finished"
  exit 0
fi

# ---------------------------------------------------------------- 1. unit tests
if [ "$UNIT" = 1 ]; then
  grep -qiE '^FROM .* AS test[[:space:]]*$' app/Containerfile \
    || die "app/Containerfile has no 'test' stage (FROM ... AS test); cannot run the unit tests"
  log "Unit tests: building the test stage of app/Containerfile"
  if podman build --target test --label "$TEST_LABEL" -t "$TEST_UNIT_IMAGE" -f app/Containerfile app; then
    UNIT_RESULT=passed
  else
    UNIT_RESULT=FAILED
    FAILS=$((FAILS + 1))
  fi
  podman rmi -f "$TEST_UNIT_IMAGE" >/dev/null 2>&1 || true
  log "Unit tests: $UNIT_RESULT"
fi

# ---------------------------------------------------------------- 2. end-to-end
run_phase() { # phase; prints the PASS/FAIL lines; returns the unit's result
  local phase=$1 unit="${RUNNER_UNIT}$1.service" rc=0 since
  since=$(date '+%Y-%m-%d %H:%M:%S')
  systemctl --user start "$unit" >/dev/null 2>&1 || rc=$?
  journalctl --user -u "$unit" --since "$since" -o cat --no-pager 2>/dev/null | grep -E '^(PASS|FAIL|INFO) ' | awk '!seen[$0]++' || true
  [ "$rc" = 0 ] || log "  phase $phase: runner exited with an error"
  return "$rc"
}

if [ "$E2E" = 1 ]; then
  # Always start from a clean slate: a stack left by --keep (even after a reboot, with only the DB
  # volume left) would not match the fresh random secrets.
  STACK_STARTED=1
  log "Removing any earlier test stack before setup"
  teardown

  log "Building $TEST_APP_IMAGE from the working tree (the real $APP_IMAGE is not touched)"
  podman build --label "$TEST_LABEL" -t "$TEST_APP_IMAGE" -f app/Containerfile app
  log "Building $TEST_RUNNER_IMAGE"
  podman build --label "$TEST_LABEL" -t "$TEST_RUNNER_IMAGE" -f app/test/e2e/Containerfile app/test/e2e

  log "Creating test secrets"
  for s in wireshark-test-db-password wireshark-test-db-root-password wireshark-test-app-password; do
    head -c 24 /dev/urandom | base64 | tr -dc 'A-Za-z0-9' | head -c 32 | podman secret create --replace --label "$TEST_LABEL" "$s" - >/dev/null
  done
  for s in wireshark-test-vt-key wireshark-test-abuseipdb-key wireshark-test-abusech-key; do
    printf '%s' none | podman secret create --replace --label "$TEST_LABEL" "$s" - >/dev/null
  done

  log "Installing the test units"
  mkdir -p "$UNIT_DIR"
  for u in "${TEST_UNITS[@]}"; do cp "quadlet/test/$u" "$UNIT_DIR/$u"; done
  systemctl --user daemon-reload
  log "Starting the test pod on 127.0.0.1:$TEST_PORT"
  systemctl --user start "$TEST_POD_SERVICE" "$TEST_DB_SERVICE" "$TEST_APP_SERVICE" \
    || die "the test pod did not start; see: journalctl --user -u wireshark-test-app.service"
  wait_health 120 || die "the test app did not become healthy; see: journalctl --user -u $TEST_APP_SERVICE"

  for sc in "${TEST_SCENARIOS[@]}"; do
    log "Scenario $sc: setup"
    rc=0; out=$(run_phase "setup-$sc") || rc=$?
    printf '%s\n' "$out"
    [ "$rc" = 0 ] || { out+=$'\n'"FAIL $sc.setup-runner-exit: code $rc"; echo "FAIL $sc.setup-runner-exit: code $rc"; }
    if printf '%s\n' "$out" | grep -q '^FAIL '; then
      FAILS=$((FAILS + $(printf '%s\n' "$out" | grep -c '^FAIL ')))
      FAILED_LINES+=("$(printf '%s\n' "$out" | grep '^FAIL ')")
      continue
    fi
    log "Scenario $sc: restarting the test app"
    systemctl --user restart "$TEST_APP_SERVICE"
    sleep 1
    wait_health 90 || log "  the test app is not healthy after the restart (the verify step will report it)"
    log "Scenario $sc: verify"
    rc=0; out=$(run_phase "verify-$sc") || rc=$?
    printf '%s\n' "$out"
    p=$(printf '%s\n' "$out" | grep -c '^PASS ' || true)
    f=$(printf '%s\n' "$out" | grep -c '^FAIL ' || true)
    [ "$p" -gt 0 ] || { f=$((f + 1)); echo "FAIL $sc.no-output: the runner printed no PASS lines (see: journalctl --user -u ${RUNNER_UNIT}verify-$sc.service)"; out+=$'\n'"FAIL $sc.no-output"; }
    [ "$rc" = 0 ] || { f=$((f + 1)); echo "FAIL $sc.runner-exit: code $rc"; out+=$'\n'"FAIL $sc.runner-exit: code $rc"; }
    PASSES=$((PASSES + p)); FAILS=$((FAILS + f))
    [ "$f" = 0 ] || FAILED_LINES+=("$(printf '%s\n' "$out" | grep '^FAIL ')")
  done
fi

# ---------------------------------------------------------------- summary
echo
log "Summary: unit tests $UNIT_RESULT; end-to-end $PASSES passed, $FAILS failed (unit failure counts as 1)"
for l in "${FAILED_LINES[@]}"; do printf '  %s\n' "$l"; done
[ "$FAILS" = 0 ] || { log "FAILED"; exit 1; }
log "All tests passed"
