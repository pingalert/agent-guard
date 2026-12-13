#!/usr/bin/env bash
set -euo pipefail

temp=$(mktemp -d "${TMPDIR:-/tmp}/app-shell-smoke-test.XXXXXX")
trap 'rm -f "$temp/state" "$temp/removals"; rmdir "$temp"' EXIT
export MOCK_STATE="$temp/state" MOCK_REMOVALS="$temp/removals"
export GITHUB_RUN_ID=12345 GITHUB_RUN_ATTEMPT=2 APP_SHELL_SMOKE_RUNNER=ubuntu-24.04-arm
owner=ci-12345-2-ubuntu-24.04-arm
backend=app-shell-${owner}-backend
ui=app-shell-${owner}-ui
export owner backend ui

docker() {
  local command=$1 name='' previous='' arg
  shift
  for arg in "$@"; do
    if [[ $previous == --name ]]; then name=$arg; break; fi
    previous=$arg
  done
  case $command in
    build) return 0 ;;
    inspect)
      name=${*: -1}
      if [[ ${MOCK_PREEXIST:-} == 1 && $name == "$backend" ]]; then
        [[ ${1:-} == --format ]] && printf 'unrelated-owner\n'
        return 0
      fi
      if [[ ${MOCK_UNOWNED_UI:-} == 1 && $name == "$ui" && ${1:-} == --format ]]; then
        printf 'unrelated-owner\n'
        return 0
      fi
      if [[ -f $MOCK_STATE ]] && [[ ${1:-} == --format ]] &&
        [[ $name == "$backend" || $name == "$ui" ]] &&
        /usr/bin/grep -Fxq "$name" "$MOCK_STATE"; then
        printf '%s\n' "$owner"
        return 0
      fi
      return 1 ;;
    run)
      if [[ " $* " != *" --label agent-guard.app-shell.smoke-owner=$owner "* ]]; then
        printf 'missing ownership label\n' >&2; return 20
      fi
      printf '%s\n' "$name" >> "$MOCK_STATE"
      if [[ $name == "$ui" && ${MOCK_UI_FAIL:-} == 1 ]]; then return 17; fi
      printf 'mock-id\n' ;;
    rm)
      printf '%s\n' "${*: -1}" >> "$MOCK_REMOVALS"
      if [[ ${MOCK_CLEANUP_FAIL:-} == 1 ]]; then return 7; fi ;;
    *) printf 'unexpected docker command: %s\n' "$command" >&2; return 99 ;;
  esac
}
curl() { return 0; }
corepack() { return 0; }
export -f docker curl corepack

# Backend starts, UI partially creates a container, and docker run returns 17.
export MOCK_UI_FAIL=1 MOCK_CLEANUP_FAIL=1
result=0
bash scripts/smoke_app_shell.sh || result=$?
if [[ $result != 17 ]]; then printf 'expected original UI startup failure 17, got %s\n' "$result" >&2; exit 1; fi
if ! /usr/bin/grep -Fxq "$backend" "$MOCK_REMOVALS"; then
  printf 'backend owned container not cleaned after UI startup failure\n' >&2; exit 1
fi
if ! /usr/bin/grep -Fxq "$ui" "$MOCK_REMOVALS"; then
  printf 'partially created UI owned container not cleaned\n' >&2; exit 1
fi
printf 'PASS: UI startup failure retains exit 17 and cleans both unique owned names\n'

# A collision at an unrelated existing name must never remove that container.
export MOCK_PREEXIST=1
unset MOCK_UI_FAIL MOCK_CLEANUP_FAIL
: > "$MOCK_REMOVALS"
result=0
bash scripts/smoke_app_shell.sh || result=$?
if [[ $result == 0 || -s $MOCK_REMOVALS ]]; then
  printf 'preexisting unrelated container was accepted or deleted\n' >&2; exit 1
fi
printf 'PASS: existing unrelated container is not removed\n'

# A foreign container taking the UI name after preflight is not removed.
unset MOCK_PREEXIST
export MOCK_UNOWNED_UI=1
: > "$MOCK_REMOVALS"
result=0
bash scripts/smoke_app_shell.sh || result=$?
if [[ $result == 0 ]] || ! /usr/bin/grep -Fxq "$backend" "$MOCK_REMOVALS" ||
  /usr/bin/grep -Fxq "$ui" "$MOCK_REMOVALS"; then
  printf 'ownership mismatch removed foreign UI or leaked backend\n' >&2; exit 1
fi
printf 'PASS: ownership mismatch refuses foreign UI and cleans backend\n'

unset MOCK_UNOWNED_UI
: > "$MOCK_REMOVALS"
bash scripts/smoke_app_shell.sh
if ! /usr/bin/grep -Fxq "$backend" "$MOCK_REMOVALS" ||
  ! /usr/bin/grep -Fxq "$ui" "$MOCK_REMOVALS"; then
  printf 'successful smoke did not clean both owned containers\n' >&2; exit 1
fi
printf 'PASS: successful smoke cleans both owned containers\n'
