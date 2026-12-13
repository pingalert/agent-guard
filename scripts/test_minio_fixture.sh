#!/usr/bin/env bash
set -euo pipefail
root=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
# The smoke reads the build record next to its own: --evidence DIR/smoke.json reads DIR/build.json. An explicit
# --build wins, as the verifier takes the last one given.
evidence=""
previous=""
for arg in "$@"; do
  if [[ $previous == --evidence ]]; then evidence=$arg; fi
  if [[ $arg == --evidence=* ]]; then evidence=${arg#--evidence=}; fi
  previous=$arg
done
if [[ -z $evidence ]]; then
  printf '%s\n' 'usage: scripts/test_minio_fixture.sh --lock LOCK --platforms linux/amd64,linux/arm64 --evidence DIR/smoke.json' >&2
  exit 2
fi
exec python3 "$root/scripts/fixtures/verify_minio_fixture.py" --smoke --build "$(dirname "$evidence")/build.json" "$@"
