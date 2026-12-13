#!/usr/bin/env bash
# Staging enablement of the optional exec.events.kafka pack.
#
# Usage:
#   scripts/e2e/kafka_enablement.sh \
#     --image docker.io/apache/kafka:4.3.1@sha256:77e3df9054047a88b520d0cc46e16696d3b22022e1d580aeccd2632df6532837 \
#     --evidence .local/kafka-enablement/results.json
#
# It must prove, on staging against Kafka 4.3.1, that a committed outbox event reaches a
# Kafka consumer with payload parity and that a duplicate delivery is deduplicated. That is
# what enablement must show; the local integration tests
# (go test -tags=integration ./internal/exec/kafka) are development evidence only.
#
# Staging is never faked. The script refuses to run (exit 3, BLOCKED, no evidence written):
#   - unless the staging operator supplies STAGING_KUBECONFIG, STAGING_KAFKA_BROKERS,
#     STAGING_KAFKA_SECRET_NAME and STAGING_TENANT_ID;
#   - while the committed fragment values-fragments/kafka.yaml keeps
#     exec.events.kafka.enabled false (a reviewed change enables it for the staging rollout);
#   - while shared migration outbox_sink_deliveries is not registered in the migration
#     manifest (the kafka-publisher has no ledger table until then).
# Exit codes: 0 pass, 1 failure, 2 usage error, 3 BLOCKED.
set -euo pipefail

pinned="docker.io/apache/kafka:4.3.1@sha256:77e3df9054047a88b520d0cc46e16696d3b22022e1d580aeccd2632df6532837"
expected_evidence=".local/kafka-enablement/results.json"
image=""
evidence=""
while [ $# -gt 0 ]; do
  case "$1" in
    --image)
      [ $# -ge 2 ] || { echo "kafka_enablement: --image needs a reference" >&2; exit 2; }
      image="$2"; shift 2 ;;
    --evidence)
      [ $# -ge 2 ] || { echo "kafka_enablement: --evidence needs a path" >&2; exit 2; }
      evidence="$2"; shift 2 ;;
    *) echo "kafka_enablement: unknown argument $1" >&2; exit 2 ;;
  esac
done

if [ "$image" != "$pinned" ]; then
  echo "kafka_enablement: --image must be the pinned $pinned" >&2
  exit 2
fi
if [ "$evidence" != "$expected_evidence" ]; then
  echo "kafka_enablement: --evidence must be $expected_evidence" >&2
  exit 2
fi

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$root"

missing=()
for var in STAGING_KUBECONFIG STAGING_KAFKA_BROKERS STAGING_KAFKA_SECRET_NAME STAGING_TENANT_ID; do
  if [ -z "${!var:-}" ]; then
    missing+=("$var")
  fi
done
if [ "${#missing[@]}" -gt 0 ]; then
  echo "BLOCKED: kafka_enablement: no staging target (${missing[*]} unset). No evidence written." >&2
  exit 3
fi
if ! grep -qE '^      enabled: true$' deploy/helm/platform/values-fragments/kafka.yaml; then
  echo "BLOCKED: kafka_enablement: exec.events.kafka.enabled is false in the committed fragment; a reviewed change must enable it for the staging rollout. No evidence written." >&2
  exit 3
fi
if ! grep -qE "^[[:space:]]+name: outbox_sink_deliveries\$" migrations/shared/manifest.yaml; then
  echo "BLOCKED: kafka_enablement: migration outbox_sink_deliveries is not registered in migrations/shared/manifest.yaml; the kafka-publisher has no ledger table. No evidence written." >&2
  exit 3
fi

# Reached only on a real staging rollout. The staging assertions (outbox event to consumer
# parity and duplicate-delivery deduplication against the staging brokers) are written with
# the first staging environment; until then this script never reports a pass.
echo "BLOCKED: kafka_enablement: staging assertions are not implemented (no staging environment exists). No evidence written." >&2
exit 3
