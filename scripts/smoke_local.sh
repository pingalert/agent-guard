#!/usr/bin/env bash
set -euo pipefail
if [[ $# -gt 1 || ( $# -eq 1 && "${1:-}" != --rotate-evidence ) ]]; then
  printf '%s\n' 'usage: smoke_local.sh [--rotate-evidence]' >&2
  exit 2
fi
export LOCAL_SMOKE_ROTATE=0
if [[ "${1:-}" == --rotate-evidence ]]; then
  export LOCAL_SMOKE_ROTATE=1
fi

root=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
cd "$root"
# SMOKE_EVIDENCE and --rotate-evidence hand the record to the checkout's record policy (local_compose.smoke_policy);
# a checkout without one refuses them here, before any check runs.
if [[ -n "${SMOKE_EVIDENCE:-}" || "$LOCAL_SMOKE_ROTATE" == 1 ]]; then
  policy=$(python3 -B -c 'from scripts.local_compose import smoke_policy; print(smoke_policy() is not None)')
  if [[ "$policy" != True ]]; then
    printf '%s\n' 'SMOKE_EVIDENCE and --rotate-evidence are not supported in this checkout' >&2
    exit 2
  fi
fi
./scripts/seed_dev.sh --check-env
compose=(python3 scripts/local_compose.py)
start=$(date +%s)
timings=''

diagnose() {
  printf 'local smoke failed at %s; owned service status follows (no logs or credentials):\n' "$1" >&2
  "${compose[@]}" ps >&2 || true
}
trap 'diagnose "${step:-startup}"' ERR

# Demo mode (COMPOSE_PROFILES contains demo) adds MinIO and worker-temporal.
demo=0
case ",${COMPOSE_PROFILES:-}," in *,demo,*) demo=1;; esac
mode=default
[[ "$demo" == 1 ]] && mode=demo
tenant=018f6b2a-7c3e-7a11-8b4d-9e0f1a2b3c4d
principal=018f6b2a-7c3e-7a11-9b4d-9e0f1a2b3c4e

step=source-identity
"${compose[@]}" verify-images
step=services
services=(postgres valkey oidc-mock temporal control-api ui)
[[ "$demo" == 1 ]] && services+=(minio worker-temporal)
running=$("${compose[@]}" ps --status running --services)
for service in "${services[@]}"; do
  if ! grep -qx "$service" <<<"$running"; then
    diagnose "$service unavailable"
    exit 1
  fi
done
# The one-shots ran and exited; control-api running proves they completed successfully.
exited=$("${compose[@]}" ps -a --status exited --services)
for service in migrate db-app-login temporal-bootstrap; do
  if ! grep -qx "$service" <<<"$exited"; then
    diagnose "$service did not run to completion"
    exit 1
  fi
done
step=postgres
"${compose[@]}" exec -T postgres pg_isready -U postgres -d local_preview >/dev/null
step=valkey
[[ $("${compose[@]}" exec -T valkey sh -c 'VALKEYCLI_AUTH="$VALKEY_PASSWORD" valkey-cli ping') == PONG ]]

# check_http NAME URL EXPECTED [curl options...]: retries until the status matches.
check_http() {
  local name=$1 url=$2 expected=$3 status='' i
  shift 3
  step="$name"
  for ((i=0; i<45; i++)); do
    status=$(curl --noproxy '*' --silent --output /dev/null --max-time 3 --write-out '%{http_code}' "$@" "$url") || status=unavailable
    if [[ "$status" == "$expected" ]]; then
      elapsed=$(($(date +%s)-start))
      timings="${timings}${name}=${elapsed};"
      printf '%s %s %ss\n' "$name" "$status" "$elapsed"
      return 0
    fi
    sleep 2
  done
  printf '%s: expected HTTP %s, got %s at %s\n' "$name" "$expected" "$status" "$url" >&2
  return 1
}
# The local mock identity headers for the demo tenant and principal (control-api identity.go).
identity=(-H "X-Ent-Local-Tenant: $tenant" -H "X-Ent-Local-Principal: $principal")
admin=("${identity[@]}" -H 'X-Ent-Local-Role: admin')
auditor=("${identity[@]}" -H 'X-Ent-Local-Role: auditor')

check_http healthz http://127.0.0.1:18080/healthz 200
check_http readyz http://127.0.0.1:18080/readyz 200
check_http oidc-discovery http://127.0.0.1:18090/local-preview/.well-known/openid-configuration 200
step=oidc-isolation
oidc=$(curl --noproxy '*' --fail --silent --max-time 5 http://127.0.0.1:18090/local-preview/.well-known/openid-configuration)
other=$(curl --noproxy '*' --fail --silent --max-time 5 http://127.0.0.1:18090/other-preview/.well-known/openid-configuration)
python3 - "$oidc" "$other" <<'PY'
import json
import sys

for name, raw in zip(("local-preview", "other-preview"), sys.argv[1:]):
    document = json.loads(raw)
    issuer = "http://127.0.0.1:18090/" + name
    if document.get("issuer") != issuer or document.get("authorization_endpoint") != issuer + "/authorize" or document.get("jwks_uri") != issuer + "/jwks":
        raise SystemExit("OIDC mock discovery issuer/endpoint mismatch")
    if "018f6b2a-7c3e-7a11-8b4d-9e0f1a2b3c4d" in raw or "018f6b2a-7c3e-7a11-9b4d-9e0f1a2b3c4e" in raw:
        raise SystemExit("OIDC mock discovery exposed seeded identity")
PY
# The browser and the containers share one issuer: *.localhost resolves to loopback.
check_http oidc-host-reachable http://oidc.localhost:18090/local/.well-known/openid-configuration 200
curl --noproxy '*' --fail --silent --max-time 5 http://oidc.localhost:18090/local/.well-known/openid-configuration |
  python3 -c 'import json,sys; assert json.load(sys.stdin).get("issuer") == "http://oidc.localhost:18090/local", "host-reachable issuer mismatch"'
check_http packs-api-list http://127.0.0.1:18080/api/v1/packs 200
curl --noproxy '*' --fail --silent --max-time 5 http://127.0.0.1:18080/api/v1/packs |
  python3 -c 'import json,sys; assert json.load(sys.stdin).get("packs") == [], "local API pack list must be empty"'

# The session-mode demo UI on http://localhost:3000, control-api's public origin.
check_http ui-login http://localhost:3000/login 200
login_page=$(curl --noproxy '*' --fail --silent --max-time 5 http://localhost:3000/login)
if [[ "$login_page" != *'href="/auth/login"'* ]]; then
  printf '%s\n' 'ui-login: the sign-in page does not link to /auth/login' >&2
  exit 1
fi
check_http ui-auth-login http://localhost:3000/auth/login 302
step=ui-auth-login-location
location=$(curl --noproxy '*' --silent --output /dev/null --max-time 5 --write-out '%{redirect_url}' http://localhost:3000/auth/login)
if [[ "$location" != 'http://oidc.localhost:18090/local/authorize?'* || "$location" != *'redirect_uri=http%3A%2F%2Flocalhost%3A3000%2Fauth%2Fcallback'* ]]; then
  printf '%s\n' 'ui-auth-login: the sign-in redirect is not the host-reachable issuer with the callback on the UI origin' >&2
  exit 1
fi
step=ui-callback-no-session
callback=$(curl --noproxy '*' --silent --dump-header - --output /dev/null --max-time 5 --write-out '%{http_code}' http://localhost:3000/auth/callback)
if [[ "${callback: -3}" != 4?? ]] || grep -qi '^set-cookie: *ag_session=' <<<"$callback"; then
  printf '%s\n' 'ui-callback-no-session: a callback without code or state must be 4xx and set no session' >&2
  exit 1
fi
timings="${timings}ui-callback-no-session=$(($(date +%s)-start));"

step=tenancy-app-role
role=$("${compose[@]}" exec -T postgres psql -X -tA -v ON_ERROR_STOP=1 -U postgres -d local_preview \
  -c "SELECT rolcanlogin::text || rolsuper::text || rolbypassrls::text FROM pg_roles WHERE rolname = 'tenancy_app'")
if [[ "$role" != truefalsefalse ]]; then
  printf 'tenancy_app must log in and be neither superuser nor BYPASSRLS: %s\n' "$role" >&2
  exit 1
fi

count_tenant() {
  "${compose[@]}" exec -T postgres psql -X -tA -v ON_ERROR_STOP=1 -U postgres -d local_preview \
    -c "SELECT count(*) FROM tenants WHERE id = '$tenant' AND state = 'active'"
}
step=seed-first
./scripts/seed_dev.sh >/dev/null
first=$(count_tenant)
step=seed-second
./scripts/seed_dev.sh >/dev/null
second=$(count_tenant)
if [[ "$first" != 1 || "$second" != 1 ]]; then
  printf 'demo tenant cardinality after two seeds: %s / %s\n' "$first" "$second" >&2
  exit 1
fi

check_http agents http://127.0.0.1:18080/v1/agents 200 "${admin[@]}"
check_http tools http://127.0.0.1:18080/v1/tools 200 "${admin[@]}"
check_http audit-events http://127.0.0.1:18080/api/v1/audit-events 200 "${auditor[@]}"
# A configured gateway rejects the empty body (400); an unconfigured one is 503.
check_http model-gateway http://127.0.0.1:18080/api/v1/model-gateway/completions 400 -X POST -H 'Content-Type: application/json' --data-binary '' "${admin[@]}"
check_http status http://127.0.0.1:18080/status 200
if [[ "$demo" == 1 ]]; then
  check_http worker-ready http://127.0.0.1:18081/readyz 200
fi

duration=$(($(date +%s)-start))
export LOCAL_SMOKE_SECONDS="$duration" LOCAL_SMOKE_COUNTS="$first:$second" LOCAL_SMOKE_TIMINGS="$timings" LOCAL_SMOKE_MODE="$mode"
step=evidence
python3 - <<'PY'
import hashlib
import json
import os
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path
from scripts.local_compose import LABELS, MINIO_IMAGE, evidence_source_files, minio_fixture_diff_ids, persist_smoke_report, project_name, read_source_bytes, verify_image_labels

root = Path.cwd()
files = evidence_source_files(root)
images = {}
compose = [sys.executable, str(root / "scripts/local_compose.py")]
refs = {}
for line in (root / "deploy/images.lock").read_text().splitlines():
    if line and not line.startswith("#"):
        name, ref = line.rsplit(" ", 1)
        if name in {"Go builder", "Node.js", "PostgreSQL", "Valkey", "OIDC mock", "Temporal Server"}:
            refs[name] = ref
demo = os.environ["LOCAL_SMOKE_MODE"] == "demo"
# The default services, Temporal and the exited one-shots always; MinIO and the worker in demo mode.
services = ["postgres", "valkey", "oidc-mock", "control-api", "ui", "temporal"] + (["minio", "worker-temporal"] if demo else [])
one_shots = ["migrate", "temporal-bootstrap"]
kinds = {"control-api": "go", "ui": "ui", "migrate": "migrate", "temporal-bootstrap": "worker", "worker-temporal": "worker"}
arch = subprocess.check_output(["docker", "version", "-f", "{{.Server.Arch}}"], text=True).strip()
for service in services + one_shots:
    container = subprocess.check_output(compose + ["ps", *(["-a"] if service in one_shots else []), "-q", service], text=True).strip()
    if not container:
        raise SystemExit("missing owned container: " + service)
    details = json.loads(subprocess.check_output(["docker", "inspect", container], text=True))[0]
    image = details["Image"]
    configured = details["Config"]["Image"]
    expected = {"postgres": refs["PostgreSQL"], "valkey": refs["Valkey"], "oidc-mock": refs["OIDC mock"], "temporal": refs["Temporal Server"]}.get(service)
    if expected and configured != expected:
        raise SystemExit("running external image differs from pinned contract: " + service)
    try:
        image_info = json.loads(subprocess.check_output(["docker", "image", "inspect", image], text=True, stderr=subprocess.DEVNULL))[0]
        digests = image_info.get("RepoDigests", [])
    except subprocess.CalledProcessError:
        if expected:
            raise SystemExit("cannot inspect pinned external image: " + service)
        digests = []  # A newer build can replace the local tag while this container stays running.
    if expected and not any(d.endswith(expected.split("@", 1)[1]) for d in digests):
        raise SystemExit("external image digest not present locally: " + service)
    images[service] = {"runtime_image_id": image, "configured_image_ref": configured, "registry_digests": digests}
    if service in kinds:
        images[service]["source_label_sha256"] = details["Config"].get("Labels", {}).get(LABELS[kinds[service]])
    if service == "minio":
        # The source-built fixture: its configured tag, and its layers equal the archive's diff IDs
        # for this architecture, the archive and manifest being checked against source.lock.
        if configured != MINIO_IMAGE:
            raise SystemExit("running MinIO image is not the fixture tag")
        layers = json.loads(subprocess.check_output(["docker", "image", "inspect", "--format", "{{json .RootFS.Layers}}", image], text=True))
        locked = minio_fixture_diff_ids(root, arch)
        if layers != locked:
            raise SystemExit("running MinIO image layers differ from the source.lock fixture")
        images[service].update(rootfs_layers=layers, source_lock_diff_ids=locked, source_lock="deploy/fixtures/minio/source.lock")
report = {
    "environment": "local", "platform": os.uname().sysname.lower() + "/" + os.uname().machine,
    "producer": "scripts/smoke_local.sh",
    "generated_at": datetime.now(timezone.utc).isoformat(), "duration_seconds": int(os.environ["LOCAL_SMOKE_SECONDS"]),
    "seed_counts_after_two_runs": os.environ["LOCAL_SMOKE_COUNTS"],
    "mode": os.environ["LOCAL_SMOKE_MODE"],
    "checks": ["source-identity", "services", "postgres", "valkey", "healthz", "readyz", "oidc-discovery", "oidc-isolation",
               "oidc-host-reachable", "packs-api-list", "ui-login", "ui-auth-login", "ui-callback-no-session", "tenancy-app-role",
               "seed-first", "seed-second", "agents", "tools", "audit-events", "model-gateway", "status"]
              + (["worker-ready"] if os.environ["LOCAL_SMOKE_MODE"] == "demo" else []),
    "endpoint_elapsed_seconds": {name: int(seconds) for name, seconds in (item.split("=") for item in os.environ["LOCAL_SMOKE_TIMINGS"].split(";") if item)},
    "runtime_versions": {"docker_compose": subprocess.check_output(["docker-compose", "version", "--short"], text=True).strip()},
    "image_contract_refs": refs, "observed_images": images, "project_name": project_name(root), "build_input_sha256": verify_image_labels(root),
    "source_sha256": {name: hashlib.sha256(read_source_bytes(root, name)).hexdigest() for name in files},
}
# The record goes to .local/smoke/smoke.json in this checkout and replaces the last one; SMOKE_EVIDENCE and
# --rotate-evidence hand it to the checkout's own record policy, where it has one.
destination, report = persist_smoke_report(root, report, rotate=os.environ["LOCAL_SMOKE_ROTATE"] == "1",
                                           override=os.environ.get("SMOKE_EVIDENCE", ""))
print("local smoke passed; record:", destination.relative_to(root), "duration:", report["duration_seconds"], "seconds")
PY
