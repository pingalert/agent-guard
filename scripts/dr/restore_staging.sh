#!/usr/bin/env bash
# Restore drill of docs/runbooks/recovery.md.
#
#   restore_staging.sh --backup-script scripts/dr/backup_restore.sh --runbook docs/runbooks/recovery.md \
#                      --evidence .local/dr/results.json [--mode local|staging]
#
# --mode local (default) runs a real, fully local drill: a pinned PostgreSQL 18.6 and the
# source-built MinIO fixture are started in Docker, migrated and seeded through the real P0
# code, backed up with backup_restore.sh, destroyed, restored into fresh instances, verified
# in degraded mode, promoted and verified again. The result is recorded as a LOCAL drill.
# --mode staging exits 3: no staging environment or cloud account exists, so a staging
# restore is blocked and is never simulated or claimed.
# Every container and image the drill starts is labelled and removed on exit.
set -euo pipefail

here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
repo_root=$(cd "$here/../.." && pwd)
py=${PYTHON:-python3}
PG_IMAGE='docker.io/library/postgres:18.6@sha256:4ef4dbc939d61acea57712655ddb4b4ab27419c913f94cca0cd57cb3ea3c2280'
MINIO_ARCHIVE='deploy/local/generated/minio/oci-layout.tar'
MINIO_LOCK='deploy/fixtures/minio/source.lock'
BUCKET=tenant-objects
DB=platform
KMS_REF=secret/dr/object-store-kms

bad_arg() { printf 'restore_staging: %s\n' "$*" >&2; exit 2; }
die() { printf 'restore_staging: %s\n' "$*" >&2; exit 1; }
now_utc() { "$py" -c 'import datetime; print(datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ"))'; }
token() { "$py" -c 'import secrets, sys; print(secrets.token_hex(int(sys.argv[1])))' "$1"; }

mode=local backup_script='' runbook='' evidence=''
while (($#)); do
  case "$1" in
    --mode|--backup-script|--runbook|--evidence)
      (($# >= 2)) || bad_arg "option $1 needs a value"
      case "$1" in
        --mode) mode=$2;; --backup-script) backup_script=$2;; --runbook) runbook=$2;; --evidence) evidence=$2;;
      esac
      shift 2;;
    *) bad_arg "unknown option $1";;
  esac
done

if [[ "$mode" == staging ]]; then
  printf '%s\n' 'restore_staging: blocked: no staging environment or cloud account exists; the staging restore is blocked_by provisioning and is never simulated. Use --mode local for the local Docker drill.' >&2
  exit 3
fi
[[ "$mode" == local ]] || bad_arg "unsupported --mode '$mode' (local or staging)"
[[ -n "$backup_script" && -n "$runbook" && -n "$evidence" ]] || bad_arg "--backup-script, --runbook and --evidence are required"
resolved=$(cd "$repo_root" && "$py" -c 'import os, sys; print(os.path.realpath(sys.argv[1]))' "$backup_script")
[[ "$resolved" == "$here/backup_restore.sh" ]] || bad_arg "--backup-script must be scripts/dr/backup_restore.sh"
backup_script=$resolved
[[ "$runbook" != /* ]] || bad_arg "--runbook must be repository-relative"
[[ -f "$repo_root/$runbook" ]] || bad_arg "runbook not found: $runbook"
runbook="$repo_root/$runbook"
[[ "$evidence" =~ ^[A-Za-z0-9._-][A-Za-z0-9._/-]*\.json$ && "/$evidence/" != */../* && "/$evidence/" != */./* ]] ||
  bad_arg "--evidence must be a repository-relative path ending in .json"

docker info >/dev/null 2>&1 || die "docker daemon unavailable (check DOCKER_HOST)"
command -v go >/dev/null || die "go toolchain not on PATH"
[[ -f "$repo_root/$MINIO_ARCHIVE" ]] || die "MinIO fixture archive missing: build it with python3 scripts/local_compose.py build-minio or hard-link $MINIO_ARCHIVE from the main checkout (never commit it)"

drill_id=$(token 6)
label="agent-guard.dr-drill=$drill_id"
prefix="agent-guard-dr-$drill_id"
minio_image="agent-guard-dr-minio:$drill_id"
work=$(mktemp -d "${TMPDIR:-/tmp}/agent-guard-dr.XXXXXX")
chmod 700 "$work"
mkdir -p "$work/logs" "$work/results" "$work/secrets"
: >"$work/steps.jsonl"
: >"$work/times"
status=fail
failed_step=''
image_loaded=0

mark() { printf '%s=%s\n' "$1" "$(now_utc)" >>"$work/times"; }

run_step() { # name command...
  local name=$1 log="$work/logs/$1.log" started rc=0
  shift
  started=$("$py" -c 'import time; print(time.time())')
  "$@" >"$log" 2>&1 || rc=$?
  "$py" - "$name" "$rc" "$started" "$log" >>"$work/steps.jsonl" <<'PY'
import hashlib, json, sys, time
name, rc, started, log = sys.argv[1], int(sys.argv[2]), float(sys.argv[3]), sys.argv[4]
data = open(log, "rb").read()
print(json.dumps({"name": name, "exit_status": rc, "duration_s": round(time.time() - started, 2),
                  "output_sha256": hashlib.sha256(data).hexdigest()}))
PY
  if ((rc != 0)); then
    failed_step=$name
    printf 'restore_staging: step %s failed (exit %d); last output:\n' "$name" "$rc" >&2
    tail -n 40 "$log" >&2
    return "$rc"
  fi
}

secret_file() { # path value
  (umask 077 && printf '%s\n' "$2" >"$1")
}

finish() {
  local rc=$? leftover image_left=0 cleanup_ok=1 ids
  set +e
  ids=$(docker ps -aq --filter "label=$label")
  [[ -z "$ids" ]] || docker rm -f $ids >/dev/null 2>&1
  leftover=$(docker ps -aq --filter "label=$label" | wc -l | tr -d ' ')
  if ((image_loaded)); then
    docker image rm -f "$minio_image" >/dev/null 2>&1
    docker image inspect "$minio_image" >/dev/null 2>&1 && image_left=1
  fi
  [[ "$leftover" == 0 && "$image_left" == 0 ]] || cleanup_ok=0
  [[ "$status" == pass && "$rc" == 0 ]] || status=fail
  mkdir -p "$(dirname "$repo_root/$evidence")"
  STATUS=$status FAILED_STEP=$failed_step LEFTOVER=$leftover IMAGE_LEFT=$image_left DRILL_ID=$drill_id \
    PG_IMAGE=$PG_IMAGE MINIO_IMAGE=$minio_image WORK=$work RUNBOOK=$runbook REPO=$repo_root \
    "$py" - "$repo_root/$evidence" <<'PY'
import datetime, importlib.util, json, os, platform, sys
from pathlib import Path
env, work = os.environ, Path(os.environ["WORK"])
spec = importlib.util.spec_from_file_location("vm", Path(env["REPO"]) / "scripts/dr/validate_manifest.py")
vm = importlib.util.module_from_spec(spec); spec.loader.exec_module(vm)
schema = vm.load_schema(env["RUNBOOK"])
def ts(value):
    return datetime.datetime.strptime(value, "%Y-%m-%dT%H:%M:%S.%fZ").replace(tzinfo=datetime.timezone.utc)
times = dict(line.split("=", 1) for line in (work / "times").read_text().split() if "=" in line)
steps = [json.loads(line) for line in (work / "steps.jsonl").read_text().splitlines() if line.strip()]
checks = {}
for path in sorted((work / "results").glob("*.json")):
    doc = json.loads(path.read_text())
    checks[path.stem] = doc.get("checks", [])
manifest_path = work / "backup/manifest.json"
manifest = json.loads(manifest_path.read_text()) if manifest_path.is_file() else None
plan_path = work / "migration-plan.json"
plan = json.loads(plan_path.read_text()) if plan_path.is_file() else None
measured, comparison = {}, {}
if manifest and "incident_declared" in times and "restore_verified" in times:
    incident, taken = ts(times["incident_declared"]), ts(manifest["taken_at"])
    measured = {
        "rto_s": round((ts(times["restore_verified"]) - incident).total_seconds(), 1),
        "data_loss_window_s": round((incident - taken).total_seconds(), 1),
        "backup_duration_s": round((ts(times["backup_completed"]) - ts(times["backup_started"])).total_seconds(), 1),
        "restore_to_degraded_s": round((ts(times["restore_degraded"]) - incident).total_seconds(), 1),
    }
    for topology in ("staging", "prod-saas"):
        target = schema["topologies"][topology]
        comparison[topology] = {
            "target_rpo_s": target["rpo_s"], "target_rto_s": target["rto_s"],
            "local_rto_within_target": measured["rto_s"] <= target["rto_s"],
            "local_data_loss_within_rpo": measured["data_loss_window_s"] <= target["rpo_s"],
            "satisfies_gate": False,
            "reason": "local Docker drill only; the gate requires a staging restore and a deployed backup schedule",
        }
doc = {
    "schema": "RecoveryDrillResultV1",
    "drill_kind": "local-docker",
    "drill_id": env["DRILL_ID"],
    "environment": f"local Docker drill on {platform.system()}-{platform.machine()} (not staging, not prod-saas)",
    "result": env["STATUS"],
    "failed_step": env["FAILED_STEP"] or None,
    "staging_restore": {"status": "blocked", "blocked_by": ["no staging environment or cloud account; OpenTofu modules never applied"]},
    "first_production_tenant_rpo_rto": {"status": "blocked", "blocked_by": ["staging restore drill", "deployed backup schedule"]},
    "images": {"postgres": env["PG_IMAGE"], "minio": "source-built fixture RELEASE.2025-09-07T16-13-09Z loaded from the source-built OCI archive (verified against deploy/fixtures/minio/source.lock)"},
    "timeline_utc": times,
    "measured": measured,
    "rpo_basis": "data_loss_window_s is incident time minus manifest taken_at in this drill; production RPO also depends on the backup schedule, which is not deployed",
    "target_comparison": comparison,
    "manifest": None if not manifest else {
        "topology": manifest["topology"], "rpo_s": manifest["rpo_s"], "rto_s": manifest["rto_s"],
        "taken_at": manifest["taken_at"], "digest": manifest["digest"],
        "dump_sha256": manifest["postgres_backup"]["dump_sha256"],
        "globals_sha256": manifest["postgres_backup"]["globals_sha256"],
        "tree_sha256": manifest["object_backup"]["tree_sha256"],
        "object_count": manifest["object_backup"]["object_count"],
        "migration_ledger": manifest["postgres_backup"]["migration_ledger"],
    },
    "migration_plan": plan,
    "steps": steps,
    "checks": checks,
    "not_verified": [
        {"requirement": "qualification references", "reason": "this build stores none", "blocked_by": ["left this build with the data plane"]},
        {"requirement": "tenant export/delete (GDPR erasure honoring legal hold)", "blocked_by": ["not exercised by this drill"]},
        {"requirement": "durable identities", "reason": "only principal IDs referenced by legal hold and audit rows are verified", "blocked_by": ["only referenced principal IDs are checked"]},
        {"requirement": "Tool Gateway privileged deny in degraded mode", "blocked_by": ["not exercised by this drill"]},
    ],
    "cleanup": {"leftover_containers": int(env["LEFTOVER"]), "loaded_image_left": env["IMAGE_LEFT"] == "1", "workdir": "removed on exit"},
}
Path(sys.argv[1]).write_text(json.dumps(doc, indent=2, sort_keys=True) + "\n")
PY
  rm -r "$work"
  if [[ "$status" == pass && "$cleanup_ok" == 1 ]]; then
    printf 'restore_staging: local drill passed; evidence %s\n' "$evidence"
    exit 0
  fi
  printf 'restore_staging: drill %s (failed step: %s, leftover containers: %s)\n' "$status" "${failed_step:-none}" "$leftover" >&2
  exit 1
}
trap finish EXIT

load_minio() {
  (cd "$repo_root" && "$py" - "$MINIO_ARCHIVE" "$MINIO_LOCK" "$minio_image" "$(docker version -f '{{.Server.Arch}}')" <<'PY'
import hashlib, json, sys
sys.path.insert(0, "scripts/fixtures")
import verify_minio_fixture as fixture
archive, lock_path, tag, arch = sys.argv[1:5]
lock = json.load(open(lock_path))
digest = hashlib.sha256()
with open(archive, "rb") as stream:
    for chunk in iter(lambda: stream.read(1 << 20), b""):
        digest.update(chunk)
if digest.hexdigest() != lock["oci_archive_sha256"]:
    sys.exit("MinIO OCI archive does not match source.lock")
entry = fixture.platform_map(lock["platforms"])["linux/" + arch]
fixture.docker_image(archive, arch, entry["oci_manifest_sha256"], tag)
print("loaded", tag, "manifest", entry["oci_manifest_sha256"])
PY
)
}

start_pg() { # name env-file database-to-wait-for
  docker run -d --name "$1" --label "$label" --env-file "$2" -p 127.0.0.1::5432 "$PG_IMAGE" >/dev/null
  local i
  for i in $(seq 1 90); do
    if docker exec "$1" pg_isready -h 127.0.0.1 -U postgres -d "$3" >/dev/null 2>&1 &&
      docker exec "$1" psql -X -q -h 127.0.0.1 -U postgres -d "$3" -c 'SELECT 1' >/dev/null 2>&1; then
      return 0
    fi
    sleep 1
  done
  docker logs "$1" 2>&1 | tail -n 20
  return 1
}

published_port() { docker port "$1" "$2" | head -n 1 | sed 's/.*://'; }

wait_minio() { # name
  local i port
  for i in $(seq 1 60); do
    port=$(published_port "$1" 9000/tcp 2>/dev/null || true)
    if [[ -n "$port" ]] && curl -fsS "http://127.0.0.1:$port/minio/health/live" >/dev/null 2>&1; then
      printf '%s\n' "$port"
      return 0
    fi
    sleep 1
  done
  docker logs "$1" 2>&1 | tail -n 20 >&2
  return 1
}

minio_env() { # path root-user root-password kms
  (umask 077 && printf 'MINIO_ROOT_USER=%s\nMINIO_ROOT_PASSWORD=%s\nMINIO_KMS_SECRET_KEY=object-store:%s\n' "$2" "$3" "$4" >"$1")
}

write_config() { # path pg-container pg-password app-password minio-port minio-user minio-password
  local pg_port
  pg_port=$(published_port "$2" 5432/tcp)
  CFG_ADMIN="postgres://postgres:$3@127.0.0.1:$pg_port/$DB?sslmode=disable" \
    CFG_APP="postgres://tenancy_app:$4@127.0.0.1:$pg_port/$DB?sslmode=disable" \
    CFG_ENDPOINT="http://127.0.0.1:$5" CFG_USER=$6 CFG_SECRET=$7 CFG_WORK=$work CFG_BUCKET=$BUCKET \
    "$py" - "$1" <<'PY'
import json, os, sys
env = os.environ
fd = os.open(sys.argv[1], os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
with os.fdopen(fd, "w") as out:
    json.dump({"admin_dsn": env["CFG_ADMIN"], "app_dsn": env["CFG_APP"], "object_endpoint": env["CFG_ENDPOINT"],
               "object_bucket": env["CFG_BUCKET"], "object_access": env["CFG_USER"], "object_secret": env["CFG_SECRET"],
               "state_file": env["CFG_WORK"] + "/state.json", "result_dir": env["CFG_WORK"] + "/results"}, out)
PY
}

go_phase() { # phase config test-pattern
  (cd "$repo_root" && RECOVERY_DRILL_PHASE=$1 RECOVERY_DRILL_CONFIG=$2 go test ./internal/shared/tenancy -run "$3" -count=1 -v)
}

provision_app_role() { # container password
  printf "ALTER ROLE tenancy_app WITH LOGIN PASSWORD '%s';\n" "$2" | docker exec -i "$1" psql -X -q -v ON_ERROR_STOP=1 -U postgres -d postgres
}

migrate_source() { # dsn-file
  if ls "$repo_root"/internal/shared/migrate/sql/[0-9][0-9][0-9][0-9]_outbox_quarantine.up.sql >/dev/null 2>&1 &&
    grep -q '"migration_0007": "skip"' "$work/migration-plan.json"; then
    echo "embedded outbox_quarantine exists while its prerequisites are absent: cmd/migrate up would reach 0007; refusing"
    return 1
  fi
  (cd "$repo_root" && MIGRATION_DATABASE_URL_FILE=$1 go run ./cmd/migrate up)
}

# ---- drill -----------------------------------------------------------------------------
mark drill_started
src_pg="$prefix-src-pg" src_minio="$prefix-src-minio" dst_pg="$prefix-dst-pg" dst_minio="$prefix-dst-minio"
kms=$("$py" -c 'import base64, secrets; print(base64.b64encode(secrets.token_bytes(32)).decode())')
src_pg_pw=$(token 24) src_app_pw=$(token 24) src_minio_user="dr$(token 8)" src_minio_pw=$(token 24)
dst_pg_pw=$(token 24) dst_app_pw=$(token 24) dst_minio_user="dr$(token 8)" dst_minio_pw=$(token 24)
secret_file "$work/secrets/src-pg.env" "POSTGRES_PASSWORD=$src_pg_pw
POSTGRES_DB=$DB"
# The target is a fresh instance: the application database must not exist before restore.
secret_file "$work/secrets/dst-pg.env" "POSTGRES_PASSWORD=$dst_pg_pw"
minio_env "$work/secrets/src-minio.env" "$src_minio_user" "$src_minio_pw" "$kms"
# The restored store gets NEW root credentials; only the KMS key comes from escrow (SecretProvider).
minio_env "$work/secrets/dst-minio.env" "$dst_minio_user" "$dst_minio_pw" "$kms"
secret_file "$work/secrets/dst-app-password" "$dst_app_pw"

image_loaded=1
run_step load-minio-fixture load_minio
run_step start-source-postgres start_pg "$src_pg" "$work/secrets/src-pg.env" "$DB"
run_step start-source-object-store docker run -d --name "$src_minio" --label "$label" --env-file "$work/secrets/src-minio.env" \
  -p 127.0.0.1::9000 "$minio_image" server /data --address :9000
src_port=$(wait_minio "$src_minio") || { failed_step=wait-source-object-store; exit 1; }
run_step migration-plan bash "$backup_script" migration-plan --root "$repo_root"
cp "$work/logs/migration-plan.log" "$work/migration-plan.json"
secret_file "$work/secrets/src-admin.dsn" "postgres://postgres:$src_pg_pw@127.0.0.1:$(published_port "$src_pg" 5432/tcp)/$DB?sslmode=disable"
run_step migrate-source migrate_source "$work/secrets/src-admin.dsn"
run_step provision-source-app-role provision_app_role "$src_pg" "$src_app_pw"
write_config "$work/secrets/src.json" "$src_pg" "$src_pg_pw" "$src_app_pw" "$src_port" "$src_minio_user" "$src_minio_pw"
run_step seed go_phase seed "$work/secrets/src.json" '^TestRecoveryDrillPhase$'

mark backup_started
run_step backup bash "$backup_script" backup --topology staging --out "$work/backup" --pg-container "$src_pg" \
  --pg-database "$DB" --object-container "$src_minio" --object-bucket "$BUCKET" --kms-key-ref "$KMS_REF" --runbook "$runbook"
mark backup_completed
src_port=$(wait_minio "$src_minio") || { failed_step=wait-source-object-store-after-backup; exit 1; }
write_config "$work/secrets/src.json" "$src_pg" "$src_pg_pw" "$src_app_pw" "$src_port" "$src_minio_user" "$src_minio_pw"
run_step post-backup-writes go_phase post-backup "$work/secrets/src.json" '^TestRecoveryDrillPhase$'

# Incident: the source is destroyed; everything below comes from the backup alone.
mark incident_declared
run_step destroy-source docker rm -f "$src_pg" "$src_minio"
run_step start-target-postgres start_pg "$dst_pg" "$work/secrets/dst-pg.env" postgres
run_step create-target-object-store docker create --name "$dst_minio" --label "$label" --env-file "$work/secrets/dst-minio.env" \
  -p 127.0.0.1::9000 "$minio_image" server /data --address :9000
run_step restore bash "$backup_script" restore --manifest "$work/backup/manifest.json" --runbook "$runbook" \
  --pg-container "$dst_pg" --pg-database "$DB" --object-container "$dst_minio" --app-role-password-file "$work/secrets/dst-app-password"
mark restore_degraded
dst_port=$(wait_minio "$dst_minio") || { failed_step=wait-target-object-store; exit 1; }
write_config "$work/secrets/dst.json" "$dst_pg" "$dst_pg_pw" "$dst_app_pw" "$dst_port" "$dst_minio_user" "$dst_minio_pw"
run_step verify-degraded go_phase verify-degraded "$work/secrets/dst.json" '^TestRecoveryDrillPhase$'
run_step promote bash "$backup_script" promote --pg-container "$dst_pg" --pg-database "$DB"
run_step verify-promoted go_phase verify-promoted "$work/secrets/dst.json" '^(TestRecoveryLegalHoldBlocksOffboard|TestRecoveryDrillPhase)$'
mark restore_verified
status=pass
