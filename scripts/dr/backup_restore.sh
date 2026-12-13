#!/usr/bin/env bash
# Backup and restore of control Postgres plus tenant object payloads.
#
# Subcommands:
#   backup   --topology T --out DIR --pg-container C --pg-database DB
#            --object-container M --object-bucket B --kms-key-ref REF --runbook docs/runbooks/recovery.md
#   restore  --manifest DIR/manifest.json --runbook docs/runbooks/recovery.md
#            --pg-container C --pg-database DB --object-container M --app-role-password-file FILE
#   degrade  --pg-container C --pg-database DB     (read-only control API; restore starts here)
#   promote  --pg-container C --pg-database DB     (leave degraded mode after verification)
#   migration-plan [--root DIR]                     (0007 decision; restore never runs cmd/migrate)
#
# Postgres is snapshotted with the server's own pg_dump/pg_dumpall (custom format, role
# passwords excluded) and restored with pg_restore in a single transaction. Object payloads
# are snapshotted from the object store's own persistence (the quiesced MinIO data
# directory) and read back only through the P0 ObjectStore by the drill; this script never
# speaks the S3 protocol. Tools run inside the named containers via `docker exec` over the
# local socket, so no credential is ever placed on a command line. Every manifest is sealed
# and validated by scripts/dr/validate_manifest.py against the runbook schema; restore
# re-validates the manifest and every artifact hash before it touches a container.
set -euo pipefail

here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
repo_root=$(cd "$here/../.." && pwd)
validator="$here/validate_manifest.py"
py=${PYTHON:-python3}
app_role=tenancy_app

usage() {
  sed -n '2,13p' "${BASH_SOURCE[0]}" | sed 's/^# \{0,1\}//' >&2
  exit 2
}
die() { printf 'backup_restore: %s\n' "$*" >&2; exit 1; }
bad_arg() { printf 'backup_restore: %s\n' "$*" >&2; exit 2; }
require() {
  local name
  for name in "$@"; do
    [[ -n "$(opt "$name")" ]] || bad_arg "missing --$name"
  done
}
container_ok() { [[ "$1" =~ ^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$ ]]; }
database_ok() { [[ "$1" =~ ^[a-z_][a-z0-9_]{0,62}$ ]]; }
now_utc() { "$py" -c 'import datetime; print(datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ"))'; }

parse_opts() { # "allowed names" args... -> sets opt_<name> (dashes become underscores); bash 3.2 safe
  local allowed=" $1 " flag
  shift
  while (($#)); do
    flag=${1#--}
    [[ "$1" == --* && "$allowed" == *" $flag "* ]] || bad_arg "unknown option $1"
    (($# >= 2)) || bad_arg "option $1 needs a value"
    printf -v "opt_${flag//-/_}" '%s' "$2"
    shift 2
  done
}
opt() { local name="opt_${1//-/_}"; printf '%s' "${!name:-}"; }

psql_query() { # container database sql -> stdout (unaligned, tuples only)
  docker exec "$1" psql -X -q -A -t -v ON_ERROR_STOP=1 -U postgres -d "$2" -c "$3"
}
psql_stdin() { # container database < sql
  docker exec -i "$1" psql -X -q -v ON_ERROR_STOP=1 -U postgres -d "$2"
}

check_server_version() {
  local version
  version=$(psql_query "$1" postgres "SHOW server_version") || die "cannot read server_version from $1"
  [[ "$version" =~ ^18\.6([^0-9]|$) ]] || die "PostgreSQL 18.6 required, $1 reports '$version'"
}

ledger_json() { # container database -> {"module": version}
  psql_query "$1" "$2" "SELECT module || '=' || max(version) FROM platform_migration_ledger GROUP BY module ORDER BY module" |
    "$py" -c 'import json, sys
out = {}
for line in sys.stdin:
    line = line.strip()
    if line:
        module, version = line.split("=", 1)
        out[module] = int(version)
print(json.dumps(out, sort_keys=True))'
}

migration_plan() { # root -> JSON decision for the outbox_quarantine migration (keyed by name)
  "$py" - "$1" <<'PY'
import json, sys
from pathlib import Path
root = Path(sys.argv[1])
def find(name):
    hits = sorted((root / "migrations").glob("[0-9][0-9][0-9][0-9]_" + name + ".up.sql"))
    return hits[0].relative_to(root).as_posix() if hits else None
prereq = {"tenant_lifecycle": find("tenant_lifecycle"), "audit_archive": find("audit_archive")}
missing = ["migrations/NNNN_%s.up.sql" % n for n, p in prereq.items() if p is None]
target = find("outbox_quarantine")
if missing:
    decision, reason = "skip", "outbox_quarantine prerequisites absent; restore must skip it and must not run cmd/migrate up to it"
elif target:
    decision, reason = "apply", "both prerequisites exist; %s may be applied by the reviewed migration Job after verification" % target
else:
    decision, reason = "absent", "prerequisites exist but outbox_quarantine is not on disk"
print(json.dumps({"migration_0007": decision, "missing_prerequisites": missing, "reason": reason,
                  "run_cmd_migrate_on_restore": False}, sort_keys=True))
PY
}

cmd_migration_plan() {
  parse_opts "root" "$@"
  local root
  root=$(opt root)
  migration_plan "${root:-$repo_root}"
}

cmd_backup() {
  parse_opts "topology out pg-container pg-database object-container object-bucket kms-key-ref runbook" "$@"
  require topology out pg-container pg-database object-container object-bucket kms-key-ref runbook
  case "$(opt topology)" in
    staging|prod-saas|prod|dedicated|hybrid-control|hybrid-dp) ;;
    *) bad_arg "unsupported topology '$(opt topology)' (air-gap is not supported by this script)";;
  esac
  container_ok "$(opt pg-container)" && container_ok "$(opt object-container)" || bad_arg "invalid container name"
  database_ok "$(opt pg-database)" || bad_arg "invalid database name"
  [[ -f "$(opt runbook)" ]] || bad_arg "runbook not found: $(opt runbook)"
  local out=$(opt out) pg=$(opt pg-container) db=$(opt pg-database) store=$(opt object-container)
  if [[ -e "$out" ]]; then
    [[ -d "$out" && -z "$(ls -A "$out")" ]] || die "output directory must be absent or empty: $out"
  fi
  local targets
  targets=$("$py" - "$validator" "$(opt runbook)" "$(opt topology)" <<'PY'
import importlib.util, json, sys
spec = importlib.util.spec_from_file_location("vm", sys.argv[1]); vm = importlib.util.module_from_spec(spec); spec.loader.exec_module(vm)
schema = vm.load_schema(sys.argv[2])
print(json.dumps(schema["topologies"][vm.canonical_topology(sys.argv[3])]))
PY
) || die "runbook schema unusable"

  check_server_version "$pg"
  mkdir -p "$out/postgres"
  chmod 700 "$out"
  local taken_at ledger
  ledger=$(ledger_json "$pg" "$db") || die "cannot read migration ledger"
  taken_at=$(now_utc)
  docker exec "$pg" pg_dumpall -U postgres --globals-only --no-role-passwords >"$out/postgres/globals.sql" ||
    die "pg_dumpall failed"
  docker exec "$pg" pg_dump -U postgres -d "$db" --format=custom >"$out/postgres/$db.dump" || die "pg_dump failed"

  # Quiesced object snapshot: stop the store, copy its data directory, always restart it.
  docker stop "$store" >/dev/null || die "cannot quiesce object store $store"
  local rc=0
  docker cp "$store:/data" "$out/objects" || rc=$?
  docker start "$store" >/dev/null || die "object store $store did not restart after snapshot"
  ((rc == 0)) || die "object snapshot copy failed"

  local manifest="$out/manifest.json"
  TOPOLOGY=$(opt topology) TARGETS=$targets TAKEN_AT=$taken_at LEDGER=$ledger DB=$db \
    BUCKET=$(opt object-bucket) KMS_REF=$(opt kms-key-ref) OUT=$out \
    "$py" - "$validator" >"$manifest" <<'PY'
import importlib.util, json, os, sys
from pathlib import Path
spec = importlib.util.spec_from_file_location("vm", sys.argv[1]); vm = importlib.util.module_from_spec(spec); spec.loader.exec_module(vm)
out = Path(os.environ["OUT"])
db, bucket = os.environ["DB"], os.environ["BUCKET"]
targets = json.loads(os.environ["TARGETS"])
tenants = out / "objects" / bucket / "tenants"
count = sum(1 for p in tenants.rglob("xl.meta") if p.is_file()) if tenants.is_dir() else 0
manifest = {
    "topology": os.environ["TOPOLOGY"],
    "rpo_s": targets["rpo_s"],
    "rto_s": targets["rto_s"],
    "postgres_backup": {
        "format": "pg_dump-custom", "server_version": "18.6", "database": db,
        "dump_path": f"postgres/{db}.dump", "dump_sha256": vm.file_sha256(out / "postgres" / f"{db}.dump"),
        "globals_path": "postgres/globals.sql", "globals_sha256": vm.file_sha256(out / "postgres" / "globals.sql"),
        "migration_ledger": json.loads(os.environ["LEDGER"]),
    },
    "object_backup": {
        "format": "minio-data-dir", "bucket": bucket, "tenant_prefix": "tenants/", "tree_path": "objects",
        "tree_sha256": vm.tree_digest(out / "objects"), "object_count": count, "kms_key_ref": os.environ["KMS_REF"],
    },
    "taken_at": os.environ["TAKEN_AT"],
}
print(json.dumps(manifest, indent=2, sort_keys=True))
PY
  "$py" "$validator" --schema-doc "$(opt runbook)" --seal "$manifest" >/dev/null ||
    { "$py" "$validator" --schema-doc "$(opt runbook)" --fixture "$manifest" >&2 || true; rm -f "$manifest"; die "manifest failed validation"; }
  "$py" "$validator" --schema-doc "$(opt runbook)" --fixture "$manifest" --artifact-root "$out" ||
    { rm -f "$manifest"; die "backup artifacts failed verification"; }
}

# Degraded mode withdraws write privileges from the application role. A role-level
# default_transaction_read_only is NOT used: lib/pq opens every transaction with
# BEGIN READ WRITE, which overrides it (found by the restore drill). Before revoking, the
# database's exact ACLs are snapshotted with pg_dump --schema-only inside the server
# container; promote revokes whatever degraded mode left and re-applies exactly the ACL
# entries of that snapshot with pg_restore -L, then deletes it.
acl_snapshot=/var/lib/postgresql/dr-degraded-acl.dump
set_degraded() { # container database on|off
  local pg=$1 db=$2
  if [[ "$3" == on ]]; then
    if ! docker exec -u postgres "$pg" test -f "$acl_snapshot"; then
      docker exec -u postgres "$pg" pg_dump -U postgres -d "$db" --schema-only --format=custom -f "$acl_snapshot" ||
        return 1
    fi
    printf '%s\n' "REVOKE INSERT, UPDATE, DELETE, TRUNCATE ON ALL TABLES IN SCHEMA public FROM $app_role;" \
      "REVOKE USAGE, UPDATE ON ALL SEQUENCES IN SCHEMA public FROM $app_role;" | psql_stdin "$pg" "$db" >/dev/null
  else
    docker exec -u postgres "$pg" test -f "$acl_snapshot" || { echo "no ACL snapshot: database is not in degraded mode" >&2; return 1; }
    printf '%s\n' "REVOKE ALL ON ALL TABLES IN SCHEMA public FROM $app_role;" \
      "REVOKE ALL ON ALL SEQUENCES IN SCHEMA public FROM $app_role;" | psql_stdin "$pg" "$db" >/dev/null || return 1
    docker exec -u postgres "$pg" sh -c 'pg_restore -l "$1" | grep -E "^[0-9]+; [0-9]+ [0-9]+ (DEFAULT )?ACL " >"$1.list" &&
      pg_restore -U postgres -d "$2" -L "$1.list" --single-transaction --exit-on-error "$1" && rm -f "$1" "$1.list"' \
      sh "$acl_snapshot" "$db"
  fi
}

cmd_mode() { # degrade|promote
  local mode=$1
  shift
  parse_opts "pg-container pg-database" "$@"
  require pg-container pg-database
  container_ok "$(opt pg-container)" || bad_arg "invalid container name"
  database_ok "$(opt pg-database)" || bad_arg "invalid database name"
  if [[ "$mode" == degrade ]]; then
    set_degraded "$(opt pg-container)" "$(opt pg-database)" on || die "degrade failed"
    printf '{"mode": "degraded", "control_api": "read-only", "new_evals": "refused"}\n'
  else
    set_degraded "$(opt pg-container)" "$(opt pg-database)" off || die "promote failed"
    printf '{"mode": "promoted", "control_api": "read-write"}\n'
  fi
}

cmd_restore() {
  parse_opts "manifest runbook pg-container pg-database object-container app-role-password-file" "$@"
  require manifest runbook pg-container pg-database object-container app-role-password-file
  local manifest=$(opt manifest) pg=$(opt pg-container) db=$(opt pg-database) store=$(opt object-container)
  container_ok "$pg" && container_ok "$store" || bad_arg "invalid container name"
  database_ok "$db" || bad_arg "invalid database name"
  [[ -f "$manifest" ]] || die "manifest not found: $manifest"
  local backup_dir
  backup_dir=$(cd "$(dirname "$manifest")" && pwd)

  # 1. Fail closed before touching any container: manifest, digest and artifact hashes.
  "$py" "$validator" --schema-doc "$(opt runbook)" --fixture "$manifest" --artifact-root "$backup_dir" ||
    die "manifest or backup artifacts failed validation; nothing was restored"
  local password
  password=$("$py" - "$(opt app-role-password-file)" <<'PY'
import os, re, stat, sys
path = sys.argv[1]
mode = os.stat(path).st_mode
if mode & (stat.S_IRWXG | stat.S_IRWXO):
    sys.exit("app-role password file must not be group/world accessible")
value = open(path, encoding="utf-8").read().strip()
if not re.fullmatch(r"[A-Za-z0-9]{24,128}", value):
    sys.exit("app-role password must be 24-128 alphanumeric characters from the SecretProvider")
print(value)
PY
) || die "unusable app-role password file"
  local ledger_want
  ledger_want=$("$py" -c 'import json,sys; print(json.dumps(json.load(open(sys.argv[1]))["postgres_backup"]["migration_ledger"], sort_keys=True))' "$manifest")

  # 2. Targets must be fresh: database absent, object store created but not running.
  check_server_version "$pg"
  [[ -z "$(psql_query "$pg" postgres "SELECT 1 FROM pg_database WHERE datname = '$db'")" ]] ||
    die "target database $db already exists; restore only into a fresh instance"
  [[ "$(docker inspect -f '{{.State.Running}}' "$store")" == false ]] ||
    die "target object store $store must be created and stopped"
  migration_plan "$repo_root"

  # 3. Roles (never the bootstrap superuser, never passwords), then the database.
  grep -Ev '^(CREATE|ALTER|COMMENT ON) ROLE "?postgres"?( |;)' "$backup_dir/postgres/globals.sql" | psql_stdin "$pg" postgres >/dev/null ||
    die "role restore failed"
  docker exec "$pg" createdb -U postgres "$db" || die "createdb failed"
  docker exec -i "$pg" pg_restore -U postgres -d "$db" --single-transaction --exit-on-error \
    <"$backup_dir/postgres/$db.dump" || die "pg_restore failed; target left unpromoted"
  printf "ALTER ROLE %s WITH LOGIN PASSWORD '%s';\n" "$app_role" "$password" | psql_stdin "$pg" postgres >/dev/null ||
    die "app-role password provisioning failed"
  set_degraded "$pg" "$db" on || die "could not enter degraded mode"

  # 4. Object payloads into the stopped store, then start it.
  docker cp "$backup_dir/objects/." "$store:/data" || die "object restore copy failed"
  docker start "$store" >/dev/null || die "restored object store did not start"

  local ledger_got
  ledger_got=$(ledger_json "$pg" "$db") || die "cannot read restored migration ledger"
  [[ "$ledger_got" == "$ledger_want" ]] || die "restored ledger $ledger_got differs from manifest $ledger_want"
  printf '{"restored": true, "mode": "degraded", "migration_ledger": %s}\n' "$ledger_got"
}

main() {
  (($# >= 1)) || usage
  local sub=$1
  shift
  case "$sub" in
    backup) cmd_backup "$@";;
    restore) cmd_restore "$@";;
    degrade|promote) cmd_mode "$sub" "$@";;
    migration-plan) cmd_migration_plan "$@";;
    -h|--help|help) usage;;
    *) bad_arg "unknown subcommand '$sub'";;
  esac
}

main "$@"
