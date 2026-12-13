#!/usr/bin/env bash
# Object-store replication for advanced DR.
#
#   object_store_replicate.sh verify --manifest FILE [--max-rpo-s N]
#       Validate an ObjectStoreReplicaManifestV1 (written by ObjectStoreReplicator to
#       tenants/<id>/_replication/manifest.json on the replica): schema, canonical tenant,
#       tenant-relative keys, sorted entries, recomputed digest, and rpo_s <= N if given.
#   object_store_replicate.sh drill --mode local|staging --result FILE [--objects N]
#       local: run the real replication drill between two source-built MinIO fixtures
#       (go test -tags=integration ... TestObjectStoreReplicaMatchesSourceDigest) and verify
#       the manifest it produced. staging: exit 3 -- no staging environment exists; a
#       staging replication is blocked and is never simulated or claimed.
#
# Replication itself is internal/shared/storage/object/replicate.go through the P0
# ObjectStore; this script invokes no third-party replicator. Exit codes: 0 ok, 1 failed
# check, 2 usage, 3 blocked (environment unavailable).
set -euo pipefail

here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
repo_root=$(cd "$here/../.." && pwd)
py=${PYTHON:-python3}

usage() { sed -n '2,17p' "${BASH_SOURCE[0]}" | sed 's/^# \{0,1\}//' >&2; exit 2; }
bad_arg() { printf 'object_store_replicate: %s\n' "$*" >&2; exit 2; }
die() { printf 'object_store_replicate: %s\n' "$*" >&2; exit 1; }

# Private, lock-verified MinIO fixture tag (never the shared tag, which another run's cleanup
# removes). Loaded from the source-built OCI archive (scripts/local_compose.py build-minio) after
# checking source.lock; removed by exact name on exit only if this script loaded it.
MINIO_ARCHIVE='deploy/local/generated/minio/oci-layout.tar'
MINIO_LOCK='deploy/fixtures/minio/source.lock'
minio_loaded=''
load_private_minio() {
  if [[ -n "${DR_MINIO_IMAGE:-}" ]]; then
    [[ "$DR_MINIO_IMAGE" == ent-harness/minio-fixture:* ]] || die "DR_MINIO_IMAGE must be an ent-harness/minio-fixture tag"
    docker image inspect "$DR_MINIO_IMAGE" >/dev/null 2>&1 || die "DR_MINIO_IMAGE $DR_MINIO_IMAGE is not loaded"
    return 0
  fi
  [[ -f "$repo_root/$MINIO_ARCHIVE" ]] || die "MinIO fixture archive missing: build it with python3 scripts/local_compose.py build-minio or hard-link $MINIO_ARCHIVE from the main checkout (never commit it)"
  local tag
  tag="ent-harness/minio-fixture:pitr-$("$py" -c 'import secrets; print(secrets.token_hex(5))')"
  minio_loaded=$tag
  (cd "$repo_root" && "$py" - "$MINIO_ARCHIVE" "$MINIO_LOCK" "$tag" "$(docker version -f '{{.Server.Arch}}')" <<'PY'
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
PY
  ) >/dev/null || die "could not load the verified MinIO fixture"
  export DR_MINIO_IMAGE=$tag
}
unload_private_minio() {
  [[ -z "$minio_loaded" ]] || docker image rm "$minio_loaded" >/dev/null 2>&1 || true
}

verify_manifest() { # file max-rpo-s("" = none)
  "$py" - "$1" "$2" <<'PY'
import hashlib, json, re, sys
path, max_rpo = sys.argv[1], sys.argv[2]
UUID = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")
HEX = re.compile(r"^[0-9a-f]{64}$")
FIELDS = {"schema", "tenant_id", "enabled", "src", "dst", "digest", "rpo_s", "objects", "copied", "pruned",
          "started_at", "completed_at", "entries"}
def fail(msg):
    print("object_store_replicate: manifest rejected: " + msg, file=sys.stderr)
    sys.exit(1)
try:
    doc = json.load(open(path, encoding="utf-8"))
except (OSError, ValueError):
    fail("unreadable or not JSON")
if not isinstance(doc, dict) or set(doc) != FIELDS:
    fail("fields must be exactly " + ",".join(sorted(FIELDS)))
if doc["schema"] != "ObjectStoreReplicaManifestV1":
    fail("schema")
if doc["enabled"] is not True:
    fail("replication disabled: a disabled pass proves nothing")
if not isinstance(doc["tenant_id"], str) or not UUID.match(doc["tenant_id"]):
    fail("tenant_id")
for label in ("src", "dst"):
    value = doc[label]
    if not isinstance(value, str) or not re.fullmatch(r"[a-z0-9][a-z0-9-]{0,62}", value):
        fail(label + " must be an operator label, never an endpoint or credential")
if doc["src"] == doc["dst"]:
    fail("src and dst must differ")
for name in ("rpo_s", "objects", "copied", "pruned"):
    if type(doc[name]) is not int or doc[name] < 0:
        fail(name)
entries = doc["entries"]
if not isinstance(entries, list) or len(entries) != doc["objects"]:
    fail("entries/objects mismatch")
keys = []
h = hashlib.sha256()
for e in entries:
    if not isinstance(e, dict) or set(e) != {"key", "sha256", "size"}:
        fail("entry shape")
    key = e["key"]
    if (not isinstance(key, str) or not key or key.startswith("/") or key.startswith("tenants/")
            or key.startswith("_replication/") or any(p in ("", ".", "..") for p in key.split("/"))):
        fail("entry key must be tenant-relative")
    if not isinstance(e["sha256"], str) or not HEX.match(e["sha256"]) or type(e["size"]) is not int or e["size"] < 0:
        fail("entry digest/size")
    keys.append(key)
    h.update(("%s\x00%s\x00%d\n" % (key, e["sha256"], e["size"])).encode())
if keys != sorted(keys) or len(set(keys)) != len(keys):
    fail("entries must be sorted and unique")
if not isinstance(doc["digest"], str) or doc["digest"] != h.hexdigest():
    fail("digest does not match entries")
if max_rpo:
    if doc["rpo_s"] > int(max_rpo):
        fail("rpo_s %d exceeds target %s" % (doc["rpo_s"], max_rpo))
print(json.dumps({"verified": True, "tenant_id": doc["tenant_id"], "objects": doc["objects"], "digest": doc["digest"],
                  "rpo_s": doc["rpo_s"]}, sort_keys=True))
PY
}

check_result_path() { # path
  [[ "$1" == *.json ]] || bad_arg "--result must end in .json"
}

cmd_verify() {
  local manifest='' max_rpo=''
  while (($#)); do
    (($# >= 2)) || bad_arg "option $1 needs a value"
    case "$1" in
      --manifest) manifest=$2;;
      --max-rpo-s) [[ "$2" =~ ^[0-9]{1,9}$ ]] || bad_arg "--max-rpo-s must be a non-negative integer"; max_rpo=$2;;
      *) bad_arg "unknown option $1";;
    esac
    shift 2
  done
  [[ -n "$manifest" ]] || bad_arg "missing --manifest"
  verify_manifest "$manifest" "$max_rpo"
}

cmd_drill() {
  local mode='' result='' objects=24
  while (($#)); do
    (($# >= 2)) || bad_arg "option $1 needs a value"
    case "$1" in
      --mode) mode=$2;;
      --result) result=$2;;
      --objects) [[ "$2" =~ ^[1-9][0-9]{0,3}$ ]] || bad_arg "--objects must be 1..5000"; objects=$2;;
      *) bad_arg "unknown option $1";;
    esac
    shift 2
  done
  case "$mode" in
    staging|prod-saas|prod)
      printf '%s\n' "object_store_replicate: blocked: no $mode environment or cloud account exists; replication on $mode is blocked_by provisioning and is never simulated." >&2
      exit 3;;
    local) ;;
    *) bad_arg "--mode must be local or staging";;
  esac
  [[ -n "$result" ]] || bad_arg "missing --result"
  check_result_path "$result"
  ((objects <= 5000)) || bad_arg "--objects must be 1..5000"
  docker info >/dev/null 2>&1 || die "docker daemon unavailable"
  command -v go >/dev/null || die "go toolchain not on PATH"
  drill_work=$(mktemp -d "${TMPDIR:-/tmp}/agent-guard-replica.XXXXXX")
  trap 'rm -rf "${drill_work:-}"; unload_private_minio' EXIT
  load_private_minio
  local work=$drill_work
  (cd "$repo_root" && OBJECT_REPLICA_SCALE_OBJECTS=$objects OBJECT_REPLICA_RESULT="$work/result.json" \
    go test -tags=integration ./internal/shared/storage/object -run '^TestObjectStoreReplicaMatchesSourceDigest$' -count=1) >&2 ||
    die "replication drill failed"
  "$py" -c 'import json,sys; json.dump(json.load(open(sys.argv[1]))["manifest"], open(sys.argv[2], "w"))' "$work/result.json" "$work/manifest.json"
  verify_manifest "$work/manifest.json" "" >/dev/null || die "drill manifest failed verification"
  mkdir -p "$(dirname "$result")"
  cp "$work/result.json" "$result"
  printf '{"drill": "pass", "result": "%s"}\n' "$result"
}

(($# >= 1)) || usage
sub=$1
shift
case "$sub" in
  verify) cmd_verify "$@";;
  drill) cmd_drill "$@";;
  -h|--help|help) usage;;
  *) bad_arg "unknown subcommand '$sub'";;
esac
