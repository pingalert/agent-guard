#!/usr/bin/env bash
set -euo pipefail

root="$(cd "$(dirname "$0")/../.." && pwd)"
cd "$root"

cases=()
out_dir=""
evidence=""
while [[ $# -gt 0 ]]; do
  case "$1" in
    --case)
      cases+=("${2:?--case requires a name}")
      shift 2
      ;;
    --out)
      out_dir="${2:?--out requires a directory}"
      shift 2
      ;;
    --evidence)
      evidence="${2:?--evidence requires a file}"
      shift 2
      ;;
    *)
      printf 'unknown argument: %s\n' "$1" >&2
      exit 2
      ;;
  esac
done
if [[ ${#cases[@]} -eq 0 ]]; then
  printf '%s\n' 'usage: ./ci/supply-chain/test_supply_chain.sh --case non-root --case critical-cve-denied [--case evidence-binding --evidence FILE (repository-relative or absolute)]' >&2
  exit 2
fi

fail=0

# Release image table (adds the last two): name, Dockerfile, build context
# (repository-relative), Go main package ("" for the Node ui image).
export SC_IMAGES='[["control-api", "Dockerfile", ".", "./cmd/control-api"], ["ui", "ui/Dockerfile", "ui", ""], ["tool-gw", "deploy/images/tool-gw.Dockerfile", ".", "./cmd/tool-gw"], ["worker-temporal", "deploy/images/worker-temporal.Dockerfile", ".", "./cmd/worker-temporal"]]'
# Files whose last commit is the local release source commit (verify.sh carries the same list).
export SC_BOUNDARY='["Dockerfile", "ui/Dockerfile", ".dockerignore", ".github/workflows/release.yml", "ci/supply-chain/verify.sh", "ci/supply-chain/test_supply_chain.sh", "ci/supply-chain/policy.yaml", "ci/supply-chain/testdata/approved-release.json", "ci/supply-chain/testdata/critical-cve-release.json", "deploy/images.lock", "deploy/images/tool-gw.Dockerfile", "deploy/images/worker-temporal.Dockerfile"]'
# Exact local tags this invocation built; removed by exact name on exit (never by prefix).
built_tags="$(mktemp)"
export SC_BUILT_TAGS="$built_tags"
cleanup_built_tags() {
  local ref
  while IFS= read -r ref; do
    [[ -n "$ref" ]] && docker image rm "$ref" >/dev/null 2>&1 && printf 'removed local image %s\n' "$ref"
  done < <(sort -u "$built_tags")
  rm -f "$built_tags"
}
trap cleanup_built_tags EXIT

run_non_root() {
  python3 - "$root" <<'PY'
import json
import os
import re
import sys
from pathlib import Path

root = Path(sys.argv[1])
errors = []
lock = (root / "deploy/images.lock").read_text()
required_pins = [
    "# gvisor-pin source_kind=official_release_artifact release=release-20260914.0 source_commit=95eb5d5930b0e7736826cc2cb949ba9d2c4d5d29 publisher_checksum_sha256=9f3ea43fd4a01f67fc21ddab1d312b5c94a275fdf219957b1f461a51b1d22cd0",
    "# gvisor-pin platform=linux/amd64 filename=gvisor-x86_64.tar.bz2 byte_size=166025232 checksum=94a1b9716797efcb0b348fc3283ddaa1ee5c7898b61eeccb08ee9ac7dc903c15 download_url=https://github.com/google/gvisor/releases/download/release-20260914.0/gvisor-x86_64.tar.bz2",
    "# gvisor-pin platform=linux/arm64 filename=gvisor-aarch64.tar.bz2 byte_size=153173269 checksum=218cef646c1c04a62d9acb988127e6da7c4f9e5aaefeef6929893df7a349ecb9 download_url=https://github.com/google/gvisor/releases/download/release-20260914.0/gvisor-aarch64.tar.bz2",
]
for pin in required_pins:
    if pin not in lock.splitlines():
        errors.append("gvisor-pin row missing or altered")
go_ref = ""
distroless_ref = ""
for line in lock.splitlines():
    if line.startswith("Go builder "):
        go_ref = line.rsplit(" ", 1)[1]
    if line.startswith("Distroless static runtime "):
        distroless_ref = line.rsplit(" ", 1)[1]
if not go_ref.startswith("docker.io/library/golang:1.27.5@sha256:"):
    errors.append("Go builder lock row is missing its existing digest pin")
if not re.fullmatch(r"gcr\.io/distroless/static-debian13:nonroot@sha256:[0-9a-f]{64}", distroless_ref):
    errors.append("Distroless static runtime lock row is missing or not digest-pinned")
node_ref = "docker.io/library/node:24.21.0@sha256:64af3819f9275802414d7cdc38c27e9d82bd564dec4d4da87d008255d36c63b4"

def stages(text):
    current = []
    found = []
    for raw in text.splitlines():
        line = raw.split("#", 1)[0].strip()
        if not line:
            continue
        if line.upper().startswith("FROM "):
            if current:
                found.append(current)
            current = [line]
        else:
            if not current:
                current = ["<implicit>"]
            current.append(line)
    if current:
        found.append(current)
    return found

def final_user(stage):
    user = None
    for line in stage:
        if line.upper().startswith("USER "):
            user = line.split(None, 1)[1].strip()
    return user

def numeric_non_root(user):
    if not user:
        return False
    parts = user.split(":")
    if not 1 <= len(parts) <= 2:
        return False
    for part in parts:
        if not re.fullmatch(r"[0-9]+", part) or int(part) == 0:
            return False
    return True

def check(rel, required_refs):
    path = root / rel
    if not path.is_file():
        errors.append(rel + " final stage is root: Dockerfile missing")
        return
    text = path.read_text()
    for required_ref in required_refs:
        if not required_ref or required_ref not in text:
            errors.append(rel + " dropped its pinned base image reference")
    parsed = stages(text)
    if len(parsed) < 2:
        errors.append(rel + " is not multi-stage")
    user = final_user(parsed[-1]) if parsed else None
    if not numeric_non_root(user):
        errors.append(rel + " final USER is not numeric non-root: " + (user or "missing"))
    elif user != "10001:10001":
        # Every chart pod runs as 10001; the distroless default nonroot uid 65532 is not used.
        errors.append(rel + " final USER is " + user + ", not 10001:10001 (chart pods run as 10001)")

for name, rel, _context, package in json.loads(os.environ["SC_IMAGES"]):
    if rel == "ui/Dockerfile":
        check(rel, [node_ref])
    elif rel == "Dockerfile":
        check(rel, [go_ref])
    else:
        check(rel, [go_ref, distroless_ref])
if errors:
    for item in errors:
        print("FAIL non-root: " + item, file=sys.stderr)
    raise SystemExit(1)
print("PASS non-root: all four final stages run as 10001:10001 and base pins are unchanged")
PY
}

deny_one() {
  local token=$1 fixture=$2
  shift 2
  local out log status
  out="$(mktemp -d)"
  log="$(mktemp)"
  if [[ ! -x "$root/ci/supply-chain/verify.sh" ]]; then
    printf 'FAIL %s: release is not denied (verifier missing)\n' "$token" >&2
    return 1
  fi
  set +e
  "$root/ci/supply-chain/verify.sh" --fixture "$fixture" --evidence "$out/release-evidence.json" "$@" >"$log" 2>&1
  status=$?
  set -e
  if [[ $status -eq 0 ]]; then
    printf 'FAIL %s: release was accepted\n' "$token" >&2
    cat "$log" >&2
    return 1
  fi
  if [[ -e "$out/release-evidence.json" ]]; then
    printf 'FAIL %s: denial wrote release evidence\n' "$token" >&2
    return 1
  fi
  if ! grep -F -q "deny: $token" "$log"; then
    printf 'FAIL %s: denial reason missing\n' "$token" >&2
    cat "$log" >&2
    return 1
  fi
  printf 'PASS deny: %s\n' "$token"
}

run_critical_cve_denied() {
  local variants token fixture
  variants="$(mktemp -d)"
  python3 - "$root/ci/supply-chain/testdata/approved-release.json" "$variants" <<'PY'
import copy
import json
import sys
from pathlib import Path

approved_path, out = sys.argv[1:]
approved = json.loads(Path(approved_path).read_text())
out = Path(out)

def write(name, doc):
    (out / name).write_text(json.dumps(doc) + "\n")

missing = copy.deepcopy(approved)
missing["releases"][0]["sbom_digest"] = ""
write("missing-sbom.json", missing)

unsigned = copy.deepcopy(approved)
unsigned["releases"][0]["signature_ref"] = ""
write("unsigned.json", unsigned)

tag_only = copy.deepcopy(approved)
tag_only["releases"][0]["digest"] = "registry.example.invalid/control-api:latest"
write("tag-only.json", tag_only)

mismatch = copy.deepcopy(approved)
mismatch["releases"][0]["provenance"]["source_commit"] = "0123456789abcdef0123456789abcdef01234567"
write("provenance-mismatch.json", mismatch)

scanner = copy.deepcopy(approved)
scanner["releases"][0]["scan_result"]["status"] = "error"
scanner["releases"][0]["scan_result"]["error"] = "scanner unavailable"
write("scanner-error.json", scanner)

bypass = copy.deepcopy(approved)
bypass["bypass"] = True
write("bypass.json", bypass)
PY
  # Synthetic local-release documents (labelled fixture; never evidence) exercise
  # the --local-results gate: real local builds must pass the same denials.
  python3 - "$root" "$variants" <<'PY'
import copy
import json
import os
import subprocess
import sys
from pathlib import Path

root, out = Path(sys.argv[1]), Path(sys.argv[2])
boundary = json.loads(os.environ["SC_BOUNDARY"])
names = [row[0] for row in json.loads(os.environ["SC_IMAGES"])]
commit = subprocess.check_output(["git", "log", "-1", "--format=%H", "--", *boundary], cwd=root, text=True).strip()

def image(name, n):
    return {
        "name": name,
        "ref": "supply-chain-local/" + name + ":fixture",
        "local_digest": "sha256:" + str(n) * 64,
        "user": "10001:10001",
        "sbom": {"format": "spdx-json", "sha256": "6" * 64, "packages": 3},
        "scan": {"scanner": "trivy", "scanner_version": "0.74.0", "exit_code": 0, "status": "pass", "critical": 0},
        "signature": {"method": "fixture", "verified": True, "tampered_payload_rejected": True, "wrong_key_rejected": True},
    }
base = {"schema_version": 1, "kind": "local_release", "fixture": True, "source_commit": commit, "source_state": "clean",
        "images": [image(name, n + 1) for n, name in enumerate(names)]}

def write(name, doc):
    (out / name).write_text(json.dumps(doc) + "\n")

doc = copy.deepcopy(base); doc["images"][0]["scan"].update(exit_code=1, status="fail", critical=2)
write("local-critical.json", doc)
doc = copy.deepcopy(base); doc["images"][0]["signature"]["verified"] = False
write("local-unsigned.json", doc)
doc = copy.deepcopy(base); doc["images"][0]["signature"]["tampered_payload_rejected"] = False
write("local-tamper-accepted.json", doc)
doc = copy.deepcopy(base); doc["images"][0]["sbom"] = {"format": "spdx-json", "sha256": "", "packages": 0}
write("local-missing-sbom.json", doc)
doc = copy.deepcopy(base); doc["images"][0]["scan"].update(exit_code=2, status="error", critical=None)
write("local-scanner-error.json", doc)
doc = copy.deepcopy(base); doc["source_commit"] = "0123456789abcdef0123456789abcdef01234567"
write("local-provenance-mismatch.json", doc)
doc = copy.deepcopy(base); doc["images"][0]["user"] = "0:0"
write("local-root-user.json", doc)
doc = copy.deepcopy(base); doc["images"][0]["local_digest"] = "supply-chain-local/control-api:latest"
write("local-tag-only.json", doc)
doc = copy.deepcopy(base); doc["source_state"] = "working_tree"
write("local-dirty.json", doc)
# each release image is required, once, and each new image is gated alike.
for name in names:
    doc = copy.deepcopy(base); doc["images"] = [i for i in doc["images"] if i["name"] != name]
    write("local-missing-" + name + ".json", doc)
doc = copy.deepcopy(base); doc["images"].append(copy.deepcopy(doc["images"][-1]))
write("local-duplicate.json", doc)
for n, name in enumerate(names):
    doc = copy.deepcopy(base); doc["images"][n]["scan"].update(exit_code=1, status="fail", critical=1)
    write("local-critical-" + name + ".json", doc)
    doc = copy.deepcopy(base); doc["images"][n]["signature"]["wrong_key_rejected"] = False
    write("local-wrong-key-" + name + ".json", doc)
    doc = copy.deepcopy(base); doc["images"][n]["sbom"]["packages"] = 0
    write("local-empty-sbom-" + name + ".json", doc)
    doc = copy.deepcopy(base); doc["images"][n]["user"] = "0"
    write("local-root-" + name + ".json", doc)
PY
  local status=0
  deny_one critical-cve "$root/ci/supply-chain/testdata/critical-cve-release.json" || status=1
  deny_one missing-sbom "$variants/missing-sbom.json" || status=1
  deny_one unsigned "$variants/unsigned.json" || status=1
  deny_one tag-only "$variants/tag-only.json" || status=1
  deny_one provenance-mismatch "$variants/provenance-mismatch.json" || status=1
  deny_one scanner-error "$variants/scanner-error.json" || status=1
  deny_one bypass "$variants/bypass.json" || status=1
  local approved="$root/ci/supply-chain/testdata/approved-release.json"
  deny_one critical-cve "$approved" --local-results "$variants/local-critical.json" || status=1
  deny_one unsigned "$approved" --local-results "$variants/local-unsigned.json" || status=1
  deny_one unsigned "$approved" --local-results "$variants/local-tamper-accepted.json" || status=1
  deny_one missing-sbom "$approved" --local-results "$variants/local-missing-sbom.json" || status=1
  deny_one scanner-error "$approved" --local-results "$variants/local-scanner-error.json" || status=1
  deny_one provenance-mismatch "$approved" --local-results "$variants/local-provenance-mismatch.json" || status=1
  deny_one root-user "$approved" --local-results "$variants/local-root-user.json" || status=1
  deny_one tag-only "$approved" --local-results "$variants/local-tag-only.json" || status=1
  deny_one provenance-mismatch "$approved" --local-results "$variants/local-dirty.json" || status=1
  deny_one release "$approved" --local-results "$variants/local-duplicate.json" || status=1
  local name
  for name in control-api ui tool-gw worker-temporal; do
    deny_one missing-image "$approved" --local-results "$variants/local-missing-$name.json" || status=1
    deny_one critical-cve "$approved" --local-results "$variants/local-critical-$name.json" || status=1
    deny_one unsigned "$approved" --local-results "$variants/local-wrong-key-$name.json" || status=1
    deny_one missing-sbom "$approved" --local-results "$variants/local-empty-sbom-$name.json" || status=1
    deny_one root-user "$approved" --local-results "$variants/local-root-$name.json" || status=1
  done
  return "$status"
}

run_chart_listen() {
  python3 - "$root" <<'PY'
import sys
from pathlib import Path

root = Path(sys.argv[1])
text = (root / "Dockerfile").read_text()
stages = []
current = []
for raw in text.splitlines():
    line = raw.split("#", 1)[0].strip()
    if not line:
        continue
    if line.upper().startswith("FROM "):
        if current:
            stages.append(current)
        current = [line]
    else:
        current.append(line)
if current:
    stages.append(current)
final = stages[-1] if stages else []
listen = ""
for line in final:
    if line.startswith("ENV ") and "CONTROL_API_ADDR=" in line:
        listen = line.split("CONTROL_API_ADDR=", 1)[1].split()[0]
if listen != "0.0.0.0:8080":
    print(
        "FAIL chart-listen: final stage listens on "
        + (listen or "127.0.0.1:8080")
        + "; chart probes the pod IP port 8080 and does not set CONTROL_API_ADDR",
        file=sys.stderr,
    )
    raise SystemExit(1)
print("PASS chart-listen: release image accepts the chart probe on 0.0.0.0:8080")
PY
}

run_single_publisher() {
  python3 - "$root" <<'PY'
import re
import sys
from pathlib import Path

text = Path(sys.argv[1], ".github/workflows/release.yml").read_text()
lines = text.splitlines()
jobs = {}
current = None
in_jobs = False
for line in lines:
    if line == "jobs:":
        in_jobs = True
        continue
    if in_jobs and line and not line.startswith(" "):
        in_jobs = False
    if not in_jobs:
        continue
    if line.startswith("  ") and not line.startswith("    ") and line.rstrip().endswith(":"):
        current = line.strip()[:-1]
        jobs[current] = []
    elif current is not None:
        jobs[current].append(line)
errors = []
push_jobs = []
for name, body_lines in jobs.items():
    body = "\n".join(body_lines)
    pushes = "--push" in body
    if pushes:
        push_jobs.append(name)
    if "matrix:" in body and pushes:
        errors.append(name + " matrix pushes a shared tag and a later runner would replace the digest")
    if pushes and "linux/amd64,linux/arm64" in body and "buildx create" not in body:
        errors.append(name + " claims a multi-arch push without one builder")
if len(push_jobs) > 1:
    errors.append("more than one job pushes: " + ",".join(push_jobs))
# only the publish job may push, log in to a registry or sign keylessly;
# the supply-chain job builds the four release images locally (--load) and never publishes.
forbidden = re.compile(r"--push\b|\bdocker\s+(?:image\s+)?push\b|type=registry|push=true|push:\s*true|\bdocker\s+login\b|docker/login-action|\bcosign\s+(?:sign|attest)\b|id-token:\s*write|packages:\s*write")
for name, body_lines in jobs.items():
    if name == "publish":
        continue
    for line in body_lines:
        if forbidden.search(line.split("#", 1)[0]):
            errors.append(name + " job may not push, log in to a registry or sign: " + line.strip())
if errors:
    for item in errors:
        print("FAIL single-publisher: " + item, file=sys.stderr)
    raise SystemExit(1)
print("PASS single-publisher: one publisher, no shared-tag race, no unbuildable multi-arch push; non-publish jobs never push, log in or sign")
PY
}

run_evidence_binding() {
  if [[ -z "$evidence" ]]; then
    printf '%s\n' 'FAIL evidence-binding: --evidence FILE is required' >&2
    return 1
  fi
  python3 - "$root" "$evidence" <<'PY'
import hashlib
import json
import subprocess
import sys
from pathlib import Path

root = Path(sys.argv[1])
path = root / sys.argv[2]
doc = json.loads(path.read_text())
errors = []
if doc.get("acceptance_decision") == "accepted" or doc.get("gate_passed") is True or doc.get("hosted_ci") == "passed":
    errors.append("evidence claims QA, gate, or hosted CI acceptance")
boundary = [
    "Dockerfile",
    "ui/Dockerfile",
    ".dockerignore",
    ".github/workflows/release.yml",
    "ci/supply-chain/verify.sh",
    "ci/supply-chain/test_supply_chain.sh",
    "ci/supply-chain/policy.yaml",
    "ci/supply-chain/testdata/approved-release.json",
    "ci/supply-chain/testdata/critical-cve-release.json",
    "deploy/images.lock",
]
commit = doc.get("commit", "")
state = doc.get("source_state", "")
if state == "fixture_only":
    errors.append("evidence is fixture_only: re-record with --local-results from a clean tree")
elif state not in ("working_tree", "commit_bound"):
    errors.append("unexpected source_state " + state)
if state == "commit_bound":
    hashes = doc.get("hashes", {})
    for item in boundary:
        blob = subprocess.run(["git", "show", commit + ":" + item], cwd=root, capture_output=True)
        if blob.returncode != 0:
            errors.append("commit " + commit + " lacks " + item)
        elif hashlib.sha256(blob.stdout).hexdigest() != hashes.get(item):
            errors.append(item + " hash does not match commit " + commit)
    local = doc.get("local_release")
    if not isinstance(local, dict) or local.get("fixture") is not False:
        errors.append("commit_bound evidence lacks a real (non-fixture) local_release")
    elif local.get("source_commit") != commit or local.get("source_state") != "clean":
        errors.append("local_release was not built from clean commit " + commit)
if doc.get("fixture") and doc.get("images_source", "").split(" ", 1)[0] != "fixture":
    errors.append("fixture images are not labelled as fixtures")
if errors:
    for item in errors:
        print("FAIL evidence-binding: " + item, file=sys.stderr)
    raise SystemExit(1)
print("PASS evidence-binding: " + state + " hashes match " + commit)
PY
}

run_minimal_runtime() {
  python3 - "$root" <<'PY'
import json
import os
import re
import sys
from pathlib import Path

root = Path(sys.argv[1])
errors = []
lock_refs = {}
for line in (root / "deploy/images.lock").read_text().splitlines():
    if line and not line.startswith("#"):
        name, _, ref = line.rpartition(" ")
        lock_refs[name] = ref
distroless_ref = lock_refs.get("Distroless static runtime", "")
if not re.fullmatch(r"gcr\.io/distroless/static-debian13:nonroot@sha256:[0-9a-f]{64}", distroless_ref):
    errors.append("deploy/images.lock lacks the digest-pinned Distroless static runtime row")

def final_stage(text):
    stage = []
    for raw in text.splitlines():
        line = raw.split("#", 1)[0].strip()
        if not line:
            continue
        if line.upper().startswith("FROM "):
            stage = [line]
        else:
            stage.append(line)
    return stage

# Release images for the extractable binaries: exact runtime contract.
GO_RUNTIME = {
    "tool-gw": ["8080", "8443"],
    "worker-temporal": [],
}
for name, rel, _context, _package in json.loads(os.environ["SC_IMAGES"]):
    path = root / rel
    if not path.is_file():
        errors.append(rel + " is missing")
        continue
    stage = final_stage(path.read_text())
    words = stage[0].split() if stage else []
    base = words[1] if len(words) > 1 else ""
    keywords = [line.split(None, 1)[0].upper() for line in stage[1:]]
    if name in GO_RUNTIME:
        if base == distroless_ref and distroless_ref:
            pass
        elif base.split("@", 1)[0] == distroless_ref.split("@", 1)[0] and "@sha256:" not in base:
            errors.append(rel + " final stage FROM " + base + " is tag-only; pin the deploy/images.lock digest")
        elif base.startswith("gcr.io/distroless/static-debian13:nonroot@"):
            errors.append(rel + " final stage FROM " + base + " differs from deploy/images.lock " + (distroless_ref or "<missing>"))
        else:
            errors.append(rel + " final stage is FROM " + (base or "<missing>") + ", not the pinned distroless static runtime")
        if len(words) != 2:
            errors.append(rel + " final stage FROM must be exactly the pinned reference, found " + " ".join(words))
        entry = [line.split(None, 1)[1].strip() for line in stage if line.upper().startswith("ENTRYPOINT ")]
        if entry != ['["/' + name + '"]']:
            errors.append(rel + " ENTRYPOINT must be exactly [\"/" + name + "\"], found " + repr(entry))
        exposed = sorted(port for line in stage if line.upper().startswith("EXPOSE ") for port in line.split()[1:])
        if exposed != sorted(GO_RUNTIME[name]):
            errors.append(rel + " EXPOSE " + repr(exposed) + " is not the documented listen ports " + repr(GO_RUNTIME[name]))
        for keyword in sorted(set(keywords) - {"COPY", "USER", "EXPOSE", "ENTRYPOINT"}):
            errors.append(rel + " final stage carries " + keyword + "; only COPY --from, USER, EXPOSE and ENTRYPOINT are allowed")
        for line in stage[1:]:
            if line.upper().startswith("COPY ") and "--from=build" not in line.split():
                errors.append(rel + " final stage copies from the build context: " + line)
    elif base != "scratch":
        errors.append(rel + " final stage is FROM " + (base or "<missing>") + ", not a minimal scratch runtime")
    users = [line.split(None, 1)[1].strip() for line in stage if line.upper().startswith("USER ")]
    if not users or users[-1] != "10001:10001":
        errors.append(rel + " final USER is " + (users[-1] if users else "missing") + "; chart pods run as 10001")
    for keyword in ("RUN", "SHELL", "ADD"):
        if keyword in keywords:
            errors.append(rel + " final stage executes " + keyword + "; runtime must be assembled in earlier stages")
if errors:
    for item in errors:
        print("FAIL minimal-runtime: " + item, file=sys.stderr)
    raise SystemExit(1)
print("PASS minimal-runtime: control-api/ui are scratch; tool-gw and worker-temporal are the pinned distroless static runtime "
      + distroless_ref + "; all 10001:10001, no RUN/SHELL/ADD")
PY
}

# Builds all four release images for the host platform (never pushes), then runs the
# pinned Syft, Trivy (fail on critical) and an offline Cosign key-pair sign/verify over
# each image's digest+SBOM payload. Keyless OIDC image signing is hosted-CI only.
# A dirty tree (tracked or untracked) is refused before any build: no local-release.json.
run_local_release() {
  if [[ -z "$out_dir" ]]; then
    printf '%s\n' 'FAIL local-release: --out DIR is required' >&2
    return 1
  fi
  mkdir -p "$out_dir"
  local keys status=0
  keys="$(mktemp -d)"
  python3 - "$root" "$out_dir" "$keys" <<'PY' || status=1
import hashlib
import json
import os
import platform
import subprocess
import sys
from pathlib import Path

root, out, keys = Path(sys.argv[1]), Path(sys.argv[2]).resolve(), Path(sys.argv[3])
boundary = json.loads(os.environ["SC_BOUNDARY"])

def run(cmd, **kw):
    return subprocess.run(cmd, cwd=root, capture_output=True, text=True, **kw)

def sha(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()

def tool(cmd, prefix):
    for line in run(cmd).stdout.splitlines():
        if line.startswith(prefix):
            return line.split(":", 1)[1].strip().lstrip("v")
    return ""

commit = run(["git", "log", "-1", "--format=%H", "--", *boundary]).stdout.strip()
head = run(["git", "rev-parse", "HEAD"]).stdout.strip()
porcelain = run(["git", "status", "--porcelain", "--untracked-files=all"])
if porcelain.returncode != 0 or porcelain.stdout.strip() or not commit or not head:
    # The binaries compile the whole module, so any tracked or untracked change taints them.
    print(porcelain.stdout.strip()[:2000], file=sys.stderr)
    print("FAIL local-release: refusing to build from a dirty tree; no local-release.json written", file=sys.stderr)
    raise SystemExit(1)
dirty = False
env = dict(os.environ, COSIGN_PASSWORD="")
failed = []
if any(run(["cosign", "generate-key-pair", "--output-key-prefix", str(keys / prefix)], env=env).returncode != 0 for prefix in ("local", "other")):
    print("FAIL local-release: cosign generate-key-pair", file=sys.stderr)
    raise SystemExit(1)
if run(["cosign", "signing-config", "create", "--out", str(keys / "offline-signing-config.json")]).returncode != 0:
    print("FAIL local-release: cosign signing-config create", file=sys.stderr)
    raise SystemExit(1)
pub_sha = sha(keys / "local.pub")
images = []
for name, dockerfile, context, _package in json.loads(os.environ["SC_IMAGES"]):
    ref = "supply-chain-local/%s:%s" % (name, commit[:12])
    with open(os.environ["SC_BUILT_TAGS"], "a") as built:
        built.write(ref + "\n")
    build = run(["docker", "buildx", "build", "--load", "--provenance=false", "--file", dockerfile, "--tag", ref, context])
    if build.returncode != 0:
        print(build.stderr[-4000:], file=sys.stderr)
        print("FAIL local-release: build " + name, file=sys.stderr)
        raise SystemExit(1)
    inspect = json.loads(run(["docker", "image", "inspect", ref]).stdout)[0]
    local_digest = inspect["Id"]
    user = inspect.get("Config", {}).get("User", "")
    arch = inspect.get("Architecture", "")
    sbom_path = out / (name + ".spdx.json")
    syft = run(["syft", "scan", "docker:" + ref, "-q", "-o", "spdx-json=" + str(sbom_path)])
    sbom = {"format": "spdx-json", "sha256": "", "packages": 0}
    if syft.returncode == 0 and sbom_path.is_file():
        doc = json.loads(sbom_path.read_text())
        deb = sum(1 for pkg in doc.get("packages", []) for ref in pkg.get("externalRefs", []) if str(ref.get("referenceLocator", "")).startswith("pkg:deb/"))
        sbom = {"format": "spdx-json", "spdx_version": doc.get("spdxVersion"), "sha256": sha(sbom_path), "packages": len(doc.get("packages", [])), "deb_packages": deb}
    trivy_path = out / (name + ".trivy.json")
    trivy = run(["trivy", "image", "--quiet", "--severity", "CRITICAL", "--exit-code", "1", "--format", "json", "--output", str(trivy_path), ref])
    scan = {"scanner": "trivy", "scanner_version": tool(["trivy", "version"], "Version"), "exit_code": trivy.returncode, "severity": "CRITICAL"}
    try:
        report = json.loads(trivy_path.read_text())
        crit = [v["VulnerabilityID"] + " " + v["PkgName"] for r in report.get("Results") or [] for v in r.get("Vulnerabilities") or []]
        scan["critical"] = len(crit)
        scan["critical_ids"] = sorted(set(crit))
        scan["os"] = (report.get("Metadata", {}).get("OS") or {})
        scan["report_sha256"] = sha(trivy_path)
        scan["status"] = "pass" if trivy.returncode == 0 and not crit else "fail"
        if sbom.get("deb_packages") and scan["os"].get("Family") in (None, "", "none"):
            # Syft sees Debian packages Trivy cannot: a scanner blind spot, not a pass.
            scan["status"] = "error"
            scan["error"] = ["trivy detected no OS while the SBOM lists deb packages"]
    except (OSError, ValueError):
        scan["critical"] = None
        scan["status"] = "error"
        scan["error"] = trivy.stderr.strip().splitlines()[-1:] or ["no report"]
    payload_path = out / (name + ".payload.json")
    payload_path.write_text(json.dumps({"image": name, "local_digest": local_digest, "platform": "linux/" + arch, "source_commit": commit, "sbom_sha256": sbom["sha256"]}, sort_keys=True) + "\n")
    bundle = out / (name + ".sigstore.json")
    signed = run(["cosign", "sign-blob", "--yes", "--key", str(keys / "local.key"), "--signing-config", str(keys / "offline-signing-config.json"), "--bundle", str(bundle), str(payload_path)], env=env)
    def verify(pub, blob):
        return run(["cosign", "verify-blob", "--key", str(pub), "--bundle", str(bundle), "--insecure-ignore-tlog=true", str(blob)]).returncode == 0
    tampered = keys / (name + ".tampered.json")
    tampered.write_text(payload_path.read_text().replace(local_digest, "sha256:" + "0" * 64))
    signature = {
        "method": "cosign sign-blob with ephemeral local key pair, offline signing config (no Fulcio/Rekor); key discarded",
        "payload_sha256": sha(payload_path),
        "bundle_sha256": sha(bundle) if bundle.is_file() else "",
        "public_key_sha256": pub_sha,
        "verified": signed.returncode == 0 and verify(keys / "local.pub", payload_path),
        "tampered_payload_rejected": bundle.is_file() and not verify(keys / "local.pub", tampered),
        "wrong_key_rejected": bundle.is_file() and not verify(keys / "other.pub", payload_path),
    }
    images.append({"name": name, "ref": ref, "dockerfile": dockerfile, "dockerfile_sha256": sha(root / dockerfile), "local_digest": local_digest, "platform": "linux/" + arch, "user": user,
                   "entrypoint": inspect.get("Config", {}).get("Entrypoint"), "size_bytes": inspect.get("Size"), "sbom": sbom, "scan": scan, "signature": signature})
    ok = scan["status"] == "pass" and sbom["packages"] > 0 and all(signature[k] for k in ("verified", "tampered_payload_rejected", "wrong_key_rejected"))
    print("%s local-release: %s digest=%s user=%s sbom_packages=%s critical=%s signature_verified=%s" % ("PASS" if ok else "FAIL", name, local_digest, user, sbom["packages"], scan.get("critical"), signature["verified"]))
    if not ok:
        failed.append(name)
result = {
    "schema_version": 1,
    "kind": "local_release",
    "fixture": False,
    "digest_kind": "local unpublished image manifest digest (docker buildx --load); not a registry digest",
    "source_commit": commit,
    "head_commit": head,
    "source_state": "working_tree" if dirty else "clean",
    "worktree_porcelain_untracked_all": "",
    "push": "never (docker buildx build --load --provenance=false)",
    "host": {"os": platform.system(), "arch": platform.machine()},
    "tool_versions": {
        "syft": tool(["syft", "version"], "Version"),
        "trivy": tool(["trivy", "version"], "Version"),
        "trivy_db_updated_at": tool(["trivy", "version"], "  UpdatedAt"),
        "cosign": tool(["cosign", "version"], "GitVersion"),
        "docker_server": run(["docker", "version", "--format", "{{.Server.Version}}"]).stdout.strip(),
        "buildx": (run(["docker", "buildx", "version"]).stdout.split() or ["", ""])[1],
    },
    "images": images,
}
(out / "local-release.json").write_text(json.dumps(result, indent=2) + "\n")
raise SystemExit(1 if failed else 0)
PY
  rm -rf "$keys"
  return "$status"
}

# I1/M1: only the publish job may mint OIDC tokens or write packages; the keyless
# signer identity is anchored to protected refs and is the one policy.yaml
# documents for staging admission; the SBOM attestation precedes the signature.
run_signing_identity() {
  python3 - "$root" <<'PY'
import re
import sys
from pathlib import Path

root = Path(sys.argv[1])
text = (root / ".github/workflows/release.yml").read_text()
policy = {}
for raw in (root / "ci/supply-chain/policy.yaml").read_text().splitlines():
    line = raw.strip()
    if not line or line.startswith("#") or ":" not in line:
        continue
    key, value = line.split(":", 1)
    value = value.strip()
    if len(value) >= 2 and value[0] == value[-1] and value[0] in "'\"":
        value = value[1:-1]
    policy[key.strip()] = value
errors = []
lines = text.splitlines()

def block(start_pattern, indent):
    out, inside = [], False
    for line in lines:
        if re.fullmatch(start_pattern, line):
            inside = True
            continue
        if inside:
            if line.strip() and (len(line) - len(line.lstrip())) <= indent:
                break
            out.append(line.strip())
    return out

top = block(r"permissions:", 0)
if top != ["contents: read"]:
    errors.append("top-level permissions must be exactly contents: read, found " + repr(top))
jobs = {}
current = None
for line in lines:
    m = re.fullmatch(r"  ([A-Za-z0-9_-]+):", line)
    if m:
        current = m.group(1)
        jobs[current] = []
    elif current and (line.startswith("    ") or not line.strip()):
        jobs[current].append(line)
    elif current and line.strip():
        current = None
for name, body in jobs.items():
    perms = []
    inside = False
    for line in body:
        if line == "    permissions:":
            inside = True
            continue
        if inside:
            if line.startswith("      "):
                perms.append(line.strip())
                continue
            inside = False
    writes = sorted(p for p in perms if p.endswith(": write"))
    if name == "publish":
        if writes != ["id-token: write", "packages: write"]:
            errors.append("publish job must hold exactly id-token/packages write, found " + repr(writes))
        joined = "\n".join(body)
        if "github.event_name == 'push'" not in joined or "refs/heads/main" not in joined or "refs/tags/v" not in joined:
            errors.append("publish job must be limited to push on refs/heads/main or refs/tags/v*")
    elif writes:
        errors.append(name + " job must not hold " + ",".join(writes))
template = policy.get("signature_identity_regexp", "")
issuer = policy.get("signature_issuer", "")
expected_identity = r"^https://github\.com/{repository}/\.github/workflows/release\.yml@refs/(heads/main|tags/v[^/]+)$"
if template != expected_identity:
    errors.append("policy.yaml signature_identity_regexp must anchor release.yml to refs/heads/main|refs/tags/v*: " + repr(template))
if issuer != "https://token.actions.githubusercontent.com":
    errors.append("policy.yaml signature_issuer is " + repr(issuer))
workflow_identity = '--certificate-identity-regexp "' + template.replace("{repository}", "${repo_re}") + '"'
regexps = re.findall(r'--certificate-identity-regexp "[^"]*"', text)
if len(regexps) < 2 or any(item != workflow_identity for item in regexps):
    errors.append("release.yml identity regexps must equal policy: " + repr(regexps))
if "refs/.*" in text:
    errors.append("release.yml still accepts any ref (refs/.*)")
if policy.get("admission_requires") != "signature,spdxjson_attestation":
    errors.append("policy.yaml must document admission_requires: signature,spdxjson_attestation")
publish = "\n".join(jobs.get("publish", []))
order = ["syft scan", "trivy image", "cosign attest ", "cosign verify-attestation", "cosign sign ", "cosign verify \\"]
positions = [publish.find(item) for item in order]
if -1 in positions or positions != sorted(positions):
    errors.append("publish must run " + " -> ".join(order) + "; found positions " + repr(positions))
if errors:
    for item in errors:
        print("FAIL signing-identity: " + item, file=sys.stderr)
    raise SystemExit(1)
print("PASS signing-identity: publish-only OIDC/packages write, identity anchored to main|v* tags and recorded in policy, attest before sign")
PY
}

# M2: plan command 3 run against an evidence path must never label fixture-only
# output commit_bound, and must keep (re-validated) local results bound to the
# same source commit instead of silently dropping them.
run_plan_command_evidence() {
  local work status=0
  work="$(mktemp -d)"
  python3 - "$root" "$work" <<'PY' || status=1
import json
import os
import subprocess
import sys
from pathlib import Path

root, work = Path(sys.argv[1]), Path(sys.argv[2])
boundary = json.loads(os.environ["SC_BOUNDARY"])
commit = subprocess.check_output(["git", "log", "-1", "--format=%H", "--", *boundary], cwd=root, text=True).strip()
verify = [str(root / "ci/supply-chain/verify.sh"), "--fixture", "ci/supply-chain/testdata/approved-release.json", "--evidence"]
errors = []

fresh = work / "fresh.json"
run = subprocess.run(verify + [str(fresh)], cwd=root, capture_output=True, text=True)
if run.returncode != 0:
    errors.append("fixture-only run failed: " + run.stderr.strip())
else:
    doc = json.loads(fresh.read_text())
    if doc.get("source_state") == "commit_bound" or "local_release" in doc:
        errors.append("fixture-only run was labelled " + str(doc.get("source_state")) + " / carried local_release")

local = {
    "schema_version": 1, "kind": "local_release", "fixture": True, "source_commit": commit, "source_state": "clean",
    "images": [{
        "name": row[0], "ref": "supply-chain-local/" + row[0] + ":fixture", "local_digest": "sha256:" + str(n + 1) * 64,
        "user": "10001:10001", "sbom": {"format": "spdx-json", "sha256": "6" * 64, "packages": 3},
        "scan": {"scanner": "trivy", "scanner_version": "0.74.0", "exit_code": 0, "status": "pass", "critical": 0},
        "signature": {"method": "fixture", "verified": True, "tampered_payload_rejected": True, "wrong_key_rejected": True},
    } for n, row in enumerate(json.loads(os.environ["SC_IMAGES"]))],
}
kept = work / "kept.json"
kept.write_text(json.dumps({"local_release": local}) + "\n")
run = subprocess.run(verify + [str(kept)], cwd=root, capture_output=True, text=True)
if run.returncode != 0:
    errors.append("re-run over evidence with local_release failed: " + run.stderr.strip())
else:
    doc = json.loads(kept.read_text())
    if doc.get("local_release") != local:
        errors.append("re-run dropped or altered the same-commit local_release")

stale = work / "stale.json"
old = dict(local, source_commit="0123456789abcdef0123456789abcdef01234567")
stale.write_text(json.dumps({"local_release": old}) + "\n")
run = subprocess.run(verify + [str(stale)], cwd=root, capture_output=True, text=True)
if run.returncode != 0:
    errors.append("re-run over stale evidence failed: " + run.stderr.strip())
else:
    doc = json.loads(stale.read_text())
    if "local_release" in doc or doc.get("source_state") == "commit_bound":
        errors.append("stale local_release from another commit was carried forward")
if errors:
    for item in errors:
        print("FAIL plan-command-evidence: " + item, file=sys.stderr)
    raise SystemExit(1)
print("PASS plan-command-evidence: fixture-only is never commit_bound; same-commit local results kept; stale ones dropped")
PY
  rm -rf "$work"
  return "$status"
}

# Every in-module directory a Go release binary compiles must be copied into its build
# stage and not excluded by .dockerignore (a new import of gen/ once broke the image build
# without any Dockerfile change). The build context stays minimal: COPY . . and a COPY of a
# directory the binary does not import both fail. Granularity: cmd/<bin>, else the top-level
# directory (gen, internal, ...). Each compiled or embedded file is matched against
# .dockerignore with last-match-wins and ! exceptions.
run_build_inputs() {
  python3 - "$root" <<'PY'
import json
import os
import re
import subprocess
import sys
from pathlib import Path

root = Path(sys.argv[1])
errors = []
ignore_rules = []
for raw in (root / ".dockerignore").read_text().splitlines():
    line = raw.strip()
    if not line or line.startswith("#"):
        continue
    negate = line.startswith("!")
    pattern = line[1:].strip() if negate else line
    pattern = pattern.lstrip("/").rstrip("/")
    rx, i = "", 0
    while i < len(pattern):
        if pattern.startswith("**/", i):
            rx += "(?:.*/)?"
            i += 3
        elif pattern.startswith("**", i):
            rx += ".*"
            i += 2
        elif pattern[i] == "*":
            rx += "[^/]*"
            i += 1
        elif pattern[i] == "?":
            rx += "[^/]"
            i += 1
        else:
            rx += re.escape(pattern[i])
            i += 1
    ignore_rules.append((line, negate, re.compile(rx)))

def excluded_by(rel):
    """The .dockerignore line that finally excludes rel (a pattern matching rel or any parent
    directory), or None when rel enters the build context."""
    parts = rel.split("/")
    candidates = ["/".join(parts[:n]) for n in range(1, len(parts) + 1)]
    verdict = None
    for line, negate, rx in ignore_rules:
        if any(rx.fullmatch(c) for c in candidates):
            verdict = None if negate else line
    return verdict

def go_deps(package):
    listed = subprocess.run(["go", "list", "-deps", "-json", package], cwd=root, capture_output=True, text=True)
    if listed.returncode != 0:
        errors.append("go list failed for " + package + ": " + listed.stderr.strip())
        return []
    decoder, text, pos, found = json.JSONDecoder(), listed.stdout, 0, []
    while pos < len(text):
        while pos < len(text) and text[pos].isspace():
            pos += 1
        if pos >= len(text):
            break
        obj, pos = decoder.raw_decode(text, pos)
        found.append(obj)
    return found

summary = []
for name, rel, context, package in json.loads(os.environ["SC_IMAGES"]):
    if not package:
        continue
    path = root / rel
    if not path.is_file():
        errors.append(rel + " is missing")
        continue
    needed, files = set(), set()
    for pkg in go_deps(package):
        if pkg.get("Standard") or not pkg.get("Dir"):
            continue
        directory = Path(pkg["Dir"])
        if not directory.is_relative_to(root):
            continue
        parts = directory.relative_to(root).parts
        needed.add("/".join(parts[:2]) if parts[0] == "cmd" else parts[0])
        for key in ("GoFiles", "CgoFiles", "SFiles", "EmbedFiles"):
            for item in pkg.get(key) or []:
                files.add((directory / item).relative_to(root).as_posix())
    copied, stage = set(), 0
    for raw in path.read_text().splitlines():
        words = raw.split("#", 1)[0].split()
        if not words:
            continue
        if words[0].upper() == "FROM":
            stage += 1
        if words[0].upper() != "COPY" or any(w.startswith("--from") for w in words):
            continue
        sources = [w for w in words[1:-1] if not w.startswith("--")]
        for src in sources:
            norm = src[2:] if src.startswith("./") else src
            norm = norm.rstrip("/") or "."
            if norm in (".", "*") or "*" in norm:
                errors.append(rel + " copies the whole build context (" + raw.strip() + "); copy only imported directories")
                continue
            copied.add(norm)
    module_files = {"go.mod", "go.sum"}
    for item in sorted(needed - copied):
        errors.append(rel + " does not COPY " + item + "/ which " + package + " imports")
    for item in sorted(copied - needed - module_files):
        errors.append(rel + " copies " + item + "/ which " + package + " does not import")
    for item in sorted(module_files - copied):
        errors.append(rel + " does not COPY " + item)
    for item in sorted(files):
        line = excluded_by(item)
        if line:
            errors.append(".dockerignore pattern " + line + " excludes " + item + " which " + package + " compiles")
    summary.append(name + "=" + ",".join(sorted(needed)) + " (" + str(len(files)) + " files)")
if errors:
    for item in errors:
        print("FAIL build-inputs: " + item, file=sys.stderr)
    raise SystemExit(1)
print("PASS build-inputs: each Go release Dockerfile copies exactly its in-module dependencies and none is ignored: " + "; ".join(summary))
PY
}

# each new image starts as 10001:10001 with entrypoint ["/<bin>"], read-only,
# without network, and refuses an unusable configuration with its own error on stderr. tool-gw's
# empty configuration is a valid packs-off loopback boot (it starts and stays up), so its refusal
# is driven by identity on without identity settings. Images missing locally are built (never pushed).
run_runtime_start() {
  if [[ -z "$out_dir" ]]; then
    printf '%s\n' 'FAIL runtime-start: --out DIR is required' >&2
    return 1
  fi
  mkdir -p "$out_dir"
  python3 - "$root" "$out_dir" <<'PY'
import json
import os
import subprocess
import sys
import time
from pathlib import Path

root, out = Path(sys.argv[1]), Path(sys.argv[2]).resolve()
boundary = json.loads(os.environ["SC_BOUNDARY"])

def run(cmd, **kw):
    return subprocess.run(cmd, cwd=root, capture_output=True, text=True, **kw)

commit = run(["git", "log", "-1", "--format=%H", "--", *boundary]).stdout.strip()
CASES = {
    "tool-gw": {"env": {"AGP_IDENTITY_ENABLED": "true"}, "refusal": "tool-gw: TOOLGW_ENVIRONMENT must be one of",
                "empty_env_boot": "tool-gw enabled_packs=[]"},
    "worker-temporal": {"env": {}, "refusal": "temporal: namespace missing"},
}
results, failed = [], []
for name, rel, context, _package in json.loads(os.environ["SC_IMAGES"]):
    if name not in CASES:
        continue
    case = CASES[name]
    ref = "supply-chain-local/%s:%s" % (name, commit[:12])
    item = {"name": name, "ref": ref, "errors": []}
    if run(["docker", "image", "inspect", ref]).returncode != 0:
        with open(os.environ["SC_BUILT_TAGS"], "a") as built:
            built.write(ref + "\n")
        build = run(["docker", "buildx", "build", "--load", "--provenance=false", "--file", rel, "--tag", ref, context])
        if build.returncode != 0:
            print(build.stderr[-4000:], file=sys.stderr)
            item["errors"].append("build failed")
            results.append(item)
            failed.append(name)
            continue
    inspect = json.loads(run(["docker", "image", "inspect", ref]).stdout)[0]
    config = inspect.get("Config") or {}
    item.update(local_digest=inspect.get("Id"), user=config.get("User"), entrypoint=config.get("Entrypoint"), cmd=config.get("Cmd"),
                env_keys=sorted(e.split("=", 1)[0] for e in config.get("Env") or []))
    if config.get("User") != "10001:10001":
        item["errors"].append("Config.User is %r, not 10001:10001" % config.get("User"))
    if config.get("Entrypoint") != ["/" + name]:
        item["errors"].append("Config.Entrypoint is %r, not [\"/%s\"]" % (config.get("Entrypoint"), name))
    container = "sc-runtime-start-%s-%d" % (name, os.getpid())
    cmd = ["docker", "run", "--rm", "--name", container, "--user", "10001:10001", "--read-only", "--network", "none"]
    for key, value in case["env"].items():
        cmd += ["--env", key + "=" + value]
    try:
        started = run(cmd + [ref], timeout=120)
        code, stderr = started.returncode, started.stderr
    except subprocess.TimeoutExpired:
        run(["docker", "rm", "-f", container])
        code, stderr = None, "timed out without refusing"
    item["refusal"] = {"command": " ".join(cmd + [ref]), "exit_code": code, "expected_stderr": case["refusal"],
                       "stderr_tail": stderr.strip().splitlines()[-3:]}
    if code in (None, 0) or case["refusal"] not in stderr:
        item["errors"].append("did not refuse with %r (exit %r)" % (case["refusal"], code))
    if "empty_env_boot" in case:
        boot = "sc-runtime-boot-%s-%d" % (name, os.getpid())
        started = run(["docker", "run", "--detach", "--name", boot, "--user", "10001:10001", "--read-only", "--network", "none", ref])
        logs, running = "", False
        for _ in range(30):
            time.sleep(1)
            logs = run(["docker", "logs", boot]).stderr
            state = run(["docker", "inspect", "--format", "{{.State.Running}}", boot]).stdout.strip()
            running = state == "true"
            if case["empty_env_boot"] in logs or not running:
                break
        time.sleep(2)
        running = run(["docker", "inspect", "--format", "{{.State.Running}}", boot]).stdout.strip() == "true"
        run(["docker", "rm", "-f", boot])
        item["empty_env_boot"] = {"started": started.returncode == 0, "running_after_boot_line": running,
                                  "expected_log": case["empty_env_boot"], "log_tail": logs.strip().splitlines()[-2:]}
        if started.returncode != 0 or not running or case["empty_env_boot"] not in logs:
            item["errors"].append("empty-environment packs-off boot did not start and stay up")
    ok = not item["errors"]
    item["status"] = "pass" if ok else "fail"
    print("%s runtime-start: %s user=%s entrypoint=%s refusal_exit=%s" % ("PASS" if ok else "FAIL", name, item.get("user"), item.get("entrypoint"), code))
    for error in item["errors"]:
        print("FAIL runtime-start: " + name + " " + error, file=sys.stderr)
    if not ok:
        failed.append(name)
    results.append(item)
if len(results) != len(CASES):
    failed.append("image table lacks a runtime-start image")
(out / "runtime-start.json").write_text(json.dumps({"schema_version": 1, "kind": "runtime_start", "source_commit": commit, "images": results}, indent=2) + "\n")
raise SystemExit(1 if failed else 0)
PY
}

for case_name in "${cases[@]}"; do
  case "$case_name" in
    non-root)
      run_non_root || fail=1
      ;;
    critical-cve-denied)
      run_critical_cve_denied || fail=1
      ;;
    chart-listen)
      run_chart_listen || fail=1
      ;;
    single-publisher)
      run_single_publisher || fail=1
      ;;
    evidence-binding)
      run_evidence_binding || fail=1
      ;;
    minimal-runtime)
      run_minimal_runtime || fail=1
      ;;
    local-release)
      run_local_release || fail=1
      ;;
    signing-identity)
      run_signing_identity || fail=1
      ;;
    build-inputs)
      run_build_inputs || fail=1
      ;;
    runtime-start)
      run_runtime_start || fail=1
      ;;
    plan-command-evidence)
      run_plan_command_evidence || fail=1
      ;;
    *)
      printf 'unknown case: %s\n' "$case_name" >&2
      exit 2
      ;;
  esac
done

exit "$fail"
