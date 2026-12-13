#!/usr/bin/env bash
set -euo pipefail

root="$(cd "$(dirname "$0")/../.." && pwd)"
cd "$root"

fixture=""
evidence=""
local_results=""
while [[ $# -gt 0 ]]; do
  case "$1" in
    --fixture)
      fixture="${2:?--fixture requires a path}"
      shift 2
      ;;
    --evidence)
      evidence="${2:?--evidence requires a path}"
      shift 2
      ;;
    --local-results)
      local_results="${2:?--local-results requires a path}"
      shift 2
      ;;
    *)
      printf 'unknown argument: %s\n' "$1" >&2
      exit 2
      ;;
  esac
done
if [[ -z "$fixture" || -z "$evidence" ]]; then
  printf '%s\n' 'usage: ./ci/supply-chain/verify.sh --fixture PATH --evidence PATH [--local-results PATH]' >&2
  exit 2
fi

python3 - "$root" "$fixture" "$evidence" "$local_results" <<'PY'
import datetime
import hashlib
import json
import platform
import re
import subprocess
import sys
from pathlib import Path

root, fixture_arg, evidence_arg, local_arg = sys.argv[1:]
root = Path(root)
fixture_path = Path(fixture_arg)
if not fixture_path.is_absolute():
    fixture_path = root / fixture_path
evidence_path = Path(evidence_arg)
if not evidence_path.is_absolute():
    evidence_path = root / evidence_path

PINS = {
    "syft": "1.52.0",
    "cosign": "3.1.3",
    "trivy": "0.74.0",
    "hadolint": "2.15.1",
}
DIGEST = re.compile(r"sha256:[0-9a-f]{64}")
COMMIT = re.compile(r"[0-9a-f]{40}")
SECRET = ("BEGIN ", "ghp_", "eyJ", "token=", "AWS_SECRET")

def deny(tokens):
    for token in tokens:
        print("deny: " + token, file=sys.stderr)
    raise SystemExit(1)

def parse_policy(text):
    data = {}
    for raw in text.splitlines():
        line = raw.split("#", 1)[0].strip()
        if not line or ":" not in line:
            continue
        key, value = line.split(":", 1)
        value = value.strip().strip('"').strip("'")
        if value == "true":
            value = True
        elif value == "false":
            value = False
        data[key.strip()] = value
    return data

policy_path = root / "ci/supply-chain/policy.yaml"
if not policy_path.is_file():
    deny(["policy"])
policy = parse_policy(policy_path.read_text())
required = {
    "schema_version": "1",
    "syft": PINS["syft"],
    "cosign": PINS["cosign"],
    "trivy": PINS["trivy"],
    "hadolint": PINS["hadolint"],
    "require_digest": True,
    "require_sbom": True,
    "require_signature": True,
    "require_provenance_match": True,
    "fail_on_critical": True,
    "fail_on_scanner_error": True,
    "allow_tag_only": False,
    "allow_bypass": False,
    "signature_identity": "keyless-ci",
    "signature_issuer": "https://token.actions.githubusercontent.com",
    "signature_identity_regexp": r"^https://github\.com/{repository}/\.github/workflows/release\.yml@refs/(heads/main|tags/v[^/]+)$",
    "sbom_attestation_type": "spdxjson",
    "admission_requires": "signature,spdxjson_attestation",
    "staging_admission": "excluded",
    "unsigned_staging_admission": "documented_deny",
}
policy_reasons = []
for key, expected in required.items():
    actual = policy.get(key)
    if key == "schema_version" and actual in (1, "1"):
        continue
    if actual != expected:
        policy_reasons.append("policy")
        break
if policy_reasons:
    deny(policy_reasons)

def tool_text(cmd):
    try:
        return subprocess.check_output(cmd, text=True, stderr=subprocess.STDOUT)
    except (OSError, subprocess.CalledProcessError) as exc:
        return str(exc)

needles = {
    "syft": "Version:       1.52.0",
    "cosign": "GitVersion:    v3.1.3",
    "trivy": "Version: 0.74.0",
    "hadolint": "2.15.1",
}
commands = {
    "syft": ["syft", "version"],
    "cosign": ["cosign", "version"],
    "trivy": ["trivy", "version"],
    "hadolint": ["hadolint", "--version"],
}
tool_versions = {}
for name, needle in needles.items():
    text = tool_text(commands[name])
    if needle not in text:
        deny(["tool-version"])
    tool_versions[name] = PINS[name]

if not fixture_path.is_file():
    deny(["release"])
try:
    document = json.loads(fixture_path.read_text())
except json.JSONDecodeError:
    deny(["release"])

reasons = []

def add(token):
    if token not in reasons:
        reasons.append(token)

if document.get("bypass"):
    add("bypass")
releases = document.get("releases")
if not isinstance(releases, list) or not releases:
    add("release")
    deny(reasons)

issuer = required["signature_issuer"]
identity = required["signature_identity"]
images = []
for release in releases:
    if not isinstance(release, dict) or not release.get("name"):
        add("release")
        continue
    digest = release.get("digest")
    if not isinstance(digest, str) or not DIGEST.fullmatch(digest):
        add("tag-only")
    sbom = release.get("sbom_digest")
    if not isinstance(sbom, str) or not DIGEST.fullmatch(sbom):
        add("missing-sbom")
    signature = release.get("signature_ref")
    signed = (
        isinstance(signature, str)
        and signature.startswith(issuer + "/")
        and identity in signature
        and DIGEST.search(signature) is not None
        and not any(secret in signature for secret in SECRET)
    )
    if not signed:
        add("unsigned")
    source = release.get("source_commit")
    provenance = release.get("provenance")
    if (
        not isinstance(source, str)
        or not COMMIT.fullmatch(source)
        or not isinstance(provenance, dict)
        or provenance.get("source_commit") != source
        or provenance.get("identity") != identity
        or provenance.get("builder") != "github-actions"
    ):
        add("provenance-mismatch")
    scan = release.get("scan_result")
    if not isinstance(scan, dict):
        add("scanner-error")
        scan = {}
    critical = scan.get("critical")
    release_critical = isinstance(critical, int) and critical > 0
    if release_critical:
        add("critical-cve")
    elif not isinstance(critical, int):
        add("scanner-error")
    if scan.get("error") or scan.get("status") == "error" or scan.get("scanner") != "trivy" or scan.get("scanner_version") != PINS["trivy"]:
        add("scanner-error")
    elif scan.get("status") != "pass" and not release_critical:
        add("scanner-error")
    images.append({
        "name": release.get("name"),
        "digest": digest,
        "source_commit": source,
        "sbom_digest": sbom,
        "signature_ref": signature if signed else "",
        "scan_result": scan,
    })

if reasons:
    deny(reasons)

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
    "deploy/images/tool-gw.Dockerfile",
    "deploy/images/worker-temporal.Dockerfile",
]
# A real local release carries exactly these four images, each once.
REQUIRED_LOCAL_IMAGES = ("control-api", "ui", "tool-gw", "worker-temporal")
hashes = {}
for rel in boundary:
    path = root / rel
    if not path.is_file():
        deny(["release"])
    hashes[rel] = hashlib.sha256(path.read_bytes()).hexdigest()
hashes["fixture"] = hashlib.sha256(fixture_path.read_bytes()).hexdigest()

source_commit = subprocess.check_output(["git", "log", "-1", "--format=%H", "--", *boundary], cwd=root, text=True).strip()
source_porcelain = subprocess.check_output(["git", "status", "--porcelain", "--", *boundary], cwd=root, text=True)
local_release = None
carried_forward = False
if local_arg:
    local_path = Path(local_arg)
    if not local_path.is_absolute():
        local_path = root / local_path
    try:
        local_release = json.loads(local_path.read_text())
    except (OSError, json.JSONDecodeError):
        deny(["release"])
elif evidence_path.is_file():
    # Re-running the fixture-only check over existing evidence keeps real
    # local results only when they were built from this same source commit; they
    # still pass through the full gate below. Stale results are dropped.
    try:
        prior = json.loads(evidence_path.read_text()).get("local_release")
    except (OSError, json.JSONDecodeError, AttributeError):
        prior = None
    if isinstance(prior, dict):
        if prior.get("source_commit") == source_commit:
            local_release = prior
            carried_forward = True
        else:
            print("note: dropped local_release from another source commit", file=sys.stderr)
if local_release is not None:
    local_images = local_release.get("images") if isinstance(local_release, dict) else None
    if not isinstance(local_images, list) or not local_images:
        deny(["release"])
    if local_release.get("source_commit") != source_commit or local_release.get("source_state") != "clean":
        add("provenance-mismatch")
    local_names = [image.get("name") for image in local_images if isinstance(image, dict)]
    if len(local_names) != len(set(local_names)):
        add("release")
    if any(name not in local_names for name in REQUIRED_LOCAL_IMAGES):
        add("missing-image")
    if any(name not in REQUIRED_LOCAL_IMAGES for name in local_names):
        add("release")
    for image in local_images:
        if not isinstance(image, dict) or not image.get("name"):
            add("release")
            continue
        if not isinstance(image.get("local_digest"), str) or not DIGEST.fullmatch(image["local_digest"]):
            add("tag-only")
        user = str(image.get("user", ""))
        if not re.fullmatch(r"[1-9][0-9]*(:[1-9][0-9]*)?", user):
            add("root-user")
        sbom_doc = image.get("sbom") if isinstance(image.get("sbom"), dict) else {}
        if not re.fullmatch(r"[0-9a-f]{64}", str(sbom_doc.get("sha256", ""))) or not isinstance(sbom_doc.get("packages"), int) or sbom_doc["packages"] <= 0:
            add("missing-sbom")
        scan = image.get("scan") if isinstance(image.get("scan"), dict) else {}
        critical = scan.get("critical")
        if isinstance(critical, int) and not isinstance(critical, bool) and critical > 0:
            add("critical-cve")
        elif not isinstance(critical, int) or isinstance(critical, bool) or scan.get("status") != "pass" or scan.get("exit_code") != 0 or scan.get("scanner") != "trivy" or scan.get("scanner_version") != PINS["trivy"]:
            add("scanner-error")
        sig = image.get("signature") if isinstance(image.get("signature"), dict) else {}
        if not all(sig.get(key) is True for key in ("verified", "tampered_payload_rejected", "wrong_key_rejected")):
            add("unsigned")
    if reasons:
        deny(reasons)

# commit_bound: every boundary file hashed above is byte-identical to `commit`
# AND real local build/scan/sign results from that commit are embedded.
if source_porcelain.strip():
    source_state = "working_tree"
elif local_release is not None:
    source_state = "commit_bound"
else:
    source_state = "fixture_only"
report = {
    "schema_version": 1,
    "gate_passed": False,
    "hosted_ci": "not_run",
    "chart_acceptance": "not_claimed",
    "security_acceptance": "pending",
    "acceptance_decision": "pending_independent_qa",
    "commit": source_commit,
    "source_state": source_state,
    "environment": {
        "name": document.get("environment") if document.get("environment") in ("ci", "staging") else "ci",
        "behavioral": ["ci", "staging"],
        "execution": "local",
        "hosted_ci": "not_run",
        "os": platform.system(),
        "arch": platform.machine(),
    },
    "tool_versions": tool_versions,
    "hashes": hashes,
    "images_source": ("fixture placeholder digests from " + str(fixture_path.relative_to(root)) + "; not published images") if document.get("fixture") else "release manifest",
    "images": images,
    "summary": {
        "digest_count": len(images),
        "pass_count": len(images),
        "fail_count": 0,
    },
    "staging_admission": "excluded",
    "unsigned_staging_admission": "documented_deny",
    "staging_admission_requirement": {
        "requires": policy["admission_requires"].split(","),
        "signature_issuer": policy["signature_issuer"],
        "signature_identity_regexp": policy["signature_identity_regexp"],
        "sbom_attestation_type": policy["sbom_attestation_type"],
    },
    "published_image_digests_invented": False,
    "fixture": bool(document.get("fixture")),
    "produced_at_utc": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
    "limitations": [
        "hosted CI has not run; keyless OIDC Cosign image signing, Rekor upload, registry push and SBOM attestation (cosign attest/verify-attestation) exist only in the release.yml publish job",
        "fixture images carry placeholder digests and are not published images",
        "this check does not enforce staging admission (the Kyverno policy deploy/policies/image-admission/policy.yaml enforces it once applied to a cluster); unsigned staging admission is a documented deny only; staging_admission_requirement records the signer identity and attestation it must require",
        "no local test verifies that an unsigned registry image is rejected; cosign verify / verify-attestation against the anchored keyless identity run only in the hosted publish job",
        "chart values still reference registry.example.invalid placeholder digests; wiring published digests needs deploy/helm/platform changes",
        "QA and security acceptance pending",
    ],
}
if local_release is not None:
    report["limitations"][1:1] = [
        "local_release digests are unpublished host-platform image manifest digests (docker buildx --load), not registry digests; only the host platform was built",
        "local_release signatures are offline Cosign sign-blob bundles from an ephemeral, discarded key pair over a digest+SBOM payload; they are not registry image signatures",
        "Trivy results depend on the vulnerability DB fetched at scan time (see local_release.tool_versions.trivy_db_updated_at)",
    ]
    report["local_release"] = local_release
    report["local_release_carried_forward"] = carried_forward
    report["summary"]["local_image_count"] = len(local_release["images"])
    report["summary"]["local_pass_count"] = len(local_release["images"])
if report["gate_passed"] or report["acceptance_decision"] == "accepted" or report["hosted_ci"] == "passed":
    deny(["policy"])
evidence_path.parent.mkdir(parents=True, exist_ok=True)
temporary = evidence_path.with_name(evidence_path.name + ".tmp")
temporary.write_text(json.dumps(report, indent=2) + "\n")
temporary.replace(evidence_path)
summary = report["summary"]
print(
    "digest_count=%s pass_count=%s fail_count=%s gate_passed=false hosted_ci=not_run chart_acceptance=not_claimed source_state=%s"
    % (summary["digest_count"], summary["pass_count"], summary["fail_count"], report["source_state"])
)
label = "fixture_digest" if document.get("fixture") else "digest"
for image in images:
    print("%s=%s" % (label, image["digest"]))
if local_release is not None:
    for image in local_release["images"]:
        print("local_digest=%s name=%s critical=%s" % (image["local_digest"], image["name"], image["scan"]["critical"]))
PY
