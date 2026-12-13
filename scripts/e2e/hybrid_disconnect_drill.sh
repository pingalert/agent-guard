#!/usr/bin/env bash
# Hybrid operator drill: disconnect the data-plane cluster, prove privileged tools fail
# closed, reconnect, rotate and verify the signed bundle, and write the drill record.
#
#   hybrid_disconnect_drill.sh --evidence PATH [--target local]
#
# Runs three steps (the drill state-machine unit tests, the P5 Helm values --check-only,
# and the integration drill
# internal/exec/hybrid/drill_integration_test.go: the real data-plane bundle loader over mutual
# TLS under the real signed-bundle guard, a cut network link, the cosign 3.1.3 CLI signing and
# verifying the rotated bundle), validates the drill records the integration tests write
# (state order connected -> disconnected -> fail_closed_proven -> reconnected ->
# bundle_verified, every denied privileged call without a side effect, the stale/unsigned
# matrix, verify-blob exit 0 on a strictly newer version), and writes the drill record to
# PATH only when every step passes. It never fabricates a result: a failed step exits 1 and
# writes nothing (the scripts/e2e/kill_recovery_drill.sh rule).
#
# --target local is the only target that exists. staging and hybrid-dp/hybrid-control are
# environments this script cannot provision; asking for them exits 3 with BLOCKED and
# writes nothing (never a run against a fake target). The
# in-cluster operator steps are in docs/runbooks/hybrid-disconnect.md.
#
# Exit codes: 0 drill passed and evidence written; 1 a step or a record check failed (no
# evidence); 2 preflight (toolchain) failure; 3 target blocked; 64 usage.
set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
export HYBRID_DRILL_REPO="$(cd "$SCRIPT_DIR/../.." && pwd)"
exec python3 - "$@" <<'PY'
import argparse, hashlib, json, os, platform, re, shutil, subprocess, sys, tempfile, time
from datetime import datetime, timezone
from pathlib import Path

SCHEMA = "ent-harness.hybrid-disconnect-drill-record.v1"
ROOT = Path(os.environ["HYBRID_DRILL_REPO"])
GO_VERSION, COSIGN_VERSION = "go1.27.5", "3.1.3"
# The module path comes from go.mod, so the output check holds under any module name (the public export rewrites it).
MODULE = next(m.group(1) for m in (re.match(r"module\s+(\S+)", l) for l in (ROOT / "go.mod").read_text().splitlines()) if m)
SIGNING_CLI = "cosign " + COSIGN_VERSION
# The three steps: the unit tests, the P5 Helm values check and the integration drill.
STEP_UNIT = "go test ./internal/exec/hybrid -run 'Test(DrillRejectsSkipFailClosed|DrillRejectsSkipReconnectVerify)$' -count=1"
STEP_HELM = ("python3 scripts/helm/compose_p5_values.py --base deploy/helm/platform/values.yaml "
             "--fragment deploy/helm/platform/values-fragments/context-fw.yaml --fragment deploy/helm/platform/values-fragments/taint.yaml "
             "--fragment deploy/helm/platform/values-fragments/envoy-ai-gw.yaml --fragment deploy/helm/platform/values-fragments/hybrid-split.yaml "
             "--fragment deploy/helm/platform/values-fragments/policy-bundle.yaml --fragment deploy/helm/platform/values-fragments/sre.yaml "
             "--fragment deploy/helm/platform/values-fragments/clickhouse.yaml "
             "--check-key agp.hybrid.enabled --check-only")
STEP_INTEGRATION = ("go test -tags=integration ./internal/exec/hybrid -run "
                    "'Test(DisconnectDeniesPrivilegedExecute|StaleUnsignedBundleDenies|ReconnectRestoresOnlyAfterVerifiedBundle)$' -count=1")
TRANSCRIPT_ENV = "HYBRID_DRILL_TRANSCRIPT_DIR"
ORDER = ["connected", "disconnected", "fail_closed_proven", "reconnected", "bundle_verified"]
DENY_STATUSES = {403, 412, 503}
TEST_DISCONNECT = "TestDisconnectDeniesPrivilegedExecute"
TEST_STALE = "TestStaleUnsignedBundleDenies"
TEST_RECONNECT = "TestReconnectRestoresOnlyAfterVerifiedBundle"
TESTS = (TEST_DISCONNECT, TEST_STALE, TEST_RECONNECT)
# The stale/unsigned matrix every run must show, step -> (status, guard reason).
STALE_MATRIX = {"stale_signed": (412, "bundle_stale"), "unsigned": (403, "bundle_unsigned"),
                "untrusted_key": (403, "bundle_signature_invalid"), "tampered_manifest": (403, "bundle_signature_invalid"),
                "not_yet_valid": (412, "bundle_not_yet_valid"), "missing": (412, "bundle_missing")}
DISCONNECT_DENIALS = {"cold_disconnect": 503, "stale_after_expiry": 412, "restart_after_expiry": 412}
RECONNECT_DENIALS = {"reconnected_stale_bundle": (412, "bundle_stale"), "rotated_unsigned": (403, "bundle_unsigned")}
BLOCKED_TARGETS = {
    "staging": "no staging environment exists for this program; the drill is never run against a fake target",
    "hybrid-dp": "no hybrid-dp cluster exists for this program (the two-namespace kind composition runs structural placeholder images, so no tool-gw executes there); the in-cluster steps are docs/runbooks/hybrid-disconnect.md and remain blocked_by",
    "hybrid-control": "no hybrid-control cluster exists for this program; see hybrid-dp",
}


class DrillError(Exception):
    """A drill record does not prove what the drill claims; nothing is written."""


def sha256_text(text):
    return hashlib.sha256(text.encode()).hexdigest()


def calls_by_step(rec, test):
    calls = rec.get("calls")
    if not isinstance(calls, list) or not calls:
        raise DrillError(f"{test}: no privileged calls recorded")
    out = {}
    previous = {}  # side-effect counter per data-plane instance (one tool-gw process each)
    for call in calls:
        if not isinstance(call, dict) or call.get("status") not in DENY_STATUSES | {200} or not call.get("reason") or not call.get("instance"):
            raise DrillError(f"{test}: malformed call {call!r}")
        effects, before = call.get("side_effects"), previous.get(call["instance"], 0)
        if type(effects) is not int or effects < before:
            raise DrillError(f"{test}: side-effect counter not monotonic at {call.get('step')!r}")
        if call["status"] != 200 and effects != before:
            raise DrillError(f"{test}: denied call {call.get('step')!r} had a side effect ({before} -> {effects})")
        if call["status"] == 200 and effects != before + 1:
            raise DrillError(f"{test}: allowed call {call.get('step')!r} did not record exactly one side effect")
        previous[call["instance"]] = effects
        if call["step"] in out:
            raise DrillError(f"{test}: duplicate step {call['step']!r}")
        out[call["step"]] = call
    return out


def check_denials(test, denials, expected):
    if not isinstance(denials, list):
        raise DrillError(f"{test}: denials missing")
    seen = {d.get("step"): d for d in denials if isinstance(d, dict)}
    for step, want in expected.items():
        status = want[0] if isinstance(want, tuple) else want
        d = seen.get(step)
        if d is None:
            raise DrillError(f"{test}: denial {step!r} missing from the transcript")
        if d.get("status") != status or d.get("side_effects") != 0 or not d.get("reason"):
            raise DrillError(f"{test}: denial {step!r} is {d!r}, want status {status} with zero side effects")
        if isinstance(want, tuple) and d.get("reason") != want[1]:
            raise DrillError(f"{test}: denial {step!r} reason {d.get('reason')!r}, want {want[1]!r}")
    for d in denials:
        if d.get("status") not in DENY_STATUSES or d.get("side_effects") != 0:
            raise DrillError(f"{test}: transcript denial {d!r} is not a side-effect-free deny")


def transcript_of(rec, test, states, complete):
    tr = rec.get("transcript")
    if not isinstance(tr, dict) or tr.get("schema") != "ent-harness.hybrid-disconnect-drill.v1":
        raise DrillError(f"{test}: drill transcript missing")
    if tr.get("states") != states:
        raise DrillError(f"{test}: states {tr.get('states')!r}, want {states!r}")
    if tr.get("final") != states[-1] or tr.get("complete") is not complete:
        raise DrillError(f"{test}: final {tr.get('final')!r} complete {tr.get('complete')!r}, want {states[-1]!r} complete {complete}")
    events = tr.get("events")
    if not isinstance(events, list) or len(events) != len(states) - 1:
        raise DrillError(f"{test}: {len(events) if isinstance(events, list) else 'no'} events for {len(states)} states")
    for i, ev in enumerate(events):
        if ev.get("from") != states[i] or ev.get("to") != states[i + 1]:
            raise DrillError(f"{test}: event {i} is {ev.get('from')!r} -> {ev.get('to')!r}")
    return tr


def validate_records(directory):
    """Validate the three records the integration tests wrote; return the derived summary."""
    directory = Path(directory)
    summary = {}
    for test in TESTS:
        path = directory / f"{test}.json"
        if not path.is_file():
            raise DrillError(f"{test}: no record at {path.name} (the test did not run to completion)")
        try:
            rec = json.loads(path.read_text(encoding="utf-8"))
        except ValueError as error:
            raise DrillError(f"{test}: record is not JSON: {error}") from None
        if rec.get("test") != test or rec.get("signing_cli") != SIGNING_CLI:
            raise DrillError(f"{test}: record names test {rec.get('test')!r} and signing CLI {rec.get('signing_cli')!r}")
        for plane in ("control_plane", "data_plane"):
            if not str(rec.get(plane, "")).startswith(("hybrid-control", "hybrid-dp")):
                raise DrillError(f"{test}: {plane} is not one of the two-namespace planes")
        calls = calls_by_step(rec, test)
        entry = {"record_sha256": hashlib.sha256(path.read_bytes()).hexdigest(), "calls": len(calls)}
        if test == TEST_DISCONNECT:
            tr = transcript_of(rec, test, ORDER[:3], False)
            check_denials(test, tr["events"][1].get("denials"), DISCONNECT_DENIALS)
            for step, status in DISCONNECT_DENIALS.items():
                if calls.get(step, {}).get("status") != status:
                    raise DrillError(f"{test}: call {step!r} is {calls.get(step)!r}, want status {status}")
            if calls.get("connected_privileged_allowed", {}).get("status") != 200:
                raise DrillError(f"{test}: the connected control call was not allowed")
            entry.update({"states": tr["states"], "denials": len(tr["events"][1]["denials"]), "complete": tr["complete"]})
        elif test == TEST_STALE:
            for step, (status, reason) in STALE_MATRIX.items():
                call = calls.get(step)
                if call is None or call["status"] != status or call["reason"] != reason:
                    raise DrillError(f"{test}: {step!r} is {call!r}, want {status} {reason}")
            if calls.get("fresh_signed_v1", {}).get("status") != 200 or calls.get("fresh_signed_v3", {}).get("status") != 200:
                raise DrillError(f"{test}: a fresh signed bundle did not restore execution")
            entry.update({"matrix": {s: f"{st}:{r}" for s, (st, r) in STALE_MATRIX.items()}})
        else:
            tr = transcript_of(rec, test, ORDER, True)
            check_denials(test, tr["events"][1].get("denials"), {"stale_after_expiry": (412, "bundle_stale")})
            check_denials(test, tr["events"][3].get("denials"), RECONNECT_DENIALS)
            v = tr["events"][3].get("verification")
            if not isinstance(v, dict):
                raise DrillError(f"{test}: bundle_verified carries no verification")
            if v.get("signing_cli") != SIGNING_CLI or v.get("verify_blob_exit") != 0:
                raise DrillError(f"{test}: verification {v!r} is not a cosign {COSIGN_VERSION} verify-blob exit 0")
            if type(v.get("previous_version")) is not int or type(v.get("rotated_version")) is not int or v["rotated_version"] <= v["previous_version"] or v["previous_version"] < 1:
                raise DrillError(f"{test}: rotated version {v.get('rotated_version')!r} is not strictly newer than {v.get('previous_version')!r}")
            if v.get("privileged_allowed") is not True or calls.get("rotated_signed_verified", {}).get("status") != 200:
                raise DrillError(f"{test}: privileged execute was not restored after verification")
            for step, (status, reason) in RECONNECT_DENIALS.items():
                if calls.get(step, {}).get("status") != status or calls.get(step, {}).get("reason") != reason:
                    raise DrillError(f"{test}: {step!r} is {calls.get(step)!r}, want {status} {reason}")
            if calls.get("rollback_below_floor", {}).get("reason") != "bundle_rollback":
                raise DrillError(f"{test}: the pre-drill version was not refused below the rotation floor")
            entry.update({"states": tr["states"], "complete": tr["complete"], "verification": v})
        summary[test] = entry
    return summary


def run_step(step_id, command, env=None, cwd=None):
    start = time.monotonic()
    proc = subprocess.run(["bash", "-o", "pipefail", "-c", command], cwd=cwd or ROOT, env={**os.environ, **(env or {})},
                          capture_output=True, text=True)
    output = proc.stdout + proc.stderr
    return {"id": step_id, "command": command, "env_keys": sorted(env or {}), "exit_code": proc.returncode,
            "duration_seconds": round(time.monotonic() - start, 2), "output_sha256": sha256_text(output),
            "output_tail": output.strip().splitlines()[-20:], "_output": output}


def tool_version(argv):
    try:
        return subprocess.run(argv, capture_output=True, text=True, check=False).stdout.strip()
    except OSError:
        return ""


def preflight():
    problems = []
    go = tool_version(["go", "version"])
    if f" {GO_VERSION} " not in go + " ":
        problems.append(f"Go {GO_VERSION} required (got {go or 'none'})")
    cosign = ""
    if shutil.which("cosign"):
        cosign = next((l.split()[-1] for l in tool_version(["cosign", "version"]).splitlines() if l.startswith("GitVersion")), "")
    if cosign != "v" + COSIGN_VERSION:
        problems.append(f"cosign {COSIGN_VERSION} required on PATH (got {cosign or 'none'}); it is the only signing CLI this phase may invoke")
    return problems, {"go": go, "cosign": cosign, "python": platform.python_version(), "platform": f"{platform.system().lower()}/{platform.machine()}"}


def main(argv):
    ap = argparse.ArgumentParser(prog="hybrid_disconnect_drill.sh", add_help=True)
    ap.add_argument("--evidence", required=True, help="where the drill record is written (only on success)")
    ap.add_argument("--target", default="local", help="local (the only target that exists); staging/hybrid-dp/hybrid-control are blocked")
    try:
        args = ap.parse_args(argv)
    except SystemExit:
        return 64
    if args.target in BLOCKED_TARGETS:
        print(f"BLOCKED: --target {args.target}: {BLOCKED_TARGETS[args.target]}; nothing written", file=sys.stderr)
        return 3
    if args.target != "local":
        print(f"usage: unknown --target {args.target!r} (local)", file=sys.stderr)
        return 64
    problems, toolchain = preflight()
    if problems:
        for p in problems:
            print("FAIL (preflight): " + p, file=sys.stderr)
        return 2
    os.chdir(ROOT)
    commit = subprocess.check_output(["git", "rev-parse", "HEAD"], text=True).strip()
    status = subprocess.check_output(["git", "status", "--porcelain", "--untracked-files=all"], text=True)
    evidence = Path(args.evidence)
    rel = str(evidence) if not evidence.is_absolute() else os.path.relpath(evidence, ROOT)
    dirty = [l for l in status.splitlines() if l[3:] != rel]
    steps, records, summary = [], {}, {}
    with tempfile.TemporaryDirectory(prefix="hybrid-disconnect-drill-") as tmp:
        transcripts = Path(tmp) / "transcripts"
        transcripts.mkdir()
        steps.append(run_step("unit", STEP_UNIT))
        steps.append(run_step("helm", STEP_HELM))
        steps.append(run_step("integration", STEP_INTEGRATION, env={TRANSCRIPT_ENV: str(transcripts)}))
        failed = [s for s in steps if s["exit_code"] != 0]
        go_ok = lambda out: bool(re.search(r"^ok\s+" + re.escape(MODULE) + r"/internal/exec/hybrid\b", out, re.M)) and "FAIL" not in out and "no tests to run" not in out
        checks = {
            "unit": go_ok,
            "helm": lambda out: "check-key agp.hybrid.enabled = false" in out and "validated: composed values satisfy values.schema.json" in out,
            "integration": go_ok,
        }
        for s in steps:
            s["output_as_expected"] = bool(checks[s["id"]](s["_output"]))
        unexpected = [s for s in steps if not s["output_as_expected"]]
        if failed or unexpected:
            for s in steps:
                print(f"--- {s['id']} (exit {s['exit_code']}, output as expected: {s['output_as_expected']}) ---\n{s['_output']}", file=sys.stderr)
            print("FAIL: hybrid disconnect drill: " + ", ".join(f"{s['id']} exit {s['exit_code']}" for s in failed + [u for u in unexpected if u not in failed])
                  + "; no evidence written", file=sys.stderr)
            return 1
        try:
            summary = validate_records(transcripts)
        except DrillError as error:
            print(f"FAIL: drill record check: {error}; no evidence written", file=sys.stderr)
            return 1
        for test in TESTS:
            records[test] = json.loads((transcripts / f"{test}.json").read_text(encoding="utf-8"))
    doc = {
        "schema": SCHEMA, "target": "local",
        "commit": commit, "source_tree_dirty": bool(dirty), "source_tree_dirty_paths": dirty,
        "produced_at_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "toolchain": toolchain, "signing_cli": SIGNING_CLI,
        "composition": "two planes named by internal/exec/hybrid/testdata/two-namespace-kind.json: hybrid-control is an in-process mutual-TLS bundle server behind a cuttable link; hybrid-dp is the real toolgw.HTTPBundleSource + toolgw.SignedBundleGuard (the guard the Tool Gateway runs before execute for every privileged call); no kind cluster is created (placeholder images run no tool-gw there)",
        "steps": [{k: v for k, v in s.items() if not k.startswith("_")} for s in steps],
        "drill": {"state_order": ORDER, "summary": summary, "records": records},
        "environments": {"local": "run", "CI": "not_run (no hosted CI)", "staging": "blocked (does not exist)", "hybrid-dp": "blocked (does not exist)"},
        "blocked_by": ["staging environment and a real hybrid-dp/hybrid-control cluster do not exist; the in-cluster operator steps of docs/runbooks/hybrid-disconnect.md are not run",
                       "hosted CI not run"],
        "claim": "development only: the drill proves the data-plane components fail closed while disconnected or presented a stale/unsigned bundle and restore execute only after cosign verify-blob succeeds on a rotated bundle; it claims nothing about staging or a deployed hybrid-dp cluster",
    }
    evidence.parent.mkdir(parents=True, exist_ok=True)
    evidence.write_text(json.dumps(doc, indent=2) + "\n", encoding="utf-8")
    print(f"PASS: hybrid disconnect drill (local; {len(steps)} steps, {len(summary)} records) -- evidence written to {args.evidence}")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
PY
