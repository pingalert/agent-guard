#!/usr/bin/env python3
""" render tests: the scheduled audit-archive jobs and the logical
backup CronJob (templates/ops-jobs.yaml), their Alertmanager route (templates/alertmanager-config.yaml) and the
opsJobs values block.

The jobs are off in every committed values file; ON turns them on with an image digest and both Secret names. Renders
use the pinned helm on PATH and --kube-version 1.37.0; a missing helm fails the
suite, never skips it. Cases that edit values-fragments/audit-archive.yaml (authoritative, read with .Files.Get)
render a temporary chart copy, removed in tearDown. Run:
  python3 -B scripts/helm/ops_jobs_render_test.py
"""
from __future__ import annotations

import importlib.util
import re
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[2]
CHART = ROOT / "deploy" / "helm" / "platform"
FRAGMENT = "values-fragments/audit-archive.yaml"
GUIDE = ROOT / "docs" / "operator" / "audit-archive-jobs.md"
GUIDE_URL = "https://github.com/pingalert/agent-guard/blob/main/docs/operator/audit-archive-jobs.md"
TOPOLOGIES = ("local", "ci", "staging", "prod-saas", "dedicated", "hybrid-control", "hybrid-dp", "airgap")
PROM_RULE_API = "monitoring.coreos.com/v1/PrometheusRule"
IMAGE = "registry.example.invalid/audit-archive@sha256:" + "a" * 64
ON = ["--set", "opsJobs.enabled=true", "--set-string", f"opsJobs.image={IMAGE}", "--set",
      "opsJobs.databaseSecretName=audit-archive-db", "--set", "opsJobs.objectStoreSecretName=audit-archive-objects"]
TIMEOUT = 60  # seconds per render, sized for a loaded machine

JOBS = ("export", "sweep", "verify")
SCHEDULES = {"export": "17 2 * * *", "sweep": "47 2 * * *", "verify": "17 4 * * *"}
DEADLINES = {"export": 10800, "sweep": 3600, "verify": 7200}
SEVERITIES = {"export": "critical", "sweep": "warning", "verify": "critical"}
HOLDS = {"export": "210m", "sweep": "90m", "verify": "150m"}
ENDPOINTS = {"prod-saas": "https://objects.example.invalid", "dedicated": "https://objects.dedicated.example.invalid",
             "hybrid-control": "https://objects.control.example.invalid"}
DSN_FILE = "/var/run/secrets/audit-archive/database-url"
OBJECTS_DIR = "/var/run/secrets/audit-archive-objects"
STORE_ENV = ("AUDIT_ARCHIVE_S3_ENDPOINT", "AUDIT_ARCHIVE_S3_BUCKET", "AUDIT_ARCHIVE_S3_REGION",
             "AUDIT_ARCHIVE_S3_ACCESS_KEY_FILE", "AUDIT_ARCHIVE_S3_SECRET_KEY_FILE")
P0_ROUTE = {"match": {"alertname": "P0GoldenSignalBreach"}, "receiver": "p0-golden-signal-paging", "continue": False}
OPS_ROUTE = {"match": {"alertname": "OpsJobFailure", "severity": "critical"}, "receiver": "p0-golden-signal-paging",
             "continue": False}
FORBIDDEN_LABEL = re.compile(r"tenant|customer|principal|account|org", re.I)

_CACHE: dict[tuple, subprocess.CompletedProcess] = {}


def helm_template(args: list[str], chart: Path = CHART) -> subprocess.CompletedProcess:
    if shutil.which("helm") is None:
        raise AssertionError("helm is not on PATH: a skipped render proves nothing")
    key = (str(chart), tuple(args))
    if chart == CHART and key in _CACHE:
        return _CACHE[key]
    result = subprocess.run(["helm", "template", "platform", str(chart), "--kube-version", "1.37.0", *args],
                            capture_output=True, text=True, timeout=TIMEOUT)
    if chart == CHART:
        _CACHE[key] = result
    return result


def values_args(topology: str, chart: Path = CHART) -> list[str]:
    return ["-f", str(chart / f"values-{topology}.yaml")]


def docs(result: subprocess.CompletedProcess) -> list[dict]:
    return [d for d in yaml.safe_load_all(result.stdout) if isinstance(d, dict)]


def of_kind(objects: list[dict], kind: str, name: str | None = None) -> list[dict]:
    return [o for o in objects if o.get("kind") == kind and (name is None or o["metadata"]["name"] == name)]


def env_of(container: dict) -> dict[str, str]:
    return {e["name"]: e.get("value") for e in container.get("env", [])}


class ChartCopy:
    """A temporary copy of the platform chart whose fragment a negative case edits."""

    def __init__(self) -> None:
        self.tmp = tempfile.mkdtemp(prefix="ar069a-ops-jobs-")
        self.path = Path(self.tmp) / "platform"
        shutil.copytree(CHART, self.path)

    def edit_fragment(self, old: str, new: str) -> None:
        target = self.path / FRAGMENT
        text = target.read_text()
        if text.count(old) != 1:
            raise AssertionError(f"{FRAGMENT}: expected {old!r} exactly once")
        target.write_text(text.replace(old, new))

    def remove(self) -> None:
        shutil.rmtree(self.tmp, ignore_errors=True)


class OpsJobsRenderTest(unittest.TestCase):
    def setUp(self) -> None:
        self.copies: list[ChartCopy] = []

    def tearDown(self) -> None:
        for copy in self.copies:
            copy.remove()

    def render_ok(self, args: list[str], chart: Path = CHART) -> list[dict]:
        result = helm_template(args, chart)
        self.assertEqual(result.returncode, 0, f"helm template {args} failed: {result.stderr}")
        return docs(result)

    def assert_refused(self, args: list[str], message: str, chart: Path = CHART) -> None:
        result = helm_template(args, chart)
        self.assertNotEqual(result.returncode, 0, f"helm template {args} rendered; expected {message!r}")
        self.assertIn(message, result.stderr, f"helm template {args}: {result.stderr}")

    # ---- off everywhere committed ----

    def test_off_in_every_committed_values_file(self) -> None:
        defaults = yaml.safe_load((CHART / "values.yaml").read_text())
        self.assertIs(defaults["opsJobs"]["enabled"], False)
        for topology in TOPOLOGIES:
            for extra in ([], ["--api-versions", PROM_RULE_API]):
                with self.subTest(topology=topology, extra=extra):
                    objects = self.render_ok(values_args(topology) + extra)
                    self.assertEqual(of_kind(objects, "CronJob"), [])
                    self.assertEqual(of_kind(objects, "ServiceAccount", "platform-audit-archive"), [])
                    self.assertEqual(of_kind(objects, "NetworkPolicy", "platform-audit-archive"), [])
                    self.assertEqual(of_kind(objects, "PrometheusRule", "platform-ops-jobs"), [])

    # ---- the CronJobs ----

    def test_cronjobs_pinned(self) -> None:
        fragment = yaml.safe_load((CHART / FRAGMENT).read_text())["auditArchive"]["job"]
        self.assertEqual({"export": fragment["schedule"], "sweep": fragment["sweepSchedule"],
                          "verify": fragment["verifySchedule"]}, SCHEDULES)
        cases = {"prod-saas": [], "dedicated": [], "hybrid-control": ["--set", "opsJobs.objectStoreRegion=eu-west-1"]}
        for topology, extra in cases.items():
            with self.subTest(topology=topology):
                objects = self.render_ok(values_args(topology) + ON + extra)
                self.check_service_account(objects)
                cronjobs = {c["metadata"]["name"]: c for c in of_kind(objects, "CronJob")}
                self.assertEqual(sorted(cronjobs), sorted(f"platform-audit-archive-{j}" for j in JOBS))
                region = "eu-west-1" if topology == "hybrid-control" else None
                for job in JOBS:
                    self.check_cronjob(cronjobs[f"platform-audit-archive-{job}"], job, topology, region)

    def check_service_account(self, objects: list[dict]) -> None:
        accounts = of_kind(objects, "ServiceAccount", "platform-audit-archive")
        self.assertEqual(len(accounts), 1)
        self.assertIs(accounts[0].get("automountServiceAccountToken"), False)

    def check_cronjob(self, cronjob: dict, job: str, topology: str, region: str | None) -> None:
        spec = cronjob["spec"]
        self.assertEqual(spec["schedule"], SCHEDULES[job])
        self.assertEqual(spec["timeZone"], "Etc/UTC")
        self.assertEqual(spec["concurrencyPolicy"], "Forbid")
        self.assertEqual(spec["startingDeadlineSeconds"], 3600)
        self.assertEqual(spec["successfulJobsHistoryLimit"], 3)
        self.assertEqual(spec["failedJobsHistoryLimit"], 3)
        job_spec = spec["jobTemplate"]["spec"]
        self.assertEqual(job_spec["backoffLimit"], 0)
        self.assertEqual(job_spec["activeDeadlineSeconds"], DEADLINES[job])
        self.assertEqual(job_spec["podFailurePolicy"], {"rules": [{"action": "FailJob", "onExitCodes": {
            "containerName": "audit-archive", "operator": "In", "values": [3]}}]})
        pod = job_spec["template"]
        labels = pod["metadata"]["labels"]
        self.assertEqual(labels["app"], "platform-audit-archive")
        self.assertEqual(labels["platform.agentguard.pingalert.io/topology"], topology)
        self.assertIn("app.kubernetes.io/version", labels)
        self.assertEqual([k for k in labels if "tenant" in k.lower()], [])
        pod_spec = pod["spec"]
        self.assertEqual(pod_spec["restartPolicy"], "Never")
        self.assertEqual(pod_spec["serviceAccountName"], "platform-audit-archive")
        self.assertIs(pod_spec["automountServiceAccountToken"], False)
        self.assertEqual(pod_spec["securityContext"], {"runAsNonRoot": True, "runAsUser": 10001,
                                                       "seccompProfile": {"type": "RuntimeDefault"}})
        self.assertEqual(len(pod_spec["containers"]), 1)
        container = pod_spec["containers"][0]
        self.assertEqual(container["name"], "audit-archive")
        self.assertEqual(container["image"], IMAGE)
        self.assertEqual(container["securityContext"], {"allowPrivilegeEscalation": False, "readOnlyRootFilesystem": True,
                                                        "capabilities": {"drop": ["ALL"]}})
        self.assertEqual(container["command"], ["/audit-archive"])
        budget = DEADLINES[job] - 600
        args = [job, "--all-tenants", "--tenant-budget", "15m", "--run-budget", f"{budget}s"]
        if job == "export":
            args += ["--segment-size", "500", "--environment", topology]
        if job == "verify":
            args += ["--lookback", "72h"]
        self.assertEqual(container["args"], args)
        self.assertLess(budget, DEADLINES[job])
        env = env_of(container)
        self.assertEqual(env["AUDIT_ARCHIVE_DATABASE_URL_FILE"], DSN_FILE)
        volumes = {v["name"]: v for v in pod_spec["volumes"]}
        mounts = {m["name"]: m for m in container["volumeMounts"]}
        self.assertEqual(volumes["audit-archive-db"]["secret"], {"secretName": "audit-archive-db",
                                                                 "items": [{"key": "database-url", "path": "database-url"}]})
        self.assertEqual(mounts["audit-archive-db"], {"name": "audit-archive-db", "mountPath": "/var/run/secrets/audit-archive",
                                                      "readOnly": True})
        if job == "sweep":
            self.assertEqual([name for name in env if name in STORE_ENV], [])
            self.assertEqual(sorted(volumes), ["audit-archive-db"])
            self.assertEqual(sorted(mounts), ["audit-archive-db"])
            return
        want_env = {"AUDIT_ARCHIVE_DATABASE_URL_FILE": DSN_FILE, "AUDIT_ARCHIVE_S3_ENDPOINT": ENDPOINTS[topology],
                    "AUDIT_ARCHIVE_S3_BUCKET": "audit-archive",
                    "AUDIT_ARCHIVE_S3_ACCESS_KEY_FILE": f"{OBJECTS_DIR}/access-key",
                    "AUDIT_ARCHIVE_S3_SECRET_KEY_FILE": f"{OBJECTS_DIR}/secret-key"}
        if region:
            want_env["AUDIT_ARCHIVE_S3_REGION"] = region
        if job == "export":  # the Object Lock check's setting; verify only reads and does not check
            want_env["AUDIT_ARCHIVE_OBJECT_LOCK_REQUIRED"] = "true"
        self.assertEqual(env, want_env)
        self.assertEqual(volumes["audit-archive-objects"]["secret"], {"secretName": "audit-archive-objects", "items": [
            {"key": "access-key", "path": "access-key"}, {"key": "secret-key", "path": "secret-key"}]})
        self.assertEqual(mounts["audit-archive-objects"], {"name": "audit-archive-objects", "mountPath": OBJECTS_DIR,
                                                           "readOnly": True})
        self.assertEqual(sorted(volumes), ["audit-archive-db", "audit-archive-objects"])

    # ---- the NetworkPolicy ----

    def test_network_policy(self) -> None:
        objects = self.render_ok(values_args("prod-saas") + ON)
        policies = of_kind(objects, "NetworkPolicy", "platform-audit-archive")
        self.assertEqual(len(policies), 1)
        spec = policies[0]["spec"]
        self.assertEqual(spec["podSelector"], {"matchLabels": {"app": "platform-audit-archive"}})
        self.assertEqual(spec["policyTypes"], ["Ingress", "Egress"])
        self.assertNotIn("ingress", spec)
        egress = spec["egress"]
        self.assertEqual(len(egress), 3)
        for rule in egress:
            self.assertTrue(rule.get("to"), f"egress rule without explicit peers: {rule}")
        self.assertEqual(egress[0]["to"], [{"namespaceSelector": {"matchLabels": {"kubernetes.io/metadata.name": "kube-system"}}}])
        self.assertEqual(egress[0]["ports"], [{"port": 53, "protocol": "UDP"}, {"port": 53, "protocol": "TCP"}])
        self.assertEqual(egress[1]["ports"], [{"port": 5432, "protocol": "TCP"}])
        self.assertEqual(egress[2]["ports"], [{"port": 443, "protocol": "TCP"}])

    # ---- alerts and the Alertmanager route ----

    def test_alert_rules(self) -> None:
        self.assertTrue(GUIDE.is_file(), f"{GUIDE} is missing")
        objects = self.render_ok(values_args("prod-saas") + ON + ["--api-versions", PROM_RULE_API])
        rules_objects = of_kind(objects, "PrometheusRule", "platform-ops-jobs")
        self.assertEqual(len(rules_objects), 1)
        groups = rules_objects[0]["spec"]["groups"]
        self.assertEqual([g["name"] for g in groups], ["platform-ops-jobs"])
        rules = groups[0]["rules"]
        self.assertEqual(len(rules), 9)
        by_signal = {}
        for rule in rules:
            self.assertEqual(rule["alert"], "OpsJobFailure")
            self.assertEqual(sorted(rule["labels"]), ["service", "severity", "signal"])
            self.assertEqual([k for k in rule["labels"] if FORBIDDEN_LABEL.search(k)], [])
            self.assertEqual(rule["labels"]["service"], "audit-archive")
            self.assertEqual(rule["annotations"]["runbook_url"], GUIDE_URL)
            by_signal[rule["labels"]["signal"]] = rule
        for job in JOBS:
            series = f'{{namespace="default",cronjob="platform-audit-archive-{job}"}}'
            want = {
                f"{job}_success_age": (f"time() - max(kube_cronjob_status_last_successful_time{series}) > 172800", "10m"),
                f"{job}_success_missing": (f"absent(kube_cronjob_status_last_successful_time{series})", "48h"),
                f"{job}_last_run_failed": (f"max(kube_cronjob_status_last_schedule_time{series}) > "
                                           f"(max(kube_cronjob_status_last_successful_time{series}) or vector(0))", HOLDS[job]),
            }
            for signal, (expr, hold) in want.items():
                with self.subTest(signal=signal):
                    rule = by_signal[signal]
                    self.assertEqual(rule["expr"], expr)
                    self.assertEqual(rule["for"], hold)
                    self.assertEqual(rule["labels"]["severity"], SEVERITIES[job])
        without_crd = self.render_ok(values_args("prod-saas") + ON)
        self.assertEqual(of_kind(without_crd, "PrometheusRule", "platform-ops-jobs"), [])

        for topology in ("prod-saas", "staging"):
            with self.subTest(alertmanager=topology):
                self.assertEqual(self.alertmanager_routes(values_args(topology) + ON), [P0_ROUTE, OPS_ROUTE])
                self.assertEqual(self.alertmanager_routes(values_args(topology)), [P0_ROUTE])

    def alertmanager_routes(self, args: list[str]) -> list[dict]:
        maps = of_kind(self.render_ok(args), "ConfigMap", "platform-alertmanager-config")
        self.assertEqual(len(maps), 1)
        config = yaml.safe_load(maps[0]["data"]["alertmanager.yaml"])
        return config["route"]["routes"]

    # ---- refusals ----

    def test_refusals(self) -> None:
        for topology in ("hybrid-dp", "airgap", "local"):
            with self.subTest(topology=topology):
                self.assert_refused(values_args(topology) + ON, "refused in topology")
        staging = values_args("staging") + ON
        self.assert_refused(staging + ["--set", "postgres.enabled=true"], "postgres.enabled")
        self.assert_refused(staging + ["--set", "objectStore.endpoint=http://objects.example.invalid"], "https://")
        self.assert_refused(staging + ["--set-string", "opsJobs.image=registry.example.invalid/a:1"],
                            "does not match pattern '^[a-zA-Z0-9._:/-]+@sha256:[a-f0-9]{64}$'")
        for name in ("databaseSecretName", "objectStoreSecretName"):
            with self.subTest(missing=name):
                self.assert_refused(staging + ["--set", f"opsJobs.{name}="], f"/opsJobs/{name}': minLength")
        fragment_cases = [
            ('sweepSchedule: "47 2 * * *"', 'sweepSchedule: "*/30 * * * *"', "must be daily"),
            ('verifySchedule: "17 4 * * *"', 'verifySchedule: "17 4 * * 1"', "must be daily"),
            ("    verifyLookbackDays: 3\n", "", "auditArchive.job.verifyLookbackDays is required"),
        ]
        for old, new, message in fragment_cases:
            with self.subTest(fragment=new or "no verifyLookbackDays"):
                copy = ChartCopy()
                self.copies.append(copy)
                copy.edit_fragment(old, new)
                self.assert_refused(values_args("staging", copy.path) + ON, message, copy.path)

    # ----: the Object Lock setting and the segment-sweep CronJob ----

    SWEEP_ON = ["--set", "opsJobs.objectStoreSweepSecretName=audit-archive-sweep-objects"]

    def test_segment_sweep_off_without_its_secret(self) -> None:
        objects = self.render_ok(values_args("prod-saas") + ON)
        self.assertEqual(of_kind(objects, "CronJob", "platform-audit-archive-segment-sweep"), [])
        self.assertEqual(len(of_kind(objects, "CronJob")), 3)

    def test_segment_sweep_cronjob(self) -> None:
        objects = self.render_ok(values_args("prod-saas") + ON + self.SWEEP_ON + ["--api-versions", PROM_RULE_API])
        cronjobs = of_kind(objects, "CronJob", "platform-audit-archive-segment-sweep")
        self.assertEqual(len(cronjobs), 1)
        spec = cronjobs[0]["spec"]
        self.assertEqual(spec["schedule"], "17 3 * * *")
        job_spec = spec["jobTemplate"]["spec"]
        self.assertEqual(job_spec["activeDeadlineSeconds"], 3600)
        container = job_spec["template"]["spec"]["containers"][0]
        self.assertEqual(container["args"], ["segment-sweep", "--all-tenants", "--tenant-budget", "15m", "--run-budget", "3000s"])
        env = env_of(container)
        self.assertEqual(env["AUDIT_ARCHIVE_OBJECT_LOCK_REQUIRED"], "true")
        self.assertEqual(env["AUDIT_ARCHIVE_S3_BUCKET"], "audit-archive")
        volumes = {v["name"]: v for v in job_spec["template"]["spec"]["volumes"]}
        self.assertEqual(volumes["audit-archive-objects"]["secret"]["secretName"], "audit-archive-sweep-objects")
        # The export and verify key stays the one without delete.
        for name in ("export", "verify"):
            other = of_kind(objects, "CronJob", f"platform-audit-archive-{name}")[0]
            secret = {v["name"]: v for v in other["spec"]["jobTemplate"]["spec"]["template"]["spec"]["volumes"]}
            self.assertEqual(secret["audit-archive-objects"]["secret"]["secretName"], "audit-archive-objects")
        rules = of_kind(objects, "PrometheusRule", "platform-ops-jobs")[0]["spec"]["groups"][0]["rules"]
        signals = {r["labels"]["signal"]: r["labels"]["severity"] for r in rules}
        self.assertEqual(signals["segment-sweep_last_run_failed"], "warning")
        self.assertEqual(len(rules), 12)

    # the Object Lock requirement is per environment, opsJobs.objectLockRequired; the fragment no
    # longer holds it.
    OPS_TOPOLOGIES = ("staging", "prod-saas", "dedicated", "hybrid-control")

    def test_object_lock_setting_is_per_environment(self) -> None:
        self.assertNotIn("objectLockRequired", yaml.safe_load((CHART / FRAGMENT).read_text())["auditArchive"]["objectStore"])
        for extra, want in (([], "true"), (["--set", "opsJobs.objectLockRequired=false"], "false")):
            with self.subTest(extra=extra):
                objects = self.render_ok(values_args("prod-saas") + ON + self.SWEEP_ON + extra)
                for name in ("export", "segment-sweep"):
                    container = of_kind(objects, "CronJob", f"platform-audit-archive-{name}")[0]["spec"]["jobTemplate"]["spec"]["template"]["spec"]["containers"][0]
                    self.assertEqual(env_of(container)["AUDIT_ARCHIVE_OBJECT_LOCK_REQUIRED"], want)
                verify = of_kind(objects, "CronJob", "platform-audit-archive-verify")[0]["spec"]["jobTemplate"]["spec"]["template"]["spec"]["containers"][0]
                self.assertNotIn("AUDIT_ARCHIVE_OBJECT_LOCK_REQUIRED", env_of(verify))

    def test_object_lock_setting_stated_per_environment(self) -> None:
        # Every committed values file whose topology may enable opsJobs states the setting, true (each of their
        # object stores is an external https S3 endpoint, not the local MinIO); the others never render the jobs.
        self.assertIs(yaml.safe_load((CHART / "values.yaml").read_text())["opsJobs"].get("objectLockRequired"), True)
        for topology in TOPOLOGIES:
            with self.subTest(topology=topology):
                ops = (yaml.safe_load((CHART / f"values-{topology}.yaml").read_text()) or {}).get("opsJobs") or {}
                if topology in self.OPS_TOPOLOGIES:
                    self.assertIs(ops.get("objectLockRequired"), True)
                else:
                    self.assertNotIn("objectLockRequired", ops)
                    self.assert_refused(values_args(topology) + ON, "refused in topology")

    def test_object_lock_setting_refuses_a_string(self) -> None:
        for value in ("false", "true"):
            with self.subTest(value=value):
                self.assert_refused(values_args("prod-saas") + ON + ["--set-string", f"opsJobs.objectLockRequired={value}"],
                                    "at '/opsJobs/objectLockRequired': got string, want boolean")

    def test_segment_sweep_refusals(self) -> None:
        copy = ChartCopy()
        self.copies.append(copy)
        copy.edit_fragment('    segmentSweepSchedule: "17 3 * * *"\n', '    segmentSweepSchedule: "*/30 * * * *"\n')
        self.assert_refused(values_args("staging", copy.path) + ON + self.SWEEP_ON, "must be daily", copy.path)
        copy2 = ChartCopy()
        self.copies.append(copy2)
        copy2.edit_fragment('    segmentSweepSchedule: "17 3 * * *"\n', "")
        self.assert_refused(values_args("staging", copy2.path) + ON + self.SWEEP_ON, "segmentSweepSchedule is required", copy2.path)

    def test_fragment_is_authoritative(self) -> None:
        # The schema requires auditArchive.enabled whenever an operator value sets auditArchive at all.
        objects = self.render_ok(values_args("staging") + ON + ["--set", "auditArchive.enabled=false",
                                                                 "--set", "auditArchive.job.schedule=5 1 * * *"])
        export = of_kind(objects, "CronJob", "platform-audit-archive-export")
        self.assertEqual(len(export), 1)
        self.assertEqual(export[0]["spec"]["schedule"], "17 2 * * *")


# ----: the logical backup CronJob ----

RUNBOOK = ROOT / "docs" / "runbooks" / "recovery.md"
RUNBOOK_URL = "https://github.com/pingalert/agent-guard/blob/main/docs/runbooks/recovery.md"
IMAGES_LOCK = ROOT / "deploy" / "images.lock"
BACKUP_ON = ["--set", "opsJobs.backup.enabled=true", "--set", "opsJobs.backup.databaseSecretName=platform-backup-db",
             "--set", "opsJobs.backup.claimName=platform-backups"]
BACKUP = "platform-postgres-backup"
# Per approved RPO (seconds): schedule, activeDeadlineSeconds, startingDeadlineSeconds, the last-run-failed hold.
BACKUP_TIMING = {3600: ("7 * * * *", 2700, 600, "60m"), 86400: ("7 1 * * *", 10800, 3600, "210m")}
BACKUP_TOPOLOGIES = ("staging", "prod-saas", "dedicated", "hybrid-control")
BACKUP_DIR = "/var/lib/platform-backup"
BACKUP_DSN_DIR = "/var/run/secrets/postgres-backup"
# Script lines pinned verbatim: the DSN and password handling, TLS, the connection bound, the lock, the dumps, the
# flush before the rename and the OK line (the integration test runs the script; these hold what it cannot see).
BACKUP_SCRIPT_LINES = (
    "set -eu",
    'dsn=$(cat "$PG_BACKUP_DATABASE_URL_FILE")',
    "probe=$(printf '%s' \"$dsn\" | tr -d '[:space:]')",
    'case "$probe" in *password=*|*://*:*@*) echo "postgres-backup: database-url must not hold the password (Secret key '
    'password)" >&2; exit 1;; esac',
    'PGPASSWORD=$(cat "$PG_BACKUP_PASSWORD_FILE"); export PGPASSWORD',
    "export PGSSLMODE=verify-full",
    "export PGCONNECT_TIMEOUT=10",
    'exec 9>"$root/.lock"',
    'pg_dumpall --dbname="$dsn" --globals-only --no-role-passwords --file="$work/globals.sql"',
    'pg_dump --dbname="$dsn" --format=custom --file="$work/platform.dump"',
    "sync",
    'mv -T -- "$work" "$root/$stamp"',
    'echo "postgres-backup: OK $stamp"',
)


def runbook_rpo() -> dict[str, int]:
    """The approved RPO per topology, from the schema block of docs/runbooks/recovery.md (validate_manifest.py)."""
    spec = importlib.util.spec_from_file_location("validate_manifest", ROOT / "scripts" / "dr" / "validate_manifest.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return {name: target["rpo_s"] for name, target in module.load_schema(RUNBOOK)["topologies"].items()}


class PostgresBackupRenderTest(unittest.TestCase):
    render_ok = OpsJobsRenderTest.render_ok
    assert_refused = OpsJobsRenderTest.assert_refused
    alertmanager_routes = OpsJobsRenderTest.alertmanager_routes

    def test_backup_off_in_every_committed_values_file(self) -> None:
        defaults = yaml.safe_load((CHART / "values.yaml").read_text())
        self.assertEqual(defaults["opsJobs"]["backup"], {"enabled": False, "databaseSecretName": "", "claimName": "",
                                                         "keep": 48})
        for topology in TOPOLOGIES:
            for extra in ([], ["--api-versions", PROM_RULE_API]):
                with self.subTest(topology=topology, extra=extra):
                    objects = self.render_ok(values_args(topology) + extra)
                    self.assertEqual([o for o in objects if o["metadata"].get("name") == BACKUP], [])

    def test_backup_schedule_follows_rpo(self) -> None:
        rpo = runbook_rpo()
        # Every topology with an approved RPO runs the backup, except hybrid-dp (its RPO covers data-plane payloads).
        self.assertEqual(sorted(set(rpo) - {"hybrid-dp"}), sorted(BACKUP_TOPOLOGIES))
        for topology in BACKUP_TOPOLOGIES:
            with self.subTest(topology=topology):
                schedule, deadline, start, _ = BACKUP_TIMING[rpo[topology]]
                cronjobs = of_kind(self.render_ok(values_args(topology) + BACKUP_ON), "CronJob", BACKUP)
                self.assertEqual(len(cronjobs), 1)
                spec = cronjobs[0]["spec"]
                self.assertEqual(spec["schedule"], schedule)
                self.assertEqual(spec["startingDeadlineSeconds"], start)
                self.assertEqual(spec["jobTemplate"]["spec"]["activeDeadlineSeconds"], deadline)
                self.assertLess(deadline + start, rpo[topology])

    def test_backup_cronjob_pinned(self) -> None:
        objects = self.render_ok(values_args("prod-saas") + BACKUP_ON + ["--set", "opsJobs.backup.keep=5"])
        accounts = of_kind(objects, "ServiceAccount", BACKUP)
        self.assertEqual(len(accounts), 1)
        self.assertIs(accounts[0].get("automountServiceAccountToken"), False)
        cronjobs = of_kind(objects, "CronJob", BACKUP)
        self.assertEqual(len(cronjobs), 1)
        spec = cronjobs[0]["spec"]
        self.assertEqual(spec["timeZone"], "Etc/UTC")
        self.assertEqual(spec["concurrencyPolicy"], "Forbid")
        self.assertEqual(spec["successfulJobsHistoryLimit"], 3)
        self.assertEqual(spec["failedJobsHistoryLimit"], 3)
        job_spec = spec["jobTemplate"]["spec"]
        self.assertEqual(job_spec["backoffLimit"], 0)
        pod = job_spec["template"]
        labels = pod["metadata"]["labels"]
        self.assertEqual(labels["app"], BACKUP)
        self.assertEqual(labels["platform.agentguard.pingalert.io/topology"], "prod-saas")
        pod_spec = pod["spec"]
        self.assertEqual(pod_spec["restartPolicy"], "Never")
        self.assertEqual(pod_spec["serviceAccountName"], BACKUP)
        self.assertIs(pod_spec["automountServiceAccountToken"], False)
        self.assertEqual(pod_spec["securityContext"], {"runAsNonRoot": True, "runAsUser": 999, "runAsGroup": 999,
                                                       "fsGroup": 999, "fsGroupChangePolicy": "OnRootMismatch",
                                                       "seccompProfile": {"type": "RuntimeDefault"}})
        self.assertEqual(len(pod_spec["containers"]), 1)
        container = pod_spec["containers"][0]
        pinned = yaml.safe_load((CHART / "values.yaml").read_text())["postgres"]["image"]
        self.assertRegex(pinned, r"^docker\.io/library/postgres:18\.6@sha256:[a-f0-9]{64}$")
        self.assertIn(f"PostgreSQL {pinned}", IMAGES_LOCK.read_text().splitlines())
        self.assertEqual(container["image"], pinned)
        self.assertEqual(container["command"], ["/bin/sh", "-c"])
        self.assertEqual(len(container["args"]), 1)
        script = container["args"][0]
        lines = script.splitlines()
        for line in BACKUP_SCRIPT_LINES:
            self.assertIn(line, lines)
        self.assertNotIn("set -x", script)
        self.assertEqual([line for line in lines if re.search(r"echo [^;]*\$\{?(dsn|PGPASSWORD)\b", line)], [])
        self.assertEqual(container["securityContext"], {"allowPrivilegeEscalation": False, "readOnlyRootFilesystem": True,
                                                        "capabilities": {"drop": ["ALL"]}})
        self.assertEqual(env_of(container), {"PG_BACKUP_DIR": BACKUP_DIR,
                                             "PG_BACKUP_DATABASE_URL_FILE": f"{BACKUP_DSN_DIR}/database-url",
                                             "PG_BACKUP_PASSWORD_FILE": f"{BACKUP_DSN_DIR}/password",
                                             "PG_BACKUP_KEEP": "5"})
        self.assertEqual(container["volumeMounts"], [
            {"name": "backups", "mountPath": BACKUP_DIR},
            {"name": "credentials", "mountPath": BACKUP_DSN_DIR, "readOnly": True},
            {"name": "tmp", "mountPath": "/tmp"}])
        secret = {"name": "platform-backup-db", "items": [{"key": "database-url", "path": "database-url"},
                                                          {"key": "password", "path": "password"}]}
        ca = {"name": "platform-backup-db", "optional": True, "items": [{"key": "ca.crt", "path": "ca.crt"}]}
        self.assertEqual(pod_spec["volumes"], [
            {"name": "backups", "persistentVolumeClaim": {"claimName": "platform-backups"}},
            {"name": "credentials", "projected": {"defaultMode": 0o440, "sources": [{"secret": secret}, {"secret": ca}]}},
            {"name": "tmp", "emptyDir": {"sizeLimit": "64Mi"}}])
        self.assertEqual(sorted(container["resources"]), ["limits", "requests"])

    def test_backup_network_policy(self) -> None:
        policies = of_kind(self.render_ok(values_args("dedicated") + BACKUP_ON), "NetworkPolicy", BACKUP)
        self.assertEqual(len(policies), 1)
        spec = policies[0]["spec"]
        self.assertEqual(spec["podSelector"], {"matchLabels": {"app": BACKUP}})
        self.assertEqual(spec["policyTypes"], ["Ingress", "Egress"])
        self.assertNotIn("ingress", spec)
        egress = spec["egress"]
        self.assertEqual(len(egress), 2)
        self.assertEqual(egress[0]["to"], [{"namespaceSelector": {"matchLabels": {"kubernetes.io/metadata.name": "kube-system"}}}])
        self.assertEqual(egress[0]["ports"], [{"port": 53, "protocol": "UDP"}, {"port": 53, "protocol": "TCP"}])
        self.assertEqual(egress[1]["ports"], [{"port": 5432, "protocol": "TCP"}])
        self.assertTrue(egress[1].get("to"))

    def test_backup_alert_rules(self) -> None:
        self.assertTrue(RUNBOOK.is_file(), f"{RUNBOOK} is missing")
        rpo = runbook_rpo()
        series = f'{{namespace="default",cronjob="{BACKUP}"}}'
        for topology in ("prod-saas", "staging"):
            with self.subTest(topology=topology):
                objects = self.render_ok(values_args(topology) + BACKUP_ON + ["--api-versions", PROM_RULE_API])
                self.assertEqual(of_kind(objects, "PrometheusRule", "platform-ops-jobs"), [])
                rule_objects = of_kind(objects, "PrometheusRule", BACKUP)
                self.assertEqual(len(rule_objects), 1)
                groups = rule_objects[0]["spec"]["groups"]
                self.assertEqual([g["name"] for g in groups], [BACKUP])
                rules = groups[0]["rules"]
                self.assertEqual(len(rules), 3)
                two = 2 * rpo[topology]
                want = {
                    "backup_success_age": (f"time() - max(kube_cronjob_status_last_successful_time{series}) > {two}", "10m"),
                    "backup_success_missing": (f"absent(kube_cronjob_status_last_successful_time{series})", f"{two // 60}m"),
                    "backup_last_run_failed": (f"max(kube_cronjob_status_last_schedule_time{series}) > "
                                               f"(max(kube_cronjob_status_last_successful_time{series}) or vector(0))",
                                               BACKUP_TIMING[rpo[topology]][3]),
                }
                got = {}
                for rule in rules:
                    self.assertEqual(rule["alert"], "OpsJobFailure")
                    self.assertEqual(sorted(rule["labels"]), ["service", "severity", "signal"])
                    self.assertEqual([k for k in rule["labels"] if FORBIDDEN_LABEL.search(k)], [])
                    self.assertEqual(rule["labels"]["service"], "postgres-backup")
                    self.assertEqual(rule["labels"]["severity"], "critical")
                    self.assertEqual(rule["annotations"]["runbook_url"], RUNBOOK_URL)
                    got[rule["labels"]["signal"]] = (rule["expr"], rule["for"])
                self.assertEqual(got, want)
                self.assertEqual(self.alertmanager_routes(values_args(topology) + BACKUP_ON), [P0_ROUTE, OPS_ROUTE])
        without_crd = self.render_ok(values_args("prod-saas") + BACKUP_ON)
        self.assertEqual(of_kind(without_crd, "PrometheusRule", BACKUP), [])

    def test_backup_independent_of_archive(self) -> None:
        both = self.render_ok(values_args("prod-saas") + ON + BACKUP_ON)
        self.assertEqual(sorted(c["metadata"]["name"] for c in of_kind(both, "CronJob")),
                         sorted([f"platform-audit-archive-{j}" for j in JOBS] + [BACKUP]))
        alone = self.render_ok(values_args("prod-saas") + BACKUP_ON)
        self.assertEqual([c["metadata"]["name"] for c in of_kind(alone, "CronJob")], [BACKUP])
        self.assertEqual(of_kind(alone, "ServiceAccount", "platform-audit-archive"), [])

    def test_backup_refusals(self) -> None:
        for topology in ("hybrid-dp", "airgap", "local", "ci"):
            with self.subTest(topology=topology):
                self.assert_refused(values_args(topology) + BACKUP_ON,
                                    f"opsJobs.backup.enabled is refused in topology {topology}")
        staging = values_args("staging") + BACKUP_ON
        self.assert_refused(staging + ["--set", "postgres.enabled=true"], "opsJobs.backup.enabled is refused with postgres.enabled")
        for name in ("databaseSecretName", "claimName"):
            with self.subTest(missing=name):
                self.assert_refused(staging + ["--set", f"opsJobs.backup.{name}="], f"/opsJobs/backup/{name}': minLength")
        self.assert_refused(staging + ["--set", "opsJobs.backup.keep=1"], "/opsJobs/backup/keep': minimum")
        self.assert_refused(staging + ["--set", "opsJobs.backup.schedule=0 0 * * *"], "additional properties 'schedule' not allowed")


if __name__ == "__main__":
    unittest.main()
