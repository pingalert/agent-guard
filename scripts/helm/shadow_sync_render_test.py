#!/usr/bin/env python3
""" render tests: the scheduled shadow-agent discovery CronJob (templates/shadow-inventory-cron.yaml),
its alert rules, the opsJobs.shadowSync values block, and control-api's shadow connector settings (O-4:
the allow-list, the credential Secret and https egress, templates/_shadow.tpl).

The job is off in every committed values file; ON turns on the three switches (modules.governance, agp.shadow and
agp.shadow.cron) and supplies what the job needs. Renders use the pinned helm on PATH
and --kube-version 1.37.0; a missing helm fails the suite, never skips it. Cases that edit a chart fragment render a
temporary copy of the chart, removed in tearDown. Run:
  python3 -B scripts/helm/shadow_sync_render_test.py
"""
from __future__ import annotations

import json
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[2]
CHART = ROOT / "deploy" / "helm" / "platform"
GUIDE = ROOT / "docs" / "operator" / "shadow-inventory.md"
GUIDE_URL = "https://github.com/pingalert/agent-guard/blob/main/docs/operator/shadow-inventory.md"
TOPOLOGIES = ("local", "ci", "staging", "prod-saas", "dedicated", "hybrid-control", "hybrid-dp", "airgap")
ALLOWED = ("staging", "prod-saas", "dedicated", "hybrid-control")
PROM_RULE_API = "monitoring.coreos.com/v1/PrometheusRule"
IMAGE = "registry.example.invalid/shadow-sync@sha256:" + "a" * 64
PRINCIPAL = "01999999-0000-7000-8000-0000000001aa"
HOST = "inventory.example.invalid:443"
AUTH_DIR = "/var/run/secrets/shadow-connectors"
SWITCHES = [("--set", "modules.governance.enabled=true"), ("--set", "agp.shadow.enabled=true"), ("--set", "agp.shadow.cron.enabled=true")]
SAAS = [("--set", "agp.shadow.saas_inventory.enabled=true"), ("--set", f"agp.shadow.saas_inventory.egress_allowed_hosts={{{HOST}}}"),
        ("--set", "agp.shadow.saas_inventory.auth_secret_name=shadow-auth")]
NEEDS = SAAS + [("--set-string", f"opsJobs.shadowSync.image={IMAGE}"), ("--set", "opsJobs.shadowSync.databaseSecretName=shadow-db"),
                ("--set", f"opsJobs.shadowSync.principalId={PRINCIPAL}")]


def on(without: tuple[str, ...] = ()) -> list[str]:
    """The switches and what the job needs, each (flag, value) pair kept unless its value starts with a name in without."""
    return [x for pair in SWITCHES + NEEDS if not pair[1].startswith(without) for x in pair]


def flags(pairs: list[tuple[str, str]]) -> list[str]:
    return [x for pair in pairs for x in pair]


ON = on()
TIMEOUT = 60  # seconds per render, sized for a loaded machine
ENV_NAMES = ["SHADOW_SYNC_DATABASE_URL_FILE", "SHADOW_SYNC_AUTH_DIR", "SHADOW_SYNC_EGRESS_ALLOWED_HOSTS", "SHADOW_SYNC_PRINCIPAL_ID",
             "SHADOW_SYNC_ENVIRONMENT", "SHADOW_SYNC_SCHEDULE", "PLATFORM_ENTITLEMENTS_FILE"]
NAMES = ("platform-shadow-sync", "platform-shadow-sync-entitlements")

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


def values_args(topology: str) -> list[str]:
    return ["-f", str(CHART / f"values-{topology}.yaml")]


def docs(result: subprocess.CompletedProcess) -> list[dict]:
    return [d for d in yaml.safe_load_all(result.stdout) if isinstance(d, dict)]


def mine(objects: list[dict]) -> list[dict]:
    return [o for o in objects if o.get("metadata", {}).get("name") in NAMES or o.get("kind") == "CronJob" and "shadow" in o["metadata"]["name"]
            or o.get("kind") == "PrometheusRule" and o["metadata"]["name"] == "platform-shadow-sync"]


def one(objects: list[dict], kind: str, name: str) -> dict:
    found = [o for o in objects if o.get("kind") == kind and o["metadata"]["name"] == name]
    assert len(found) == 1, f"{kind} {name}: {len(found)} found"
    return found[0]


def control_api(objects: list[dict]) -> tuple[dict, dict, list[dict], list[dict]]:
    """control-api's container env, volumes by name, mounts and NetworkPolicy egress rules."""
    pod = one(objects, "Deployment", "control-api")["spec"]["template"]["spec"]
    (container,) = [c for c in pod["containers"] if c["name"] == "control-api"]
    env = {e["name"]: e.get("value") for e in container.get("env", [])}
    volumes = {v["name"]: v for v in pod.get("volumes", [])}
    egress = one(objects, "NetworkPolicy", "control-api")["spec"]["egress"]
    return env, volumes, container.get("volumeMounts", []), egress


class ChartCopy:
    def __init__(self) -> None:
        self.tmp = tempfile.mkdtemp(prefix="ah0194-shadow-sync-")
        self.path = Path(self.tmp) / "platform"
        shutil.copytree(CHART, self.path)

    def edit(self, rel: str, old: str, new: str) -> None:
        target = self.path / rel
        text = target.read_text()
        if text.count(old) != 1:
            raise AssertionError(f"{rel}: expected {old!r} exactly once")
        target.write_text(text.replace(old, new))

    def remove(self) -> None:
        shutil.rmtree(self.tmp, ignore_errors=True)


class ShadowSyncRenderTest(unittest.TestCase):
    def setUp(self) -> None:
        self.copies: list[ChartCopy] = []

    def tearDown(self) -> None:
        for copy in self.copies:
            copy.remove()

    def render_ok(self, args: list[str], chart: Path = CHART) -> list[dict]:
        result = helm_template(args, chart)
        self.assertEqual(result.returncode, 0, f"helm template {args} failed: {result.stderr}")
        return docs(result)

    def assert_refused(self, args: list[str], message: str) -> None:
        result = helm_template(args)
        self.assertNotEqual(result.returncode, 0, f"helm template {args} rendered; expected {message!r}")
        self.assertIn(message, result.stderr, f"helm template {args}: {result.stderr}")

    # ---- off everywhere committed ----

    def test_off_in_every_committed_values_file(self) -> None:
        defaults = yaml.safe_load((CHART / "values.yaml").read_text())
        self.assertEqual(defaults["opsJobs"]["shadowSync"], {"image": "", "databaseSecretName": "", "principalId": ""})
        fragment = yaml.safe_load((CHART / "values-fragments" / "shadow.yaml").read_text())
        self.assertIs(fragment["agp"]["shadow"]["enabled"], False)
        self.assertIs(fragment["agp"]["shadow"]["cron"]["enabled"], False)
        saas = yaml.safe_load((CHART / "values-fragments" / "saas-inventory.yaml").read_text())["agp"]["shadow"]["saas_inventory"]
        self.assertEqual((saas["enabled"], saas["egress_allowed_hosts"], saas["auth_secret_name"]), (False, [], ""))
        for topology in TOPOLOGIES:
            committed = yaml.safe_load((CHART / f"values-{topology}.yaml").read_text()) or {}
            self.assertNotIn("agp", committed, f"values-{topology}.yaml sets agp: the job must stay off in every committed values file")
            self.assertEqual(committed.get("opsJobs", {}).get("shadowSync", {}), {}, f"values-{topology}.yaml configures the job")
            for extra in ([], ["--api-versions", PROM_RULE_API]):
                with self.subTest(topology=topology, extra=extra):
                    objects = self.render_ok(values_args(topology) + extra)
                    self.assertEqual(mine(objects), [])
                    workloads = yaml.safe_dump([o for o in objects if o.get("kind") != "ConfigMap"])  # the fragments' comments name the settings
                    self.assertNotIn("CONTROL_API_SHADOW_", workloads)
                    self.assertNotIn("shadow-connectors-auth", workloads)

    def test_all_three_switches_are_needed(self) -> None:
        for off in ("modules.governance.enabled", "agp.shadow.enabled", "agp.shadow.cron.enabled"):
            with self.subTest(off=off):
                args = values_args("dedicated") + on((off,)) + ["--set", f"{off}=false"]
                self.assertEqual(mine(self.render_ok(args)), [])

    # ---- the CronJob ----

    def test_cronjob_pinned(self) -> None:
        for topology in ALLOWED:
            with self.subTest(topology=topology):
                objects = self.render_ok(values_args(topology) + ON)
                job = one(objects, "CronJob", "platform-shadow-sync")
                spec = job["spec"]
                self.assertEqual((spec["schedule"], spec["timeZone"], spec["concurrencyPolicy"]), ("17 */6 * * *", "Etc/UTC", "Forbid"))
                self.assertEqual(spec["startingDeadlineSeconds"], 1800)
                run = spec["jobTemplate"]["spec"]
                self.assertEqual((run["backoffLimit"], run["activeDeadlineSeconds"]), (0, 3600))
                pod = run["template"]["spec"]
                self.assertIs(pod["automountServiceAccountToken"], False)
                self.assertEqual(pod["restartPolicy"], "Never")
                self.assertEqual(pod["serviceAccountName"], "platform-shadow-sync")
                self.assertIs(one(objects, "ServiceAccount", "platform-shadow-sync")["automountServiceAccountToken"], False)
                self.assertIs(pod["securityContext"]["runAsNonRoot"], True)
                (container,) = pod["containers"]
                self.assertEqual((container["image"], container["command"], container["args"]), (IMAGE, ["/shadow-sync"], ["--run-budget", "3000s"]))
                self.assertIs(container["securityContext"]["readOnlyRootFilesystem"], True)
                self.assertIs(container["securityContext"]["allowPrivilegeEscalation"], False)
                env = {e["name"]: e.get("value") for e in container["env"]}
                self.assertEqual(sorted(env), sorted(ENV_NAMES))
                self.assertEqual((env["SHADOW_SYNC_EGRESS_ALLOWED_HOSTS"], env["SHADOW_SYNC_AUTH_DIR"]), (HOST, AUTH_DIR))
                self.assertEqual((env["SHADOW_SYNC_PRINCIPAL_ID"], env["SHADOW_SYNC_ENVIRONMENT"], env["SHADOW_SYNC_SCHEDULE"]),
                                 (PRINCIPAL, topology, "17 */6 * * *"))
                volumes = {v["name"]: v for v in pod["volumes"]}
                self.assertEqual(sorted(volumes), ["shadow-connectors-auth", "shadow-sync-db", "shadow-sync-entitlements"])
                self.assertEqual(volumes["shadow-sync-db"]["secret"], {"secretName": "shadow-db", "items": [{"key": "database-url", "path": "database-url"}]})
                self.assertEqual(volumes["shadow-connectors-auth"]["secret"], {"secretName": "shadow-auth"})
                self.assertEqual(volumes["shadow-sync-entitlements"]["configMap"], {"name": "platform-shadow-sync-entitlements"})
                mounts = {m["name"]: m for m in container["volumeMounts"]}
                self.assertEqual(mounts["shadow-connectors-auth"]["mountPath"], AUTH_DIR)
                for mount in container["volumeMounts"]:
                    self.assertIs(mount["readOnly"], True)
                entitlements = one(objects, "ConfigMap", "platform-shadow-sync-entitlements")
                self.assertEqual(json.loads(entitlements["data"]["entitlements.json"]),
                                 {"agp.core": "enabled", "agp.shadow": "enabled", "agp.shadow.saas_inventory": "enabled"})

    def test_network_policy(self) -> None:
        policy = one(self.render_ok(values_args("dedicated") + ON), "NetworkPolicy", "platform-shadow-sync")["spec"]
        self.assertEqual(policy["policyTypes"], ["Ingress", "Egress"])
        self.assertNotIn("ingress", policy)
        ports = sorted(p["port"] for rule in policy["egress"] for p in rule["ports"])
        self.assertEqual(ports, [53, 53, 443, 5432])

    # ---- control-api (O-4) ----

    def test_control_api_shadow_settings(self) -> None:
        base = values_args("dedicated") + flags(SWITCHES[:2])
        https = [{"port": 443, "protocol": "TCP"}]
        env, volumes, mounts, egress = control_api(self.render_ok(base + flags(SAAS)))
        self.assertEqual((env["CONTROL_API_SHADOW_EGRESS_ALLOWED_HOSTS"], env["CONTROL_API_SHADOW_AUTH_DIR"]), (HOST, AUTH_DIR))
        self.assertEqual(volumes["shadow-connectors-auth"]["secret"], {"secretName": "shadow-auth"})
        (mount,) = [m for m in mounts if m["name"] == "shadow-connectors-auth"]
        self.assertEqual((mount["mountPath"], mount["readOnly"]), (AUTH_DIR, True))
        opened = [rule.get("ports") for rule in egress].count(https)
        for label, args in (("saas pack off", base + flags(SAAS[1:])), ("shadow pack off", values_args("dedicated") + flags(SWITCHES[:1] + SAAS)),
                            ("governance off", values_args("dedicated") + ["--set", "modules.governance.enabled=false"] + flags(SWITCHES[1:2] + SAAS))):
            with self.subTest(case=label):
                env, volumes, mounts, egress = control_api(self.render_ok(args))
                self.assertEqual([k for k in env if k.startswith("CONTROL_API_SHADOW_")], [])
                self.assertNotIn("shadow-connectors-auth", volumes)
                self.assertNotIn("shadow-connectors-auth", [m["name"] for m in mounts])
        without_secret = base + flags(SAAS[:2])
        env, volumes, mounts, egress = control_api(self.render_ok(without_secret))
        self.assertEqual(env["CONTROL_API_SHADOW_EGRESS_ALLOWED_HOSTS"], HOST)
        self.assertNotIn("CONTROL_API_SHADOW_AUTH_DIR", env)
        self.assertNotIn("shadow-connectors-auth", volumes)
        env, volumes, mounts, egress = control_api(self.render_ok(base + flags(SAAS[:1])))
        self.assertEqual(env["CONTROL_API_SHADOW_EGRESS_ALLOWED_HOSTS"], "")
        self.assertEqual([rule.get("ports") for rule in egress].count(https), opened - 1, "the allow-list opens one https rule, an empty one none")
        self.assert_refused(base + flags(SAAS) + ["--set", "agp.shadow.saas_inventory.egress_allowed_hosts={inventory.example.invalid:8443}"],
                            "port 443 only")

    # ---- the alerts ----

    def test_alert_rules(self) -> None:
        cases = {"17 */6 * * *": (43200, "12h"), "5 * * * *": (7200, "2h"), "30 3 * * *": (172800, "48h")}
        for schedule, (age, absent_for) in cases.items():
            with self.subTest(schedule=schedule):
                objects = self.render_ok(values_args("dedicated") + ON + ["--set-string", f"agp.shadow.cron.schedule={schedule}", "--api-versions", PROM_RULE_API])
                rules = one(objects, "PrometheusRule", "platform-shadow-sync")["spec"]["groups"][0]["rules"]
                by_signal = {r["labels"]["signal"]: r for r in rules}
                self.assertEqual(sorted(by_signal), ["shadow_sync_last_run_failed", "shadow_sync_success_age", "shadow_sync_success_missing"])
                for rule in rules:
                    self.assertEqual(rule["alert"], "OpsJobFailure")
                    self.assertEqual((rule["labels"]["severity"], rule["labels"]["service"]), ("warning", "shadow-sync"))
                    self.assertEqual(rule["annotations"]["runbook_url"], GUIDE_URL)
                    self.assertIn('cronjob="platform-shadow-sync"', rule["expr"])
                    self.assertNotRegex(rule["expr"] + str(rule["labels"]), r"tenant|connector|principal")
                self.assertTrue(by_signal["shadow_sync_success_age"]["expr"].endswith(f"> {age}"), by_signal["shadow_sync_success_age"]["expr"])
                self.assertEqual(by_signal["shadow_sync_success_missing"]["for"], absent_for)
                self.assertEqual(by_signal["shadow_sync_last_run_failed"]["for"], "90m")
        without = self.render_ok(values_args("dedicated") + ON)
        self.assertEqual([o for o in without if o.get("kind") == "PrometheusRule" and o["metadata"]["name"] == "platform-shadow-sync"], [])

    def test_runbook_exists(self) -> None:
        self.assertTrue(GUIDE.is_file(), f"{GUIDE} is the runbook_url of every alert")
        self.assertIn("shadow_connector_tenants()", GUIDE.read_text(), "the page names the job's tenant list and its role")

    # ---- refusals ----

    def test_refusals(self) -> None:
        dedicated = values_args("dedicated")
        for topology in ("local", "ci", "hybrid-dp", "airgap"):
            with self.subTest(topology=topology):
                self.assert_refused(values_args(topology) + ON, f"agp.shadow.cron.enabled is refused in topology {topology}")
        self.assert_refused(dedicated + ON + ["--set", "postgres.enabled=true"], "agp.shadow.cron.enabled is refused with postgres.enabled")
        self.assert_refused(dedicated + on(("agp.shadow.saas_inventory.enabled",)), "agp.shadow.cron.enabled needs agp.shadow.saas_inventory.enabled")
        self.assert_refused(dedicated + on(("agp.shadow.saas_inventory.egress_allowed_hosts",)), "agp.shadow.saas_inventory.egress_allowed_hosts")
        self.assert_refused(dedicated + ON + ["--set", "agp.shadow.saas_inventory.egress_allowed_hosts={inventory.example.invalid:8443}"], "port 443 only")
        for key, message in (("agp.shadow.saas_inventory.auth_secret_name", "agp.shadow.saas_inventory.auth_secret_name is required"),
                             ("opsJobs.shadowSync.image", "opsJobs.shadowSync.image is required"),
                             ("opsJobs.shadowSync.databaseSecretName", "opsJobs.shadowSync.databaseSecretName is required"),
                             ("opsJobs.shadowSync.principalId", "opsJobs.shadowSync.principalId is required")):
            with self.subTest(missing=key):
                self.assert_refused(dedicated + on((f"{key}=",)), message)
        for schedule in ("17 */6 * * 1", "17 */13 * * *", "17 0\\,12 * * *", "61 * * * *", "17 */0 * * *"):
            with self.subTest(schedule=schedule):
                self.assert_refused(dedicated + ON + ["--set-string", f"agp.shadow.cron.schedule={schedule}"], "agp.shadow.cron.schedule")

    def test_schema(self) -> None:
        dedicated = values_args("dedicated")
        for args, where in ((["--set", "opsJobs.shadowSync.image=latest"], "opsJobs"), (["--set", "opsJobs.shadowSync.principalId=not-a-principal"], "opsJobs"),
                            (["--set", "opsJobs.shadowSync.enabled=true"], "opsJobs"), (["--set", "opsJobs.shadowSync.databaseSecretName=Not_A_Name"], "opsJobs"),
                            (["--set", "opsJobs.shadowSync.connectorsConfigMapName=shadow-connectors"], "opsJobs"),
                            (["--set", "agp.shadow.saas_inventory.auth_secret_name=Not_A_Name"], "auth_secret_name")):
            with self.subTest(args=args):
                result = helm_template(dedicated + args)
                self.assertNotEqual(result.returncode, 0, f"{args} was admitted by the schema")
                self.assertIn(where, result.stderr)

    # ---- the fragment is the default, an operator value overrides it ----

    def test_fragment_default_and_override(self) -> None:
        copy = ChartCopy()
        self.copies.append(copy)
        copy.edit("values-fragments/shadow.yaml", "    enabled: false\n    cron:\n      enabled: false\n      schedule: 17 */6 * * *\n",
                  "    enabled: true\n    cron:\n      enabled: true\n      schedule: 41 */4 * * *\n")
        base = values_args("dedicated") + flags([("--set", "modules.governance.enabled=true")] + NEEDS)
        job = one(self.render_ok(base, copy.path), "CronJob", "platform-shadow-sync")
        self.assertEqual(job["spec"]["schedule"], "41 */4 * * *")
        job = one(self.render_ok(base + ["--set-string", "agp.shadow.cron.schedule=7 2 * * *"], copy.path), "CronJob", "platform-shadow-sync")
        self.assertEqual(job["spec"]["schedule"], "7 2 * * *")
        self.assertEqual(mine(self.render_ok(base + ["--set", "agp.shadow.cron.enabled=false"], copy.path)), [])


if __name__ == "__main__":
    unittest.main()
