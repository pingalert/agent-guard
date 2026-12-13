#!/usr/bin/env python3
"""DP-SPLIT Task 7: no data-plane setting or object renders from the Helm charts.

The data plane left agent-guard. control-api, the worker and the hybrid worker refuse every
data-plane variable at start (spec table B), so a render that still carried one would not
start. One scanner, findings(docs), reports every data-plane item a render can carry: a refused
variable in any container or initContainer, a RuntimeClass, an object of a removed name, the
sandbox-controller SPIFFE entry and the hybrid-workers ServiceAccount, a data rego policy mounted
into control-api, a dep.* workflow in the worker catalog, the review allowlist group or the worker
caller, control-api ingress from the worker, and worker egress to control-api or to any peer
beyond Postgres, Valkey and external Temporal.

Four tests: the scanner's positive control on a synthetic document list; the platform chart (the
eight canonical values files and seven SPIRE-copy renders); the dataplane chart (executor off,
on without SPIRE, on with SPIRE); and the removed values keys, refused by the closed schema.

Run: python3 -B scripts/helm/no_dataplane_render_test.py
"""
from __future__ import annotations

import copy
import json
import subprocess
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import spire_entries_render_test as base  # noqa: E402  (shared chart-copy, compose and render helpers)
from spire_entries_render_test import ChartCopy, to_json  # noqa: E402

# spec table B, copied literally: the variables each binary refuses at start.
REFUSED_ENV = frozenset({
    # control-api (loadConfig)
    "CONTROL_API_ATTESTATION_ENFORCEMENT", "CONTROL_API_ATTESTATION_CACHE_TTL",
    "CONTROL_API_QUALIFICATION_ATTESTATION_KEYRING_FILE", "CONTROL_API_QUALIFICATION_ATTESTATION_SEED_FILE",
    "CONTROL_API_QUALIFICATION_ATTESTATION_ISSUER", "CONTROL_API_QUALIFICATION_NOTIFIER",
    "CONTROL_API_QUALIFY_EXPIRY_INTERVAL", "CONTROL_API_QUALIFY_EXPIRY_TASK_QUEUE", "CONTROL_API_CAMPAIGN_RUNNER",
    "CONTROL_API_LOCAL_DATASETS", "CONTROL_API_INTAKE_CLAMD_ADDR", "CONTROL_API_INTAKE_MALWARE_SCAN_BYPASS",
    "CONTROL_API_MODEL_REGISTRY_KEY_FILE", "CONTROL_API_MANIFEST_SIGNING_SEED_FILE",
    "CONTROL_API_MANIFEST_LEGACY_KEYRING_FILE",
    # control-api --mode=hybrid-worker (loadHybridWorkerConfig)
    "HYBRID_SANDBOX_URL", "HYBRID_SPIFFE_SOCKET", "HYBRID_SANDBOX_SPIFFE_ID", "HYBRID_OBJECT_STORE_ENDPOINT",
    "HYBRID_OBJECT_STORE_BUCKET", "HYBRID_OBJECT_STORE_ACCESS_KEY_FILE", "HYBRID_OBJECT_STORE_SECRET_KEY_FILE",
    # worker-temporal (loadConfig)
    "TEMPORAL_EVAL", "TEMPORAL_FIXTURES", "REVIEW_API_URL", "REVIEW_PLAIN_HTTP_HOST", "REVIEW_SERVICE_CREDENTIAL",
    "REVIEW_SPIFFE_SOCKET", "REVIEW_API_SPIFFE_ID", "EVAL_DATABASE_URL_FILE", "EVAL_S3_ENDPOINT", "EVAL_S3_BUCKET",
    "EVAL_S3_REGION", "EVAL_S3_PLAIN_HTTP_HOST", "EVAL_S3_ACCESS_KEY_FILE", "EVAL_S3_SECRET_KEY_FILE",
    "WORKER_QUALIFICATION_ATTESTATION_SEED_FILE", "WORKER_QUALIFICATION_ATTESTATION_KEYRING_FILE",
    "WORKER_QUALIFICATION_ATTESTATION_ISSUER",
})
REMOVED_NAME_PREFIXES = ("sandbox-", "clamav", "qualif", "platform-intake", "platform-p2-values", "worker-temporal-eval-")
SANDBOX_ENTRY = "agent-guard-platform-sandbox-controller"
WORKER = {"podSelector": {"matchLabels": {"app": "worker-temporal"}}}
CONTROL_API = {"podSelector": {"matchLabels": {"app": "control-api"}}}
ANY_PEER = ({"ipBlock": {"cidr": "0.0.0.0/0"}}, {"namespaceSelector": {}})
# Postgres, Valkey and external Temporal (temporal.external.port in values.yaml and every canonical file).
WORKER_ANY_PEER_PORTS = frozenset({5432, 6379, 7233})
POD_KINDS = ("Deployment", "StatefulSet", "DaemonSet", "Job", "ReplicaSet", "Pod")

GOVERNANCE_WORKFLOWS = "agp.hybrid.HybridRetentionWorkflow,agp.identity.MakerCheckerWorkflow"
WORKER_IMAGE = base.TEST_WORKER_IMAGE
NON_SPIRE = ("local", "ci")
TOOLS_INJECTION_ON = ("agp:\n  tools:\n    enabled: true\n    gateway:\n      image: \"example.org/tool-gw@sha256:" + "b" * 64 + "\"\n"
            "      replicas: 2\n      riskMapConfigMap: \"tool-gw-risk-map\"\n      hitlEnabled: false\n"
            "      ingressNamespaces: [\"agents\"]\n      injection:\n        enabled: true\n")
DATAPLANE_IDS = ("--set", "hybrid.tenantID=01999999-0000-7000-8000-000000000001", "--set", "hybrid.dataplaneID=dp-1",
                 "--set", "mtls.localInsecureSelfSigned=true")
DATAPLANE_SPIRE_ON = ("--set", "spire.enabled=true", "--set", "spire.serverAddress=198.51.100.7",
                      "--set", "spire.jwtIssuer=https://oidc.hybrid.example.invalid")
DATAPLANE_EXECUTOR_ON = ("--set", "executor.enabled=true")
INJECTION_SETS = ("--set", "controlApi.injectionModel=demo-chat", "--set", "controlApi.modelGateway.file=demo",
                  "--set", "controlApi.modelGateway.keySecretName=model-gateway-keys",
                  "--set", "objectStore.endpoint=https://objects.example.invalid")


def enable_tools_with_injection(chart: Path) -> None:
    """agp.tools on with tool-gw's injection classifier; tool-gw needs the kill poller, so kill.yaml is on too
    (as deploy/helm/tests/test_injection_model.py sets them)."""
    fragments = chart / "values-fragments"
    (fragments / "agp-tools.yaml").write_text(TOOLS_INJECTION_ON)
    kill = (fragments / "kill.yaml").read_text()
    for old, new in (("kill:\n  enabled: false", "kill:\n  enabled: true"), ('keyId: ""', 'keyId: "kill-1"'),
                     ('publicKeySecretName: ""', 'publicKeySecretName: "kill-pub"'), ('signingKeySecretName: ""', 'signingKeySecretName: "kill-sign"')):
        if old not in kill:
            raise AssertionError(f"kill.yaml: {old!r} not found")
        kill = kill.replace(old, new, 1)
    (fragments / "kill.yaml").write_text(kill)


def pod_spec(doc: dict) -> dict | None:
    kind = doc.get("kind")
    if kind == "Pod":
        return doc.get("spec") or {}
    if kind == "CronJob":
        return (((doc.get("spec") or {}).get("jobTemplate") or {}).get("spec") or {}).get("template", {}).get("spec") or {}
    if kind in POD_KINDS:
        return ((doc.get("spec") or {}).get("template") or {}).get("spec") or {}
    return None


def findings(docs: list[dict]) -> list[str]:
    """Every data-plane item in a rendered document list, one line each (empty: none)."""
    out: list[str] = []
    for doc in docs:
        kind = doc.get("kind") or ""
        meta = doc.get("metadata") or {}
        name = meta.get("name") or ""
        where = f"{kind}/{name}"
        pod = pod_spec(doc)
        if pod is not None:
            for field in ("containers", "initContainers"):
                for c in pod.get(field) or []:
                    for e in c.get("env") or []:
                        if e.get("name") in REFUSED_ENV:
                            out.append(f"{where} {field}/{c.get('name')}: refused variable {e['name']}")
            for vol in pod.get("volumes") or []:
                cm = vol.get("configMap") or {}
                if cm.get("name") == "control-api-policies":
                    for item in cm.get("items") or []:
                        if str(item.get("key", "")).startswith("dataeval"):
                            out.append(f"{where}: control-api-policies volume item {item['key']}")
        if kind == "RuntimeClass":
            out.append(f"{where}: RuntimeClass")
        if name.startswith(REMOVED_NAME_PREFIXES):
            out.append(f"{where}: removed object name")
        if kind == "ClusterSPIFFEID" and name == SANDBOX_ENTRY:
            out.append(f"{where}: sandbox-controller SPIFFE entry")
        if kind == "ServiceAccount" and name == "hybrid-workers":
            out.append(f"{where}: hybrid-workers ServiceAccount")
        if kind == "ConfigMap" and name == "control-api-policies":
            for key in (doc.get("data") or {}):
                if key.startswith("dataeval"):
                    out.append(f"{where}: policy key {key}")
        catalog = (meta.get("annotations") or {}).get("platform.agentguard.pingalert.io/workflow-catalog")
        if catalog:
            for workflow in json.loads(catalog):
                if workflow.startswith("dep."):
                    out.append(f"{where}: workflow-catalog {workflow}")
        if kind == "ConfigMap" and name == "control-api-service-allowlist":
            allow = json.loads((doc.get("data") or {}).get("allowlist.json") or "{}")
            if "review-read" in (allow.get("groups") or {}):
                out.append(f"{where}: allowlist group review-read")
            for caller in allow.get("callers") or {}:
                if caller.endswith("/sa/worker-temporal"):
                    out.append(f"{where}: allowlist caller {caller}")
        if kind == "NetworkPolicy" and name == "control-api":
            for rule in (doc.get("spec") or {}).get("ingress") or []:
                if WORKER in (rule.get("from") or []):
                    out.append(f"{where}: ingress from app: worker-temporal on {rule.get('ports')}")
        if kind == "NetworkPolicy" and name == "worker-temporal":
            for rule in (doc.get("spec") or {}).get("egress") or []:
                peers = rule.get("to") or []
                if CONTROL_API in peers:
                    out.append(f"{where}: egress to app: control-api on {rule.get('ports')}")
                if any(p in peers for p in ANY_PEER):
                    ports = [p.get("port") for p in rule.get("ports") or []]
                    beyond = [p for p in ports if p not in WORKER_ANY_PEER_PORTS]
                    if not ports or beyond:
                        out.append(f"{where}: any-peer egress on {ports or 'every port'}")
    return out


def container(name: str, *env: str) -> dict:
    return {"name": name, "image": "example.org/x@sha256:" + "0" * 64, "env": [{"name": e, "value": "x"} for e in env]}


def deployment(name: str, containers: list[dict], init: list[dict] | None = None, annotations: dict | None = None,
               volumes: list[dict] | None = None) -> dict:
    spec: dict = {"containers": containers}
    if init:
        spec["initContainers"] = init
    if volumes:
        spec["volumes"] = volumes
    meta: dict = {"name": name}
    if annotations:
        meta["annotations"] = annotations
    return {"apiVersion": "apps/v1", "kind": "Deployment", "metadata": meta, "spec": {"template": {"spec": spec}}}


def egress(to: list[dict], *ports: int) -> dict:
    return {"to": to, "ports": [{"port": p, "protocol": "TCP"} for p in ports]}


def clean_documents() -> list[dict]:
    """A render-shaped list with nothing of the data plane: governance policies, governance workflows,
    the injection-classify allowlist and any-peer worker egress only on 5432, 6379 and 7233."""
    td, ns = "example.org", "platform-staging"
    return [
        deployment("control-api", [container("control-api", "CONTROL_API_ADDR", "CONTROL_API_RUN_TAINT"), container("sidecar", "OTHER")],
                   init=[container("init", "INIT_ONLY")],
                   volumes=[{"name": "control-api-policies", "configMap": {"name": "control-api-policies", "items": [
                       {"key": "governance.risk_map.rego", "path": "governance/risk_map.rego"}]}}]),
        deployment("worker-temporal", [container("worker", "TEMPORAL_WORKFLOWS")],
                   annotations={"platform.agentguard.pingalert.io/workflow-catalog": json.dumps({"agp.identity.MakerCheckerWorkflow": "agp.identity"})}),
        {"kind": "ConfigMap", "metadata": {"name": "control-api-policies"}, "data": {"governance.maker_checker.rego": "package x"}},
        {"kind": "ConfigMap", "metadata": {"name": "control-api-service-allowlist"}, "data": {"allowlist.json": json.dumps({
            "schema": "control-api-service-allowlist.v2", "trust_domain": td,
            "groups": {"injection-classify": ["POST /v1/governance/injection/classify"]},
            "callers": {f"spiffe://{td}/ns/{ns}/sa/tool-gw": {"role": "injection-classifier", "groups": ["injection-classify"]}}})}},
        {"kind": "ClusterSPIFFEID", "metadata": {"name": "agent-guard-platform-worker-temporal"}},
        {"kind": "ServiceAccount", "metadata": {"name": "worker-temporal"}},
        {"kind": "NetworkPolicy", "metadata": {"name": "control-api"}, "spec": {"ingress": [
            {"from": [{"podSelector": {"matchLabels": {"app": "tool-gw"}}}], "ports": [{"port": 8444, "protocol": "TCP"}]}]}},
        {"kind": "NetworkPolicy", "metadata": {"name": "worker-temporal"}, "spec": {"egress": [
            {"to": [{"namespaceSelector": {"matchLabels": {"kubernetes.io/metadata.name": "kube-system"}}}],
             "ports": [{"port": 53, "protocol": "UDP"}, {"port": 53, "protocol": "TCP"}]},
            egress(list(ANY_PEER), 5432), egress(list(ANY_PEER), 6379), egress(list(ANY_PEER), 7233),
            egress([{"podSelector": {"matchLabels": {"app": "temporal"}}}], 7233),
            egress([{"ipBlock": {"cidr": "172.18.0.2/32"}}], 443, 6443)]}},
    ]


class NoDataplaneRenderTest(unittest.TestCase):
    def assertClean(self, label: str, docs: list[dict]) -> None:
        self.assertTrue(docs, f"{label}: empty render")
        self.assertEqual(findings(docs), [], f"{label}: data-plane items render")

    def test_scanner_reports_every_forbidden_item(self) -> None:
        """Positive control: each forbidden item in a synthetic list is reported (refused variables
        in a second container or an initContainer, never only containers[0]); a clean list yields none."""
        self.assertEqual(findings(clean_documents()), [])
        td, ns = "example.org", "platform-staging"
        cases: list[tuple[str, list[dict]]] = []
        for i, var in enumerate(sorted(REFUSED_ENV)):
            first = container("first", "SAFE")
            if i % 2:
                cases.append((var, [deployment("app", [first, container("second", var)])]))
            else:
                cases.append((var, [deployment("app", [first], init=[container("init", var)])]))
        cases.append(("RuntimeClass", [{"kind": "RuntimeClass", "metadata": {"name": "gvisor"}, "handler": "runsc"}]))
        for prefix in REMOVED_NAME_PREFIXES:
            cases.append((prefix, [{"kind": "ConfigMap", "metadata": {"name": prefix + "x"}}]))
        cases.append(("sandbox-controller SPIFFE entry", [{"kind": "ClusterSPIFFEID", "metadata": {"name": SANDBOX_ENTRY}}]))
        cases.append(("hybrid-workers ServiceAccount", [{"kind": "ServiceAccount", "metadata": {"name": "hybrid-workers"}}]))
        cases.append(("policy key dataeval", [{"kind": "ConfigMap", "metadata": {"name": "control-api-policies"},
                                               "data": {"dataeval.review_access.rego": "package x"}}]))
        cases.append(("policies volume item", [deployment("control-api", [container("control-api")], volumes=[
            {"name": "control-api-policies", "configMap": {"name": "control-api-policies", "items": [
                {"key": "dataeval.gold_export.rego", "path": "dataeval/gold_export.rego"}]}}])]))
        cases.append(("workflow-catalog dep.", [deployment("worker-temporal", [container("worker")],
                                                           annotations={"platform.agentguard.pingalert.io/workflow-catalog": json.dumps({"dep.core.PublishDatasetWorkflow": "dep.core"})})]))
        cases.append(("allowlist group review-read", [{"kind": "ConfigMap", "metadata": {"name": "control-api-service-allowlist"}, "data": {
            "allowlist.json": json.dumps({"groups": {"review-read": ["GET /v1/queues/{id}/gold-policy"]}, "callers": {}})}}]))
        cases.append(("allowlist caller worker", [{"kind": "ConfigMap", "metadata": {"name": "control-api-service-allowlist"}, "data": {
            "allowlist.json": json.dumps({"groups": {}, "callers": {f"spiffe://{td}/ns/{ns}/sa/worker-temporal": {"role": "r", "groups": []}}})}}]))
        for port in (8080, 8444):
            cases.append((f"control-api ingress from worker {port}", [{"kind": "NetworkPolicy", "metadata": {"name": "control-api"}, "spec": {
                "ingress": [{"from": [WORKER], "ports": [{"port": port, "protocol": "TCP"}]}]}}]))
        cases.append(("worker egress to control-api", [{"kind": "NetworkPolicy", "metadata": {"name": "worker-temporal"}, "spec": {
            "egress": [egress([CONTROL_API], 8444)]}}]))
        cases.append(("worker any-peer egress 9000", [{"kind": "NetworkPolicy", "metadata": {"name": "worker-temporal"}, "spec": {
            "egress": [egress(list(ANY_PEER), 9000)]}}]))
        cases.append(("worker namespaceSelector-only egress 443", [{"kind": "NetworkPolicy", "metadata": {"name": "worker-temporal"}, "spec": {
            "egress": [egress([{"namespaceSelector": {}}], 443)]}}]))
        cases.append(("worker ipBlock-only port-less egress", [{"kind": "NetworkPolicy", "metadata": {"name": "worker-temporal"}, "spec": {
            "egress": [{"to": [{"ipBlock": {"cidr": "0.0.0.0/0"}}]}]}}]))
        for label, docs in cases:
            with self.subTest(item=label):
                self.assertTrue(findings(docs), f"{label}: not reported")
                # Mixed into the clean list, it is still reported, and it is the only finding.
                mixed = clean_documents() + copy.deepcopy(docs)
                self.assertEqual(len(findings(mixed)), len(findings(docs)), f"{label}: {findings(mixed)}")

    def test_platform_renders_carry_no_data_plane(self) -> None:
        """The eight canonical values files, then seven renders of an identity-on chart copy: SPIRE on in each
        of the five SPIRE topologies, local with the governance workflows (SPIRE off), and staging with SPIRE
        and tool-gw's injection classifier on. No render yields a finding."""
        for topology in base.TOPOLOGIES:
            with self.subTest(render=f"canonical {topology}"):
                self.assertClean(topology, base.render(base.CHART, topology))
        on = ChartCopy(identity_on=True)
        self.addCleanup(on.close)
        for topology in base.SPIRE_TOPOLOGIES:
            with self.subTest(render=f"spire {topology}"):
                docs = base.render(on.path, topology, extra=temporal_args(topology))
                self.assertIsNotNone(find(docs, "ClusterSPIFFEID", "agent-guard-platform-control-api"), f"{topology}: SPIRE is not on")
                self.assertIsNotNone(find(docs, "Deployment", "worker-temporal"), f"{topology}: no worker rendered")
                self.assertClean(f"spire {topology}", docs)
        with self.subTest(render="local governance workflows"):
            docs = base.render(on.path, "local", extra=temporal_args("local"))
            self.assertIsNone(find(docs, "ClusterSPIFFEID", "agent-guard-platform-control-api"), "local: SPIRE is on")
            self.assertIsNotNone(find(docs, "Deployment", "worker-temporal"), "local: no worker rendered")
            self.assertClean("local governance workflows", docs)
        injection = ChartCopy(identity_on=True)
        self.addCleanup(injection.close)
        enable_tools_with_injection(injection.path)
        with self.subTest(render="staging spire injection"):
            docs = base.render(injection.path, "staging", extra=temporal_args("staging") + INJECTION_SETS)
            allow = find(docs, "ConfigMap", "control-api-service-allowlist")
            self.assertIsNotNone(allow, "staging injection: no allowlist rendered")
            self.assertEqual(sorted(json.loads(allow["data"]["allowlist.json"])["groups"]), ["injection-classify"])
            self.assertClean("staging spire injection", docs)

    def test_dataplane_renders_carry_no_sandbox(self) -> None:
        """The dataplane chart with the two required ids: executor off, on with SPIRE off, on with SPIRE on."""
        for label, extra in (("executor off", ()), ("executor on, SPIRE off", DATAPLANE_EXECUTOR_ON),
                             ("executor on, SPIRE on", DATAPLANE_SPIRE_ON + DATAPLANE_EXECUTOR_ON)):
            with self.subTest(render=label):
                docs = to_json(base.helm("template", "dp", str(base.DATAPLANE_CHART), "--namespace", "hybrid-dp", *DATAPLANE_IDS, *extra))
                worker = find(docs, "Deployment", "hybrid-workers")
                if "executor on" in label:
                    self.assertIsNotNone(worker, f"{label}: no hybrid-workers")
                else:
                    self.assertIsNone(worker, f"{label}: hybrid-workers renders with the executor off")
                self.assertClean(label, docs)

    def test_removed_values_keys_are_refused(self) -> None:
        """A --set of each removed schema node fails the platform render on schema validation."""
        cases = [
            ("attestation.enabled=false", "", "attestation"),
            ("dep.synthetic.enabled=false", "", "dep"),
            ("evalWorker.enabled=false", "", "evalWorker"),
            ("intake.scanner.deploy=false", "", "intake"),
            ("manifestSigning.legacyAttestationKeyring=false", "", "manifestSigning"),
            ("miningV1.enabled=false", "", "miningV1"),
            ("notifications.enabled=false", "", "notifications"),
            ("qualifyExpiry.enabled=false", "", "qualifyExpiry"),
            ("sandbox.enabled=false", "", "sandbox"),
            ("workforce.enabled=false", "", "workforce"),
            ("temporal.worker.fixtures=false", "/temporal/worker", "fixtures"),
            ("objectStore.egressCIDRs={10.0.0.0/8}", "/objectStore", "egressCIDRs"),
        ]
        for setting, at, key in cases:
            with self.subTest(setting=setting):
                proc = subprocess.run(["helm", "template", "platform", str(base.CHART), "-f", str(base.CHART / "values-local.yaml"),
                                       "--set", setting], capture_output=True, text=True)
                self.assertNotEqual(proc.returncode, 0, f"{setting}: rendered")
                self.assertIn(f"at '{at}': additional properties '{key}' not allowed", proc.stderr, proc.stderr)


def temporal_args(topology: str) -> tuple[str, ...]:
    args = ["--set", "temporal.enabled=true", "--set", f"temporal.worker.image={WORKER_IMAGE}",
            "--set", "temporal.entitledPacks={agp.hybrid,agp.identity}", "--set", f"temporal.worker.workflows={{{GOVERNANCE_WORKFLOWS}}}",
            # with agp.identity and temporal on, the agent SPIRE entries writer needs the API server CIDRs.
            "--set", "temporal.worker.spireEntries.apiServerCIDRs={172.18.0.2/32}"]
    if topology not in NON_SPIRE:
        args += ["--set", "temporal.server.enabled=false", "--set", "temporal.external.host=temporal-frontend.temporal.svc.cluster.local"]
    return tuple(args)


def find(docs: list[dict], kind: str, name: str) -> dict | None:
    for d in docs:
        if d.get("kind") == kind and d.get("metadata", {}).get("name") == name:
            return d
    return None


if __name__ == "__main__":
    unittest.main(verbosity=2)
