#!/usr/bin/env python3
""" render tests: control-api's X.509-SVID mutual-TLS service listener (spec §6).

With SPIRE rendered (agp.identity on, identity-on chart copy as in spire_entries_render_test.py,
P4 composed values, schema validation on) control-api runs as ServiceAccount control-api. The
`service` container port and Service port 8444 (amending: hybrid-control's
data-plane listener keeps 8443), CONTROL_API_SERVICE_ADDR, the SPIRE agent socket and the
control-api-service-allowlist.v2 ConfigMap render only when the listener has a caller (
): today tool-gw's injection classifier. control-api refuses an empty allowlist and the listener
needs one, so with SPIRE on and no caller nothing of it renders. The data plane left: the
worker is never a caller and control-api admits it on no port.

Run: python3 -m unittest scripts/helm/control_api_service_listener_render_test.py -v
"""
from __future__ import annotations

import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import spire_entries_render_test as base  # noqa: E402  (shared chart-copy, compose and render helpers)

SPIRE_TOPOLOGIES = base.SPIRE_TOPOLOGIES
NON_SPIRE = ("local", "ci")
# platform.toolgw.renders: tool-gw, and so its injection classifier, runs only in the hosted topologies.
CALLER_TOPOLOGIES = ("staging", "prod-saas", "dedicated")
# A governance workflow of the worker registry (round-2 minor #14): the data-plane workflows left.
WORKFLOW = "agp.identity.MakerCheckerWorkflow"
WORKER_IMAGE = base.TEST_WORKER_IMAGE
SERVICE_PORT = 8444  #
DATAPLANE_PORT = 8443  # C1's hybrid-control data-plane listener (customer contract)
WORKER = {"podSelector": {"matchLabels": {"app": "worker-temporal"}}}
TOOL_GW = {"podSelector": {"matchLabels": {"app": "tool-gw"}}}
# S3 model path: tool-gw's injection classifier, the listener's one caller.
TOOLS_INJECTION_ON = ("agp:\n  tools:\n    enabled: true\n    gateway:\n      image: \"example.org/tool-gw@sha256:" + "b" * 64 + "\"\n"
                      "      replicas: 2\n      riskMapConfigMap: \"tool-gw-risk-map\"\n      hitlEnabled: false\n"
                      "      ingressNamespaces: [\"agents\"]\n      injection:\n        enabled: true\n")
INJECTION_ARGS = ("--set", "controlApi.injectionModel=demo-chat", "--set", "controlApi.modelGateway.file=demo",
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


def temporal_args(topology: str) -> tuple[str, ...]:
    args = ["--set", "temporal.enabled=true", "--set", f"temporal.worker.image={WORKER_IMAGE}",
            "--set", "temporal.entitledPacks={agp.identity}", "--set", f"temporal.worker.workflows={{{WORKFLOW}}}",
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


def container(deployment: dict) -> dict:
    return deployment["spec"]["template"]["spec"]["containers"][0]


def env_of(deployment: dict) -> dict[str, object]:
    return {e["name"]: e.get("value", e.get("valueFrom")) for e in container(deployment).get("env", [])}


class ControlAPIServiceListenerRenderTest(unittest.TestCase):
    def test_no_listener_without_a_caller(self) -> None:
        """SPIRE on and injection off. No 8444 container or Service port, no CONTROL_API_SPIFFE_* or
        CONTROL_API_SERVICE_* variable, no allowlist ConfigMap or volume, no spire-agent-socket volume on
        control-api, and no control-api ingress from the worker on any port."""
        copy = base.ChartCopy(identity_on=True)
        self.addCleanup(copy.close)
        for topology in SPIRE_TOPOLOGIES:
            with self.subTest(topology=topology):
                docs = base.render(copy.path, topology, extra=temporal_args(topology))
                self.assertIsNotNone(find(docs, "ClusterSPIFFEID", "agent-guard-platform-control-api"), f"{topology}: SPIRE is not on")
                api = find(docs, "Deployment", "control-api")
                self.assertIsNotNone(api)
                spec = api["spec"]["template"]["spec"]
                self.assertEqual(spec.get("serviceAccountName"), "control-api")
                self.assertNotIn(SERVICE_PORT, [p["containerPort"] for p in container(api)["ports"]])
                self.assertNotIn(SERVICE_PORT, [p["port"] for p in find(docs, "Service", "control-api")["spec"]["ports"]])
                listener_env = sorted(k for k in env_of(api) if k.startswith(("CONTROL_API_SPIFFE_", "CONTROL_API_SERVICE_")))
                self.assertEqual(listener_env, [], f"{topology}: listener variables without a caller")
                self.assertIsNone(find(docs, "ConfigMap", "control-api-service-allowlist"))
                volumes = {v["name"]: v for v in spec.get("volumes") or []}
                self.assertNotIn("service-allowlist", volumes)
                self.assertNotIn("spire-agent-socket", volumes)
                self.assertNotIn("spire-agent-socket", [m["name"] for m in container(api).get("volumeMounts") or []])
                pol = find(docs, "NetworkPolicy", "control-api")
                from_worker = [r for r in pol["spec"].get("ingress") or [] if WORKER in (r.get("from") or [])]
                self.assertEqual(from_worker, [], f"{topology}: control-api admits the worker")
                self.assertEqual([r for r in pol["spec"].get("ingress") or [] if SERVICE_PORT in [p["port"] for p in r.get("ports") or []]], [])

    def test_control_api_service_listener_render_no_port_collision(self) -> None:
        """no_port_collision: within every rendered pod and Service no two ports share a
        number; in every topology render (SPIRE on and off) no container port or Service port
        other than control-api's `service` uses 8444, which renders only with its caller (tool-gw's
        injection classifier, in the hosted SPIRE topologies; hybrid-control and hybrid-dp run no
        tool-gw, so no caller and no listener); and in hybrid-control the data-plane's
        any-source 8443 rule does not admit 8444 (the service port is admitted only from tool-gw)."""
        on = base.ChartCopy(identity_on=True)
        self.addCleanup(on.close)
        enable_tools_with_injection(on.path)
        renders = {t: base.render(on.path, t, extra=temporal_args(t) + INJECTION_ARGS) for t in SPIRE_TOPOLOGIES}
        for topology in NON_SPIRE + ("airgap",):
            renders[topology] = base.render(base.CHART, topology, extra=temporal_args(topology) if topology in NON_SPIRE else ())
        # the five SPIRE topologies with SPIRE off (identity-off copy) must not use 8444 either.
        off = base.ChartCopy(identity_on=False)
        self.addCleanup(off.close)
        for topology in SPIRE_TOPOLOGIES:
            renders[f"{topology}-spire-off"] = base.render(off.path, topology, extra=temporal_args(topology))
        for topology, docs in renders.items():
            with self.subTest(topology=topology):
                users = []
                for d in docs:
                    kind, name = d.get("kind"), d.get("metadata", {}).get("name")
                    if kind in ("Deployment", "StatefulSet", "DaemonSet", "Job"):
                        pod = d["spec"]["template"]["spec"]
                        numbers = [p["containerPort"] for c in pod.get("containers", []) for p in c.get("ports") or []]
                        self.assertEqual(len(numbers), len(set(numbers)), f"{topology}: {kind} {name} container ports {numbers}")
                        users += [f"{kind}/{name}:{p.get('name')}" for c in pod.get("containers", []) for p in c.get("ports") or [] if p["containerPort"] == SERVICE_PORT]
                    if kind == "Service":
                        numbers = [p["port"] for p in d["spec"].get("ports") or []]
                        self.assertEqual(len(numbers), len(set(numbers)), f"{topology}: Service {name} ports {numbers}")
                        users += [f"Service/{name}:{p.get('name')}" for p in d["spec"].get("ports") or [] if p["port"] == SERVICE_PORT]
                want = ["Deployment/control-api:service", "Service/control-api:service"] if topology in CALLER_TOPOLOGIES else []
                self.assertEqual(sorted(users), want, f"{topology}: 8444 is used by {users}")
                pol = find(docs, "NetworkPolicy", "control-api")
                if pol is None:
                    continue
                for rule in pol["spec"].get("ingress") or []:
                    # a port-less ingress rule admits every port, 8444 included.
                    self.assertTrue(rule.get("ports"), f"{topology}: port-less ingress rule {rule}")
                    ports = [p["port"] for p in rule.get("ports") or []]
                    if SERVICE_PORT in ports:
                        self.assertEqual(rule["from"], [TOOL_GW], f"{topology}: 8444 admitted from {rule['from']}")
                        self.assertEqual(ports, [SERVICE_PORT], f"{topology}: the service-port rule also opens {ports}")
                if topology == "hybrid-control":
                    dataplane = [r for r in pol["spec"]["ingress"] if DATAPLANE_PORT in [p["port"] for p in r.get("ports") or []]]
                    self.assertEqual(len(dataplane), 1, f"hybrid-control data-plane rules {dataplane}")
                    self.assertEqual([p["port"] for p in dataplane[0]["ports"]], [DATAPLANE_PORT], "the any-source data-plane rule admits more than 8443")


if __name__ == "__main__":
    unittest.main(verbosity=2)
