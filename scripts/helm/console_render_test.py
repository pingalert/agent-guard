#!/usr/bin/env python3
"""Render tests of the console in the platform chart: its Deployment, Service, PodDisruptionBudget and NetworkPolicy
(templates/console.yaml), the ingress root, control-api's admission of it, and the values schema. Run:
  python3 -m unittest scripts/helm/console_render_test.py -v
"""
from __future__ import annotations

import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from control_api_demo_render_test import CHART, RENDERING, env_of, objects, pod, render, render_error, values_of  # noqa: E402

CONSOLE_IMAGE = "registry.example.invalid/console@sha256:" + "c" * 64
CONTROLLER = {"namespaceSelector": {"matchLabels": {"kubernetes.io/metadata.name": "ingress-nginx"}}}
DNS = {"to": [{"namespaceSelector": {"matchLabels": {"kubernetes.io/metadata.name": "kube-system"}}}],
       "ports": [{"port": 53, "protocol": "UDP"}, {"port": 53, "protocol": "TCP"}]}
TO_CONTROL_API = {"to": [{"podSelector": {"matchLabels": {"app": "control-api"}}}], "ports": [{"port": 8080, "protocol": "TCP"}]}
CONTROLLER_RULE = {"from": [CONTROLLER], "ports": [{"port": 3000, "protocol": "TCP"}]}
INGRESS_ON = ("--set", "ingress.enabled=true")
CONSOLE_OFF = ("--set", "console.enabled=false")
SCIM_INGRESS_ONLY = ("--set", "scim.entitlement=enabled", "--set", "scim.ingress.enabled=true")


def console_objects(docs: list[dict]) -> dict[str, list[str]]:
    """Every rendered object named console, by kind."""
    out: dict[str, list[str]] = {}
    for d in docs:
        if d["metadata"]["name"] == "console":
            out.setdefault(d["kind"], []).append(d["metadata"]["name"])
    return out


def root_paths(docs: list[dict]) -> list[tuple[str, str, str]]:
    ing = objects(docs, "Ingress")["platform"]
    return [(p["path"], p["backend"]["service"]["name"], p["backend"]["service"]["port"]["name"])
            for rule in ing["spec"]["rules"] for p in rule["http"]["paths"]]


def admits_controller(policy: dict, port: int) -> bool:
    return any(peer == CONTROLLER and any(p.get("port") == port for p in rule["ports"])
               for rule in policy["spec"].get("ingress") or [] for peer in rule["from"])


def console_rules(policy: dict) -> list[dict]:
    """Every ingress rule of a NetworkPolicy that names the console in its from list."""
    return [rule for rule in policy["spec"].get("ingress") or []
            if any(peer.get("podSelector", {}).get("matchLabels", {}).get("app") == "console" for peer in rule["from"])]


class ConsoleRenderTest(unittest.TestCase):
    def test_console_renders_by_default_with_digest_image(self) -> None:
        for topology in RENDERING:
            with self.subTest(topology=topology):
                docs = render(topology)
                self.assertEqual(console_objects(docs), {"Deployment": ["console"], "Service": ["console"],
                                                         "NetworkPolicy": ["console"]})
                deployment = objects(docs, "Deployment")["console"]
                self.assertEqual(deployment["spec"]["replicas"], 1)
                spec = pod(docs, "Deployment", "console")
                self.assertEqual(spec["containers"][0]["image"], CONSOLE_IMAGE)
                self.assertEqual(spec["containers"][0]["ports"], [{"name": "http", "containerPort": 3000}])
                service = objects(docs, "Service")["console"]["spec"]
                self.assertEqual((service["selector"], service["ports"]),
                                 ({"app": "console"}, [{"name": "http", "port": 3000, "targetPort": "http"}]))
        self.assertEqual(console_objects(render("airgap")), {})

    def test_console_env_is_the_in_cluster_origin_and_an_explicit_hostname(self) -> None:
        for topology in RENDERING:
            with self.subTest(topology=topology):
                container = pod(render(topology), "Deployment", "console")["containers"][0]
                self.assertEqual(values_of(env_of(container)),
                                 {"CONSOLE_CONTROL_API_ORIGIN": "http://control-api:8080", "HOSTNAME": "0.0.0.0"})

    def test_console_pod_runs_non_root_read_only_without_a_token(self) -> None:
        spec = pod(render("staging"), "Deployment", "console")
        self.assertIs(spec["automountServiceAccountToken"], False)
        self.assertEqual(spec["securityContext"], {"runAsNonRoot": True, "runAsUser": 10001,
                                                   "seccompProfile": {"type": "RuntimeDefault"}})
        container = spec["containers"][0]
        self.assertEqual(container["securityContext"], {"allowPrivilegeEscalation": False, "readOnlyRootFilesystem": True,
                                                        "capabilities": {"drop": ["ALL"]}})
        self.assertEqual(container["readinessProbe"], {"tcpSocket": {"port": "http"}})
        self.assertEqual(container["resources"], {"requests": {"cpu": "50m", "memory": "128Mi"}, "limits": {"memory": "512Mi"}})

    def test_console_networkpolicy_egress_only_control_api(self) -> None:
        for topology in RENDERING:
            with self.subTest(topology=topology):
                policy = objects(render(topology), "NetworkPolicy")["console"]["spec"]
                self.assertEqual(policy["podSelector"], {"matchLabels": {"app": "console"}})
                self.assertEqual(policy["policyTypes"], ["Ingress", "Egress"])
                self.assertEqual(policy["egress"], [DNS, TO_CONTROL_API])
                self.assertEqual(policy["ingress"], [])
        # The SCIM ingress alone routes nothing to the console, so the console admits nothing.
        scim_only = objects(render("staging", *SCIM_INGRESS_ONLY), "NetworkPolicy")["console"]["spec"]
        self.assertEqual(scim_only["ingress"], [])

    def test_control_api_admits_console_on_8080(self) -> None:
        for topology in RENDERING:
            with self.subTest(topology=topology):
                rules = console_rules(objects(render(topology), "NetworkPolicy")["control-api"])
                self.assertEqual(rules, [{"from": [{"podSelector": {"matchLabels": {"app": "console"}}}],
                                          "ports": [{"port": 8080, "protocol": "TCP"}]}])
                self.assertEqual(console_rules(objects(render(topology, *CONSOLE_OFF), "NetworkPolicy")["control-api"]), [])

    def test_ingress_routes_root_to_console(self) -> None:
        for topology in ("staging", "local", "dedicated"):
            with self.subTest(topology=topology):
                docs = render(topology, *INGRESS_ON)
                self.assertEqual(root_paths(docs), [("/api", "control-api", "http"), ("/v1", "control-api", "http"),
                                                    ("/auth", "control-api", "http"), ("/", "console", "http")])
                policies = objects(docs, "NetworkPolicy")
                self.assertEqual(policies["console"]["spec"]["ingress"], [CONTROLLER_RULE])
                self.assertEqual(policies["ui"]["spec"]["ingress"], [])

    def test_console_disabled_renders_nothing_and_root_routes_to_ui(self) -> None:
        docs = render("staging", *INGRESS_ON, *CONSOLE_OFF)
        self.assertEqual(console_objects(docs), {})
        self.assertEqual(root_paths(docs)[-1], ("/", "ui", "http"))
        self.assertTrue(admits_controller(objects(docs, "NetworkPolicy")["ui"], 3000))

    def test_console_disabled_leaves_the_demo_ui_as_before_in_every_topology(self) -> None:
        for topology in RENDERING:
            for ingress in ((), INGRESS_ON):
                with self.subTest(topology=topology, ingress=bool(ingress)):
                    docs = render(topology, *CONSOLE_OFF, *ingress)
                    self.assertEqual(console_objects(docs), {})
                    policies = objects(docs, "NetworkPolicy")
                    self.assertEqual(console_rules(policies["control-api"]), [])
                    self.assertEqual(policies["ui"]["spec"]["ingress"], [CONTROLLER_RULE] if ingress else [])

    def test_ingress_passes_host_and_forwarded_proto_through(self) -> None:
        host = "console.example.invalid"
        ing = objects(render("staging", *INGRESS_ON, "--set", "ingress.host=" + host), "Ingress")["platform"]
        self.assertNotIn("annotations", ing["metadata"])
        self.assertNotIn("ingressClassName", ing["spec"])
        self.assertEqual([t["hosts"] for t in ing["spec"]["tls"]], [[host]])
        self.assertEqual([r["host"] for r in ing["spec"]["rules"]], [host])
        readme = " ".join((CHART / "README.md").read_text(encoding="utf-8").split())
        for sentence in ("The ingress controller must pass `Host` through unchanged and set `X-Forwarded-Proto` from the "
                         "connection it terminated, replacing any value the client sent.",
                         "With either header wrong, the console answers every write it receives with 403."):
            self.assertIn(sentence, readme)

    def test_readme_says_how_to_upgrade_an_existing_install(self) -> None:
        readme = " ".join((CHART / "README.md").read_text(encoding="utf-8").split())
        self.assertIn("Before upgrading an existing install to a chart with the console, set `console.image` to the "
                      "digest of an image you built ([no images are published]"
                      "(../../../docs/operator/identity-provider.md#build-the-images)) or set `console.enabled=false`, and "
                      "do not upgrade with `--reuse-values`", readme)
        self.assertIn("in a cluster the console's forwarding and header removal apply only to requests that reach the "
                      "console itself", readme)

    def test_console_image_must_be_a_digest(self) -> None:
        error = render_error("staging", "--set", "console.image=registry.example.invalid/console:latest")
        self.assertIn("/console/image", error)
        self.assertIn("does not match pattern", error)
        self.assertIn("/console/replicas", render_error("staging", "--set", "console.replicas=0"))
        self.assertIn("/console/replicas", render_error("staging", "--set", "console.replicas=11"))
        self.assertEqual(objects(render("staging", "--set", "console.replicas=10"), "Deployment")["console"]["spec"]["replicas"], 10)
        self.assertIn("/console", render_error("staging", "--set", "console.unknown=1"))

    def test_console_pdb_only_with_two_or_more_replicas(self) -> None:
        self.assertNotIn("console", objects(render("staging"), "PodDisruptionBudget"))
        budget = objects(render("staging", "--set", "console.replicas=2"), "PodDisruptionBudget")["console"]["spec"]
        self.assertEqual(budget, {"maxUnavailable": 1, "selector": {"matchLabels": {"app": "console"}}})


if __name__ == "__main__":
    unittest.main()
