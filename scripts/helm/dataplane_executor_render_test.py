#!/usr/bin/env python3
""" (NT6) render tests for the data-plane executor.

The data plane left agent-guard: the hybrid executor refuses every item, so it
needs no sandbox, SPIRE, object store or ServiceAccount. With executor.enabled the hybrid-workers
pod gets the executor env (state dir, concurrency, probe address, the optional heartbeat pair), an
emptyDir journal and the /readyz probe, with SPIRE on or off. Off, nothing new renders. Any
sandbox value and a leftover executor.objectStore fail the render instead of being ignored.

Run: python3 -m unittest scripts/helm/dataplane_executor_render_test.py -v
"""
from __future__ import annotations

import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import dataplane_chart_test as base  # noqa: E402  (shared helm/render/find helpers)

NS = "hybrid-dp"
DIGEST = "sha256:" + "e" * 64
EXECUTOR_ON = {"executor": {"enabled": True}}
EXECUTOR_ENV = ("HYBRID_EXECUTOR_STATE_DIR", "HYBRID_EXECUTOR_CONCURRENCY", "HYBRID_PROBE_ADDR")
HEARTBEAT_ENV = ("HYBRID_BUNDLE_DIGEST", "HYBRID_KILL_SNAPSHOT_DIGEST")


def merged(*parts: dict) -> dict:
    out: dict = {}
    for p in parts:
        for k, v in p.items():
            out[k] = {**out.get(k, {}), **v} if isinstance(v, dict) and isinstance(out.get(k), dict) else v
    return out


def render_on(*extra: dict) -> list[dict]:
    return base.render(base.SPIRE_ON, EXECUTOR_ON, *extra)


def kinds(docs: list[dict]) -> set[tuple[str, str]]:
    return {(d.get("kind"), d.get("metadata", {}).get("name")) for d in docs}


def container(docs: list[dict], name: str) -> tuple[dict, dict, dict[str, dict], dict[str, dict], dict[str, dict]]:
    pod = base.find(docs, "Deployment", name)["spec"]["template"]["spec"]
    c = pod["containers"][0]
    return (pod, c, {e["name"]: e for e in c.get("env", [])}, {m["name"]: m for m in c.get("volumeMounts", [])},
            {v["name"]: v for v in pod.get("volumes", [])})


class DataplaneExecutorRenderTest(unittest.TestCase):
    def assert_fails(self, needle: str, *overrides: dict) -> None:
        with self.assertRaises(base.RenderError) as ctx:
            base.render(*overrides)
        self.assertIn(needle, str(ctx.exception))

    def test_executor_off_renders_nothing_new(self) -> None:
        docs = base.render(base.SPIRE_ON)
        names = kinds(docs)
        for item in [("Deployment", "sandbox-controller"), ("ServiceAccount", "hybrid-workers"), ("RuntimeClass", "gvisor"),
                     ("ConfigMap", "sandbox-grade-callers"), ("NetworkPolicy", "sandbox-controller")]:
            self.assertNotIn(item, names)
        self.assertNotIn(("Deployment", "hybrid-workers"), names)

    def test_executor_off_renders_no_workers(self) -> None:
        """with the executor off (default), SPIRE on or off, no hybrid-workers Deployment renders."""
        for label, docs in (("spire off", base.render()), ("spire on", base.render(base.SPIRE_ON))):
            with self.subTest(render=label):
                self.assertNotIn(("Deployment", "hybrid-workers"), kinds(docs))
                self.assertIn(("Deployment", "tool-gw"), kinds(docs))

    def test_executor_on_renders_workers(self) -> None:
        docs = base.render(EXECUTOR_ON)
        self.assertIsNotNone(base.find(docs, "Deployment", "hybrid-workers"))
        _, _, env, _, _ = container(docs, "hybrid-workers")
        self.assertIn("HYBRID_EXECUTOR_STATE_DIR", env)

    def test_workers_executor_wiring(self) -> None:
        """The exact executor env and volumes, and no ServiceAccount."""
        docs = render_on({"executor": merged(EXECUTOR_ON["executor"], {"concurrency": 8,
                                                                       "heartbeat": {"bundleDigest": DIGEST, "killSnapshotDigest": DIGEST}})})
        pod, c, env, mounts, volumes = container(docs, "hybrid-workers")
        self.assertNotIn("serviceAccountName", pod)
        self.assertFalse(pod["automountServiceAccountToken"])
        self.assertNotIn("ServiceAccount", {d.get("kind") for d in docs})
        self.assertEqual(c["args"], ["--mode=hybrid-worker"])
        self.assertEqual(c["readinessProbe"]["httpGet"]["path"], "/readyz")
        base_env = {"HYBRID_DATAPLANE_ID", "HYBRID_TENANT_ID", "HYBRID_CONTROL_ENDPOINT", "HYBRID_PAYLOAD_LOCAL", "OBJECT_STORE_ENDPOINT",
                    "OBJECT_STORE_SECRET_NAME", "HYBRID_MTLS_CA_FILE", "HYBRID_MTLS_CERT_FILE", "HYBRID_MTLS_KEY_FILE"}
        self.assertTrue(base_env <= set(env))
        added = {k: e.get("value") for k, e in env.items() if k not in base_env}
        self.assertEqual(added, {"HYBRID_EXECUTOR_STATE_DIR": "/var/lib/hybrid-executor/journal", "HYBRID_EXECUTOR_CONCURRENCY": "8",
                                 "HYBRID_PROBE_ADDR": ":8080", "HYBRID_BUNDLE_DIGEST": DIGEST, "HYBRID_KILL_SNAPSHOT_DIGEST": DIGEST})
        self.assertEqual(sorted(volumes), ["executor-state", "mtls"])
        self.assertEqual(volumes["executor-state"], {"name": "executor-state", "emptyDir": {"sizeLimit": "256Mi"}})
        self.assertEqual(sorted(mounts), ["executor-state", "mtls"])
        self.assertEqual(mounts["executor-state"], {"name": "executor-state", "mountPath": "/var/lib/hybrid-executor"})
        plain = container(render_on(), "hybrid-workers")[2]
        for name in HEARTBEAT_ENV:
            self.assertNotIn(name, plain)
        self.assertEqual(plain["HYBRID_EXECUTOR_CONCURRENCY"].get("value"), "4")

    def test_executor_without_spire_renders(self) -> None:
        """The executor no longer needs SPIRE: on with SPIRE off renders the same executor wiring."""
        docs = base.render(EXECUTOR_ON)
        self.assertNotIn(("DaemonSet", "hybrid-spire-agent"), kinds(docs))
        pod, c, env, mounts, volumes = container(docs, "hybrid-workers")
        for name in EXECUTOR_ENV:
            self.assertIn(name, env)
        self.assertEqual(c["readinessProbe"]["httpGet"]["path"], "/readyz")
        self.assertIn("executor-state", volumes)
        self.assertNotIn("spire-agent-socket", volumes)

    def test_sandbox_values_refused(self) -> None:
        """A stale sandbox.* or executor.objectStore.* value fails the render, executor on or off, SPIRE on or off."""
        cases = [
            ("sandbox: the data-plane sandbox is not part of this chart",
             {"sandbox": {"image": "registry.example.invalid/sandbox-controller@sha256:" + "b" * 64}}),
            ("sandbox: the data-plane sandbox is not part of this chart", {"sandbox": {"kubernetes": {"namespace": NS}}}),
            ("sandbox: the data-plane sandbox is not part of this chart", {"sandbox": {}}),
            ("executor.objectStore is not an executor setting", {"executor": {"objectStore": {"bucket": "dp-payloads"}}}),
            ("executor.objectStore is not an executor setting", {"executor": {"objectStore": {"secretName": "dataplane-object-store"}}}),
        ]
        for needle, override in cases:
            for label, overrides in (("executor on, SPIRE on", (base.SPIRE_ON, EXECUTOR_ON)), ("executor on, SPIRE off", (EXECUTOR_ON,)),
                                     ("executor off", ())):
                with self.subTest(value=override, render=label):
                    self.assert_fails(needle, *overrides, override)

    def test_executor_socket_matches_agent(self) -> None:
        """F3: with SPIRE and the executor on, the agent and tool-gw use one node directory and one socket
        name, for an IPv4 and an IPv6 control-plane address."""
        ipv6 = {"spire": {"serverAddress": "2001:db8:100::7"},
                "networkPolicy": {"egress": {"control-plane": {"cidrs": ["2001:db8:100::/48"], "ports": [{"port": 8443}, {"port": 8081}]}}}}
        for family, extra in (("ipv4", {}), ("ipv6", ipv6)):
            with self.subTest(family=family):
                docs = render_on(extra)
                agent = base.find(docs, "DaemonSet", "hybrid-spire-agent")["spec"]["template"]["spec"]
                conf = base.find(docs, "ConfigMap", "hybrid-spire-agent-config")["data"]["agent.conf"]
                socket_path = [l.split("=", 1)[1].strip().strip('"') for l in conf.splitlines() if l.strip().startswith("socket_path")][0]
                directory = socket_path.rsplit("/", 1)[0]
                agent_vol = {v["name"]: v for v in agent["volumes"]}["sockets"]
                self.assertEqual(agent_vol["hostPath"]["path"], directory)
                self.assertEqual({m["name"]: m for m in agent["containers"][0]["volumeMounts"]}["sockets"]["mountPath"], directory)
                for name in ("tool-gw",):
                    pod, _, env, mounts, volumes = container(docs, name)
                    self.assertEqual(volumes["spire-agent-socket"]["hostPath"]["path"], directory, name)
                    self.assertEqual(mounts["spire-agent-socket"]["mountPath"], directory, name)
                    self.assertTrue(mounts["spire-agent-socket"]["readOnly"], name)
                    sockets = [e["value"].removeprefix("unix://") for k, e in env.items() if k == "TOOLGW_SPIFFE_ENDPOINT_SOCKET"]
                    self.assertEqual(sockets, [socket_path], name)

    def test_spire_optional_kind_markers(self) -> None:
        """F4: the executor kind test cuts spire-optional.yaml at one marker line; it must exist exactly once."""
        chart = base.CHART / "templates"
        marker = "{{- if and .Values.agp.hybrid.enabled .Values.spire.enabled }}"
        self.assertEqual((chart / "spire-optional.yaml").read_text().count(marker), 1)

    def test_invalid_values_fail(self) -> None:
        ex = EXECUTOR_ON["executor"]
        cases = [
            ("not an executor setting", {"executor": merged(ex, {"plaintext": True})}),
            ("executor.enabled must be a boolean", {"executor": merged(ex, {"enabled": "yes"})}),
            ("concurrency must be an integer 1..32", {"executor": merged(ex, {"concurrency": 33})}),
            ("concurrency must be an integer 1..32", {"executor": merged(ex, {"concurrency": 0})}),
            ("stateSizeLimit must be a quantity", {"executor": merged(ex, {"stateSizeLimit": "1T"})}),
            ("set together", {"executor": merged(ex, {"heartbeat": {"bundleDigest": DIGEST}})}),
            ("digests must be sha256", {"executor": merged(ex, {"heartbeat": {"bundleDigest": "sha256:x", "killSnapshotDigest": DIGEST}})}),
            ("not a heartbeat setting", {"executor": merged(ex, {"heartbeat": {"other": DIGEST}})}),
        ]
        for needle, override in cases:
            with self.subTest(needle=needle):
                self.assert_fails(needle, base.SPIRE_ON, EXECUTOR_ON, override)


if __name__ == "__main__":
    unittest.main()
