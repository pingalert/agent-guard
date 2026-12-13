#!/usr/bin/env python3
""" (N4) render tests: spire-controller-manager sidecar, the agent ClusterSPIFFEID
writer's RBAC, the ValidatingAdmissionPolicy, the worker wiring and the vendored CRD.

Run: python3 scripts/helm/spire_controller_manager_render_test.py

Render authority follows scripts/helm/spire_entries_render_test.py, whose
helpers this file reuses: the REAL chart, unmodified, with the P4 composed values renders in every
canonical topology (schema validation on); the shipped values-fragments/agp-identity.yaml has
agp.identity.enabled true (since; inert while modules.governance is off), so there
it must render N4's objects exactly where SPIRE renders. The positive assertions run on an
identity-on copy (a no-op change on the shipped chart), composed and rendered the same way.
Negative cases mutate a fresh copy each.

SPIRE_CONTROLLER_MANAGER_RENDER_REPORT=<path> writes the run's summary as JSON.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import schema_check  # noqa: E402
import spire_entries_render_test as c2  # noqa: E402  (shared render helpers; scripts/helm is not a package)

ROOT = c2.ROOT
CHART = c2.CHART
CRD_FILE = CHART / "crds" / "spire.spiffe.io_clusterspiffeids.yaml"
CRD_SHA256 = "f35a66a3b1dedb2793c465f03502df05035d4fb243a7d1313c5cf7dfbe3af2fd"
SCM_IMAGE = "ghcr.io/spiffe/spire-controller-manager:0.7.0@sha256:d7b9e710f5428ea25daa35a07083fe517ed70c23df902d21c54a0f444455a84b"
API_CIDR = "172.18.0.2/32"
CIDRS = ("--set", "temporal.worker.spireEntries.apiServerCIDRs={" + API_CIDR + ",10.96.0.1/32}")
WORKER = ("--set", "temporal.enabled=true", "--set", f"temporal.worker.image={c2.TEST_WORKER_IMAGE}",
          "--set", "temporal.external.host=temporal.example.internal", *CIDRS)
WORKER_NO_CIDRS = WORKER[:-2]


def worker(topology: str) -> tuple[str, ...]:
    """Temporal on (the writer's host) wherever the schema admits it; airgap forbids the pack."""
    return () if topology == "airgap" else WORKER
UUID7 = "[0-9a-f]{8}-[0-9a-f]{4}-7[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}"

# Upstream spire-controller-manager v0.7.0 RBAC, transcribed from
#   config/rbac/role.yaml                  sha256 a28182bd23b8602ecd684e8e38575672dc6b125602c07714cf9e151fd123c8c5
#   config/rbac/leader_election_role.yaml  sha256 48f377170a622e1c59e5553168144c606e84967ed31f31431b7e3a1f84392f3a
#   config/webhook/manifests.yaml          sha256 1012eb374168371660e8dc9fa1a63235d0e785d25c2ca7df53271b00bfcb51f4
# (https://github.com/spiffe/spire-controller-manager/tree/v0.7.0, fetched 2026-10-03).
UPSTREAM_CLUSTER_RULES = [
    {"apiGroups": [""], "resources": ["endpoints", "namespaces", "nodes", "pods"], "verbs": ["get", "list", "watch"]},
    {"apiGroups": ["admissionregistration.k8s.io"], "resources": ["validatingwebhookconfigurations"], "verbs": ["get", "list", "patch", "watch"]},
    {"apiGroups": ["spire.spiffe.io"], "resources": ["clusterfederatedtrustdomains", "clusterspiffeids", "clusterstaticentries"],
     "verbs": ["create", "delete", "get", "list", "patch", "update", "watch"]},
    {"apiGroups": ["spire.spiffe.io"], "resources": ["clusterfederatedtrustdomains/finalizers", "clusterspiffeids/finalizers", "clusterstaticentries/finalizers"],
     "verbs": ["update"]},
    {"apiGroups": ["spire.spiffe.io"], "resources": ["clusterfederatedtrustdomains/status", "clusterspiffeids/status", "clusterstaticentries/status"],
     "verbs": ["get", "patch", "update"]},
]
UPSTREAM_LEADER_RULES = [
    {"apiGroups": [""], "resources": ["configmaps"], "verbs": ["get", "list", "watch", "create", "update", "patch", "delete"]},
    {"apiGroups": ["coordination.k8s.io"], "resources": ["leases"], "verbs": ["get", "list", "watch", "create", "update", "patch", "delete"]},
    {"apiGroups": [""], "resources": ["events"], "verbs": ["create", "patch"]},
]
OMITTED = ("clusterfederatedtrustdomains", "clusterstaticentries")
UPSTREAM_CLUSTERSPIFFEID_WEBHOOK = {
    "admissionReviewVersions": ["v1"], "failurePolicy": "Fail", "name": "vclusterspiffeid.kb.io", "sideEffects": "None",
    "path": "/validate-spire-spiffe-io-v1alpha1-clusterspiffeid",
    "rules": [{"apiGroups": ["spire.spiffe.io"], "apiVersions": ["v1alpha1"], "operations": ["CREATE", "UPDATE"], "resources": ["clusterspiffeids"]}],
}

REPORT: dict = {"render_authoritative": None, "authoritative_per_topology": {}, "identity_on_variant": {"copy_changes": [], "per_topology": {}},
                "crd_sha256": None, "refusals": {}}


def by_kind(docs: list[dict], kind: str) -> dict[str, dict]:
    return {d["metadata"]["name"]: d for d in docs if d.get("kind") == kind}


def n4_objects(docs: list[dict]) -> list[str]:
    """Names of every object N4 adds (controller, writer RBAC, policy, worker wiring)."""
    out = []
    for d in docs:
        name, kind = d["metadata"]["name"], d.get("kind")
        if "spire-controller-manager" in name or "agent-spire-entries" in name:
            out.append(f"{kind}/{name}")
        if kind in ("ValidatingAdmissionPolicy", "ValidatingAdmissionPolicyBinding"):
            out.append(f"{kind}/{name}")
    for d in docs:
        if d.get("kind") == "Deployment" and d["metadata"]["name"] == "worker-temporal":
            env = {e["name"] for e in d["spec"]["template"]["spec"]["containers"][0].get("env", [])}
            if "SPIRE_ENTRIES_ENABLED" in env:
                out.append("Deployment/worker-temporal:SPIRE_ENTRIES_ENABLED")
        if d.get("kind") == "StatefulSet" and d["metadata"]["name"] == "spire-server":
            names = [c["name"] for c in d["spec"]["template"]["spec"]["containers"]]
            if "spire-controller-manager" in names:
                out.append("StatefulSet/spire-server:spire-controller-manager")
    return sorted(set(out))


def scm_config(docs: list[dict]) -> dict:
    cm = by_kind(docs, "ConfigMap")["spire-controller-manager"]
    return c2.to_json(cm["data"]["controller-manager-config.yaml"])[0]


def fragment_trust_domain() -> str:
    text = (CHART / "values-fragments" / "spire.yaml").read_text()
    match = re.search(r'(?m)^      trustDomain: "([^"]+)"$', text)
    assert match, "trustDomain not found in the spire fragment"
    return match.group(1)


class SpireControllerManagerRenderTest(unittest.TestCase):
    copy: c2.ChartCopy

    @classmethod
    def setUpClass(cls) -> None:
        cls.copy = c2.ChartCopy(identity_on=True)
        REPORT["identity_on_variant"]["copy_changes"] = list(cls.copy.changes)
        cls.staging = c2.render(cls.copy.path, "staging", extra=WORKER)

    @classmethod
    def tearDownClass(cls) -> None:
        cls.copy.close()

    def mutated(self) -> c2.ChartCopy:
        copy = c2.ChartCopy(identity_on=True)
        self.addCleanup(copy.close)
        return copy

    def test_render_authoritative(self) -> None:
        """The real chart renders in every topology; with the shipped fragments (agp.identity off)
        none of N4's objects render."""
        self.assertFalse(c2.blanket_refusal(CHART), "validate.yaml still refuses governance: C5 not merged")
        identity_on = c2.shipped_identity_on(CHART)
        for topology in c2.TOPOLOGIES:
            with self.subTest(topology=topology):
                found = n4_objects(c2.render(CHART, topology, extra=worker(topology)))
                REPORT["authoritative_per_topology"][topology] = found
                if not identity_on:
                    self.assertEqual(found, [], f"{topology}: N4 objects render with agp.identity off")
        REPORT["render_authoritative"] = True

    def test_identity_on_topologies(self) -> None:
        """Identity-on copy: the controller and the writer render exactly in the SPIRE topologies."""
        for topology in c2.TOPOLOGIES:
            with self.subTest(topology=topology):
                found = n4_objects(c2.render(self.copy.path, topology, extra=worker(topology)))
                REPORT["identity_on_variant"]["per_topology"][topology] = found
                if topology in c2.SPIRE_TOPOLOGIES:
                    self.assertIn("StatefulSet/spire-server:spire-controller-manager", found)
                    self.assertIn("Deployment/worker-temporal:SPIRE_ENTRIES_ENABLED", found)
                    self.assertIn("ValidatingAdmissionPolicy/platform-agent-spire-entries-writer", found)
                else:
                    self.assertEqual(found, [], f"{topology} runs no SPIRE")

    def test_controller_manager_config(self) -> None:
        """test_controller_manager_config: the sidecar and its ControllerManagerConfig."""
        docs = self.staging
        cfg = scm_config(docs)
        self.assertEqual(cfg["apiVersion"], "spire.spiffe.io/v1alpha1")
        self.assertEqual(cfg["kind"], "ControllerManagerConfig")
        self.assertEqual(cfg["className"], "agent-guard")
        self.assertIs(cfg["watchClassless"], False)
        self.assertEqual(cfg["entryIDPrefix"], "agent-guard")
        self.assertNotIn("entryIDPrefixCleanup", cfg)
        self.assertEqual(cfg["reconcile"], {"clusterSPIFFEIDs": True, "clusterFederatedTrustDomains": False, "clusterStaticEntries": False})
        self.assertEqual(cfg["spireServerSocketPath"], "/tmp/spire-server/private/api.sock")
        self.assertEqual(cfg["validatingWebhookConfigurationName"], "agent-guard-spire-controller-manager-webhook")
        self.assertEqual(cfg["trustDomain"], fragment_trust_domain())
        self.assertEqual(cfg["clusterName"], "platform-staging")
        self.assertEqual(cfg["ignoreNamespaces"], ["^kube-system$", "^kube-public$"])
        for ns in ("platform-staging", "tenant-a-agents", "my-kube-system-agents"):
            self.assertFalse(any(re.search(p, ns) for p in cfg["ignoreNamespaces"]), f"{ns} would be ignored")
        # Ports must not clash with the SPIRE server's 8080 (health) and 8081 (grpc) in the shared pod.
        self.assertEqual(cfg["metrics"], {"bindAddress": "127.0.0.1:8082"})
        self.assertEqual(cfg["health"], {"healthProbeBindAddress": "0.0.0.0:8083"})
        self.assertEqual(cfg["webhook"], {"port": 9443})
        # v0.7.0 decodes gcInterval as time.Duration (integer nanoseconds): reconcileInterval 10s.
        self.assertEqual(cfg["gcInterval"], 10_000_000_000)
        # k8s_psat in server.conf uses the same cluster name.
        server_conf = by_kind(docs, "ConfigMap")["spire-server"]["data"]["server.conf"]
        self.assertIn('"platform-staging" = {', server_conf)

        sts = by_kind(docs, "StatefulSet")["spire-server"]
        containers = {c["name"]: c for c in sts["spec"]["template"]["spec"]["containers"]}
        self.assertEqual(set(containers), {"spire-server", "spire-controller-manager"})
        side = containers["spire-controller-manager"]
        self.assertEqual(side["image"], SCM_IMAGE)
        self.assertEqual(side["args"], ["--config", "/run/spire-controller-manager/controller-manager-config.yaml"])
        sc = side["securityContext"]
        self.assertEqual(sc, {"runAsNonRoot": True, "allowPrivilegeEscalation": False, "readOnlyRootFilesystem": True,
                              "capabilities": {"drop": ["ALL"]}, "seccompProfile": {"type": "RuntimeDefault"}})
        mounts = {m["name"]: m for m in side["volumeMounts"]}
        self.assertEqual(mounts["server-socket"]["mountPath"], "/tmp/spire-server", "the admin socket is shared inside the pod only")
        server_mounts = {m["name"]: m["mountPath"] for m in containers["spire-server"]["volumeMounts"]}
        self.assertEqual(server_mounts["server-socket"], "/tmp/spire-server")
        self.assertEqual({e["name"]: e["value"] for e in side["env"]}, {"TMPDIR": "/run/spire-controller-manager-tmp"})
        self.assertEqual(mounts["spire-controller-manager-tmp"]["mountPath"], "/run/spire-controller-manager-tmp")
        # No Service exposes the admin socket; the only new Service is the webhook.
        svc = by_kind(docs, "Service")["spire-controller-manager-webhook"]
        self.assertEqual(svc["spec"]["ports"], [{"name": "webhook", "port": 443, "targetPort": "webhook", "protocol": "TCP"}])
        self.assertEqual(svc["spec"]["selector"], {"app.kubernetes.io/name": "spire-server"})
        np = by_kind(docs, "NetworkPolicy")["spire-server"]
        self.assertIn({"from": [{"ipBlock": {"cidr": API_CIDR}}, {"ipBlock": {"cidr": "10.96.0.1/32"}}],
                       "ports": [{"port": 9443, "protocol": "TCP"}]}, np["spec"]["ingress"])
        self.assertFalse([r for r in np["spec"]["ingress"] if "from" not in r], "no any-source ingress rule")
        # Webhook configuration: upstream's ClusterSPIFFEID webhook only, pointed at the Service.
        vwc = by_kind(docs, "ValidatingWebhookConfiguration")["agent-guard-spire-controller-manager-webhook"]
        self.assertEqual(len(vwc["webhooks"]), 1)
        hook = vwc["webhooks"][0]
        up = UPSTREAM_CLUSTERSPIFFEID_WEBHOOK
        self.assertEqual({k: hook[k] for k in ("admissionReviewVersions", "failurePolicy", "name", "sideEffects", "rules")},
                         {k: up[k] for k in ("admissionReviewVersions", "failurePolicy", "name", "sideEffects", "rules")})
        self.assertEqual(hook["clientConfig"], {"service": {"name": "spire-controller-manager-webhook", "namespace": "platform-staging", "path": up["path"]}})

        # Refusals: the render fails.
        fragment = "values-fragments/spire.yaml"
        base = '        entryIDPrefix: "agent-guard"\n'
        cases = {
            "entryIDPrefixCleanup": (base, base + '        entryIDPrefixCleanup: ""\n', "entryIDPrefixCleanup is refused"),
            "watchClassless": (base, base + "        watchClassless: true\n", "watchClassless is refused"),
            "other_class": ('className: "agent-guard"', 'className: "other"', "className must be agent-guard"),
            "other_prefix": (base, '        entryIDPrefix: "other"\n', "entryIDPrefix must be agent-guard"),
            "image_not_pin": (SCM_IMAGE, SCM_IMAGE.replace("d7b9e710", "d7b9e711"), "not the deploy/images.lock pin"),
            "image_tag_only": (SCM_IMAGE, "ghcr.io/spiffe/spire-controller-manager:0.7.0", "not the deploy/images.lock pin"),
            "unknown_key": (base, base + '        clusterDomain: "cluster.local"\n', "unknown key"),
            "interval_not_duration": ('reconcileInterval: "10s"', 'reconcileInterval: "soon"', "Go duration"),
            "interval_fractional": ('reconcileInterval: "10s"', 'reconcileInterval: "1m30s"', "whole seconds or minutes"),
        }
        for name, (old, new, message) in cases.items():
            with self.subTest(refusal=name):
                copy = self.mutated()
                copy.edit(fragment, old, new)
                with self.assertRaises(c2.RenderError) as raised:
                    c2.render(copy.path, "staging", extra=WORKER, composed=False)
                self.assertIn(message, str(raised.exception))
                REPORT["refusals"][name] = message
        with self.subTest(refusal="enabled_not_boolean"):
            copy = self.mutated()
            copy.edit(fragment, "      controllerManager:\n        enabled: true", '      controllerManager:\n        enabled: "yes"')
            with self.assertRaises(c2.RenderError) as raised:
                c2.render(copy.path, "staging", extra=WORKER, composed=False)
            self.assertIn("must be a boolean", str(raised.exception))
        # The composer's closed schema refuses the same keys before the template sees them.
        with self.subTest(refusal="schema_entryIDPrefixCleanup"):
            copy = self.mutated()
            copy.edit(fragment, base, base + '        entryIDPrefixCleanup: ""\n')
            with self.assertRaises(c2.RenderError):
                c2.render(copy.path, "staging", extra=WORKER)
        with self.subTest(off="controllerManager disabled"):
            copy = self.mutated()
            copy.edit(fragment, "      controllerManager:\n        enabled: true", "      controllerManager:\n        enabled: false")
            found = n4_objects(c2.render(copy.path, "staging", extra=WORKER))
            self.assertEqual(found, [], "controller off: no sidecar, no writer")

    def test_spire_server_api_egress_without_controller(self) -> None:
        """the SPIRE server's own API egress (node attestation, bundle notifier) renders with
        the declared CIDRs when the controller manager is off; without CIDRs none renders."""
        copy = self.mutated()
        copy.edit("values-fragments/spire.yaml", "      controllerManager:\n        enabled: true", "      controllerManager:\n        enabled: false")

        def api_rules(*extra: str) -> list:
            docs = c2.render(copy.path, "staging", extra=extra)
            self.assertEqual(n4_objects(docs), [], "controller off: no sidecar, no writer")
            np = by_kind(docs, "NetworkPolicy")["spire-server"]
            return [r for r in np["spec"]["egress"] if any(p.get("port") in (443, 6443) for p in r.get("ports", []))]

        self.assertEqual(api_rules(), [])
        self.assertEqual(api_rules(*CIDRS), [{"to": [{"ipBlock": {"cidr": API_CIDR}}, {"ipBlock": {"cidr": "10.96.0.1/32"}}],
                                              "ports": [{"port": 443, "protocol": "TCP"}, {"port": 6443, "protocol": "TCP"}]}])

    def test_controller_rbac_matches_upstream(self) -> None:
        """The controller ClusterRole and leader-election Role equal upstream v0.7.0 minus the two
        uninstalled resources, bound to the SPIRE server ServiceAccount."""
        docs = self.staging
        want = []
        for rule in UPSTREAM_CLUSTER_RULES:
            resources = [r for r in rule["resources"] if r.split("/")[0] not in OMITTED]
            want.append({**rule, "resources": resources})
        role = by_kind(docs, "ClusterRole")["platform-spire-controller-manager"]
        self.assertEqual(role["rules"], want)
        leader = by_kind(docs, "Role")["spire-controller-manager-leader-election"]
        self.assertEqual(leader["rules"], UPSTREAM_LEADER_RULES)
        for kind, name in (("ClusterRoleBinding", "platform-spire-controller-manager"), ("RoleBinding", "spire-controller-manager-leader-election")):
            binding = by_kind(docs, kind)[name]
            self.assertEqual(binding["subjects"], [{"kind": "ServiceAccount", "name": "spire-server", "namespace": "platform-staging"}])
            self.assertEqual(binding["roleRef"]["name"], name)

    def test_writer_clusterrole_minimal(self) -> None:
        """test_writer_clusterrole_minimal: the writer's only grant is clusterspiffeids
        get/list/watch/create/update/delete, bound to worker-temporal; nothing else binds it."""
        docs = self.staging
        role = by_kind(docs, "ClusterRole")["platform-agent-spire-entries"]
        self.assertEqual(role["rules"], [{"apiGroups": ["spire.spiffe.io"], "resources": ["clusterspiffeids"],
                                          "verbs": ["get", "list", "watch", "create", "update", "delete"]}])
        self.assertNotIn("aggregationRule", role)
        bound = []
        for kind in ("ClusterRoleBinding", "RoleBinding"):
            for name, binding in by_kind(docs, kind).items():
                for subject in binding.get("subjects", []):
                    if subject.get("name") == "worker-temporal":
                        bound.append((kind, name, binding["roleRef"]["name"], subject.get("namespace")))
        self.assertEqual(bound, [("ClusterRoleBinding", "platform-agent-spire-entries", "platform-agent-spire-entries", "platform-staging")])
        # Mutant check: an extra verb or resource in the template is caught.
        for name, (old, new) in {
            "extra_verb": ('verbs: ["get", "list", "watch", "create", "update", "delete"]', 'verbs: ["get", "list", "watch", "create", "update", "delete", "patch"]'),
            "extra_resource": ('resources: ["clusterspiffeids"]', 'resources: ["clusterspiffeids", "clusterstaticentries"]'),
        }.items():
            with self.subTest(mutant=name):
                copy = self.mutated()
                copy.edit("templates/agent-spire-entries-rbac.yaml", old, new)
                rules = by_kind(c2.render(copy.path, "staging", extra=WORKER), "ClusterRole")["platform-agent-spire-entries"]["rules"]
                self.assertNotEqual(rules, role["rules"])

    def test_agent_entries_admission_policy(self) -> None:
        """the ValidatingAdmissionPolicy and binding restrict exactly the writer SA to
        managed agent objects (behaviour is proven in kind: TestAgentSpireEntriesAdmissionPolicy)."""
        docs = self.staging
        vap = by_kind(docs, "ValidatingAdmissionPolicy")["platform-agent-spire-entries-writer"]
        self.assertEqual(vap["apiVersion"], "admissionregistration.k8s.io/v1")
        spec = vap["spec"]
        self.assertEqual(spec["failurePolicy"], "Fail")
        self.assertEqual(spec["matchConstraints"]["resourceRules"],
                         [{"apiGroups": ["spire.spiffe.io"], "apiVersions": ["*"], "operations": ["CREATE", "UPDATE", "DELETE"], "resources": ["clusterspiffeids"]}])
        self.assertEqual(spec["matchConditions"], [{"name": "agent-spire-entries-writer",
                                                    "expression": "request.userInfo.username == 'system:serviceaccount:platform-staging:worker-temporal'"}])
        exprs = " ".join(v["expression"] for v in spec["validations"])
        variables = {v["name"]: v["expression"] for v in spec["variables"]}
        self.assertEqual(variables["target"], "request.operation == 'DELETE' ? oldObject : object")
        self.assertEqual(variables["managedName"], f"'^agent-guard-agent-{UUID7}$'")
        for needle in ("variables.target.metadata.name.matches(variables.managedName)",
                       "variables.target.metadata.labels['agentguard.pingalert.io/managed-by'] == 'agent-spire-entries'",
                       "request.operation != 'UPDATE' || (",
                       "oldObject.metadata.name.matches(variables.managedName)",
                       "object.spec.className == 'agent-guard'",
                       "'spiffe://{' + '{ .TrustDomain }}/tenant/'",
                       "['kube-system', 'kube-public', 'platform-staging']",
                       "duration(object.spec.ttl) <= duration('900s')",
                       "duration(object.spec.jwtTtl) <= duration('900s')"):
            self.assertIn(needle, exprs)
        self.assertTrue(all(v.get("reason") == "Forbidden" for v in spec["validations"]))
        binding = by_kind(docs, "ValidatingAdmissionPolicyBinding")["platform-agent-spire-entries-writer"]
        self.assertEqual(binding["spec"], {"policyName": "platform-agent-spire-entries-writer", "validationActions": ["Deny"]})
        # Without the worker (temporal off) there is no writer: no RBAC, no policy; the
        # controller still renders.
        off = c2.render(self.copy.path, "staging")
        self.assertNotIn("platform-agent-spire-entries-writer", by_kind(off, "ValidatingAdmissionPolicy"))
        self.assertNotIn("platform-agent-spire-entries", by_kind(off, "ClusterRole"))
        self.assertIn("platform-spire-controller-manager", by_kind(off, "ClusterRole"))

    def test_worker_writer_wiring(self) -> None:
        """worker-temporal gets the projected token (no automount), the API CA, the tenant map, the
        DSN and SPIRE_ENTRIES_* settings only when the writer renders."""
        docs = self.staging
        dep = by_kind(docs, "Deployment")["worker-temporal"]
        pod = dep["spec"]["template"]["spec"]
        self.assertEqual(pod["serviceAccountName"], "worker-temporal")
        self.assertIs(pod["automountServiceAccountToken"], False)
        env = {e["name"]: e.get("value") for e in pod["containers"][0]["env"]}
        self.assertEqual({k: v for k, v in env.items() if k.startswith("SPIRE_ENTRIES_")}, {
            "SPIRE_ENTRIES_ENABLED": "true",
            "SPIRE_ENTRIES_TENANT_NAMESPACES_FILE": "/etc/platform/spire-entries/tenant-namespaces.json",
            "SPIRE_ENTRIES_RELEASE_NAMESPACE": "platform-staging",
            "SPIRE_ENTRIES_INTERVAL": "60s",
            "SPIRE_ENTRIES_KUBE_CA_FILE": "/var/run/agent-guard/kube-ca/ca.crt",
            "SPIRE_ENTRIES_KUBE_TOKEN_FILE": "/var/run/agent-guard/kube-token/token",
        })
        self.assertEqual(env["WORKER_DATABASE_URL_FILE"], "/var/run/secrets/worker-db/database-url")
        volumes = {v["name"]: v for v in pod["volumes"]}
        self.assertEqual(volumes["kube-token"]["projected"]["sources"], [{"serviceAccountToken": {"path": "token", "expirationSeconds": 600}}])
        self.assertEqual(volumes["kube-ca"]["configMap"]["name"], "kube-root-ca.crt")
        self.assertEqual(volumes["spire-entries-tenants"]["configMap"]["name"], "agent-spire-entries-tenant-namespaces")
        self.assertEqual(volumes["worker-db"]["secret"]["secretName"], "worker-temporal-db")
        mounts = {m["name"]: m for m in pod["containers"][0]["volumeMounts"]}
        for name in ("kube-token", "kube-ca", "spire-entries-tenants", "worker-db"):
            self.assertIs(mounts[name]["readOnly"], True, name)
        self.assertEqual(mounts["kube-token"]["mountPath"], "/var/run/agent-guard/kube-token")
        self.assertFalse(any(m["mountPath"].startswith("/var/run/secrets/kubernetes.io") for m in mounts.values()))
        np = by_kind(docs, "NetworkPolicy")["worker-temporal"]
        self.assertTrue(any(p["port"] == 5432 for rule in np["spec"]["egress"] for p in rule.get("ports", [])), "Postgres egress for the registry read")
        # Eval workers never get the writer.
        for name, other in by_kind(docs, "Deployment").items():
            if name != "worker-temporal":
                names = {e["name"] for c in other["spec"]["template"]["spec"]["containers"] for e in c.get("env", [])}
                self.assertFalse(any(n.startswith("SPIRE_ENTRIES_") for n in names), name)
        # agp.identity off: no writer env.
        copy = self.mutated()
        copy.edit("values-fragments/agp-identity.yaml", "    enabled: true", "    enabled: false")
        off = by_kind(c2.render(copy.path, "staging", extra=WORKER), "Deployment")["worker-temporal"]
        names = {e["name"] for e in off["spec"]["template"]["spec"]["containers"][0]["env"]}
        self.assertFalse(any(n.startswith("SPIRE_ENTRIES_") for n in names))
        self.assertNotIn("kube-token", {v["name"] for v in off["spec"]["template"]["spec"]["volumes"]})

    def test_api_server_cidrs(self) -> None:
        """the writer's API egress and the webhook ingress use only the declared
        temporal.worker.spireEntries.apiServerCIDRs; the render fails without them (writer on),
        and malformed, /0 or unknown settings are refused (template and schema)."""
        docs = self.staging
        np = by_kind(docs, "NetworkPolicy")["worker-temporal"]
        api_rules = [r for r in np["spec"]["egress"] if any(p.get("port") in (443, 6443) for p in r.get("ports", []))]
        self.assertEqual(api_rules, [{"to": [{"ipBlock": {"cidr": API_CIDR}}, {"ipBlock": {"cidr": "10.96.0.1/32"}}],
                                      "ports": [{"port": 443, "protocol": "TCP"}, {"port": 6443, "protocol": "TCP"}]}])
        # In this render the only rule on 443/6443 is the one above (C3's anyPeer rules for external
        # Temporal and Postgres use their own ports).
        chart = self.copy.path
        retention = by_kind(c2.render(chart, "staging", extra=WORKER + (
            "--set", "temporal.worker.workflows={agp.hybrid.HybridRetentionWorkflow}", "--set", "temporal.entitledPacks={agp.hybrid}",
            "--set", "objectStore.endpoint=https://objects.example.internal", "--set", "objectStore.secretName=tenant-objects")),
            "NetworkPolicy")["worker-temporal"]
        rules443 = [r for r in retention["spec"]["egress"] if any(p.get("port") == 443 for p in r.get("ports", []))]
        self.assertEqual(rules443, [{"to": [{"ipBlock": {"cidr": API_CIDR}}, {"ipBlock": {"cidr": "10.96.0.1/32"}}],
                                     "ports": [{"port": 443, "protocol": "TCP"}, {"port": 6443, "protocol": "TCP"}]}],
                         "the worker reaches no address on 443 beyond the writer's API server CIDRs")
        for name, extra, message in (
            ("missing", WORKER_NO_CIDRS, "apiServerCIDRs must list"),
            ("malformed", WORKER_NO_CIDRS + ("--set", "temporal.worker.spireEntries.apiServerCIDRs={kubernetes.default}"), "entries must be CIDRs"),
            ("open_v4", WORKER_NO_CIDRS + ("--set", "temporal.worker.spireEntries.apiServerCIDRs={0.0.0.0/0}"), "non-zero prefix"),
            ("open_v6", WORKER_NO_CIDRS + ("--set", "temporal.worker.spireEntries.apiServerCIDRs={::/0}"), "non-zero prefix"),
            ("unknown_sibling", WORKER + ("--set", "temporal.worker.spireEntries.apiServerCIDR={" + API_CIDR + "}"), "not an agent SPIRE entries writer setting"),
        ):
            with self.subTest(template=name):
                # Template-only: Helm's schema validation off, so the template's own checks refuse it.
                with self.assertRaises(c2.RenderError) as raised:
                    c2.render(chart, "staging", extra=extra + ("--skip-schema-validation",), composed=False)
                self.assertIn(message, str(raised.exception))
                REPORT["refusals"]["cidrs_" + name] = message
            with self.subTest(schema=name):
                with self.assertRaises(c2.RenderError):
                    c2.render(chart, "staging", extra=extra)
        # Controller without the writer (temporal off): the list is optional; without it no 9443
        # ingress renders (webhook calls fail closed), with it only those CIDRs are admitted.
        bare = by_kind(c2.render(chart, "staging"), "NetworkPolicy")["spire-server"]
        self.assertFalse([r for r in bare["spec"]["ingress"] if any(p.get("port") == 9443 for p in r.get("ports", []))])
        listed = by_kind(c2.render(chart, "staging", extra=CIDRS), "NetworkPolicy")["spire-server"]
        self.assertIn({"from": [{"ipBlock": {"cidr": API_CIDR}}, {"ipBlock": {"cidr": "10.96.0.1/32"}}],
                       "ports": [{"port": 9443, "protocol": "TCP"}]}, listed["spec"]["ingress"])

    def test_schema_api_server_cidrs(self) -> None:
        """temporal.worker.spireEntries.apiServerCIDRs schema cases."""
        schema = schema_check.load_schema(CHART)
        node = schema["properties"]["temporal"]["properties"]["worker"]["properties"]["spireEntries"]
        self.assertIs(node["additionalProperties"], False)

        def errors(settings: dict) -> list[str]:
            return schema_check.errors(node, settings, root=schema)

        self.assertEqual(errors({"apiServerCIDRs": [API_CIDR, "10.96.0.0/12", "fd00::/8", "2001:db8::1/128"]}), [])
        self.assertEqual(errors({}), [], "optional in the schema; the template requires it with the writer")
        self.assertTrue(errors({"apiServerCIDRs": []}), "empty list")
        for bad in ("172.18.0.2", "172.18.0.256/32", "172.18.0.2/33", "kubernetes.default/32", "fd00::/129", "", "0/0",
                    "0.0.0.0/0", "10.0.0.0/0", "::/0", "fd00::/0", "10.0.0.0/01"):
            with self.subTest(cidr=bad):
                self.assertTrue(errors({"apiServerCIDRs": [bad]}), f"malformed CIDR {bad!r} accepted")
        self.assertTrue(errors({"apiServerCIDRs": [API_CIDR, API_CIDR]}), "duplicates")
        self.assertTrue(errors({"apiServerCIDRs": API_CIDR}), "not a list")
        self.assertTrue(errors({"apiServerCIDRs": [API_CIDR], "apiServerCIDR": [API_CIDR]}), "unknown sibling key")

    def test_writer_replica_floor(self) -> None:
        """with the writer the main worker has 1 replica even when no workflow pack is
        entitled; without the writer the C3/P1 rule (0) stands."""
        dep = by_kind(self.staging, "Deployment")["worker-temporal"]
        self.assertEqual(dep["spec"]["replicas"], 1)
        self.assertEqual(json.loads(dep["metadata"]["annotations"]["platform.agentguard.pingalert.io/workflow-catalog"]), {})
        copy = self.mutated()
        copy.edit("values-fragments/agp-identity.yaml", "    enabled: true", "    enabled: false")
        off = by_kind(c2.render(copy.path, "staging", extra=WORKER), "Deployment")["worker-temporal"]
        self.assertEqual(off["spec"]["replicas"], 0, "no writer, no entitled workflow: 0 replicas as before")

    def test_crd_pinned(self) -> None:
        """test_crd_pinned: the vendored CRD is byte-identical to tag v0.7.0, and it is the only CRD."""
        digest = hashlib.sha256(CRD_FILE.read_bytes()).hexdigest()
        REPORT["crd_sha256"] = digest
        self.assertEqual(digest, CRD_SHA256)
        self.assertEqual(sorted(p.name for p in (CHART / "crds").iterdir()), [CRD_FILE.name])
        crd = c2.to_json(CRD_FILE.read_text())[0]
        self.assertEqual(crd["spec"]["names"]["kind"], "ClusterSPIFFEID")
        self.assertEqual(crd["spec"]["scope"], "Cluster")


if __name__ == "__main__":
    result = unittest.main(exit=False, verbosity=2).result
    report = os.environ.get("SPIRE_CONTROLLER_MANAGER_RENDER_REPORT")
    if report:
        REPORT["tests_run"] = result.testsRun
        REPORT["failures"] = len(result.failures) + len(result.errors)
        Path(report).write_text(json.dumps(REPORT, indent=2, sort_keys=True) + "\n")
    sys.exit(0 if result.wasSuccessful() else 1)
