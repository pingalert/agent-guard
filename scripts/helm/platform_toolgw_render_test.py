#!/usr/bin/env python3
""" (N2) render tests for deploy/helm/platform/templates/tool-gw.yaml.

The platform chart renders the Tool Gateway (Deployment, ServiceAccount, Service, NetworkPolicy)
only when agp.tools is on in values-fragments/agp-tools.yaml, modules.governance.enabled is true
and the topology is staging, prod-saas or dedicated. With the pack on, every missing dependency
fails the render (deny closed). Run: python3 scripts/helm/platform_toolgw_render_test.py

Templates read agp.*, kill and toolExecutor from the chart fragment files (.Files.Get), so the
positive cases render a temporary chart copy whose fragments turn the pack on; each copy's edits
are listed in REPORT. The shipped chart (pack off) is rendered unmodified in every topology.
Rendered streams are converted to JSON by Helm itself (the scripts/test_helm.sh technique). Set
PLATFORM_TOOLGW_RENDER_REPORT=<path> to write the run's summary as JSON.
"""
from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
CHART = ROOT / "deploy" / "helm" / "platform"
TOPOLOGIES = ("local", "ci", "staging", "prod-saas", "dedicated", "hybrid-control", "hybrid-dp", "airgap")
HOSTED = ("staging", "prod-saas", "dedicated")
CRD_API = "spire.spiffe.io/v1alpha1/ClusterSPIFFEID"
TEST_IMAGE = "example.org/agent-guard/tool-gw@sha256:" + "b" * 64  # render-only placeholder
KILL_KEY_ID = "kill-2026-10"
KILL_KEY_SECRET = "tool-gw-kill-public-key"
INGRESS_NAMESPACES = ["agents-a", "agents-b"]
SOCKET_DIR = "/run/spire/agent-sockets"
TOOLGW_OBJECTS = {("Deployment", "tool-gw"), ("Service", "tool-gw"), ("NetworkPolicy", "tool-gw"), ("ServiceAccount", "tool-gw")}

REPORT: dict = {"shipped_pack_off": {}, "pack_on_per_topology": {}, "copy_changes": [], "refusals": {}}


class RenderError(Exception):
    pass


def helm(*args: str) -> str:
    proc = subprocess.run(["helm", *args], capture_output=True, text=True)
    if proc.returncode != 0:
        raise RenderError(proc.stderr.strip() or proc.stdout.strip())
    return proc.stdout


_TOJSON_TEMPLATE = """{{- $out := list }}
{{- range regexSplit "(?m)^---[ \\t]*$" (.Files.Get "render.yaml") -1 }}
{{- $doc := fromYaml . }}
{{- if hasKey $doc "Error" }}{{ fail (printf "unparseable manifest: %s" $doc.Error) }}{{ end }}
{{- if $doc }}{{ $out = append $out $doc }}{{ end }}
{{- end }}
# {{ toJson $out }}
"""


def to_json(stream: str) -> list[dict]:
    """Parse a rendered multi-document stream with Helm's own YAML parser."""
    with tempfile.TemporaryDirectory(prefix="n2-tojson-") as tmp:
        chart = Path(tmp)
        (chart / "templates").mkdir()
        (chart / "Chart.yaml").write_text("apiVersion: v2\nname: render-json\nversion: 0.0.0\n")
        (chart / "templates" / "out.yaml").write_text(_TOJSON_TEMPLATE)
        (chart / "render.yaml").write_text(stream)
        out = helm("template", "render-json", str(chart))
    for line in out.splitlines():
        if line.startswith("# ["):
            return json.loads(line[2:])
    raise RenderError("could not convert the render to JSON")


def tools_fragment(image: str | None = TEST_IMAGE, enabled: str = "true", replicas: str = "2", risk_map: str = "tool-gw-risk-map",
                   hitl: str = "false", namespaces: list[str] | None = None) -> str:
    namespaces = INGRESS_NAMESPACES if namespaces is None else namespaces
    lines = ["agp:", "  tools:", f"    enabled: {enabled}", "    gateway:"]
    if image is not None:
        lines.append(f"      image: {json.dumps(image)}")
    lines += [f"      replicas: {replicas}", f"      riskMapConfigMap: {json.dumps(risk_map)}", f"      hitlEnabled: {hitl}",
              f"      ingressNamespaces: {json.dumps(namespaces)}"]
    return "\n".join(lines) + "\n"


class ChartCopy:
    """A temporary copy of the platform chart with the pack turned on through its fragments:
    agp.tools on with a gateway block, agp.identity on, kill on with a signing key id and public
    key Secret. Every change is recorded."""

    def __init__(self, pack_on: bool = True) -> None:
        self.tmp = tempfile.TemporaryDirectory(prefix="n2-toolgw-")
        self.path = Path(self.tmp.name) / "platform"
        shutil.copytree(CHART, self.path)
        self.changes: list[str] = []
        if pack_on:
            self.write("values-fragments/agp-tools.yaml", tools_fragment())
            if "    enabled: false" in (self.path / "values-fragments" / "agp-identity.yaml").read_text():
                # the shipped fragment is on; this flip is a no-op there.
                self.edit("values-fragments/agp-identity.yaml", "    enabled: false", "    enabled: true")
            self.edit("values-fragments/kill.yaml", "kill:\n  enabled: false", "kill:\n  enabled: true")
            self.edit("values-fragments/kill.yaml", 'keyId: ""', f'keyId: "{KILL_KEY_ID}"')
            self.edit("values-fragments/kill.yaml", 'publicKeySecretName: ""', f'publicKeySecretName: "{KILL_KEY_SECRET}"')
            # with kill on, control-api (the publisher) needs its signing-key Secret.
            self.edit("values-fragments/kill.yaml", 'signingKeySecretName: ""', 'signingKeySecretName: "kill-signing-key"')

    def write(self, relative: str, text: str) -> None:
        (self.path / relative).write_text(text)
        self.changes.append(f"{relative} replaced")

    def edit(self, relative: str, old: str, new: str) -> None:
        target = self.path / relative
        text = target.read_text()
        if old not in text:
            raise AssertionError(f"{relative}: {old!r} not found")
        target.write_text(text.replace(old, new, 1))
        self.changes.append(f"{relative}: {old.strip()!r} -> {new.strip()!r}")

    def close(self) -> None:
        self.tmp.cleanup()


def render(chart: Path, topology: str, extra: tuple[str, ...] = (), governance: bool = True) -> list[dict]:
    args = ["template", "platform", str(chart), "-f", str(chart / f"values-{topology}.yaml"), "--namespace", f"platform-{topology}",
            "--api-versions", CRD_API]
    # governance=False forces it off: the demo topology files turn it on.
    args += ["--set", f"modules.governance.enabled={'true' if governance else 'false'}"]
    return to_json(helm(*args, *extra))


def toolgw_objects(docs: list[dict]) -> dict[tuple[str, str], dict]:
    found = {}
    for d in docs:
        name = d.get("metadata", {}).get("name", "")
        labels = d.get("metadata", {}).get("labels") or {}
        if name == "tool-gw" or labels.get("app.kubernetes.io/name") == "tool-gw":
            found[(d.get("kind"), name)] = d
    return found


def deployment(docs: list[dict]) -> dict:
    found = toolgw_objects(docs)
    if ("Deployment", "tool-gw") not in found:
        raise AssertionError(f"no tool-gw Deployment rendered; objects {sorted(found)}")
    return found[("Deployment", "tool-gw")]


def container(docs: list[dict]) -> dict:
    containers = deployment(docs)["spec"]["template"]["spec"]["containers"]
    if len(containers) != 1:
        raise AssertionError(f"tool-gw pod must run exactly one container, got {len(containers)}")
    return containers[0]


def env(docs: list[dict]) -> dict[str, dict]:
    out: dict[str, dict] = {}
    for item in container(docs).get("env", []):
        if item["name"] in out:
            raise AssertionError(f"duplicate env {item['name']}")
        out[item["name"]] = item
    return out


def env_value(docs: list[dict], name: str) -> str:
    item = env(docs)[name]
    if "value" not in item:
        raise AssertionError(f"{name} is not a literal value: {item}")
    return item["value"]


def secret_ref(docs: list[dict], name: str) -> tuple[str, str]:
    ref = env(docs)[name]["valueFrom"]["secretKeyRef"]
    return ref["name"], ref["key"]


def control_api_env(docs: list[dict]) -> dict[str, dict]:
    """control-api's container env by name ({} when control-api does not render)."""
    for d in docs:
        if d.get("kind") == "Deployment" and d.get("metadata", {}).get("name") == "control-api":
            containers = [c for c in d["spec"]["template"]["spec"]["containers"] if c["name"] == "control-api"]
            return {item["name"]: item for item in containers[0].get("env", [])}
    return {}


def volumes(docs: list[dict]) -> dict[str, dict]:
    return {v["name"]: v for v in deployment(docs)["spec"]["template"]["spec"].get("volumes", [])}


def mounts(docs: list[dict]) -> dict[str, dict]:
    return {m["name"]: m for m in container(docs).get("volumeMounts", [])}


class PlatformToolGwRenderTest(unittest.TestCase):
    copy: ChartCopy

    @classmethod
    def setUpClass(cls) -> None:
        cls.copy = ChartCopy()
        REPORT["copy_changes"] = list(cls.copy.changes)

    @classmethod
    def tearDownClass(cls) -> None:
        cls.copy.close()

    def fresh(self) -> ChartCopy:
        copy = ChartCopy()
        self.addCleanup(copy.close)
        return copy

    def refuses(self, case: str, chart: Path, topology: str, message: str, extra: tuple[str, ...] = ()) -> None:
        with self.assertRaises(RenderError, msg=f"{case}: rendered") as ctx:
            render(chart, topology, extra)
        self.assertIn(message, str(ctx.exception), f"{case}: wrong refusal")
        REPORT["refusals"][case] = message

    # --- presence -----------------------------------------------------------------------

    def test_toolgw_absent_when_off(self) -> None:
        """Pack off (the shipped chart), governance off, or a topology other than
        staging/prod-saas/dedicated: no tool-gw object renders."""
        for topology in TOPOLOGIES:
            with self.subTest(shipped=topology):
                found = toolgw_objects(render(CHART, topology))
                REPORT["shipped_pack_off"][topology] = sorted(f"{k}/{n}" for k, n in found)
                self.assertEqual(found, {}, f"{topology}: shipped chart (pack off) rendered tool-gw")
        for topology in ("local", "ci", "airgap", "hybrid-control", "hybrid-dp"):
            with self.subTest(pack_on=topology):
                self.assertEqual(toolgw_objects(render(self.copy.path, topology)), {}, f"{topology}: tool-gw rendered outside hosted topologies")
        off = self.fresh()
        off.write("values-fragments/agp-tools.yaml", tools_fragment(enabled="false"))
        for topology in HOSTED:
            with self.subTest(fragment_off=topology):
                self.assertEqual(toolgw_objects(render(off.path, topology)), {})
        # governance off: identity must be off too (spire-server.yaml refuses identity without governance)
        ungoverned = ChartCopy(pack_on=False)
        self.addCleanup(ungoverned.close)
        ungoverned.write("values-fragments/agp-tools.yaml", tools_fragment())
        for topology in HOSTED:
            with self.subTest(governance_off=topology):
                self.assertEqual(toolgw_objects(render(ungoverned.path, topology, governance=False)), {})

    def test_operator_values_override_the_fragment_per_topology(self) -> None:
        """agp.tools values (a topology values file, -f or --set) take precedence over the
        fragment, which stays the default: the pack is enabled for one topology without editing the
        global fragment, can be switched off where the fragment has it on, and the p3 ConfigMap
        carries the effective document. Unset keys keep the fragment's value."""
        off = self.fresh()
        off.write("values-fragments/agp-tools.yaml", tools_fragment(enabled="false"))
        for topology in HOSTED:
            with self.subTest(enable=topology):
                self.assertEqual(toolgw_objects(render(off.path, topology)), {})
                docs = render(off.path, topology, ("--set", "agp.tools.enabled=true", "--set", "agp.tools.gateway.replicas=3"))
                self.assertEqual(set(toolgw_objects(docs)), TOOLGW_OBJECTS)
                dep = deployment(docs)
                self.assertEqual(dep["spec"]["replicas"], 3, "operator value wins")
                self.assertEqual(container(docs)["image"], TEST_IMAGE, "unset gateway.image keeps the fragment value")
                cm = next(d for d in docs if d.get("kind") == "ConfigMap" and d["metadata"]["name"] == "platform-p3-values")
                self.assertIn("enabled: true", cm["data"]["agp-tools.yaml"])
                self.assertEqual(toolgw_objects(render(off.path, topology, ("--set", "agp.tools.enabled=false"))), {})
        for topology in HOSTED:
            with self.subTest(disable=topology):
                self.assertEqual(toolgw_objects(render(self.copy.path, topology, ("--set", "agp.tools.enabled=false"))), {},
                                 "false (a zero value) must win over the fragment's true")
        # No operator value: the ConfigMap carries the fragment verbatim.
        shipped = next(d for d in render(CHART, "staging") if d.get("kind") == "ConfigMap" and d["metadata"]["name"] == "platform-p3-values")
        self.assertEqual(shipped["data"]["agp-tools.yaml"].strip(), (CHART / "values-fragments" / "agp-tools.yaml").read_text().strip())

    def test_toolgw_renders_per_topology(self) -> None:
        """Pack on: the four objects in staging, prod-saas and dedicated, with the topology's
        environment, the fragment's identity settings, the Service on 8443 only and probes on the
        plain health listener."""
        spire = (CHART / "values-fragments" / "spire.yaml").read_text()
        trust_domain = re.search(r'trustDomain: "([^"]+)"', spire).group(1)
        issuer = re.search(r'jwtIssuer: "([^"]+)"', spire).group(1)
        for topology in HOSTED:
            with self.subTest(topology=topology):
                docs = render(self.copy.path, topology)
                found = toolgw_objects(docs)
                REPORT["pack_on_per_topology"][topology] = sorted(f"{k}/{n}" for k, n in found)
                self.assertEqual(set(found), TOOLGW_OBJECTS)
                dep = deployment(docs)
                self.assertEqual(dep["spec"]["replicas"], 2)
                c = container(docs)
                self.assertEqual(c["image"], TEST_IMAGE)
                expected = {
                    "TOOLGW_ADDR": "0.0.0.0:8443", "TOOLGW_HEALTH_ADDR": "0.0.0.0:8081",
                    "AGP_TOOLS_ENABLED": "true", "AGP_IDENTITY_ENABLED": "true", "AGP_IDENTITY_HITL_ENABLED": "false",
                    "TOOLGW_ENVIRONMENT": topology, "TOOLGW_TLS": "spiffe",
                    "TOOLGW_SPIFFE_TRUST_DOMAIN": trust_domain, "TOOLGW_SPIFFE_JWT_ISSUER": issuer,
                    "TOOLGW_SPIFFE_ENDPOINT_SOCKET": f"unix://{SOCKET_DIR}/spire-agent.sock",
                    "TOOLGW_POLICY_FILE": "/etc/agent-guard/policy/authz.rego",
                    "TOOLGW_RISK_MAP_FILE": "/etc/agent-guard/risk-map/risk_map.rego",
                    "AGP_RISK_CONTEXT": "enabled",
                }
                for name, value in expected.items():
                    self.assertEqual(env_value(docs, name), value, name)
                self.assertNotIn("TOOLGW_SPIFFE_FAKE_ISSUER", env(docs), "FakeIssuer never outside local")
                self.assertEqual(secret_ref(docs, "TOOLGW_DATABASE_URL"), ("tool-gw-db", "database-url"))
                valkey_host = "cache.dedicated.example.invalid" if topology == "dedicated" else "cache.example.invalid"
                self.assertEqual(env_value(docs, "TOOLGW_VALKEY_ADDR"), f"{valkey_host}:6379")
                self.assertEqual(secret_ref(docs, "TOOLGW_VALKEY_PASSWORD"), ("valkey-credentials", "password"))
                self.assertEqual(env_value(docs, "TOOLGW_GATEWAY_PER_MINUTE"), "30", "the most restrictive edition gatewayPerMinute")
                self.assertEqual(env_value(docs, "TOOLGW_POLICY_VERSION"), "platform-authz-v1")
                self.assertTrue(not any(n.startswith("TOOLGW_OTEL_") for n in env(docs)), "OTLP env must not point at the plain-HTTP collector")
                # probes and ports
                ports = {p["name"]: p for p in c["ports"]}
                self.assertEqual({n: p["containerPort"] for n, p in ports.items()}, {"https": 8443, "metrics": 8081})
                self.assertEqual(c["readinessProbe"]["httpGet"], {"path": "/readyz", "port": "metrics", "scheme": "HTTP"})
                self.assertEqual(c["livenessProbe"]["httpGet"], {"path": "/healthz", "port": "metrics", "scheme": "HTTP"})
                svc = found[("Service", "tool-gw")]
                self.assertEqual(svc["spec"].get("type", "ClusterIP"), "ClusterIP")
                self.assertEqual([(p["name"], p["port"], p["targetPort"]) for p in svc["spec"]["ports"]], [("https", 8443, "https")])
                self.assertEqual(svc["spec"]["selector"], {"app": "tool-gw"})
                policy_cm = volumes(docs)["policy"]["configMap"]
                self.assertEqual(policy_cm["name"], "platform-authz")
                self.assertEqual(volumes(docs)["risk-map"]["configMap"], {"name": "tool-gw-risk-map", "items": [{"key": "risk_map.rego", "path": "risk_map.rego"}]})
                # no HITL: no secret dir, no HITL Valkey
                for name in ("TOOLGW_SECRET_DIR", "TOOLGW_HITL_VALKEY_ADDR", "TOOLGW_HITL_VALKEY_PASSWORD"):
                    self.assertNotIn(name, env(docs))

    # --- refusals -----------------------------------------------------------------------

    def test_toolgw_requires_digest(self) -> None:
        for case, image in {"image_missing": None, "image_tag_only": "example.org/agent-guard/tool-gw:1.0.0",
                            "image_short_digest": "example.org/agent-guard/tool-gw@sha256:abc",
                            "image_uppercase_digest": "example.org/agent-guard/tool-gw@sha256:" + "B" * 64}.items():
            with self.subTest(case=case):
                copy = self.fresh()
                copy.write("values-fragments/agp-tools.yaml", tools_fragment(image=image))
                self.refuses(case, copy.path, "staging", "agp.tools.gateway.image must be pinned by sha256 digest")

    def test_toolgw_requires_dependencies(self) -> None:
        """HITL on without the Valkey password Secret; identity on without a risk map; identity on
        where SPIRE does not render; replicas out of range."""
        copy = self.fresh()
        copy.write("values-fragments/agp-tools.yaml", tools_fragment(hitl="true"))
        copy.edit("values-fragments/hitl.yaml", "      enabled: false", "      enabled: true")
        self.refuses("hitl_without_valkey_secret", copy.path, "staging", "valkey.secretName is required",
                     ("--set", "valkey.secretName=", "--skip-schema-validation"))
        docs = render(copy.path, "staging")
        self.assertEqual(env_value(docs, "AGP_IDENTITY_HITL_ENABLED"), "true")
        self.assertEqual(env_value(docs, "TOOLGW_HITL_VALKEY_ADDR"), "cache.example.invalid:6379")
        self.assertEqual(secret_ref(docs, "TOOLGW_HITL_VALKEY_PASSWORD"), ("valkey-credentials", "password"))
        self.assertEqual(env_value(docs, "TOOLGW_SECRET_DIR"), "/etc/agent-guard/secrets")
        sources = volumes(docs)["secret-dir"]["projected"]["sources"]
        self.assertEqual(sources, [{"secret": {"name": "tool-gw-hitl-token-key", "optional": False,
                                               "items": [{"key": "capability-token-key", "path": "hitl/capability-token-key"}]}}])
        self.assertTrue(mounts(docs)["secret-dir"]["readOnly"])

        copy = self.fresh()
        copy.write("values-fragments/agp-tools.yaml", tools_fragment(risk_map=""))
        self.refuses("risk_map_missing", copy.path, "staging", "agp.tools.gateway.riskMapConfigMap is required")

        copy = self.fresh()
        copy.edit("values-fragments/spire.yaml", "        - prod-saas\n", "")
        self.refuses("identity_without_spire_topology", copy.path, "prod-saas", "requires SPIRE in this topology")
        copy = self.fresh()
        copy.edit("values-fragments/spire.yaml", "    spire:\n      enabled: true", "    spire:\n      enabled: false")
        self.refuses("identity_spire_off", copy.path, "prod-saas", "requires SPIRE in this topology")

        for case, replicas in {"replicas_zero": "0", "replicas_eleven": "11", "replicas_string": '"2"'}.items():
            with self.subTest(case=case):
                copy = self.fresh()
                copy.write("values-fragments/agp-tools.yaml", tools_fragment(replicas=replicas))
                self.refuses(case, copy.path, "staging", "agp.tools.gateway.replicas must be an integer in 1..10")

        copy = self.fresh()
        copy.write("values-fragments/agp-tools.yaml", tools_fragment(enabled='"yes"'))
        self.refuses("pack_switch_not_boolean", copy.path, "staging", "agp.tools.enabled must be a boolean")
        copy = self.fresh()
        copy.write("values-fragments/agp-tools.yaml", tools_fragment(namespaces=["Agents"]))
        self.refuses("ingress_namespace_invalid", copy.path, "staging", "ingressNamespaces must be DNS labels")

    def test_toolgw_hitl_agreement(self) -> None:
        cases = {"gateway_on_fragment_off": ("true", None), "gateway_off_fragment_on": ("false", "true"), "gateway_not_boolean": ('"true"', None)}
        for case, (gateway, fragment) in cases.items():
            with self.subTest(case=case):
                copy = self.fresh()
                copy.write("values-fragments/agp-tools.yaml", tools_fragment(hitl=gateway))
                if fragment:
                    copy.edit("values-fragments/hitl.yaml", "      enabled: false", f"      enabled: {fragment}")
                self.refuses(case, copy.path, "staging", "agp.tools.gateway.hitlEnabled must equal agp.identity.hitl.enabled")

    def test_toolgw_autonomy_switch(self) -> None:
        """The autonomy gate gets the required reviewed policy from the existing policy bundle.
        Removing the required ConfigMap key or rendering the switch without its mount fails."""
        docs = render(self.copy.path, "staging")
        self.assertEqual(env_value(docs, "AGP_AUTONOMY_L4_ENABLED"), "false")
        self.assertNotIn("TOOLGW_AUTONOMY_POLICY_FILE", env(docs))
        self.assertNotIn({"key": "autonomy.rego", "path": "autonomy.rego"}, volumes(docs)["policy"]["configMap"]["items"])
        copy = self.fresh()
        copy.edit("values-fragments/autonomy-l4.yaml", "      enabled: false", "      enabled: true")
        for topology in HOSTED:
            with self.subTest(topology=topology):
                docs = render(copy.path, topology)
                self.assertEqual(env_value(docs, "AGP_AUTONOMY_L4_ENABLED"), "true")
                self.assertEqual(env_value(docs, "TOOLGW_AUTONOMY_POLICY_FILE"), "/etc/agent-guard/policy/autonomy.rego")
                policy = volumes(docs)["policy"]["configMap"]
                self.assertEqual(policy["name"], "platform-authz")
                self.assertIn({"key": "autonomy.rego", "path": "autonomy.rego"}, policy["items"])
                self.assertFalse(policy.get("optional", False), "missing policy must prevent the Pod from starting")
                self.assertEqual(mounts(docs)["policy"], {"name": "policy", "mountPath": "/etc/agent-guard/policy", "readOnly": True})

    def test_toolgw_requires_kill(self) -> None:
        cases = {
            "kill_off": ("kill:\n  enabled: true", "kill:\n  enabled: false", "kill.enabled must be true"),
            "kill_key_id_empty": (f'keyId: "{KILL_KEY_ID}"', 'keyId: ""', "kill.signing.keyId is required"),
            "kill_key_secret_empty": (f'publicKeySecretName: "{KILL_KEY_SECRET}"', 'publicKeySecretName: ""', "kill.signing.publicKeySecretName is required"),
            "kill_ttl_out_of_range": ("ttlSeconds: 30", "ttlSeconds: 31", "kill.ttlSeconds must be within 1..30"),
            "kill_skew_out_of_range": ("skewSeconds: 5", "skewSeconds: 0", "kill.skewSeconds must be within 1..30"),
        }
        for case, (old, new, message) in cases.items():
            with self.subTest(case=case):
                copy = self.fresh()
                copy.edit("values-fragments/kill.yaml", old, new)
                self.refuses(case, copy.path, "staging", message)
        copy = self.fresh()
        (copy.path / "values-fragments" / "kill.yaml").unlink()
        self.refuses("kill_fragment_missing", copy.path, "staging", "values-fragments/kill.yaml is missing")

    def test_toolgw_requires_identity(self) -> None:
        copy = self.fresh()
        copy.edit("values-fragments/agp-identity.yaml", "    enabled: true", "    enabled: false")
        for topology in HOSTED:
            with self.subTest(topology=topology):
                self.refuses(f"identity_off_{topology}", copy.path, topology, "agp.tools requires agp.identity.enabled")

    # --- env and mounts -----------------------------------------------------------------

    def test_toolgw_kill_env(self) -> None:
        docs = render(self.copy.path, "staging")
        kill_cm = [d for d in docs if d.get("kind") == "ConfigMap" and d["metadata"]["name"] == "platform-kill-fallback"]
        self.assertEqual(len(kill_cm), 1, "kill-fallback.yaml must render the fallback ConfigMap tool-gw mounts")
        self.assertEqual(env_value(docs, "TOOLGW_KILL_VALKEY_ADDR"), "cache.example.invalid:6379")
        self.assertEqual(secret_ref(docs, "TOOLGW_KILL_VALKEY_PASSWORD"), ("valkey-credentials", "password"))
        self.assertEqual(env_value(docs, "TOOLGW_KILL_KEY_ID"), KILL_KEY_ID)
        self.assertEqual(env_value(docs, "TOOLGW_KILL_PUBLIC_KEY_FILE"), "/etc/agent-guard/kill-key/public-key.pem")
        self.assertEqual(env_value(docs, "TOOLGW_KILL_TTL_SECONDS"), "30")
        self.assertEqual(env_value(docs, "TOOLGW_KILL_SKEW_SECONDS"), "5")
        self.assertEqual(env_value(docs, "TOOLGW_KILL_FALLBACK_DIR"), "/etc/agent-guard/kill-fallback")
        self.assertEqual(volumes(docs)["kill-fallback"]["configMap"], {"name": "platform-kill-fallback"})
        self.assertEqual(mounts(docs)["kill-fallback"], {"name": "kill-fallback", "mountPath": "/etc/agent-guard/kill-fallback", "readOnly": True})
        self.assertEqual(volumes(docs)["kill-key"]["secret"], {"secretName": KILL_KEY_SECRET, "items": [{"key": "public-key.pem", "path": "public-key.pem"}]})
        self.assertEqual(mounts(docs)["kill-key"], {"name": "kill-key", "mountPath": "/etc/agent-guard/kill-key", "readOnly": True})
        # the fragment drives the values: change them and the env follows
        copy = self.fresh()
        copy.edit("values-fragments/kill.yaml", "ttlSeconds: 30", "ttlSeconds: 12")
        copy.edit("values-fragments/kill.yaml", "skewSeconds: 5", "skewSeconds: 3")
        copy.edit("values-fragments/kill.yaml", "configMapName: platform-kill-fallback", "configMapName: kill-files")
        copy.edit("values-fragments/kill.yaml", "mountPath: /etc/agent-guard/kill-fallback", "mountPath: /var/run/kill")
        docs = render(copy.path, "staging")
        self.assertEqual((env_value(docs, "TOOLGW_KILL_TTL_SECONDS"), env_value(docs, "TOOLGW_KILL_SKEW_SECONDS")), ("12", "3"))
        self.assertEqual(env_value(docs, "TOOLGW_KILL_FALLBACK_DIR"), "/var/run/kill")
        self.assertEqual(volumes(docs)["kill-fallback"]["configMap"], {"name": "kill-files"})
        self.assertEqual(mounts(docs)["kill-fallback"]["mountPath"], "/var/run/kill")

    def test_toolgw_run_taint_wiring(self) -> None:
        """wherever tool-gw renders, it reads the run taint from the Valkey the kill
        poller uses, with the same Secret and key, and control-api starts run taint
        (CONTROL_API_RUN_TAINT=enabled) for every created run. TOOLGW_ENVIRONMENT carries the
        topology, which require_run_binding's default comes from. Where tool-gw does not render,
        control-api does not start run taint."""
        for topology in HOSTED:
            with self.subTest(topology=topology):
                docs = render(self.copy.path, topology)
                self.assertEqual(env_value(docs, "TOOLGW_RUN_TAINT_VALKEY_ADDR"), env_value(docs, "TOOLGW_KILL_VALKEY_ADDR"))
                self.assertEqual(secret_ref(docs, "TOOLGW_RUN_TAINT_VALKEY_PASSWORD"), secret_ref(docs, "TOOLGW_KILL_VALKEY_PASSWORD"))
                self.assertNotIn("TOOLGW_REQUIRE_RUN_BINDING_EXCEPT", env(docs))
                self.assertNotIn("TOOLGW_REQUIRE_RUN_BINDING", env(docs), "the default comes from TOOLGW_ENVIRONMENT")
                self.assertEqual(env_value(docs, "TOOLGW_ENVIRONMENT"), topology)
                self.assertEqual(control_api_env(docs).get("CONTROL_API_RUN_TAINT"), {"name": "CONTROL_API_RUN_TAINT", "value": "enabled"})
        for topology in TOPOLOGIES:
            with self.subTest(shipped=topology):
                if topology == "dedicated":
                    # shipped dedicated composes the model gateway, which reads the run taint.
                    self.assertEqual(control_api_env(render(CHART, topology)).get("CONTROL_API_RUN_TAINT"),
                                     {"name": "CONTROL_API_RUN_TAINT", "value": "enabled"})
                    continue
                self.assertNotIn("CONTROL_API_RUN_TAINT", control_api_env(render(CHART, topology)), f"{topology}: pack off")
        for topology in ("local", "ci", "airgap", "hybrid-control", "hybrid-dp"):
            with self.subTest(pack_on_not_hosted=topology):
                self.assertNotIn("CONTROL_API_RUN_TAINT", control_api_env(render(self.copy.path, topology)), f"{topology}: no tool-gw")

    def test_toolgw_run_binding_except_tenants(self) -> None:
        """agp.tools.gateway.runBinding.exceptTenants renders TOOLGW_REQUIRE_RUN_BINDING_EXCEPT; the
        chart refuses what the gateway would refuse to boot on (checked through the fragment, which the
        schema does not validate)."""
        a, b = "01999999-0000-7000-8000-00000000b001", "01999999-0000-7000-8000-00000000b002"
        docs = render(self.copy.path, "staging", ("--set", "agp.tools.enabled=true", "--set", f"agp.tools.gateway.runBinding.exceptTenants={{{a},{b}}}"))
        self.assertEqual(env_value(docs, "TOOLGW_REQUIRE_RUN_BINDING_EXCEPT"), f"{a},{b}")

        def fragment(tenants: str) -> Path:
            copy = self.fresh()
            copy.write("values-fragments/agp-tools.yaml", tools_fragment() + f"      runBinding:\n        exceptTenants: {tenants}\n")
            return copy.path

        many = [f"01999999-0000-7000-8000-{0xb000 + i:012x}" for i in range(257)]
        docs = render(fragment(json.dumps(many[:256])), "prod-saas")
        self.assertEqual(env_value(docs, "TOOLGW_REQUIRE_RUN_BINDING_EXCEPT"), ",".join(many[:256]))
        for case, tenants, message in (
            ("except_not_a_list", json.dumps(a), "agp.tools.gateway.runBinding.exceptTenants must be a list of tenant ids"),
            ("except_uppercase", json.dumps([a.upper()]), "agp.tools.gateway.runBinding.exceptTenants entries must be lowercase UUIDv7 tenant ids"),
            ("except_uuidv4", json.dumps(["01999999-0000-4000-8000-00000000b001"]), "entries must be lowercase UUIDv7 tenant ids"),
            ("except_not_a_string", "[7]", "entries must be lowercase UUIDv7 tenant ids"),
            ("except_duplicate", json.dumps([a, b, a]), "agp.tools.gateway.runBinding.exceptTenants entries must be distinct"),
            ("except_too_many", json.dumps(many), "agp.tools.gateway.runBinding.exceptTenants lists at most 256 tenants"),
        ):
            with self.subTest(case=case):
                self.refuses(case, fragment(tenants), "staging", message)

    def test_toolgw_output_taint_settings(self) -> None:
        """tool-gw enforces the output taint by default outside local, so with
        agp.tools.gateway.outputTaint unset neither variable renders and TOOLGW_ENVIRONMENT carries the topology
        the default comes from. enforce true or false renders TOOLGW_OUTPUT_TAINT_ENFORCE; exceptTenants renders
        TOOLGW_OUTPUT_TAINT_ENFORCE_EXCEPT; the chart refuses what the gateway would refuse to boot on (checked
        through the fragment, which the schema does not validate)."""
        for topology in HOSTED:
            with self.subTest(topology=topology):
                docs = render(self.copy.path, topology)
                self.assertNotIn("TOOLGW_OUTPUT_TAINT_ENFORCE", env(docs), "the default comes from TOOLGW_ENVIRONMENT")
                self.assertNotIn("TOOLGW_OUTPUT_TAINT_ENFORCE_EXCEPT", env(docs))
                self.assertEqual(env_value(docs, "TOOLGW_ENVIRONMENT"), topology)
        for value in ("false", "true"):
            with self.subTest(enforce=value):
                docs = render(self.copy.path, "staging", ("--set", "agp.tools.enabled=true", "--set", f"agp.tools.gateway.outputTaint.enforce={value}"))
                self.assertEqual(env_value(docs, "TOOLGW_OUTPUT_TAINT_ENFORCE"), value)
        a, b = "01999999-0000-7000-8000-00000000c001", "01999999-0000-7000-8000-00000000c002"
        docs = render(self.copy.path, "prod-saas", ("--set", "agp.tools.enabled=true", "--set", f"agp.tools.gateway.outputTaint.exceptTenants={{{a},{b}}}"))
        self.assertEqual(env_value(docs, "TOOLGW_OUTPUT_TAINT_ENFORCE_EXCEPT"), f"{a},{b}")
        self.assertNotIn("TOOLGW_OUTPUT_TAINT_ENFORCE", env(docs))

        def fragment(enforce: str, tenants: str) -> Path:
            copy = self.fresh()
            copy.write("values-fragments/agp-tools.yaml",
                       tools_fragment() + f"      outputTaint:\n        enforce: {enforce}\n        exceptTenants: {tenants}\n")
            return copy.path

        many = [f"01999999-0000-7000-8000-{0xc000 + i:012x}" for i in range(257)]
        docs = render(fragment("false", json.dumps(many[:256])), "dedicated")
        self.assertEqual(env_value(docs, "TOOLGW_OUTPUT_TAINT_ENFORCE"), "false")
        self.assertEqual(env_value(docs, "TOOLGW_OUTPUT_TAINT_ENFORCE_EXCEPT"), ",".join(many[:256]))
        for case, enforce, tenants, message in (
            ("output_enforce_not_boolean", '"yes"', "[]", "agp.tools.gateway.outputTaint.enforce must be true, false or empty"),
            ("output_except_not_a_list", '""', json.dumps(a), "agp.tools.gateway.outputTaint.exceptTenants must be a list of tenant ids"),
            ("output_except_uppercase", '""', json.dumps([a.upper()]), "agp.tools.gateway.outputTaint.exceptTenants entries must be lowercase UUIDv7 tenant ids"),
            ("output_except_uuidv4", '""', json.dumps(["01999999-0000-4000-8000-00000000c001"]), "outputTaint.exceptTenants entries must be lowercase UUIDv7 tenant ids"),
            ("output_except_not_a_string", '""', "[7]", "outputTaint.exceptTenants entries must be lowercase UUIDv7 tenant ids"),
            ("output_except_duplicate", '""', json.dumps([a, b, a]), "agp.tools.gateway.outputTaint.exceptTenants entries must be distinct"),
            ("output_except_too_many", '""', json.dumps(many), "agp.tools.gateway.outputTaint.exceptTenants lists at most 256 tenants"),
        ):
            with self.subTest(case=case):
                self.refuses(case, fragment(enforce, tenants), "staging", message)

    def test_toolgw_webhook_env(self) -> None:
        docs = render(self.copy.path, "staging")
        self.assertFalse([n for n in env(docs) if n.startswith("TOOLGW_WEBHOOK_")], "webhook env without toolExecutor.enabled")
        self.assertNotIn("webhook-ca", volumes(docs))
        copy = self.fresh()
        copy.edit("values-fragments/tool-executor.yaml", "toolExecutor:\n  enabled: false", "toolExecutor:\n  enabled: true")
        copy.edit("values-fragments/tool-executor.yaml", "allowedHosts: []", 'allowedHosts: ["executor.example.com:443", "hooks.example.org:8443"]')
        docs = render(copy.path, "staging")
        expected = {
            "TOOLGW_WEBHOOK_ALLOWED_HOSTS": "executor.example.com:443,hooks.example.org:8443", "TOOLGW_WEBHOOK_TIMEOUT_SECONDS": "10",
            "TOOLGW_WEBHOOK_MAX_ATTEMPTS": "3", "TOOLGW_WEBHOOK_BACKOFF_MILLIS": "200", "TOOLGW_WEBHOOK_MAX_BACKOFF_MILLIS": "2000",
            "TOOLGW_WEBHOOK_RETRY_BUDGET_SECONDS": "60", "TOOLGW_WEBHOOK_BREAKER_FAILURES": "5",
            "TOOLGW_WEBHOOK_BREAKER_COOLDOWN_SECONDS": "30", "TOOLGW_WEBHOOK_MINT_TTL_SECONDS": "60",
        }
        self.assertEqual({n: e["value"] for n, e in env(docs).items() if n.startswith("TOOLGW_WEBHOOK_")}, expected)
        self.assertNotIn("webhook-ca", volumes(docs))
        egress_ports = sorted(p["port"] for rule in toolgw_objects(docs)[("NetworkPolicy", "tool-gw")]["spec"]["egress"] for p in rule.get("ports", []))
        self.assertIn(443, egress_ports)
        self.assertIn(8443, egress_ports)
        copy.edit("values-fragments/tool-executor.yaml", 'secretName: ""', 'secretName: "executor-ca"')
        docs = render(copy.path, "staging")
        self.assertEqual(env_value(docs, "TOOLGW_WEBHOOK_CA_FILE"), "/etc/agent-guard/tool-executor-ca/ca.pem")
        self.assertEqual(volumes(docs)["webhook-ca"]["secret"], {"secretName": "executor-ca", "items": [{"key": "ca.pem", "path": "ca.pem"}]})
        self.assertEqual(mounts(docs)["webhook-ca"], {"name": "webhook-ca", "mountPath": "/etc/agent-guard/tool-executor-ca", "readOnly": True})
        bad = self.fresh()
        bad.edit("values-fragments/tool-executor.yaml", "toolExecutor:\n  enabled: false", "toolExecutor:\n  enabled: true")
        bad.edit("values-fragments/tool-executor.yaml", "allowedHosts: []", 'allowedHosts: ["executor.example.com"]')
        self.refuses("webhook_host_without_port", bad.path, "staging", "toolExecutor.allowedHosts entries must be host:port")

    def test_toolgw_risk_context_env(self) -> None:
        """F4: tool-gw renders AGP_RISK_CONTEXT=enabled in every hosted topology (identity is always on
        where it renders); unset would mean the fail-closed worst-case risk."""
        for topology in HOSTED:
            with self.subTest(topology=topology):
                self.assertEqual(env_value(render(self.copy.path, topology), "AGP_RISK_CONTEXT"), "enabled")

    def test_toolgw_otlp_env(self) -> None:
        """F5: with telemetry on, tool-gw exports to the origin of telemetry.egressEndpoint (no path),
        pins its host and gets one egress rule to any peer on the endpoint's port (explicit, else 443).
        A malformed endpoint fails the render."""
        def otlp_set(endpoint: str, host: str) -> tuple[str, ...]:
            return ("--set", "telemetry.enabled=true", "--set", f"telemetry.egressEndpoint={endpoint}",
                    "--set", f"telemetry.allowedEgressHosts={{{host}}}")

        def egress_ports(docs: list[dict]) -> list[int]:
            return sorted(p["port"] for r in toolgw_objects(docs)[("NetworkPolicy", "tool-gw")]["spec"]["egress"] for p in r["ports"])

        cases = {
            "bare": ("https://otlp.example.invalid", "https://otlp.example.invalid", "otlp.example.invalid", 443),
            "path": ("https://otlp.example.invalid/v1/traces", "https://otlp.example.invalid", "otlp.example.invalid", 443),
            "port": ("https://otlp.example.invalid:4443", "https://otlp.example.invalid:4443", "otlp.example.invalid", 4443),
            "port_and_path": ("https://otlp.example.invalid:4443/v1/traces", "https://otlp.example.invalid:4443", "otlp.example.invalid", 4443),
        }
        for case, (endpoint, origin, host, port) in cases.items():
            with self.subTest(case=case):
                docs = render(self.copy.path, "staging", otlp_set(endpoint, host))
                self.assertEqual(env_value(docs, "TOOLGW_OTEL_ENDPOINT"), origin)
                self.assertEqual(env_value(docs, "TOOLGW_OTEL_ALLOWED_HOST"), host)
                self.assertEqual(egress_ports(docs), sorted([53, 53, port, 5432, 6379]))
        # the template's own refusal, with the collector template (which refuses first) removed from the copy
        copy = self.fresh()
        (copy.path / "templates" / "otel-collector.yaml").unlink()
        self.refuses("otlp_endpoint_not_https", copy.path, "staging", "telemetry.egressEndpoint must be an https URL for the tool-gw OTLP exporter",
                     (*otlp_set("http://otlp.example.invalid", "otlp.example.invalid"), "--skip-schema-validation"))
        self.refuses("otlp_endpoint_empty", copy.path, "staging", "telemetry.egressEndpoint must be an https URL for the tool-gw OTLP exporter",
                     ("--set", "telemetry.enabled=true", "--skip-schema-validation"))

    def test_toolgw_store_ingress(self) -> None:
        """F7/F8: the in-chart Postgres and Valkey policies admit app: tool-gw exactly where tool-gw
        renders (pack on, governance on, hosted topology) and nowhere else."""
        def peer_apps(docs: list[dict], name: str) -> list[str]:
            pol = [d for d in docs if d.get("kind") == "NetworkPolicy" and d["metadata"]["name"] == name]
            self.assertEqual(len(pol), 1, f"{name} policy missing")
            return sorted(p["podSelector"]["matchLabels"].get("app", "") for r in pol[0]["spec"]["ingress"] for p in r.get("from", []) if "podSelector" in p)

        stores = ("--set", "postgres.enabled=true", "--set", "valkey.enabled=true")
        for topology in HOSTED:
            with self.subTest(topology=topology, tool_gw=True):
                # the schema refuses the in-chart Valkey in prod-saas and dedicated, so only staging has its policy.
                docs = render(self.copy.path, topology, stores if topology == "staging" else stores[:2])
                self.assertIn(("Deployment", "tool-gw"), toolgw_objects(docs))
                self.assertIn("tool-gw", peer_apps(docs, "postgres"))
                self.assertIn("control-api", peer_apps(docs, "postgres"))
                if topology == "staging":
                    self.assertIn("tool-gw", peer_apps(docs, "valkey"))
                    self.assertIn("control-api", peer_apps(docs, "valkey"))
                else:
                    self.assertNotIn(("NetworkPolicy", "valkey"), {(d["kind"], d["metadata"]["name"]) for d in docs})
        # not rendering: pack off (shipped chart), governance off, other topology, fragment off
        shipped = render(CHART, "staging", stores)
        self.assertNotIn("tool-gw", peer_apps(shipped, "postgres"))
        self.assertNotIn("tool-gw", peer_apps(shipped, "valkey"))
        off = self.fresh()
        off.write("values-fragments/agp-tools.yaml", tools_fragment(enabled="false"))
        docs = render(off.path, "staging", stores)
        self.assertNotIn("tool-gw", peer_apps(docs, "postgres") + peer_apps(docs, "valkey"))
        for topology in ("local", "ci"):  # the topologies that run the in-chart stores by default
            with self.subTest(topology=topology, tool_gw=False):
                docs = render(self.copy.path, topology)
                self.assertNotIn(("Deployment", "tool-gw"), toolgw_objects(docs))
                self.assertNotIn("tool-gw", peer_apps(docs, "postgres") + peer_apps(docs, "valkey"))
        ungoverned = ChartCopy(pack_on=False)
        self.addCleanup(ungoverned.close)
        ungoverned.write("values-fragments/agp-tools.yaml", tools_fragment())
        docs = render(ungoverned.path, "staging", stores, governance=False)
        self.assertNotIn("tool-gw", peer_apps(docs, "postgres") + peer_apps(docs, "valkey"))

    def test_valkey_worker_ingress_follows_kill(self) -> None:
        """Decision 2026-10-07: the in-chart Valkey policy admits app: worker-temporal exactly
        when kill.enabled is true in values-fragments/kill.yaml (the shipped chart has it off)."""
        def valkey_apps(chart: Path, topology: str) -> list[str]:
            docs = render(chart, topology)
            pol = [d for d in docs if d.get("kind") == "NetworkPolicy" and d["metadata"]["name"] == "valkey"]
            self.assertEqual(len(pol), 1)
            return sorted(p["podSelector"]["matchLabels"]["app"] for r in pol[0]["spec"]["ingress"] for p in r.get("from", []))

        for topology in ("local", "ci"):
            with self.subTest(topology=topology, kill=False):
                self.assertNotIn("worker-temporal", valkey_apps(CHART, topology))
            with self.subTest(topology=topology, kill=True):
                copy = self.fresh()
                self.assertIn("worker-temporal", valkey_apps(copy.path, topology))
                self.assertIn("control-api", valkey_apps(copy.path, topology))

        # Two edge cases: kill on with agp.tools off admits the worker but not tool-gw, and a
        # hosted topology (external Valkey) renders no in-chart Valkey policy whatever kill says.
        for topology in ("local", "ci"):
            with self.subTest(topology=topology, kill=True, tools=False):
                copy = self.fresh()
                copy.write("values-fragments/agp-tools.yaml", tools_fragment(enabled="false"))
                apps = valkey_apps(copy.path, topology)
                self.assertIn("worker-temporal", apps)
                self.assertNotIn("tool-gw", apps)
        for topology in HOSTED:
            with self.subTest(topology=topology, hosted=True):
                copy = self.fresh()
                docs = render(copy.path, topology)
                self.assertEqual([d for d in docs if d.get("kind") == "NetworkPolicy" and d["metadata"]["name"] == "valkey"], [])

    def test_kill_fallback_zero_refused(self) -> None:
        """F9/F10: kill-fallback.yaml (pack off) refuses ttlSeconds or skewSeconds of 0 instead of
        defaulting them; absent keys give the 30 and 5 annotations; 1 and 30 are accepted, 31 refused."""
        def cm(chart: Path) -> dict:
            found = [d for d in render(chart, "staging") if d.get("kind") == "ConfigMap" and d["metadata"]["name"] == "platform-kill-fallback"]
            self.assertEqual(len(found), 1)
            return found[0]

        def kill_chart(ttl: str | None, skew: str | None) -> Path:
            copy = self.fresh()
            copy.write("values-fragments/agp-tools.yaml", tools_fragment(enabled="false"))
            text = (copy.path / "values-fragments" / "kill.yaml").read_text()
            text = re.sub(r"(?m)^  ttlSeconds: .*\n", "", text)
            text = re.sub(r"(?m)^  skewSeconds: .*\n", "", text)
            extra = (f"  ttlSeconds: {ttl}\n" if ttl is not None else "") + (f"  skewSeconds: {skew}\n" if skew is not None else "")
            (copy.path / "values-fragments" / "kill.yaml").write_text(text.replace("kill:\n  enabled: true\n", "kill:\n  enabled: true\n" + extra, 1))
            return copy.path

        ann = lambda chart: {k: v for k, v in cm(chart)["metadata"]["annotations"].items() if k.endswith("-seconds")}
        self.assertEqual(ann(kill_chart(None, None)), {"agentguard.pingalert.io/kill-ttl-seconds": "30", "agentguard.pingalert.io/kill-skew-seconds": "5"})
        self.assertEqual(ann(kill_chart("1", "30")), {"agentguard.pingalert.io/kill-ttl-seconds": "1", "agentguard.pingalert.io/kill-skew-seconds": "30"})
        for case, ttl, skew, message in (("ttl_zero", "0", None, "kill.ttlSeconds must be within 1..30"),
                                         ("skew_zero", None, "0", "kill.skewSeconds must be within 1..30"),
                                         ("ttl_31", "31", None, "kill.ttlSeconds must be within 1..30"),
                                         ("skew_31", None, "31", "kill.skewSeconds must be within 1..30")):
            with self.subTest(case=case):
                self.refuses(f"kill_fallback_{case}", kill_chart(ttl, skew), "staging", message)

    def test_toolgw_pod_security(self) -> None:
        for topology in HOSTED:
            with self.subTest(topology=topology):
                docs = render(self.copy.path, topology)
                pod = deployment(docs)["spec"]["template"]
                spec = pod["spec"]
                self.assertEqual(pod["metadata"]["labels"]["app"], "tool-gw")
                self.assertEqual(deployment(docs)["spec"]["selector"], {"matchLabels": {"app": "tool-gw"}})
                self.assertEqual(spec["serviceAccountName"], "tool-gw")
                self.assertIs(spec["automountServiceAccountToken"], False)
                sa = toolgw_objects(docs)[("ServiceAccount", "tool-gw")]
                self.assertIs(sa["automountServiceAccountToken"], False)
                for forbidden in ("hostNetwork", "hostPID", "hostIPC", "shareProcessNamespace"):
                    self.assertFalse(spec.get(forbidden, False), forbidden)
                psc = spec["securityContext"]
                self.assertIs(psc["runAsNonRoot"], True)
                self.assertEqual(psc["seccompProfile"], {"type": "RuntimeDefault"})
                c = container(docs)
                csc = c["securityContext"]
                self.assertIs(csc["runAsNonRoot"], True)
                self.assertIs(csc["readOnlyRootFilesystem"], True)
                self.assertIs(csc["allowPrivilegeEscalation"], False)
                self.assertIs(csc.get("privileged", False), False)
                self.assertEqual(csc["capabilities"], {"drop": ["ALL"]})
                self.assertEqual(csc["seccompProfile"], {"type": "RuntimeDefault"})
                for m in c["volumeMounts"]:
                    self.assertIs(m.get("readOnly"), True, f"mount {m['name']} must be read-only")
                vols = volumes(docs)
                host_paths = {n: v["hostPath"] for n, v in vols.items() if "hostPath" in v}
                self.assertEqual(host_paths, {"spire-agent-socket": {"path": SOCKET_DIR, "type": "Directory"}}, "only the Workload API socket")
                self.assertEqual(mounts(docs)["spire-agent-socket"]["mountPath"], SOCKET_DIR)
                self.assertEqual(c["imagePullPolicy"], "IfNotPresent")
                self.assertIn("resources", c)

    def test_toolgw_networkpolicy(self) -> None:
        def peers(rule: dict) -> list[dict]:
            return rule.get("from") or rule.get("to") or []

        for topology, telemetry in (("staging", False), ("prod-saas", True), ("dedicated", False)):
            with self.subTest(topology=topology):
                extra = ("--set", "telemetry.enabled=true", "--set", "telemetry.egressEndpoint=https://otlp.example.invalid",
                         "--set", "telemetry.allowedEgressHosts={otlp.example.invalid}") if telemetry else ()
                docs = render(self.copy.path, topology, extra)
                pol = toolgw_objects(docs)[("NetworkPolicy", "tool-gw")]["spec"]
                self.assertEqual(pol["podSelector"], {"matchLabels": {"app": "tool-gw"}})
                self.assertEqual(sorted(pol["policyTypes"]), ["Egress", "Ingress"])
                release = f"platform-{topology}"
                ingress = pol["ingress"]
                self.assertEqual(len(ingress), 2, ingress)
                gateway = [r for r in ingress if r["ports"] == [{"port": 8443, "protocol": "TCP"}]]
                health = [r for r in ingress if r["ports"] == [{"port": 8081, "protocol": "TCP"}]]
                self.assertEqual(len(gateway), 1)
                self.assertEqual(len(health), 1)
                names = [p["namespaceSelector"]["matchLabels"]["kubernetes.io/metadata.name"] for p in peers(gateway[0])]
                self.assertEqual(sorted(names), sorted(INGRESS_NAMESPACES + [release]))
                self.assertTrue(all(set(p) == {"namespaceSelector"} for p in peers(gateway[0])), "namespace peers only, never ipBlock")
                self.assertEqual(peers(health[0]), [{"namespaceSelector": {"matchLabels": {"kubernetes.io/metadata.name": release}}}])
                egress = pol["egress"]
                ports = sorted((p["port"], p["protocol"]) for r in egress for p in r["ports"])
                want = [(53, "TCP"), (53, "UDP"), (5432, "TCP"), (6379, "TCP")] + ([(443, "TCP")] if telemetry else [])
                self.assertEqual(ports, sorted(want), f"{topology}: egress ports")
                if telemetry:
                    otlp = [r for r in egress if r["ports"] == [{"port": 443, "protocol": "TCP"}]][0]
                    self.assertEqual(peers(otlp), [{"ipBlock": {"cidr": "0.0.0.0/0"}}, {"namespaceSelector": {}}])
                    self.assertFalse([r for r in egress if {"port": 4318, "protocol": "TCP"} in r["ports"]], "the plain-HTTP collector is not an OTLP target")
        copy = self.fresh()
        copy.write("values-fragments/agp-tools.yaml", tools_fragment(namespaces=[]))
        pol = toolgw_objects(render(copy.path, "staging"))[("NetworkPolicy", "tool-gw")]["spec"]
        gateway = [r for r in pol["ingress"] if r["ports"] == [{"port": 8443, "protocol": "TCP"}]][0]
        self.assertEqual(gateway["from"], [{"namespaceSelector": {"matchLabels": {"kubernetes.io/metadata.name": "platform-staging"}}}])


    def test_toolgw_trusted_issuers(self) -> None:
        """agp.tools.gateway.trustedIssuers: off (the default) renders nothing; on renders the switch and one egress rule
        to the listed https ports, and nothing else moves."""
        on = ("--set", "agp.tools.enabled=true", "--set", "agp.tools.gateway.trustedIssuers.enabled=true")
        for topology in HOSTED:
            off_docs = render(self.copy.path, topology)
            self.assertNotIn("TOOLGW_TRUSTED_ISSUERS", env(off_docs), topology)
            off_policy = toolgw_objects(off_docs)[("NetworkPolicy", "tool-gw")]["spec"]
            for ports, extra in (([443], ()), ([443, 8443], ("--set", "agp.tools.gateway.trustedIssuers.egressPorts={443,8443}"))):
                with self.subTest(topology=topology, ports=ports):
                    docs = render(self.copy.path, topology, on + extra)
                    self.assertEqual(env_value(docs, "TOOLGW_TRUSTED_ISSUERS"), "true")
                    self.assertEqual(set(env(docs)) - set(env(off_docs)), {"TOOLGW_TRUSTED_ISSUERS"})
                    policy = toolgw_objects(docs)[("NetworkPolicy", "tool-gw")]["spec"]
                    self.assertEqual(policy["egress"], off_policy["egress"] + [{"to": [{"ipBlock": {"cidr": "0.0.0.0/0", "except": ["10.0.0.0/8", "100.64.0.0/10",
                                                                                    "127.0.0.0/8", "169.254.0.0/16", "172.16.0.0/12", "192.168.0.0/16"]}}],
                                                                                "ports": [{"port": p, "protocol": "TCP"} for p in ports]}],
                                     "one new rule, holding the listed ports")
                    self.assertEqual(policy["ingress"], off_policy["ingress"])
                    # Without a client certificate the mTLS listener answers probes 404: they stay on the plain health port.
                    self.assertEqual(container(docs)["readinessProbe"]["httpGet"]["port"], "metrics")
        for name, bad in (("ports_empty", "egressPorts=null"), ("port_zero", "egressPorts={0}"), ("not_boolean", "enabled=yes")):
            self.refuses(f"trusted_issuers_{name}", self.copy.path, "staging", "trustedIssuers", (*on, "--set", f"agp.tools.gateway.trustedIssuers.{bad}"))

    def test_toolgw_valkey_external_port(self) -> None:
        """valkey.externalPort moves all four tool-gw Valkey endpoints and the tool-gw egress rule to
        that port (an external Valkey only); the default stays 6379."""
        endpoints = ("TOOLGW_VALKEY_ADDR", "TOOLGW_KILL_VALKEY_ADDR", "TOOLGW_HITL_VALKEY_ADDR", "TOOLGW_RUN_TAINT_VALKEY_ADDR")

        def ports(docs: list[dict]) -> set[int]:
            pol = toolgw_objects(docs)[("NetworkPolicy", "tool-gw")]["spec"]["egress"]
            return {p["port"] for r in pol for p in r["ports"] if p["port"] in (6379, 6380)}

        def addr_ports(docs: list[dict]) -> set[str]:  # HITL's endpoint renders only with HITL on
            got = {env_value(docs, n).rsplit(":", 1)[1] for n in endpoints if n in env(docs)}
            self.assertGreaterEqual(len([n for n in endpoints if n in env(docs)]), 3)
            return got

        docs = render(self.copy.path, "staging")
        self.assertEqual(addr_ports(docs), {"6379"})
        self.assertEqual(ports(docs), {6379})
        docs = render(self.copy.path, "staging", ("--set", "valkey.externalPort=6380"))
        self.assertEqual(addr_ports(docs), {"6380"})
        self.assertEqual(ports(docs), {6380})

    def test_toolgw_valkey_tls_env(self) -> None:
        """ F27: nothing new renders by default; with valkey.tls on (an external Valkey in every
        topology tool-gw renders in), TOOLGW_VALKEY_TLS=enabled for all four Valkey endpoints, the CA file
        resolving to ca.crt of the read-only valkey-tls-ca Secret volume, the server name and the ACL user;
        TLS without valkey.tls.caSecretName fails the render."""
        new = {"TOOLGW_VALKEY_USERNAME", "TOOLGW_VALKEY_TLS", "TOOLGW_VALKEY_TLS_CA_FILE", "TOOLGW_VALKEY_TLS_SERVER_NAME",
               "TOOLGW_VALKEY_POOL_SIZE"}
        tls = ("--set", "valkey.tls.enabled=true", "--set", "valkey.tls.caSecretName=valkey-ca",
               "--set", "valkey.tls.serverName=valkey.example.internal", "--set", "valkey.username=tool-gw")
        for topology in HOSTED:
            # prod-saas and dedicated render TLS by default, so only staging has an off-by-default render.
            for default in (topology,) if topology == "staging" else ():
                with self.subTest(default=default):
                    docs = render(self.copy.path, topology)
                    self.assertEqual(new & set(env(docs)), set())
                    self.assertNotIn("valkey-tls-ca", volumes(docs))
                    self.assertNotIn("valkey-tls-ca", mounts(docs))
            with self.subTest(tls=topology):
                docs = render(self.copy.path, topology, tls)
                self.assertEqual(env_value(docs, "TOOLGW_VALKEY_TLS"), "enabled")
                self.assertEqual(env_value(docs, "TOOLGW_VALKEY_TLS_SERVER_NAME"), "valkey.example.internal")
                self.assertEqual(env_value(docs, "TOOLGW_VALKEY_USERNAME"), "tool-gw")
                self.assertNotIn("TOOLGW_VALKEY_POOL_SIZE", env(docs))
                path = env_value(docs, "TOOLGW_VALKEY_TLS_CA_FILE")
                self.assertEqual(volumes(docs)["valkey-tls-ca"], {"name": "valkey-tls-ca", "secret": {
                    "secretName": "valkey-ca", "items": [{"key": "ca.crt", "path": "ca.crt"}]}})
                mount = mounts(docs)["valkey-tls-ca"]
                self.assertEqual(mount, {"name": "valkey-tls-ca", "mountPath": "/var/run/secrets/valkey-tls-ca", "readOnly": True})
                self.assertEqual(path, mount["mountPath"] + "/ca.crt")
                # the four endpoints are one host, so one server name serves them all
                hosts = {env_value(docs, n).rsplit(":", 1)[0] for n in ("TOOLGW_VALKEY_ADDR", "TOOLGW_KILL_VALKEY_ADDR",
                                                                         "TOOLGW_HITL_VALKEY_ADDR", "TOOLGW_RUN_TAINT_VALKEY_ADDR") if n in env(docs)}
                self.assertEqual(len(hosts), 1, f"tool-gw Valkey hosts {hosts}")
        self.refuses("tls_without_ca_secret", self.copy.path, "staging", "valkey.tls.caSecretName",
                     ("--set", "valkey.tls.enabled=true"))


if __name__ == "__main__":
    result = unittest.main(exit=False, verbosity=2).result
    path = os.environ.get("PLATFORM_TOOLGW_RENDER_REPORT")
    if path:
        Path(path).write_text(json.dumps({**REPORT, "tests_run": result.testsRun, "failures": len(result.failures),
                                          "errors": len(result.errors)}, indent=2, sort_keys=True) + "\n")
    raise SystemExit(0 if result.wasSuccessful() else 1)
