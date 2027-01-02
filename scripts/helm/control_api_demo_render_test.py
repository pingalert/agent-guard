#!/usr/bin/env python3
""" render tests: the platform chart's control-api demo wiring (spec §1-§6, F1-F28).

The real chart is rendered with each committed topology values file (helm 4.3.0, schema validation
on unless a case says otherwise) and, for negative cases, in a temporary ChartCopy with one change.
Rendered streams are converted to JSON by Helm itself (spire_entries_render_test.to_json), so no
system YAML library is needed. Run:
  python3 -m unittest scripts/helm/control_api_demo_render_test.py -v
"""
from __future__ import annotations

import base64
import json
import re
import subprocess
import sys
import unittest
from pathlib import Path
from urllib.parse import urlparse

sys.path.insert(0, str(Path(__file__).resolve().parent))
from spire_entries_render_test import ChartCopy, to_json  # noqa: E402
from values_schema_contract_test import closedness_problems  # noqa: E402

ROOT = Path(__file__).resolve().parents[2]
CHART = ROOT / "deploy" / "helm" / "platform"
FILES = CHART / "files"
TOPOLOGIES = ("local", "ci", "staging", "prod-saas", "dedicated", "hybrid-control", "hybrid-dp", "airgap")
RENDERING = tuple(t for t in TOPOLOGIES if t != "airgap")
DIGEST = "registry.example.invalid/structural-only@sha256:" + "a" * 64
HTTPS_STORE = "https://objects.kind-demo.invalid"
DEMO_TENANT = "018f6b2a-7c3e-7a11-8b4d-9e0f1a2b3c4d"
DEMO_PRINCIPAL = "018f6b2a-7c3e-7a11-9b4d-9e0f1a2b3c4e"

# Paths the binary reads (spec §2).
DB_FILE = "/var/run/secrets/control-api-db/database-url"
VALKEY_PW = "/var/run/secrets/control-api-valkey/password"
OIDC_SECRET = "/var/run/secrets/control-api-oidc/client-secret"
ENTS_FILE = "/etc/control-api/entitlements/entitlements.json"
POLICY_DIR = "/etc/control-api/policies"
MC_FILE = "/etc/control-api/maker-checker/maker-checker.yaml"
VERIFIER_FILE = "/var/run/secrets/control-api-marketplace/public-key.pem"
SCRIPT_FILE = "/etc/control-api/runtime/script.json"
GATEWAY_FILE = "/etc/control-api/model-gateway/gateway.json"
OBJ_ACCESS = "/var/run/secrets/control-api-objects/access-key"
OBJ_SECRET = "/var/run/secrets/control-api-objects/secret-key"

POLICY_ITEMS = {
    "governance.risk_map.rego": "governance/risk_map.rego",
    "governance.maker_checker.rego": "governance/maker_checker.rego",
}

# Every variable this change renders or removes (the per-topology tables cover exactly these).
OWNED = {
    "DATABASE_URL", "CONTROL_API_DATABASE_URL_FILE", "CONTROL_API_VALKEY_ADDR", "CONTROL_API_VALKEY_PASSWORD_FILE",
    "CONTROL_API_OIDC_ISSUER", "CONTROL_API_OIDC_CLIENT_ID", "CONTROL_API_OIDC_CLIENT_SECRET_FILE",
    "CONTROL_API_PUBLIC_BASE_URL", "PLATFORM_ENTITLEMENTS_FILE", "CONTROL_API_POLICY_DIR",
    "CONTROL_API_MAKER_CHECKER_FILE", "CONTROL_API_AUDIT_TRAIL", "CONTROL_API_STATUS_PAGE",
    "CONTROL_API_PACKS_DEFAULT", "CONTROL_API_MODE", "CONTROL_API_MOCK_AUTH",
    "CONTROL_API_MARKETPLACE_VERIFIER_KEY_FILE", "CONTROL_API_RUNTIME", "CONTROL_API_RUNTIME_SCRIPT_FILE",
    "CONTROL_API_MODEL_GATEWAY_MOCK", "CONTROL_API_MODEL_GATEWAY_FILE",
    "OBJECT_STORE_ACCESS_KEY_FILE", "OBJECT_STORE_SECRET_KEY_FILE",
}
COMMON = {"CONTROL_API_DATABASE_URL_FILE": DB_FILE, "CONTROL_API_VALKEY_PASSWORD_FILE": VALKEY_PW,
          "CONTROL_API_POLICY_DIR": POLICY_DIR, "CONTROL_API_MAKER_CHECKER_FILE": MC_FILE}
KEY_FILES = {"OBJECT_STORE_ACCESS_KEY_FILE": OBJ_ACCESS, "OBJECT_STORE_SECRET_KEY_FILE": OBJ_SECRET}
DEMO_HOSTED = {"CONTROL_API_AUDIT_TRAIL": "enabled", "CONTROL_API_STATUS_PAGE": "enabled",
               "PLATFORM_ENTITLEMENTS_FILE": ENTS_FILE, "CONTROL_API_RUNTIME": "script",
               "CONTROL_API_RUNTIME_SCRIPT_FILE": SCRIPT_FILE, "CONTROL_API_MODEL_GATEWAY_FILE": GATEWAY_FILE}


def oidc(issuer: str, client: str) -> dict:
    return {"CONTROL_API_OIDC_ISSUER": issuer, "CONTROL_API_OIDC_CLIENT_ID": client,
            "CONTROL_API_OIDC_CLIENT_SECRET_FILE": OIDC_SECRET}


# F3: the committed values' exact owned environment per topology.
EXPECTED_ENV = {
    "local": {**COMMON, "CONTROL_API_VALKEY_ADDR": "valkey:6379", **oidc("http://oidc-mock:8080/local", "agent-guard"),
              "CONTROL_API_AUDIT_TRAIL": "enabled", "CONTROL_API_STATUS_PAGE": "enabled", "CONTROL_API_PACKS_DEFAULT": "enabled",
              "CONTROL_API_MODE": "local", "CONTROL_API_MOCK_AUTH": "enabled", "PLATFORM_ENTITLEMENTS_FILE": ENTS_FILE,
              "CONTROL_API_RUNTIME": "script", "CONTROL_API_RUNTIME_SCRIPT_FILE": SCRIPT_FILE},
    "ci": {**COMMON, "CONTROL_API_VALKEY_ADDR": "valkey:6379", **KEY_FILES},
    "staging": {**COMMON, "CONTROL_API_VALKEY_ADDR": "cache.example.invalid:6379",
                **oidc("https://idp.staging.example.invalid/local", "agent-guard-staging"), **KEY_FILES},
    "prod-saas": {**COMMON, "CONTROL_API_VALKEY_ADDR": "cache.example.invalid:6379",
                  **oidc("https://idp.prod-saas.example.invalid/local", "agent-guard-prod-saas"), **KEY_FILES},
    "dedicated": {**COMMON, "CONTROL_API_VALKEY_ADDR": "cache.dedicated.example.invalid:6379",
                  **oidc("https://idp.dedicated-customer.example.invalid", "agent-guard"), **DEMO_HOSTED, **KEY_FILES},
    "hybrid-control": {**COMMON, "CONTROL_API_VALKEY_ADDR": "cache.control.example.invalid:6379",
                       **oidc("https://idp.hybrid-customer.example.invalid", "agent-guard"), **DEMO_HOSTED, **KEY_FILES},
    "hybrid-dp": {**COMMON, "CONTROL_API_VALKEY_ADDR": "cache.customer-dp.example.invalid:6379", **KEY_FILES},
}

# Owned volumes: name -> (source kind, object name, {key: path}, mountPath).
VOLUMES = {
    "control-api-db": ("secret", "control-api-credentials", {"database-url": "database-url"}, "/var/run/secrets/control-api-db"),
    "control-api-valkey": ("secret", "valkey-credentials", {"password": "password"}, "/var/run/secrets/control-api-valkey"),
    "control-api-oidc": ("secret", "oidc-client-secret", {"client-secret": "client-secret"}, "/var/run/secrets/control-api-oidc"),
    "control-api-policies": ("configMap", "control-api-policies", POLICY_ITEMS, POLICY_DIR),
    "control-api-entitlements": ("configMap", "control-api-entitlements", {"entitlements.json": "entitlements.json"}, "/etc/control-api/entitlements"),
    "control-api-maker-checker": ("configMap", "platform-p4-values", {"maker-checker.yaml": "maker-checker.yaml"}, "/etc/control-api/maker-checker"),
    "control-api-runtime-script": ("configMap", "control-api-runtime-script", {"script.json": "script.json"}, "/etc/control-api/runtime"),
    "control-api-model-gateway": ("configMap", "control-api-model-gateway", {"gateway.json": "gateway.json"}, "/etc/control-api/model-gateway"),
    "control-api-model-keys": ("secret", "model-gateway-keys", {"demo-chat": "demo-chat"}, "/etc/control-api/model-keys"),
    "control-api-objects": ("secret", "object-store-credentials", {"access-key": "access-key", "secret-key": "secret-key"}, "/var/run/secrets/control-api-objects"),
    "control-api-marketplace": ("secret", None, {"public-key.pem": "public-key.pem"}, "/var/run/secrets/control-api-marketplace"),
}
VOLUME_FOR = {"CONTROL_API_DATABASE_URL_FILE": "control-api-db", "CONTROL_API_VALKEY_PASSWORD_FILE": "control-api-valkey",
              "CONTROL_API_OIDC_CLIENT_SECRET_FILE": "control-api-oidc", "CONTROL_API_POLICY_DIR": "control-api-policies",
              "PLATFORM_ENTITLEMENTS_FILE": "control-api-entitlements", "CONTROL_API_MAKER_CHECKER_FILE": "control-api-maker-checker",
              "CONTROL_API_RUNTIME_SCRIPT_FILE": "control-api-runtime-script", "CONTROL_API_MODEL_GATEWAY_FILE": "control-api-model-gateway",
              "OBJECT_STORE_ACCESS_KEY_FILE": "control-api-objects", "OBJECT_STORE_SECRET_KEY_FILE": "control-api-objects",
              "CONTROL_API_MARKETPLACE_VERIFIER_KEY_FILE": "control-api-marketplace"}

# F1: rendered variables without a reader in cmd/control-api on this commit, each with its purpose.
NO_READER_YET = {
    "OBJECT_STORE_SECRET_NAME": "a marker that scripts/test_helm.sh checks",
    "CONTROL_API_PACKS_DEFAULT": "for the entitlement store default, not read yet",
    "CONTROL_API_MARKETPLACE_VERIFIER_KEY_FILE": "for marketplace.WithVerifier, not read yet",
    "CONTROL_API_RUNTIME": "for the runtime composition, not read yet",
    "CONTROL_API_RUNTIME_SCRIPT_FILE": "for the runtime composition, not read yet",
    "CONTROL_API_MODEL_GATEWAY_FILE": "for the model gateway, not read yet",
    "CONTROL_API_MODEL_GATEWAY_MOCK": "for the model gateway, not read yet",
}

# The two public prerequisites a local install needs besides chart-rendered objects (the A12 smoke
# creates exactly these: internal/shared/testkit/helm_kind_integration_test.go).
LOCAL_PREREQUISITES = {"control-api-role-map", "object-store-credentials"}

_CACHE: dict[tuple, object] = {}


def helm_run(args: list[str]) -> subprocess.CompletedProcess:
    return subprocess.run(["helm", *args], capture_output=True, text=True)


def template_args(chart: Path, topology: str, extra: tuple[str, ...]) -> list[str]:
    return ["template", "platform", str(chart), "-f", str(chart / f"values-{topology}.yaml"),
            "--namespace", f"platform-{topology}", *extra]


def render(topology: str, *extra: str, chart: Path = CHART) -> list[dict]:
    """helm template of chart with values-<topology>.yaml (schema validation on) as JSON documents."""
    key = ("ok", str(chart), topology, extra)
    if key not in _CACHE:
        proc = helm_run(template_args(chart, topology, extra))
        if proc.returncode != 0:
            raise AssertionError(f"render {topology} {extra} failed: {proc.stderr.strip()}")
        _CACHE[key] = to_json(proc.stdout)
    return _CACHE[key]  # type: ignore[return-value]


def render_error(topology: str, *extra: str, chart: Path = CHART) -> str:
    """The error of a render that must fail."""
    key = ("err", str(chart), topology, extra)
    if key not in _CACHE:
        proc = helm_run(template_args(chart, topology, extra))
        if proc.returncode == 0:
            raise AssertionError(f"render {topology} {extra} unexpectedly succeeded")
        _CACHE[key] = proc.stderr
    return _CACHE[key]  # type: ignore[return-value]


def objects(docs: list[dict], kind: str) -> dict[str, dict]:
    return {d["metadata"]["name"]: d for d in docs if d.get("kind") == kind}


def pod(docs: list[dict], kind: str, name: str) -> dict | None:
    obj = objects(docs, kind).get(name)
    return obj["spec"]["template"]["spec"] if obj else None


def api_pod(docs: list[dict]) -> dict:
    spec = pod(docs, "Deployment", "control-api")
    if spec is None:
        raise AssertionError("control-api Deployment not rendered")
    return spec


def env_of(container: dict) -> dict[str, dict]:
    return {e["name"]: e for e in container.get("env") or []}


def api_env(docs: list[dict]) -> dict[str, dict]:
    return env_of(api_pod(docs)["containers"][0])


def values_of(env: dict[str, dict]) -> dict[str, str | None]:
    return {k: v.get("value") for k, v in env.items()}


def volumes_of(spec: dict) -> dict[str, dict]:
    return {v["name"]: v for v in spec.get("volumes") or []}


def mounts_of(container: dict) -> dict[str, dict]:
    return {m["name"]: m for m in container.get("volumeMounts") or []}


def values_file(topology: str) -> dict:
    """values-<topology>.yaml parsed by Helm's own YAML parser."""
    docs = to_json((CHART / f"values-{topology}.yaml").read_text())
    return docs[0] if docs else {}


def schema_refused(err: str, pointer: str) -> bool:
    return "values don't meet the specifications of the schema" in err and f"at '{pointer}'" in err


def binary_env_readers() -> set[str]:
    """Environment names the control-api binary reads: string literals in its non-test sources (and hybrid.ConfigFromEnv)."""
    names: set[str] = set()
    for path in sorted((ROOT / "cmd" / "control-api").glob("*.go")):
        if not path.name.endswith("_test.go"):
            names |= set(re.findall(r'"([A-Z][A-Z0-9_]{2,})"', path.read_text()))
    # hybrid.ConfigFromEnv (called by hybrid_retention.go) reads the HYBRID_* durations.
    names |= set(re.findall(r'"(HYBRID_[A-Z_]+)"', (ROOT / "internal/modules/governance/hybrid/model.go").read_text()))
    # the VALKEY_* suffixes (username, TLS, CA file, server name, pool size) are read through
    # internal/shared/valkey.OptionsFromEnv, which cmd/control-api calls with the prefix CONTROL_API_.
    names |= {"CONTROL_API_" + n for n in re.findall(r'= "(VALKEY_[A-Z_]+)"', (ROOT / "internal/shared/valkey/config.go").read_text())}
    return names


class ControlApiDemoRenderTest(unittest.TestCase):
    maxDiff = None

    def mutated(self) -> ChartCopy:
        copy = ChartCopy(identity_on=False)
        self.addCleanup(copy.close)
        return copy

    def owned_volumes(self, docs: list[dict]) -> dict[str, dict]:
        return {k: v for k, v in volumes_of(api_pod(docs)).items() if k in VOLUMES}

    def assert_volume(self, docs: list[dict], name: str, object_name: str | None = None) -> None:
        kind, default_name, items, mount_path = VOLUMES[name]
        spec = api_pod(docs)
        vol = volumes_of(spec).get(name)
        self.assertIsNotNone(vol, f"volume {name} missing")
        source = vol.get(kind)
        self.assertIsNotNone(source, f"volume {name} is not a {kind}")
        got_name = source.get("secretName") if kind == "secret" else source.get("name")
        self.assertEqual(got_name, object_name or default_name, f"volume {name} source")
        self.assertEqual({i["key"]: i["path"] for i in source.get("items") or []}, items, f"volume {name} items")
        mount = mounts_of(spec["containers"][0]).get(name)
        self.assertEqual(mount, {"name": name, "mountPath": mount_path, "readOnly": True}, f"mount {name}")

    def assert_file_resolves(self, docs: list[dict], var: str) -> None:
        """The variable's path is a mounted item of the volume that serves it."""
        spec = api_pod(docs)
        path = api_env(docs)[var]["value"]
        name = VOLUME_FOR[var]
        mount = mounts_of(spec["containers"][0]).get(name)
        self.assertIsNotNone(mount, f"{var}: volume {name} not mounted")
        kind = VOLUMES[name][0]
        items = {i["path"] for i in volumes_of(spec)[name][kind].get("items") or []}
        if var == "CONTROL_API_POLICY_DIR":
            self.assertEqual(path, mount["mountPath"])
            self.assertEqual(items, set(POLICY_ITEMS.values()))
        else:
            self.assertTrue(path.startswith(mount["mountPath"] + "/"), f"{var}={path} is outside mount {mount['mountPath']}")
            self.assertIn(path[len(mount["mountPath"]) + 1:], items, f"{var}={path} is not an item of {name}")

    # ----------------------------------------------------------------------------- §1 schema

    def test_new_controlapi_keys_closed_schema(self) -> None:
        """F14: controlApi is a closed inline node with exactly the spec keys and defaults."""
        schema = json.loads((CHART / "values.schema.json").read_text())
        node = schema["properties"]["controlApi"]
        self.assertNotIn("$ref", node)
        self.assertNotIn("workload", schema["definitions"], "the workload definition has no other reference and is deleted")
        self.assertEqual(node.get("type"), "object")
        self.assertIs(node.get("additionalProperties"), False)
        self.assertEqual(set(node["properties"]), {"image", "secretName", "resources", "mockAuth", "packsDefault", "auditTrail",
                                                   "statusPage", "entitlements", "marketplaceVerifierSecretName", "runtime", "modelGateway", "injectionModel",
                                                   "replicas", "autoscaling", "siemExport", "eventSubscriptions"})  # replicas, autoscaling:; siemExport:
        self.assertEqual(set(node["required"]), {"image", "secretName", "resources"})
        for key in ("mockAuth", "packsDefault", "auditTrail", "statusPage", "entitlements", "marketplaceVerifierSecretName", "runtime", "modelGateway"):
            self.assertEqual(closedness_problems(node["properties"][key], schema, f"controlApi.{key}"), [])
        self.assertEqual(set(node["properties"]["modelGateway"]["properties"]), {"mock", "file", "keySecretName"})
        self.assertEqual(node["properties"]["packsDefault"].get("enum"), ["disabled", "enabled"])
        self.assertEqual(node["properties"]["entitlements"].get("enum"), ["none", "all-packs"])
        self.assertEqual(node["properties"]["runtime"].get("enum"), ["", "noop", "script"])
        # Every new key has its spec default in values.yaml.
        base = to_json((CHART / "values.yaml").read_text())[0]["controlApi"]
        self.assertEqual({k: base.get(k) for k in ("mockAuth", "packsDefault", "auditTrail", "statusPage", "entitlements",
                                                   "marketplaceVerifierSecretName", "runtime", "modelGateway")},
                         {"mockAuth": False, "packsDefault": "disabled", "auditTrail": False, "statusPage": False, "entitlements": "none",
                          "marketplaceVerifierSecretName": "", "runtime": "", "modelGateway": {"mock": False, "file": "none", "keySecretName": ""}})
        # Unknown keys and out-of-set values are refused by Helm's schema validation.
        for extra, pointer in ((("--set", "controlApi.extra=1"), "/controlApi"),
                               (("--set", "controlApi.modelGateway.extra=1"), "/controlApi/modelGateway"),
                               (("--set", "controlApi.packsDefault=on"), "/controlApi/packsDefault"),
                               (("--set", "controlApi.entitlements=some"), "/controlApi/entitlements"),
                               (("--set", "controlApi.runtime=fake"), "/controlApi/runtime"),
                               (("--set", "controlApi.modelGateway.file=other"), "/controlApi/modelGateway/file"),
                               (("--set-string", "controlApi.auditTrail=yes"), "/controlApi/auditTrail")):
            with self.subTest(extra=extra):
                self.assertTrue(schema_refused(render_error("ci", *extra), pointer), render_error("ci", *extra))

    def test_packs_default_refused_in_staging_and_prod_saas(self) -> None:
        """F4: packsDefault enabled is a schema refusal in staging and prod-saas, and a template
        refusal with the schema skipped; other topologies accept it."""
        for topology in ("staging", "prod-saas"):
            with self.subTest(topology=topology):
                err = render_error(topology, "--set", "controlApi.packsDefault=enabled")
                self.assertTrue(schema_refused(err, "/controlApi/packsDefault"), err)
                err = render_error(topology, "--set", "controlApi.packsDefault=enabled", "--skip-schema-validation")
                self.assertIn("controlApi.packsDefault", err)
                self.assertNotIn("values don't meet the specifications", err)
        for topology in ("local", "ci", "dedicated", "hybrid-control", "hybrid-dp"):
            with self.subTest(topology=topology):
                env = api_env(render(topology, "--set", "controlApi.packsDefault=enabled"))
                self.assertEqual(env["CONTROL_API_PACKS_DEFAULT"].get("value"), "enabled")

    def test_mock_auth_refused_outside_local(self) -> None:
        """F5: mockAuth outside local is refused by the schema and by the template."""
        for topology in TOPOLOGIES:
            if topology == "local":
                continue
            with self.subTest(topology=topology):
                err = render_error(topology, "--set", "controlApi.mockAuth=true")
                self.assertTrue(schema_refused(err, "/controlApi/mockAuth"), err)
                err = render_error(topology, "--set", "controlApi.mockAuth=true", "--skip-schema-validation")
                self.assertIn("controlApi.mockAuth", err)
                self.assertNotIn("values don't meet the specifications", err)
        env = values_of(api_env(render("local")))
        self.assertEqual((env.get("CONTROL_API_MODE"), env.get("CONTROL_API_MOCK_AUTH")), ("local", "enabled"))

    def test_mock_gateway_and_noop_runtime_refused_outside_local(self) -> None:
        """F23: the mock gateway outside local and the noop runtime outside local/ci are refused
        by the schema and by the template; ci and local accept noop (one variable, no file)."""
        for topology in TOPOLOGIES:
            if topology != "local":
                with self.subTest(topology=topology, value="modelGateway.mock"):
                    err = render_error(topology, "--set", "controlApi.modelGateway.mock=true")
                    self.assertTrue(schema_refused(err, "/controlApi/modelGateway/mock"), err)
                    err = render_error(topology, "--set", "controlApi.modelGateway.mock=true", "--skip-schema-validation")
                    self.assertIn("controlApi.modelGateway.mock", err)
            if topology not in ("local", "ci"):
                with self.subTest(topology=topology, value="runtime noop"):
                    err = render_error(topology, "--set", "controlApi.runtime=noop")
                    self.assertTrue(schema_refused(err, "/controlApi/runtime"), err)
                    err = render_error(topology, "--set", "controlApi.runtime=noop", "--skip-schema-validation")
                    self.assertIn("controlApi.runtime", err)
        for topology in ("local", "ci"):
            with self.subTest(topology=topology, value="noop accepted"):
                docs = render(topology, "--set", "controlApi.runtime=noop")
                env = values_of(api_env(docs))
                self.assertEqual(env.get("CONTROL_API_RUNTIME"), "noop")
                self.assertNotIn("CONTROL_API_RUNTIME_SCRIPT_FILE", env)
                self.assertNotIn("control-api-runtime-script", volumes_of(api_pod(docs)))

    # ------------------------------------------------------------------------ demo files

    def test_model_gateway_file_shape(self) -> None:
        """F24: the demo gateway file is exactly the document for demo-chat."""
        pairs: list[list[tuple]] = []
        doc = json.loads((FILES / "model-gateway-demo.json").read_text(), object_pairs_hook=lambda p: pairs.append(p) or dict(p))
        for p in pairs:
            keys = [k for k, _ in p]
            self.assertEqual(len(keys), len(set(keys)), f"duplicate key in {keys}")
        self.assertEqual(doc, {
            "schema": "control-api-model-gateway.v1", "tenant_budget_micros": 1000000,
            "models": {"demo-chat": {"upstream": "https://llm.demo.example.invalid/v1/chat/completions", "upstream_model": "demo-chat",
                                     "key_file": "/etc/control-api/model-keys/demo-chat", "reserve_micros": 5000,
                                     "input_micros_per_token": 10, "output_micros_per_token": 30}}})
        self.assertNotIn("mock-echo", (FILES / "model-gateway-demo.json").read_text())
        for model in doc["models"].values():
            self.assertEqual(urlparse(model["upstream"]).scheme, "https")
            kind, secret, items, mount = VOLUMES["control-api-model-keys"]
            self.assertIn(model["key_file"][len(mount) + 1:], items.values())
            self.assertTrue(model["key_file"].startswith(mount + "/"))

    # ----------------------------------------------------------------------------- §2 env

    def test_rendered_env_is_read_by_the_binary(self) -> None:
        """F1: every control-api variable in every topology (and every optional branch) is a name
        cmd/control-api reads; only the NO_READER_YET names, each with its purpose, are exempt."""
        readers = binary_env_readers()
        variants = [(t, ()) for t in RENDERING] + [
            ("local", ("--set", f"objectStore.endpoint={HTTPS_STORE}")),
            ("local", ("--set", "controlApi.marketplaceVerifierSecretName=marketplace-verifier")),
            ("local", ("--set", "temporal.enabled=true", "--set-string", f"temporal.worker.image={DIGEST}")),
            ("staging", ("--set", "ingress.enabled=true")),
            ("ci", ("--set", "controlApi.runtime=noop")),
            ("dedicated", ("--set", "controlApi.packsDefault=enabled")),
        ]
        rendered: set[str] = set()
        for topology, extra in variants:
            names = set(api_env(render(topology, *extra)))
            rendered |= names
            with self.subTest(topology=topology, extra=extra):
                unread = sorted(n for n in names if n not in readers and n not in NO_READER_YET)
                self.assertEqual(unread, [], f"rendered but never read by cmd/control-api: {unread}")
        self.assertEqual(set(NO_READER_YET) - rendered, set(), "an exemption names a variable no render produces")

    def test_database_url_file_replaces_database_url(self) -> None:
        """F2: DATABASE_URL is gone everywhere; the DSN is the projected controlApi.secretName file."""
        for topology in RENDERING:
            with self.subTest(topology=topology):
                docs = render(topology)
                env = api_env(docs)
                self.assertNotIn("DATABASE_URL", env)
                self.assertEqual(env["CONTROL_API_DATABASE_URL_FILE"], {"name": "CONTROL_API_DATABASE_URL_FILE", "value": DB_FILE})
                for entry in env.values():
                    ref = (entry.get("valueFrom") or {}).get("secretKeyRef") or {}
                    self.assertNotEqual(ref.get("key"), "database-url", f"{entry['name']} reads the DSN as a variable")
                self.assert_volume(docs, "control-api-db")
                self.assert_file_resolves(docs, "CONTROL_API_DATABASE_URL_FILE")
        docs = render("ci", "--set", "controlApi.secretName=other-api-credentials")
        self.assert_volume(docs, "control-api-db", "other-api-credentials")

    def test_valkey_env_per_topology(self) -> None:
        """F17: in-chart Valkey is valkey:6379; an external store is its externalHost:6379."""
        for topology in RENDERING:
            with self.subTest(topology=topology):
                docs = render(topology)
                self.assertEqual(api_env(docs)["CONTROL_API_VALKEY_ADDR"].get("value"), EXPECTED_ENV[topology]["CONTROL_API_VALKEY_ADDR"])
                self.assert_volume(docs, "control-api-valkey")
                self.assert_file_resolves(docs, "CONTROL_API_VALKEY_PASSWORD_FILE")
        env = api_env(render("staging", "--set", "valkey.externalHost=cache.other.example.invalid"))
        self.assertEqual(env["CONTROL_API_VALKEY_ADDR"].get("value"), "cache.other.example.invalid:6379")
        docs = render("staging", "--set", "valkey.secretName=other-valkey")
        self.assert_volume(docs, "control-api-valkey", "other-valkey")

    def test_oidc_requires_client_id_and_secret_name(self) -> None:
        """F6: an OIDC issuer without clientID or secretName fails the render naming the key; no
        issuer renders no OIDC variable."""
        for topology in ("local", "staging", "dedicated"):
            for key in ("clientID", "secretName"):
                with self.subTest(topology=topology, key=key):
                    err = render_error(topology, "--set", f"idp.{key}=null")
                    self.assertTrue(schema_refused(err, f"/idp/{key}"), err)
                    err = render_error(topology, "--set", f"idp.{key}=null", "--skip-schema-validation")
                    self.assertIn(f"idp.{key} required", err)
        for topology in ("ci", "hybrid-dp"):
            with self.subTest(topology=topology):
                docs = render(topology)
                self.assertFalse({k for k in api_env(docs) if k.startswith("CONTROL_API_OIDC_")})
                self.assertNotIn("control-api-oidc", volumes_of(api_pod(docs)))
        docs = render("dedicated")
        self.assert_volume(docs, "control-api-oidc")
        self.assert_file_resolves(docs, "CONTROL_API_OIDC_CLIENT_SECRET_FILE")

    def test_public_base_url_from_ingress_host(self) -> None:
        """F18: CONTROL_API_PUBLIC_BASE_URL is https://<ingress.host> exactly when the ingress renders."""
        for topology in RENDERING:
            with self.subTest(topology=topology):
                self.assertNotIn("CONTROL_API_PUBLIC_BASE_URL", api_env(render(topology)))
        for topology, host in (("staging", "platform.example.invalid"), ("local", "demo.local.example.invalid")):
            with self.subTest(topology=topology, ingress=True):
                env = api_env(render(topology, "--set", "ingress.enabled=true", "--set", f"ingress.host={host}"))
                self.assertEqual(env["CONTROL_API_PUBLIC_BASE_URL"].get("value"), f"https://{host}")

    def test_maker_checker_mount_matches_p4_configmap(self) -> None:
        """F16: the maker-checker file renders exactly when platform-p4-values carries maker-checker.yaml."""
        docs = render("local")
        p4 = objects(docs, "ConfigMap").get("platform-p4-values")
        self.assertIsNotNone(p4)
        self.assertIn("maker-checker.yaml", p4["data"])
        self.assertEqual(api_env(docs)["CONTROL_API_MAKER_CHECKER_FILE"].get("value"), MC_FILE)
        self.assert_volume(docs, "control-api-maker-checker")
        self.assert_file_resolves(docs, "CONTROL_API_MAKER_CHECKER_FILE")
        copy = self.mutated()
        (copy.path / "values-fragments" / "maker-checker.yaml").unlink()
        for topology in ("local", "dedicated"):
            with self.subTest(topology=topology, fragment="absent"):
                docs = render(topology, chart=copy.path)
                p4 = objects(docs, "ConfigMap").get("platform-p4-values") or {"data": {}}
                self.assertNotIn("maker-checker.yaml", p4["data"])
                self.assertNotIn("CONTROL_API_MAKER_CHECKER_FILE", api_env(docs))
                self.assertNotIn("control-api-maker-checker", volumes_of(api_pod(docs)))

    def test_marketplace_verifier_mount_optional(self) -> None:
        """F19: the verifier key file renders only with a Secret name."""
        for topology in RENDERING:
            with self.subTest(topology=topology):
                docs = render(topology)
                self.assertNotIn("CONTROL_API_MARKETPLACE_VERIFIER_KEY_FILE", api_env(docs))
                self.assertNotIn("control-api-marketplace", volumes_of(api_pod(docs)))
                for vol in volumes_of(api_pod(docs)).values():
                    if "secret" in vol:
                        self.assertTrue(vol["secret"].get("secretName"), f"volume {vol['name']} has an empty Secret name")
        docs = render("dedicated", "--set", "controlApi.marketplaceVerifierSecretName=marketplace-verifier")
        self.assertEqual(api_env(docs)["CONTROL_API_MARKETPLACE_VERIFIER_KEY_FILE"].get("value"), VERIFIER_FILE)
        self.assert_volume(docs, "control-api-marketplace", "marketplace-verifier")
        self.assert_file_resolves(docs, "CONTROL_API_MARKETPLACE_VERIFIER_KEY_FILE")

    def test_object_store_key_files_only_with_https_endpoint(self) -> None:
        """F7: the object-store key files and their volume render only for an https endpoint."""
        cases = [("local", (), False), ("ci", (), True), ("ci", ("--set", "objectStore.endpoint=http://minio:9000"), False), ("local", ("--set", f"objectStore.endpoint={HTTPS_STORE}"), True),
                 ("staging", (), True), ("dedicated", (), True), ("hybrid-dp", (), True),
                 ("staging", ("--set", "objectStore.endpoint=http://objects.example.invalid"), False)]
        for topology, extra, keys in cases:
            with self.subTest(topology=topology, extra=extra):
                docs = render(topology, *extra)
                env = api_env(docs)
                self.assertIn("OBJECT_STORE_SECRET_NAME", env)
                self.assertIn("OBJECT_STORE_BUCKET", env)
                present = {"OBJECT_STORE_ACCESS_KEY_FILE", "OBJECT_STORE_SECRET_KEY_FILE"} & set(env)
                if keys:
                    self.assertEqual(present, {"OBJECT_STORE_ACCESS_KEY_FILE", "OBJECT_STORE_SECRET_KEY_FILE"})
                    self.assert_volume(docs, "control-api-objects")
                    self.assert_file_resolves(docs, "OBJECT_STORE_ACCESS_KEY_FILE")
                    self.assert_file_resolves(docs, "OBJECT_STORE_SECRET_KEY_FILE")
                else:
                    self.assertEqual(present, set())
                    self.assertNotIn("control-api-objects", volumes_of(api_pod(docs)))

    def test_model_gateway_renders_only_with_object_store(self) -> None:
        """F22: the gateway variables need an https object store; the demo file needs its key Secret."""
        gw = {"CONTROL_API_MODEL_GATEWAY_MOCK", "CONTROL_API_MODEL_GATEWAY_FILE"}
        docs = render("local")
        self.assertEqual(gw & set(api_env(docs)), set(), "the mock rendered over a plain-HTTP object store")
        docs = render("local", "--set", f"objectStore.endpoint={HTTPS_STORE}")
        env = values_of(api_env(docs))
        self.assertEqual(env.get("CONTROL_API_MODEL_GATEWAY_MOCK"), "enabled")
        self.assertNotIn("CONTROL_API_MODEL_GATEWAY_FILE", env)
        for topology in ("dedicated", "hybrid-control"):
            with self.subTest(topology=topology):
                docs = render(topology)
                env = values_of(api_env(docs))
                self.assertEqual(env.get("CONTROL_API_MODEL_GATEWAY_FILE"), GATEWAY_FILE)
                self.assertNotIn("CONTROL_API_MODEL_GATEWAY_MOCK", env)
                self.assert_volume(docs, "control-api-model-gateway")
                self.assert_volume(docs, "control-api-model-keys")
                self.assert_file_resolves(docs, "CONTROL_API_MODEL_GATEWAY_FILE")
                cm = objects(docs, "ConfigMap")["control-api-model-gateway"]
                self.assertEqual(cm["data"], {"gateway.json": (FILES / "model-gateway-demo.json").read_text()})
                docs = render(topology, "--set", "objectStore.endpoint=http://objects.example.invalid")
                self.assertEqual(gw & set(api_env(docs)), set())
                self.assertFalse({"control-api-model-gateway", "control-api-model-keys"} & set(volumes_of(api_pod(docs))))
                self.assertNotIn("control-api-model-gateway", objects(docs, "ConfigMap"))
                err = render_error(topology, "--set", "controlApi.modelGateway.keySecretName=")
                self.assertTrue(schema_refused(err, "/controlApi/modelGateway/keySecretName"), err)
                err = render_error(topology, "--set", "controlApi.modelGateway.keySecretName=", "--skip-schema-validation")
                self.assertIn("controlApi.modelGateway.keySecretName", err)

    def test_model_gateway_starts_run_taint(self) -> None:
        """wherever the model gateway is composed outside the hybrid planes, control-api
        starts run taint (CONTROL_API_RUN_TAINT=enabled), so a completion that names a run is decided on the run's
        taint; hybrid-control composes the gateway without it (its completions that name a run fail closed); a
        topology without the gateway or tool-gw does not start it (airgap renders no control-api)."""
        def run_taint(docs: list[dict]) -> dict | None:
            spec = pod(docs, "Deployment", "control-api")
            return env_of(spec["containers"][0]).get("CONTROL_API_RUN_TAINT") if spec else None

        enabled = {"name": "CONTROL_API_RUN_TAINT", "value": "enabled"}
        self.assertEqual(run_taint(render("dedicated")), enabled, "shipped dedicated composes the gateway file")
        self.assertIsNone(run_taint(render("dedicated", "--set", "objectStore.endpoint=http://objects.example.invalid")),
                          "dedicated without the gateway")
        docs = render("hybrid-control")
        self.assertEqual(values_of(api_env(docs)).get("CONTROL_API_MODEL_GATEWAY_FILE"), GATEWAY_FILE)
        self.assertIsNone(run_taint(docs), "hybrid-control fails closed")
        self.assertEqual(run_taint(render("local", "--set", f"objectStore.endpoint={HTTPS_STORE}")), enabled, "local with the mock")
        for topology in ("staging", "prod-saas", "airgap", "ci", "local"):
            with self.subTest(shipped=topology):
                self.assertIsNone(run_taint(render(topology)), f"{topology}: no model gateway and no tool-gw")

    # ----------------------------------------------------------------------- §3 config objects

    def test_policy_files_equal_repository_policies(self) -> None:
        """F8: the chart's rego copies are byte-identical to policies/ and the ConfigMap carries them."""
        for key, rel in POLICY_ITEMS.items():
            with self.subTest(policy=rel):
                self.assertEqual((FILES / "policies" / rel).read_bytes(), (ROOT / "policies" / rel).read_bytes(), f"{rel} drifted")
        for topology in RENDERING:
            with self.subTest(topology=topology):
                docs = render(topology)
                cm = objects(docs, "ConfigMap").get("control-api-policies")
                self.assertIsNotNone(cm)
                self.assertEqual(cm["data"], {k: (FILES / "policies" / rel).read_text() for k, rel in POLICY_ITEMS.items()})
                self.assert_volume(docs, "control-api-policies")
                self.assert_file_resolves(docs, "CONTROL_API_POLICY_DIR")
        self.assertNotIn("control-api-policies", objects(render("airgap"), "ConfigMap"))

    def test_entitlements_configmap_equals_generated_file(self) -> None:
        """F9: all-packs mounts files/demo-entitlements.json unchanged; none renders nothing."""
        for topology in RENDERING:
            with self.subTest(topology=topology):
                docs = render(topology)
                cm = objects(docs, "ConfigMap").get("control-api-entitlements")
                if "PLATFORM_ENTITLEMENTS_FILE" in EXPECTED_ENV[topology]:
                    self.assertEqual(cm["data"], {"entitlements.json": (FILES / "demo-entitlements.json").read_text()})
                    self.assert_volume(docs, "control-api-entitlements")
                    self.assert_file_resolves(docs, "PLATFORM_ENTITLEMENTS_FILE")
                else:
                    self.assertIsNone(cm)
                    self.assertNotIn("PLATFORM_ENTITLEMENTS_FILE", api_env(docs))
                    self.assertNotIn("control-api-entitlements", volumes_of(api_pod(docs)))

    # --------------------------------------------------------------------- §4 local database

    def test_local_dsn_is_tenancy_app_not_superuser(self) -> None:
        """F12: the local control-api DSN is tenancy_app; the superuser DSN is only the migrate Job's."""
        self.assertEqual(values_file("local")["migrations"]["secretName"], "platform-migrate-credentials")
        for topology in ("local", "ci"):
            with self.subTest(topology=topology):
                docs = render(topology, "--set", "migrations.enabled=true", "--set-string", f"migrations.image={DIGEST}",
                              "--set", "migrations.secretName=platform-migrate-credentials")
                secrets = objects(docs, "Secret")
                api = {k: decode(v) for k, v in secrets["control-api-credentials"]["data"].items()}
                self.assertEqual(set(api), {"database-url", "tenancy-app-password"})
                app = api["tenancy-app-password"]
                self.assertRegex(app, r"^[A-Za-z0-9]{32}$")
                self.assertEqual(api["database-url"], f"postgres://tenancy_app:{app}@postgres:5432/postgres?sslmode=disable")
                superuser = decode(secrets["postgres-credentials"]["data"]["password"])
                self.assertNotEqual(app, superuser)
                migrate = {k: decode(v) for k, v in secrets["platform-migrate-credentials"]["data"].items()}
                self.assertEqual(migrate, {"database-url": f"postgres://postgres:{superuser}@postgres:5432/postgres?sslmode=disable"})
                for name in ("platform-migrate-credentials", "control-api-credentials"):
                    self.assertEqual((secrets[name]["metadata"].get("annotations") or {}).get("platform.agentguard.pingalert.io/generated"), "local-only")
                spec = api_pod(docs)
                referenced = {v["secret"]["secretName"] for v in volumes_of(spec).values() if "secret" in v}
                referenced |= {((e.get("valueFrom") or {}).get("secretKeyRef") or {}).get("name") for e in api_env(docs).values()}
                self.assertFalse({"platform-migrate-credentials", "postgres-credentials"} & referenced,
                                 "control-api mounts a superuser credential")
                job = pod(docs, "Job", "platform-migrate")
                self.assertEqual(volumes_of(job)["ddl-credential"]["secret"]["secretName"], "platform-migrate-credentials")

    def test_migrate_networkpolicy_is_a_hook_before_the_job(self) -> None:
        """the migrate Job's allow NetworkPolicy is a pre-install/pre-upgrade hook ordered
        before the Job, so the first upgrade that enables migrations needs no --no-hooks step; the
        postgres ingress rule for the Job is not conditional on migrations."""
        migrate = ("--set", "migrations.enabled=true", "--set-string", f"migrations.image={DIGEST}")
        docs = render("local", *migrate)
        policy = objects(docs, "NetworkPolicy")["platform-migrate"]
        job = objects(docs, "Job")["platform-migrate"]
        ann, job_ann = policy["metadata"]["annotations"], job["metadata"]["annotations"]
        self.assertEqual(ann["helm.sh/hook"], "pre-install,pre-upgrade")
        self.assertEqual(ann["helm.sh/hook"], job_ann["helm.sh/hook"])
        self.assertLess(int(ann["helm.sh/hook-weight"]), int(job_ann["helm.sh/hook-weight"]))
        self.assertEqual(ann["helm.sh/hook-delete-policy"], "before-hook-creation")
        # hook-succeeded would delete the policy as soon as it is created (a NetworkPolicy has no
        # readiness), before the weight -10 Job runs: it must stay out of the policy's annotations.
        self.assertNotIn("hook-succeeded", json.dumps(ann))
        self.assertEqual(ann["helm.sh/hook-delete-policy"], job_ann["helm.sh/hook-delete-policy"], "same convention as the Job")
        self.assertIn("platform-migrate", json.dumps(objects(render("local"), "NetworkPolicy")["postgres"]),
                      "postgres admits the Job even before migrations are enabled")
        self.assertNotIn("platform-migrate", objects(render("local"), "NetworkPolicy"), "no policy without migrations")

    def test_local_app_login_job_renders_only_with_migrations(self) -> None:
        """F13: the tenancy_app login hook renders only with local credentials and migrations, keeps
        every credential off argv, and has its own NetworkPolicy and postgres admission."""
        migrate = ("--set", "migrations.enabled=true", "--set-string", f"migrations.image={DIGEST}")
        hosted = migrate + ("--set", "migrations.secretName=platform-migrate-ddl")
        for topology, extra in (("local", ()), ("ci", ()), ("staging", hosted), ("dedicated", hosted)):
            with self.subTest(topology=topology, extra=extra):
                docs = render(topology, *extra)
                self.assertNotIn("platform-local-app-login", objects(docs, "Job"))
                self.assertNotIn("platform-local-app-login", objects(docs, "NetworkPolicy"))
                pg = objects(docs, "NetworkPolicy").get("postgres")
                if pg:
                    self.assertNotIn("platform-local-app-login", json.dumps(pg))
        for topology in ("local", "ci"):
            with self.subTest(topology=topology, migrations=True):
                docs = render(topology, *migrate, *(("--set", "migrations.secretName=platform-migrate-credentials") if topology == "ci" else ()))
                job = objects(docs, "Job")["platform-local-app-login"]
                ann = job["metadata"].get("annotations") or {}
                self.assertEqual(ann.get("helm.sh/hook"), "post-install,post-upgrade")
                self.assertEqual(ann.get("helm.sh/hook-weight"), "0")
                self.assertEqual(job["spec"].get("backoffLimit"), 0)
                spec = job["spec"]["template"]["spec"]
                self.assertEqual(len(spec["containers"]), 1)
                c = spec["containers"][0]
                pg_image = objects(docs, "StatefulSet")["postgres"]["spec"]["template"]["spec"]["containers"][0]["image"]
                self.assertEqual(c["image"], pg_image)
                env = env_of(c)
                self.assertEqual(env["PGPASSWORD"], {"name": "PGPASSWORD", "valueFrom": {"secretKeyRef": {"name": "postgres-credentials", "key": "password"}}})
                self.assertEqual(env["TENANCY_APP_PASSWORD"], {"name": "TENANCY_APP_PASSWORD",
                                                               "valueFrom": {"secretKeyRef": {"name": "control-api-credentials", "key": "tenancy-app-password"}}})
                for entry in env.values():
                    self.assertNotIn("value", entry, f"{entry['name']} carries a literal value")
                argv = (c.get("command") or []) + (c.get("args") or [])
                text = "\n".join(argv)
                self.assertEqual(argv, ["sh", "-c", "psql -X -v ON_ERROR_STOP=1 -h postgres -U postgres -d postgres <<'SQL'\n"
                                                     "\\set pw `printenv TENANCY_APP_PASSWORD`\n"
                                                     "ALTER ROLE tenancy_app WITH LOGIN PASSWORD :'pw';\n"
                                                     "SQL\n"])
                for forbidden in ("$(", "-v pw="):
                    self.assertNotIn(forbidden, text, f"a credential could reach a command line via {forbidden!r}")
                for forbidden in ("$TENANCY_APP_PASSWORD", "${TENANCY_APP_PASSWORD", "$PGPASSWORD", "${PGPASSWORD", " -c ", "PASSWORD '"):
                    self.assertNotIn(forbidden, text, f"a credential could reach a command line via {forbidden!r}")
                self.assertEqual(spec.get("restartPolicy"), "Never")
                self.assertIs(spec.get("automountServiceAccountToken"), False)
                pol = objects(docs, "NetworkPolicy")["platform-local-app-login"]["spec"]
                self.assertEqual(pol["podSelector"], {"matchLabels": {"batch.kubernetes.io/job-name": "platform-local-app-login"}})
                self.assertEqual(pol.get("ingress"), [])
                egress = pol["egress"]
                self.assertEqual(len(egress), 2)
                self.assertEqual({p["port"] for p in egress[0]["ports"]}, {53})
                self.assertEqual(egress[1], {"to": [{"podSelector": {"matchLabels": {"app": "postgres"}}}], "ports": [{"port": 5432, "protocol": "TCP"}]})
                pg = objects(docs, "NetworkPolicy")["postgres"]["spec"]["ingress"][0]["from"]
                self.assertIn({"podSelector": {"matchLabels": {"batch.kubernetes.io/job-name": "platform-local-app-login"}}}, pg)

    def test_local_mounts_only_chart_rendered_objects(self) -> None:
        """F10: every Secret or ConfigMap a local pod references is rendered by the chart (with the
        referenced key), except the two public prerequisites the A12 smoke creates."""
        for extra in ((), ("--set", "migrations.enabled=true", "--set-string", f"migrations.image={DIGEST}")):
            with self.subTest(extra=extra):
                docs = render("local", *extra)
                secrets = {n: set((d.get("data") or {}) | (d.get("stringData") or {})) for n, d in objects(docs, "Secret").items()}
                maps = {n: set(d.get("data") or {}) for n, d in objects(docs, "ConfigMap").items()}
                for kind in ("Deployment", "StatefulSet", "Job"):
                    for name, obj in objects(docs, kind).items():
                        spec = obj["spec"]["template"]["spec"]
                        refs: list[tuple[str, str, str | None]] = []
                        for vol in spec.get("volumes") or []:
                            if "secret" in vol:
                                for item in vol["secret"].get("items") or [{"key": None}]:
                                    refs.append(("Secret", vol["secret"]["secretName"], item["key"]))
                            if "configMap" in vol:
                                for item in vol["configMap"].get("items") or [{"key": None}]:
                                    refs.append(("ConfigMap", vol["configMap"]["name"], item["key"]))
                        for c in spec.get("containers", []) + spec.get("initContainers", []):
                            for e in c.get("env") or []:
                                ref = e.get("valueFrom") or {}
                                if "secretKeyRef" in ref:
                                    refs.append(("Secret", ref["secretKeyRef"]["name"], ref["secretKeyRef"]["key"]))
                                if "configMapKeyRef" in ref:
                                    refs.append(("ConfigMap", ref["configMapKeyRef"]["name"], ref["configMapKeyRef"]["key"]))
                        for ref_kind, ref_name, ref_key in refs:
                            if ref_kind == "Secret" and ref_name in LOCAL_PREREQUISITES:
                                continue
                            pool = secrets if ref_kind == "Secret" else maps
                            self.assertIn(ref_name, pool, f"{kind} {name} references {ref_kind} {ref_name}, which local does not render")
                            if ref_key is not None:
                                self.assertIn(ref_key, pool[ref_name], f"{kind} {name} references key {ref_key} missing from {ref_kind} {ref_name}")
                oidc_secret = objects(docs, "Secret")["oidc-client-secret"]
                self.assertEqual((oidc_secret["metadata"].get("annotations") or {}).get("platform.agentguard.pingalert.io/generated"), "local-only")
                self.assertRegex(decode(oidc_secret["data"]["client-secret"]), r"^[A-Za-z0-9]{32}$")
        for topology in RENDERING:
            if topology != "local":
                with self.subTest(topology=topology):
                    self.assertNotIn("oidc-client-secret", objects(render(topology), "Secret"))

    def test_worker_packs_default_matches_control_api(self) -> None:
        """F27: the worker carries CONTROL_API_PACKS_DEFAULT exactly when control-api does."""
        temporal = ("--set", "temporal.enabled=true", "--set-string", f"temporal.worker.image={DIGEST}")
        external = ("--set", "temporal.external.host=temporal.dedicated.example.invalid")
        cases = [("local", temporal, True), ("local", temporal + ("--set", "controlApi.packsDefault=disabled"), False),
                 ("ci", temporal, False), ("dedicated", temporal + external, False),
                 ("dedicated", temporal + external + ("--set", "controlApi.packsDefault=enabled"), True)]
        for topology, extra, on in cases:
            with self.subTest(topology=topology, extra=extra):
                docs = render(topology, *extra)
                worker = pod(docs, "Deployment", "worker-temporal")
                self.assertIsNotNone(worker, "worker-temporal not rendered")
                worker_env = values_of(env_of(worker["containers"][0]))
                api = values_of(api_env(docs))
                want = "enabled" if on else None
                self.assertEqual(api.get("CONTROL_API_PACKS_DEFAULT"), want)
                self.assertEqual(worker_env.get("CONTROL_API_PACKS_DEFAULT"), want)
                self.assertEqual("CONTROL_API_PACKS_DEFAULT" in worker_env, "CONTROL_API_PACKS_DEFAULT" in api)

    # ------------------------------------------------------------------------ §5 ingress, §2b UI

    def test_ingress_routes_v1_auth_api_to_control_api(self) -> None:
        """F11: /api, /v1 and /auth go to control-api, / to the console; nothing else is routed."""
        for topology in ("staging", "local", "dedicated"):
            with self.subTest(topology=topology):
                ing = objects(render(topology, "--set", "ingress.enabled=true"), "Ingress")["platform"]
                paths = [(p["path"], p["pathType"], p["backend"]["service"]["name"], p["backend"]["service"]["port"]["name"])
                         for rule in ing["spec"]["rules"] for p in rule["http"]["paths"]]
                self.assertEqual(paths, [("/api", "Prefix", "control-api", "http"), ("/v1", "Prefix", "control-api", "http"),
                                         ("/auth", "Prefix", "control-api", "http"), ("/", "Prefix", "console", "http")])

    def test_ui_env_per_topology(self) -> None:
        """F28: the UI has session auth and the control-api origin everywhere it renders; the demo
        identity only in local and only with both ids."""
        for topology in RENDERING:
            with self.subTest(topology=topology):
                ui = pod(render(topology), "Deployment", "ui")
                env = values_of(env_of(ui["containers"][0]))
                want = {"APP_AUTH_MODE": "session", "CONTROL_API_ORIGIN": "http://control-api:8080"}
                if topology == "local":
                    want |= {"APP_LOCAL_TENANT_ID": DEMO_TENANT, "APP_LOCAL_PRINCIPAL_ID": DEMO_PRINCIPAL}
                self.assertEqual(env, want)
                origin = urlparse(env["CONTROL_API_ORIGIN"])
                self.assertEqual((origin.scheme, origin.path, origin.params, origin.query, origin.fragment), ("http", "", "", "", ""))
        self.assertIsNone(pod(render("airgap"), "Deployment", "ui"))
        env = env_of(pod(render("local", "--set", "ui.localPrincipalID="), "Deployment", "ui")["containers"][0])
        self.assertFalse({"APP_LOCAL_TENANT_ID", "APP_LOCAL_PRINCIPAL_ID"} & set(env))

    def test_ui_local_identity_refused_outside_local(self) -> None:
        """F28: a demo identity outside local is refused both ways; a non-UUIDv7 id is refused."""
        for topology in TOPOLOGIES:
            if topology == "local":
                continue
            for key, value in (("localTenantID", DEMO_TENANT), ("localPrincipalID", DEMO_PRINCIPAL)):
                with self.subTest(topology=topology, key=key):
                    err = render_error(topology, "--set", f"ui.{key}={value}")
                    self.assertTrue(schema_refused(err, f"/ui/{key}"), err)
                    err = render_error(topology, "--set", f"ui.{key}={value}", "--skip-schema-validation")
                    self.assertIn(f"ui.{key}", err)
        for bad in ("8c7b2f3e-1d2a-4b5c-9d8e-7f6a5b4c3d2e", "018F6B2A-7C3E-7A11-8B4D-9E0F1A2B3C4D", "not-a-uuid"):
            with self.subTest(value=bad):
                self.assertTrue(schema_refused(render_error("local", "--set", f"ui.localTenantID={bad}"), "/ui/localTenantID"))

    # ------------------------------------------------------------------------- §6 demo values

    def test_demo_env_per_topology(self) -> None:
        """F3: each topology renders exactly its owned variables and their volumes; packs-default
        comes from committed values only in local."""
        for topology in RENDERING:
            with self.subTest(topology=topology):
                docs = render(topology)
                env = values_of(api_env(docs))
                owned = {k: v for k, v in env.items() if k in OWNED}
                self.assertEqual(owned, EXPECTED_ENV[topology])
                want_volumes = {VOLUME_FOR[k] for k in owned if k in VOLUME_FOR}
                if "CONTROL_API_MODEL_GATEWAY_FILE" in owned:
                    want_volumes.add("control-api-model-keys")
                self.assertEqual(set(self.owned_volumes(docs)), want_volumes)
                for volume in want_volumes:
                    self.assert_volume(docs, volume)
                for var in owned:
                    if var in VOLUME_FOR:
                        self.assert_file_resolves(docs, var)
                if topology != "local":
                    self.assertNotIn("CONTROL_API_PACKS_DEFAULT", env)
        self.assertIsNone(pod(render("airgap"), "Deployment", "control-api"))
        # OIDC needs an issuer: protocol oidc alone renders nothing.
        docs = render("ci", "--set", "idp.protocol=oidc")
        self.assertEqual({k for k in api_env(docs) if k.startswith("CONTROL_API_OIDC_")}, set(), "OIDC rendered without an issuer")
        self.assertNotIn("control-api-oidc", volumes_of(api_pod(docs)))

    def test_governance_on_per_topology(self) -> None:
        """F15: governance is on in the three demo topologies and nowhere else; none of them renders
        tool-gw from committed values (resolved decision 3). SPIRE renders on dedicated and
        hybrid-control only (governance on), never on local."""
        for topology in TOPOLOGIES:
            with self.subTest(topology=topology):
                on = ((values_file(topology).get("modules") or {}).get("governance") or {}).get("enabled") is True
                self.assertEqual(on, topology in ("local", "dedicated", "hybrid-control"))
        for topology in ("local", "dedicated", "hybrid-control"):
            with self.subTest(topology=topology, rendered=True):
                docs = render(topology)
                self.assertNotIn("tool-gw", objects(docs, "Deployment"))
                spire = [d for d in docs if "spire" in ((d.get("metadata") or {}).get("name") or "") or d.get("kind") == "ClusterSPIFFEID"]
                if topology == "local":
                    self.assertEqual(spire, [])
                else:
                    # agp.identity renders wherever governance is on.
                    self.assertIn("spire-server", objects(docs, "StatefulSet"))

    def test_spire_server_egress_is_dns_and_api_server_cidrs_only(self) -> None:
        """ follow-up: with governance on, the spire-server NetworkPolicy declares Ingress and Egress
        (scripts/test_helm.sh I3); its egress is cluster DNS plus the API server CIDRs on 443/6443."""
        for topology in ("dedicated", "hybrid-control"):
            with self.subTest(topology=topology):
                pol = objects(render(topology), "NetworkPolicy")["spire-server"]["spec"]
                self.assertEqual(sorted(pol["policyTypes"]), ["Egress", "Ingress"])
                egress = pol["egress"]
                self.assertEqual(len(egress), 2)
                self.assertEqual(egress[0], SPIRE_DNS_RULE)
                self.assertEqual(egress[1], {"to": [{"ipBlock": {"cidr": "192.0.2.1/32"}}],
                                             "ports": [{"port": 443, "protocol": "TCP"}, {"port": 6443, "protocol": "TCP"}]})
        # No API server CIDRs declared (the values schema refuses an empty or null list, so these topologies
        # simply do not set the key): governance on renders DNS only, and never falls back to any address.
        for topology in ("staging", "prod-saas", "hybrid-dp"):
            with self.subTest(topology=topology, cidrs="absent"):
                pol = objects(render(topology, "--set", "modules.governance.enabled=true"), "NetworkPolicy")["spire-server"]["spec"]
                self.assertEqual(sorted(pol["policyTypes"]), ["Egress", "Ingress"])
                self.assertEqual(pol["egress"], [SPIRE_DNS_RULE])

    # ----------------------------------------------------------------------------- Valkey TLS

    def test_valkey_tls_env(self) -> None:
        """ F27: nothing new renders by default; with valkey.tls on an external Valkey,
        CONTROL_API_VALKEY_TLS=enabled, the CA file resolving to ca.crt of the read-only valkey-tls-ca Secret
        volume, and the server name; valkey.username renders CONTROL_API_VALKEY_USERNAME. TLS on the in-chart
        Valkey, TLS without valkey.tls.caSecretName and an unknown valkey.tls key fail the render."""
        new = {"CONTROL_API_VALKEY_USERNAME", "CONTROL_API_VALKEY_TLS", "CONTROL_API_VALKEY_TLS_CA_FILE",
               "CONTROL_API_VALKEY_TLS_SERVER_NAME", "CONTROL_API_VALKEY_POOL_SIZE"}
        # prod-saas, dedicated and hybrid-dp render TLS by default (deploy/helm/tests/test_valkey_persistence.py).
        for topology in tuple(t for t in RENDERING if t not in ("prod-saas", "dedicated", "hybrid-dp")):
            with self.subTest(default=topology):
                docs = render(topology)
                self.assertEqual(new & set(api_env(docs)), set())
                self.assertNotIn("valkey-tls-ca", volumes_of(api_pod(docs)))
                self.assertNotIn("valkey-tls-ca", mounts_of(api_pod(docs)["containers"][0]))
        tls = ("--set", "valkey.tls.enabled=true", "--set", "valkey.tls.caSecretName=valkey-ca",
               "--set", "valkey.tls.serverName=valkey.example.internal", "--set", "valkey.username=control-plane")
        for topology in ("staging", "hybrid-control"):
            with self.subTest(tls=topology):
                docs = render(topology, *tls)
                env = values_of(api_env(docs))
                self.assertEqual({k: env.get(k) for k in sorted(new)}, {
                    "CONTROL_API_VALKEY_POOL_SIZE": None, "CONTROL_API_VALKEY_TLS": "enabled",
                    "CONTROL_API_VALKEY_TLS_CA_FILE": "/var/run/secrets/valkey-tls-ca/ca.crt",
                    "CONTROL_API_VALKEY_TLS_SERVER_NAME": "valkey.example.internal", "CONTROL_API_VALKEY_USERNAME": "control-plane"})
                spec = api_pod(docs)
                self.assertEqual(volumes_of(spec)["valkey-tls-ca"], {"name": "valkey-tls-ca", "secret": {
                    "secretName": "valkey-ca", "items": [{"key": "ca.crt", "path": "ca.crt"}]}})
                mount = mounts_of(spec["containers"][0])["valkey-tls-ca"]
                self.assertEqual(mount, {"name": "valkey-tls-ca", "mountPath": "/var/run/secrets/valkey-tls-ca", "readOnly": True})
                path = env["CONTROL_API_VALKEY_TLS_CA_FILE"]
                items = {i["path"] for i in volumes_of(spec)["valkey-tls-ca"]["secret"]["items"]}
                self.assertTrue(path.startswith(mount["mountPath"] + "/") and path[len(mount["mountPath"]) + 1:] in items,
                                f"{path} is not a mounted item of valkey-tls-ca")
        env = values_of(api_env(render("staging", "--set", "valkey.username=app")))
        self.assertEqual({k: env[k] for k in new if k in env}, {"CONTROL_API_VALKEY_USERNAME": "app"})
        self.assertIn("valkey.tls.enabled", render_error("local", "--set", "valkey.tls.enabled=true", "--set", "valkey.tls.caSecretName=valkey-ca"))
        self.assertIn("valkey.tls.caSecretName", render_error("hybrid-control", "--set", "valkey.tls.enabled=true"))
        self.assertTrue(schema_refused(render_error("staging", "--set", "valkey.tls.verify=false"), "/valkey/tls"))


# The shared platform.dnsEgress rule: the kube-system namespace on port 53, UDP and TCP.
SPIRE_DNS_RULE = {"to": [{"namespaceSelector": {"matchLabels": {"kubernetes.io/metadata.name": "kube-system"}}}],
                  "ports": [{"port": 53, "protocol": "UDP"}, {"port": 53, "protocol": "TCP"}]}


def decode(value: str) -> str:
    return base64.b64decode(value).decode()


if __name__ == "__main__":
    unittest.main()
