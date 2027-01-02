#!/usr/bin/env python3
"""Values contract tests for deploy/helm/platform/values.schema.json (C5).

Unit cases use scripts/helm/schema_check.py; render cases run the pinned helm (4.3.0) on the
real chart:
- every committed fragment validates, and every fragment key has a sub-schema (no key is
  admitted without one, and no fragment top-level key goes unadmitted: E5);
- every object node under the new/extended keys is closed and every array has typed items
  and an unknown key at any depth is rejected by schema_check AND by helm;
- wrong types and out-of-set values are rejected for every fragment leaf;
- templates/validate.yaml per-pack dependency checks (X1);
- each composer's composed values render for all eight canonical topologies on Kubernetes
  1.35/1.36/1.37.
"""
from __future__ import annotations

import concurrent.futures
import copy
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(Path(__file__).resolve().parent))
import compose_cx_values  # noqa: E402
import compose_p3_values  # noqa: E402
import compose_p4_values  # noqa: E402
import compose_p5_values  # noqa: E402
import compose_p6_values  # noqa: E402
import schema_check  # noqa: E402

CHART = REPO / "deploy/helm/platform"
FRAGMENT_DIR = CHART / "values-fragments"
BASE = CHART / "values.yaml"
TOPOLOGIES = ("local", "ci", "staging", "prod-saas", "dedicated", "hybrid-control", "hybrid-dp", "airgap")
KUBERNETES = ("1.35", "1.36", "1.37")
DIGEST = "registry.example.invalid/structural-only@sha256:" + "a" * 64
UNKNOWN = "zzUnknownKey"

# Top-level keys added or extended by this change (the closedness walk covers each).
NEW_KEYS = ("agp", "exec", "auditArchive", "kill", "ratelimit", "objectStoreReplication",
            "sdkAttach", "toolExecutor",
            "obs")  # obs: (values-fragments/clickhouse.yaml)
# E5: a fragment top-level key that is neither admitted nor listed here (with a reason) fails.
EXCLUDED_TOP_LEVEL: dict[str, str] = {}
# Keys admitted for in-flight tasks whose fragments are not on main yet (spec table). Each gets
# a minimal valid instance so the nested-unknown-key and type cases reach it too.
IN_FLIGHT = {
    ("agp", "tools", "gateway"): {"image": DIGEST, "replicas": 2, "riskMapConfigMap": "tool-gw-risk-map",
                                  "hitlEnabled": False, "ingressNamespaces": ["agents"]},
    ("agp", "identity", "spire", "platformEntries"): {"enabled": False, "x509SvidTTL": "600s", "jwtSvidTTL": "300s"},
    ("agp", "identity", "spire", "controllerManager"): {
        "enabled": False, "image": "ghcr.io/spiffe/spire-controller-manager:0.7.0@sha256:"
        "d7b9e710f5428ea25daa35a07083fe517ed70c23df902d21c54a0f444455a84b",
        "className": "agent-guard", "entryIDPrefix": "agent-guard", "reconcileInterval": "10s"},
}

# Leaves with a closed value set (enum/const) whose out-of-set rejection is pinned by path.
OUT_OF_SET_PINNED = (
    ("agp", "identity", "spire", "version"),
    ("agp", "identity", "spire", "controllerManager", "className"), ("agp", "identity", "spire", "controllerManager", "entryIDPrefix"),
    ("agp", "context", "taint", "runTaintStore"), ("agp", "controlStarter", "dryRunOnly"), ("ratelimit", "counterStore"),
    ("toolExecutor", "credentialMint", "mode"), ("auditArchive", "siemExport", "signature"),
    ("auditArchive", "siemExport", "observeOnly"), ("auditArchive", "objectStore", "serverSideEncryption"),
)

# Composer fragment sets: every fragment each composer knows (absent ones are skip-if-absent).
P3_ACCEPTED = compose_p3_values.KNOWN_FRAGMENTS
P4 = compose_p4_values.KNOWN_FRAGMENTS
P5 = compose_p5_values.KNOWN_FRAGMENTS
P6 = compose_p6_values.KNOWN_FRAGMENTS
CX = compose_cx_values.KNOWN_FRAGMENTS


def helm_bin() -> str:
    found = shutil.which("helm")
    if not found:
        raise unittest.SkipTest("helm is not on PATH")
    version = subprocess.run([found, "version", "--short"], capture_output=True, text=True).stdout.strip()
    if not version.startswith("v4.3.0"):
        raise AssertionError(f"Helm 4.3.0 required, found {version!r}")
    return found


def load(path: Path):
    return schema_check.load_values(path)


def fragments() -> dict[str, dict]:
    return {path.name: load(path) for path in sorted(FRAGMENT_DIR.glob("*.yaml"))}


def merge(target: dict, source: dict) -> dict:
    for key, value in source.items():
        if isinstance(value, dict) and isinstance(target.get(key), dict):
            merge(target[key], value)
        else:
            target[key] = copy.deepcopy(value)
    return target


def put(document: dict, path: tuple, value) -> dict:
    node = document
    for part in path[:-1]:
        node = node.setdefault(part, {})
    node[path[-1]] = copy.deepcopy(value)
    return document


def full_document() -> dict:
    """Base values plus every fragment on main plus the in-flight keys."""
    document = load(BASE)
    for data in fragments().values():
        merge(document, data)
    for path, value in IN_FLIGHT.items():
        put(document, path, value)
    return document


def deref(node, root: dict):
    while isinstance(node, dict) and "$ref" in node:
        node = schema_check.resolve_ref(node["$ref"], root)
    return node


def schema_node(schema: dict, path: tuple):
    """The explicit sub-schema for a dotted path, or None (additionalProperties never counts)."""
    node = schema
    for part in path:
        node = deref(node, schema)
        if part == "[]":
            node = node.get("items") if isinstance(node, dict) else None
        else:
            properties = node.get("properties", {}) if isinstance(node, dict) else {}
            if part in properties:
                node = properties[part]
            else:
                patterns = node.get("patternProperties", {}) if isinstance(node, dict) else {}
                node = next((sub for pattern, sub in patterns.items() if re.search(pattern, part)), None)
        if node is None:
            return None
    return deref(node, schema)


def leaves(document, prefix: tuple = ()):
    if isinstance(document, dict) and document:
        for key, value in document.items():
            yield from leaves(value, prefix + (key,))
    elif isinstance(document, list) and document:
        yield prefix, document
        for item in document:
            yield from leaves(item, prefix + ("[]",))
    else:
        yield prefix, document


def object_paths(document, prefix: tuple = ()):
    if isinstance(document, dict):
        yield prefix
        for key, value in document.items():
            yield from object_paths(value, prefix + (key,))


def uncovered_top_level(fragment_data: dict[str, dict], schema: dict) -> list[str]:
    admitted = set(schema.get("properties", {}))
    return sorted({f"{name}: {key}" for name, data in fragment_data.items() for key in data
                   if key not in admitted and key not in EXCLUDED_TOP_LEVEL})


def closedness_problems(node, root: dict, path: str) -> list[str]:
    node = deref(node, root)
    out: list[str] = []
    if not isinstance(node, dict):
        return [f"{path}: schema node is not an object"]
    kind = node.get("type")
    if kind == "object" or "properties" in node or "patternProperties" in node:
        if kind != "object":
            out.append(f"{path}: object node without type: object")
        if node.get("additionalProperties") is not False:
            out.append(f"{path}: object node without additionalProperties: false")
        if not node.get("properties") and not node.get("patternProperties"):
            out.append(f"{path}: object node without properties")
        for key, sub in node.get("properties", {}).items():
            out += closedness_problems(sub, root, f"{path}.{key}")
        for pattern, sub in node.get("patternProperties", {}).items():
            out += closedness_problems(sub, root, f"{path}.<{pattern}>")
    elif kind == "array":
        items = node.get("items")
        if not isinstance(items, dict) or not ({"type", "enum", "const", "$ref"} & set(deref(items, root))):
            out.append(f"{path}: array without typed items")
        else:
            out += closedness_problems(items, root, f"{path}[]")
    elif not ({"type", "enum", "const"} & set(node)):
        out.append(f"{path}: leaf without type, enum or const")
    return out


def wrong_type(value):
    if isinstance(value, bool):
        return "not-a-boolean"
    if isinstance(value, (int, float)):
        return "not-a-number"
    if isinstance(value, str):
        return 12345
    if isinstance(value, list):
        return "not-an-array"
    if isinstance(value, dict):
        return "not-an-object"
    return 12345


def values_read_keys() -> set[str]:
    """Top-level keys some template reads from .Values (an -f override changes rendering)."""
    text = "\n".join(path.read_text(encoding="utf-8") for path in (CHART / "templates").glob("*"))
    keys = set(re.findall(r"\.Values\.([A-Za-z0-9_]+)", text))
    keys |= set(re.findall(r'get \$values "([A-Za-z0-9_]+)"', text))
    return keys


# --- composers -------------------------------------------------------------------------

def fragment_args(names) -> list[str]:
    return [str(FRAGMENT_DIR / name) for name in names]


def composed_values() -> dict[str, dict]:
    """Each composer's composed values (base values plus its fragments), as helm -f input."""
    out = {}
    out["p3"] = compose_p3_values.compose(BASE, fragment_args(P3_ACCEPTED), [])[0]
    out["p4"] = compose_p4_values.compose(BASE, fragment_args(P4), [])[0]
    out["p5"] = compose_p5_values.compose(BASE, fragment_args(P5), [])[0]
    out["p6"] = compose_p6_values.compose(BASE, [], [p for p in fragment_args(P6) if Path(p).is_file()], [], [])
    cx_fragments = [Path(p).resolve() for p in fragment_args(CX) if Path(p).is_file()]
    cx, _, _ = compose_cx_values.compose(BASE, cx_fragments, "auditArchive.enabled")
    out["cx"] = merge(load(BASE), cx)
    return out


class Renderer:
    def __init__(self, tmp: Path):
        self.helm = helm_bin()
        self.tmp = tmp
        self.counter = 0

    def write(self, document: dict) -> Path:
        self.counter += 1
        path = self.tmp / f"values-{self.counter}.json"
        path.write_text(json.dumps(document), encoding="utf-8")
        return path

    def render(self, *values: Path, kube: str = "1.37", extra: tuple = ()) -> subprocess.CompletedProcess:
        args = [self.helm, "template", "platform", str(CHART)]
        for path in values:
            args += ["-f", str(path)]
        args += ["--set", f"kubeVersion={kube}", "--kube-version", f"{kube}.0", *extra]
        return subprocess.run(args, capture_output=True, text=True, timeout=120)


def parallel(jobs):
    workers = min(8, os.cpu_count() or 2)
    with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as pool:
        return list(pool.map(lambda job: job(), jobs))


class ValuesSchemaContractTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.schema = schema_check.load_schema(CHART)
        cls.fragments = fragments()

    def setUp(self) -> None:
        self.tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.tmp)

    def errors(self, document) -> list[str]:
        return schema_check.errors(self.schema, document, root=self.schema)

    # --- unit: fragments and coverage ----------------------------------------------

    def test_every_fragment_validates(self):
        base = load(BASE)
        self.assertGreaterEqual(len(self.fragments), 27)
        for name, data in self.fragments.items():
            with self.subTest(fragment=name):
                self.assertEqual(self.errors(merge(copy.deepcopy(base), data)), [])
        self.assertEqual(self.errors(full_document()), [])

    def test_every_fragment_key_covered(self):
        missing = []
        for name, data in self.fragments.items():
            for path, _ in leaves(data):
                if schema_node(self.schema, path) is None:
                    missing.append(f"{name}: {'.'.join(path)}")
        for path, value in IN_FLIGHT.items():
            for sub, _ in leaves(value, path):
                if schema_node(self.schema, sub) is None:
                    missing.append(f"in-flight: {'.'.join(sub)}")
        self.assertEqual(missing, [])
        # The lookup itself is not vacuous.
        self.assertIsNone(schema_node(self.schema, ("agp", "identity", "spire", UNKNOWN)))

    def test_unknown_top_level_fragment_key_fails(self):
        self.assertEqual(EXCLUDED_TOP_LEVEL, {}, "the exclusion list is empty on main")
        self.assertEqual(uncovered_top_level(self.fragments, self.schema), [])
        future = dict(self.fragments, **{"future-pack.yaml": {"futurePack": {"enabled": False}}})
        self.assertEqual(uncovered_top_level(future, self.schema), ["future-pack.yaml: futurePack"])
        self.assertIn("futurePack: additional property not allowed",
                      "\n".join(self.errors(merge(load(BASE), {"futurePack": {"enabled": False}}))))

    def test_schema_closed_everywhere(self):
        properties = self.schema["properties"]
        problems = []
        for key in NEW_KEYS:
            self.assertIn(key, properties)
            problems += closedness_problems(properties[key], self.schema, key)
        self.assertEqual(problems, [])
        # The walk catches an open node, an untyped array and a bare leaf at any depth.
        for mutate, expected in (
            (lambda s: s["properties"]["agp"]["properties"]["identity"]["properties"]["spire"].pop("additionalProperties"),
             "agp.identity.spire: object node without additionalProperties: false"),
            (lambda s: s["properties"]["agp"]["properties"]["identity"]["properties"]["spire"]["properties"]["topologies"].pop("items"),
             "agp.identity.spire.topologies: array without typed items"),
            (lambda s: s["properties"]["kill"]["properties"]["fallback"]["properties"]["snapshots"].update(additionalProperties=True),
             "kill.fallback.snapshots: object node without additionalProperties: false"),
        ):
            mutant = copy.deepcopy(self.schema)
            mutate(mutant)
            found = [p for key in NEW_KEYS for p in closedness_problems(mutant["properties"][key], mutant, key)]
            self.assertIn(expected, found)

    def test_event_subscription_values(self):
        """The allow-list and the publisher's delivery settings: closed, and only entries the binaries can parse."""
        hosts, delivery = ("controlApi", "eventSubscriptions"), ("outboxPublisher", "webhooks")
        for path in (hosts, delivery):
            self.assertEqual(closedness_problems(schema_node(self.schema, path), self.schema, ".".join(path)), [])
            self.assertNotEqual(self.errors(put(load(BASE), path + (UNKNOWN,), 1)), [], f"{path} takes an unknown key")
        cases = [(hosts + ("allowedHosts",), ["hooks.example.com:443", "events.example.org:65535"], True)]
        cases += [(hosts + ("allowedHosts",), [bad], False) for bad in (
            "hooks.example.com", "Hooks.example.com:443", "https://hooks.example.com:443", "hooks.example.com:0", "hooks.example.com:0443",
            "hooks.example.com:65536", "hooks.example.com:443/path", "*.example.com:443", "")]
        cases += [(hosts + ("allowedHosts",), ["hooks.example.com:443"] * 2, False),
                  (delivery + ("tokenHosts",), ["login.microsoftonline.com:443", "oauth2.googleapis.com:443"], True),
                  (delivery + ("tokenHosts",), ["hooks.example.com:443"], False), (delivery + ("enabled",), "true", False)]
        for path, value, admitted in cases:
            with self.subTest(path=".".join(path), value=value):
                self.assertEqual(self.errors(put(load(BASE), path, value)) == [], admitted, "the schema's verdict on this value")

    def test_wrong_types_and_out_of_set_values_rejected(self):
        document = full_document()
        checked = enumerated = 0
        for path, value in leaves({k: document[k] for k in NEW_KEYS if k in document}):
            dotted = ".".join(path).replace(".[]", "[0]")
            mutant = copy.deepcopy(document)
            if "[]" in path:
                index = path.index("[]")
                container = mutant
                for part in path[:index]:
                    container = container[part]
                container[0] = wrong_type(value) if index == len(path) - 1 else container[0]
                if index != len(path) - 1:
                    continue
            else:
                put(mutant, path, wrong_type(value))
            with self.subTest(path=dotted, case="wrong type"):
                self.assertTrue(any(e.startswith(dotted) for e in self.errors(mutant)), dotted)
            checked += 1
            node = schema_node(self.schema, path)
            if isinstance(node, dict) and ("enum" in node or "const" in node) and "[]" not in path:
                mutant = put(copy.deepcopy(document), path, "zz-out-of-set")
                with self.subTest(path=dotted, case="out of set"):
                    self.assertTrue(any(e.startswith(dotted) for e in self.errors(mutant)), dotted)
                enumerated += 1
        self.assertGreater(checked, 100)
        # the data-plane nodes and their enum/const leaves left the schema; ten remain.
        self.assertGreaterEqual(enumerated, 10)
        # Pinned independently of the schema walk, so loosening an enum/const cannot silently
        # drop its out-of-set case.
        for path in OUT_OF_SET_PINNED:
            mutant = put(copy.deepcopy(document), path, "zz-out-of-set")
            dotted = ".".join(path)
            with self.subTest(path=dotted, case="pinned out of set"):
                self.assertTrue(any(e.startswith(dotted) for e in self.errors(mutant)), dotted)

    def test_nested_unknown_key_rejected(self):
        document = full_document()
        paths = [p for key in NEW_KEYS for p in object_paths(document[key], (key,))]
        self.assertGreater(len(paths), 50)
        renderer = Renderer(self.tmp)
        local = CHART / "values-local.yaml"
        jobs = []
        for path in paths:
            mutant = copy.deepcopy(document)
            node = mutant
            for part in path:
                node = node[part]
            node[UNKNOWN] = True
            dotted = ".".join(path)
            with self.subTest(path=dotted, checker="schema_check"):
                self.assertIn(f"{dotted}.{UNKNOWN}: additional property not allowed", self.errors(mutant))
            overlay = renderer.write(mutant)
            jobs.append((dotted, lambda overlay=overlay: renderer.render(overlay, local)))
        results = parallel([job for _, job in jobs])
        for (dotted, _), result in zip(jobs, results):
            with self.subTest(path=dotted, checker="helm"):
                self.assertNotEqual(result.returncode, 0, f"helm rendered an unknown key under {dotted}")
                self.assertIn(UNKNOWN, result.stderr)
                self.assertIn("additional properties", result.stderr)
        # E4: the named agp.unknown overlay fails the render; the same overlay without it renders.
        bad = renderer.render(local, renderer.write({"agp": {"unknown": True}}))
        self.assertNotEqual(bad.returncode, 0)
        self.assertIn("unknown", bad.stderr)
        good = renderer.render(local, renderer.write({"agp": {"core": {"enabled": False}}}))
        self.assertEqual(good.returncode, 0, good.stderr)

    def test_description_notes(self):
        """E3: keys templates read only from fragment files say an -f value does not change rendering."""
        properties = self.schema["properties"]
        read = values_read_keys()
        for key in NEW_KEYS:
            text = properties[key].get("description", "")
            with self.subTest(key=key):
                if key in read:
                    self.assertNotIn(schema_check.NOTE_MARKER, text, f"{key} is read from .Values")
                else:
                    self.assertIn(schema_check.NOTE_MARKER, text)
        for path in object_paths(full_document()["agp"], ("agp",)):
            with self.subTest(path=".".join(path)):
                description = schema_node(self.schema, path).get("description", "")
                if path[:2] in (("agp", "tools"), ("agp", "shadow")):
                    # agp.tools is read from .Values (an operator value overrides the fragment).
                    # so is agp.shadow (_shadow.tpl and control-api.yaml switch on it).
                    self.assertNotIn(schema_check.NOTE_MARKER, description)
                    self.assertTrue(description, f"{'.'.join(path)} keeps a description")
                elif path != ("agp",):  # the agp parent names the agp.tools exception instead (checked above)
                    self.assertIn(schema_check.NOTE_MARKER, description)
        notes = schema_check.notes(self.schema, full_document())
        self.assertTrue(any(n.startswith("note: agp.identity: ") for n in notes))

    # --- render: validate.yaml and composed overlays --------------------------------

    def test_validate_yaml_pack_checks(self):
        renderer = Renderer(self.tmp)
        local, staging = CHART / "values-local.yaml", CHART / "values-staging.yaml"
        temporal_on = renderer.write({"temporal": {"enabled": True, "worker": {"image": DIGEST}}})
        temporal_external = renderer.write({"temporal": {"enabled": True, "worker": {"image": DIGEST},
                                                         "external": {"host": "temporal-frontend.temporal.svc.cluster.local"}}})
        gov = ("--set", "modules.governance.enabled=true")
        qual = ("--set", "modules.quality.enabled=true")
        cases = [
            # (name, values, extra, expected failure message or None)
            ("governance with dependencies (in-chart stores)", (local,), gov, None),
            ("governance with dependencies (external stores)", (staging,), gov, None),
            ("quality with dependencies", (local, temporal_on), qual, None),
            ("quality with dependencies (external stores)", (staging, temporal_external), qual, None),
            ("both packs", (local, temporal_on), gov + qual, None),
            ("quality without temporal", (local,), qual, "modules.quality.enabled requires temporal.enabled"),
            ("governance without postgres", (staging,), gov + ("--set", "postgres.externalHost=", "--skip-schema-validation"),
             "modules.governance.enabled requires postgres (postgres.enabled or postgres.externalHost)"),
            ("governance without valkey", (staging,), gov + ("--set", "valkey.externalHost=", "--skip-schema-validation"),
             "modules.governance.enabled requires valkey (valkey.enabled or valkey.externalHost)"),
            ("governance with a tag-only control-api image", (local,),
             gov + ("--set", "controlApi.image=example.org/api:latest", "--skip-schema-validation"),
             "modules.governance.enabled requires a digest-pinned controlApi.image"),
            ("quality without postgres or temporal", (staging,), qual + ("--set", "postgres.externalHost=", "--skip-schema-validation"),
             "modules.quality.enabled requires postgres (postgres.enabled or postgres.externalHost); temporal.enabled"),
            ("both packs off", (local,), ("--set", "postgres.externalHost=", "--skip-schema-validation"), None),
        ]
        results = parallel([lambda c=c: renderer.render(*c[1], extra=c[2]) for c in cases])
        for (name, _, _, expected), result in zip(cases, results):
            with self.subTest(case=name):
                if expected is None:
                    self.assertEqual(result.returncode, 0, result.stderr)
                else:
                    self.assertNotEqual(result.returncode, 0)
                    self.assertIn(expected, result.stderr)
        # Every canonical topology: governance renders with its dependencies; quality renders
        # wherever temporal can be on, and airgap (schema: temporal off) is refused by name.
        matrix = []
        for topology in TOPOLOGIES:
            topo = CHART / f"values-{topology}.yaml"
            matrix.append((topology, "governance", lambda t=topo: renderer.render(t, extra=gov)))
            matrix.append((topology, "quality", lambda t=topo: renderer.render(t, temporal_external, extra=qual)))
        airgap_quality = renderer.render(CHART / "values-airgap.yaml", extra=qual)
        for (topology, pack, _), result in zip(matrix, parallel([job for _, _, job in matrix])):
            with self.subTest(topology=topology, pack=pack):
                if topology == "airgap" and pack == "quality":
                    self.assertNotEqual(result.returncode, 0)
                    self.assertIn("/temporal/enabled", result.stderr)  # schema: temporal stays off on airgap
                else:
                    self.assertEqual(result.returncode, 0, result.stderr)
        self.assertNotEqual(airgap_quality.returncode, 0)
        self.assertIn("modules.quality.enabled requires temporal.enabled", airgap_quality.stderr)
        # The schema still refuses the missing dependency before any template runs.
        refused = renderer.render(staging, extra=gov + ("--set", "postgres.externalHost="))
        self.assertNotEqual(refused.returncode, 0)
        self.assertIn("externalHost", refused.stderr)
        # The blanket refusal is gone.
        text = (CHART / "templates/validate.yaml").read_text(encoding="utf-8")
        self.assertNotIn("no optional routes or workloads are available", text)

    def test_composed_overlays_render(self):
        renderer = Renderer(self.tmp)
        composed = composed_values()
        self.assertEqual(sorted(composed), ["cx", "p3", "p4", "p5", "p6"])
        for name, document in composed.items():
            with self.subTest(composer=name, check="schema_check"):
                self.assertEqual(self.errors(document), [])
        overlays = {name: renderer.write(doc) for name, doc in composed.items()}
        jobs, labels = [], []
        for topology in TOPOLOGIES:
            topo = CHART / f"values-{topology}.yaml"
            for kube in KUBERNETES:
                for name, overlay in overlays.items():
                    labels.append((name, topology, kube, "render"))
                    jobs.append(lambda o=overlay, t=topo, k=kube: renderer.render(o, t, kube=k))
        results = parallel(jobs)
        for (name, topology, kube, kind), result in zip(labels, results):
            with self.subTest(composer=name, topology=topology, kubernetes=kube):
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertFalse("name: worker-temporal-eval-parent" in result.stdout)
        self.assertEqual(len(results), len(TOPOLOGIES) * len(KUBERNETES) * len(overlays))
        self.assertEqual(sum(1 for label in labels if label[0] == "p5"), 24, "full p5 overlay on 8 topologies x 3 versions")

    def test_every_fragment_file_is_loaded_by_a_composer(self):
        """no fragment under values-fragments/ is schema-checked but unloaded."""
        loaded = set()
        for group in (P3_ACCEPTED, P4, P5, P6, CX):
            loaded.update(group)
        on_disk = {p.name for p in FRAGMENT_DIR.glob("*.yaml")}
        self.assertEqual(sorted(on_disk - loaded), [], "fragments no composer loads")
        self.assertIn("agp-graph.yaml", P3_ACCEPTED)
        self.assertIn("saas-inventory.yaml", P6)

    def test_p3_every_fragment_composes(self):
        """sdk.yaml (sdkAttach) and deny-fixture.yaml (agp.controlStarter) are owned by the
        composer under the keys they actually set, so the full p3 compose succeeds."""
        composed, _, _ = compose_p3_values.compose(BASE, fragment_args(P3_ACCEPTED), [])
        self.assertIn("sdkAttach", composed)
        self.assertIn("controlStarter", composed["agp"])
        self.assertIn("sdkAttach", self.schema["properties"])
        self.assertIn("controlStarter", self.schema["properties"]["agp"]["properties"])

if __name__ == "__main__":
    unittest.main(verbosity=2)
