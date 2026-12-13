#!/usr/bin/env python3
""" render tests for the optional obs.clickhouse pack.

The pack flag lives in the chart fragment values-fragments/clickhouse.yaml (loaded with
.Files.Get by templates/otel-collector.yaml and templates/clickhouse.yaml; never .Values).
Shipped (pack off) the chart renders no clickhouse exporter and no ClickHouse workload in any
topology (the DoD). Positive cases render a temporary chart copy whose fragment turns the pack
on; each copy's edits are listed in REPORT. Every refusal (F2–F7) is asserted by message.
Run: python3 scripts/helm/clickhouse_pack_render_test.py
Rendered streams are converted to JSON by Helm itself (the scripts/test_helm.sh technique);
the collector config inside the ConfigMap is parsed with the chart-local YAML subset parser.
The pack-on local render is checked with kubeconform against the schema cache
scripts/test_helm.sh pins (same commit and checksums, parsed from that script).
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts" / "helm"))
from compose_cx_values import parse_yaml  # noqa: E402

CHART = ROOT / "deploy" / "helm" / "platform"
FRAGMENT = "values-fragments/clickhouse.yaml"
TOPOLOGIES = ("local", "ci", "staging", "prod-saas", "dedicated", "hybrid-control", "hybrid-dp", "airgap")
NON_AIRGAP = tuple(t for t in TOPOLOGIES if t != "airgap")
IMAGE = "docker.io/clickhouse/clickhouse-server:26.8.18.2@sha256:d97c9867f770fab06113bfe82f2cd17dcc9535f0773972469a2464b4fefc6a48"
TELEMETRY_ON = ("--set", "telemetry.enabled=true", "--set-string", "telemetry.egressEndpoint=https://collector.example.org/v1/traces",
                "--set", "telemetry.allowedEgressHosts={collector.example.org}")
EXPECT_ENDPOINT_LOCAL = "tcp://clickhouse:9000?dial_timeout=10s"
# small-fixes batch: the pack's password lives only in an existing Secret named by
# obs.clickhouse.passwordSecretName (key `password`); no literal, no default, never created by the
# chart. Test charts use this distinctive name so a hard-coded or defaulted name cannot pass.
SECRET = "ch-analytics-pw-r181b"
EXPECT_SECRET_ENV = {"name": "CLICKHOUSE_PASSWORD", "valueFrom": {"secretKeyRef": {"name": SECRET, "key": "password"}}}
# The in-chart server's start-up guard (applied by): exact, so a weakened guard fails.
SERVER_COMMAND = ["/bin/sh", "-c"]
SERVER_GUARD = (
    'if [ -z "${CLICKHOUSE_PASSWORD:-}" ]; then\n'
    '  echo "clickhouse: CLICKHOUSE_PASSWORD is empty; set key password of the Secret named by obs.clickhouse.passwordSecretName" >&2\n'
    "  exit 64\n"
    "fi\n"
    "exec /entrypoint.sh\n"
)
# closed sets. The rendered exporter and the in-chart server and collector containers are
# compared whole, so no key that could carry a credential (a literal password, connection_params,
# envFrom, another command) can be rendered without failing here.
SERVER_CONTAINER_KEYS = {"name", "image", "imagePullPolicy", "env", "command", "args", "ports", "readinessProbe", "volumeMounts", "securityContext"}
COLLECTOR_CONTAINER_KEYS = {"name", "image", "args", "ports", "volumeMounts", "securityContext"}
# structured allowlist: in every object of the pack (the in-chart server's objects, the
# collector's ConfigMap with its config parsed, Deployment, Service and egress policy), each key and
# string value that mentions a credential sits at exactly one of these paths; values are asserted
# exactly by the tests and never printed.
CREDENTIAL_WORD = re.compile(r"(?i)passw|pwd|secret|token|credential|bearer|auth|private[_-]?key|api[_-]?key|access[_-]?key|key[_-]?(file|pem)")
SERVER_CREDENTIAL_PATHS = {
    "key spec.template.spec.automountServiceAccountToken",
    "key spec.template.spec.containers[0].env[1].valueFrom.secretKeyRef",
    "value spec.template.spec.containers[0].env[1].name",
    "value spec.template.spec.containers[0].env[1].valueFrom.secretKeyRef.key",
    "value spec.template.spec.containers[0].args[0]",
}
COLLECTOR_CREDENTIAL_PATHS = {
    "key spec.template.spec.automountServiceAccountToken",
    "key spec.template.spec.containers[0].env[0].valueFrom.secretKeyRef",
    "value spec.template.spec.containers[0].env[0].name",
    "value spec.template.spec.containers[0].env[0].valueFrom.secretKeyRef.key",
}
CONFIG_CREDENTIAL_PATHS = {"key exporters.clickhouse.password", "value exporters.clickhouse.password"}


def expected_exporter(endpoint: str) -> dict:
    return {"endpoint": endpoint, "username": "otel", "password": "${env:CLICKHOUSE_PASSWORD}", "database": "otel", "create_schema": True,
            "ttl": "720h", "timeout": "10s", "sending_queue": {"enabled": True, "queue_size": 256},
            "retry_on_failure": {"enabled": True, "max_elapsed_time": "30s"}}


def credential_paths(node, path: str = "") -> set[str]:
    """Every mapping key and string value under node that mentions a credential, as a path."""
    out: set[str] = set()
    if isinstance(node, dict):
        for key, child in node.items():
            child_path = f"{path}.{key}" if path else str(key)
            if CREDENTIAL_WORD.search(str(key)):
                out.add("key " + child_path)
            out |= credential_paths(child, child_path)
    elif isinstance(node, list):
        for index, child in enumerate(node):
            out |= credential_paths(child, f"{path}[{index}]")
    elif isinstance(node, str) and CREDENTIAL_WORD.search(node):
        out.add("value " + path)
    return out


def assert_pack_credentials(test: unittest.TestCase, docs: list[dict], server: bool) -> None:
    """the closed credential-path sets over every object of the pack (values never printed)."""
    cfg = collector_config(docs)
    test.assertEqual(credential_paths(cfg), CONFIG_CREDENTIAL_PATHS, "collector config credential paths")
    collector = objects(docs, "Deployment", "platform-otel-collector")
    test.assertEqual(len(collector), 1)
    test.assertIs(collector[0]["spec"]["template"]["spec"]["automountServiceAccountToken"], False)
    test.assertEqual(credential_paths(collector[0]), COLLECTOR_CREDENTIAL_PATHS, "collector Deployment credential paths")
    for kind, name in (("Service", "platform-otel-collector"), ("NetworkPolicy", "platform-otel-egress")):
        test.assertEqual(credential_paths(objects(docs, kind, name)), set(), f"{kind} {name} mentions a credential")
    if server:
        test.assertEqual(credential_paths(objects(docs, "Deployment", "clickhouse")[0]), SERVER_CREDENTIAL_PATHS,
                         "in-chart server Deployment credential paths")
    for kind in ("Service", "NetworkPolicy"):
        test.assertEqual(credential_paths(objects(docs, kind, "clickhouse")), set(), f"{kind} clickhouse mentions a credential")
    # The chart never creates the Secret: it is an existing-secret reference only.
    test.assertEqual([d for d in docs if d.get("kind") == "Secret" and d.get("metadata", {}).get("name") == SECRET], [])


# The pack's rendered surface is closed. Pack on minus the same
# chart with the pack off (same topology and values) adds exactly these objects (none in external
# mode) and changes exactly CHANGED_BY_PACK, each only in the place the pack owns.
ADDED_BY_SERVER = {("Deployment", "clickhouse"), ("Service", "clickhouse"), ("NetworkPolicy", "clickhouse")}
CHANGED_BY_PACK = {("ConfigMap", "platform-otel-collector"), ("Deployment", "platform-otel-collector"),
                   ("NetworkPolicy", "platform-otel-egress"), ("ConfigMap", "platform-p5-values")}
APP_VERSION = re.search(r'^appVersion: "([^"]+)"$', (CHART / "Chart.yaml").read_text(encoding="utf-8"), re.M).group(1)


def server_labels(topology: str) -> dict:
    """Exact metadata labels of the three in-chart server objects and the server pod template."""
    common = {"app.kubernetes.io/version": APP_VERSION, "platform.agentguard.pingalert.io/topology": topology}
    return {("Deployment", "clickhouse"): {"app.kubernetes.io/name": "clickhouse", "app.kubernetes.io/component": "analytics-sink", **common},
            ("Service", "clickhouse"): {"app": "clickhouse", **common},
            ("NetworkPolicy", "clickhouse"): dict(common),
            "pod": {"app": "clickhouse", **common}}


def by_key(docs: list[dict]) -> dict:
    out: dict = {}
    for d in docs:
        key = (d.get("kind"), d.get("metadata", {}).get("name"))
        if key in out:
            raise AssertionError(f"{key} rendered twice")
        out[key] = d
    return out


def assert_pack_surface(test: unittest.TestCase, on_copy: "ChartCopy", off_fragment: str, topology: str, server: bool) -> None:
    """Pack on minus pack off (closed set): added objects, changed objects and the change itself."""
    off_copy = ChartCopy(off_fragment)
    test.addCleanup(off_copy.close)
    on = by_key(to_json(render(on_copy.path, topology, TELEMETRY_ON)))
    off = by_key(to_json(render(off_copy.path, topology, TELEMETRY_ON)))
    # Generated local credentials (randAlphaNum) differ between any two renders; compare their keys and
    # metadata only, and only for objects that differ between two pack-off renders.
    again = by_key(to_json(render(off_copy.path, topology, TELEMETRY_ON)))
    random_objects = {k for k in off if off[k] != again.get(k)}
    test.assertTrue(all(kind == "Secret" for kind, _ in random_objects), random_objects)

    def masked(doc: dict) -> dict:
        doc = json.loads(json.dumps(doc))
        for field in ("data", "stringData"):
            if isinstance(doc.get(field), dict):
                doc[field] = {k: "<generated>" for k in doc[field]}
        return doc

    test.assertEqual(set(on) - set(off), ADDED_BY_SERVER if server else set(), "objects added by the pack")
    test.assertEqual(set(off) - set(on), set(), "objects removed by the pack")
    changed = {k for k in set(on) & set(off)
               if (masked(on[k]) != masked(off[k]) if k in random_objects else on[k] != off[k])}
    test.assertEqual(changed, CHANGED_BY_PACK, "objects changed by the pack")
    # The P5 fragment ConfigMap differs only in the verbatim clickhouse.yaml fragment.
    p5_on, p5_off = on[("ConfigMap", "platform-p5-values")], off[("ConfigMap", "platform-p5-values")]
    test.assertEqual({**p5_on, "data": {**p5_on["data"], "clickhouse.yaml": None}},
                     {**p5_off, "data": {**p5_off["data"], "clickhouse.yaml": None}})
    test.assertEqual(p5_on["data"]["clickhouse.yaml"].rstrip("\n"), (on_copy.path / FRAGMENT).read_text(encoding="utf-8").rstrip("\n"))
    # The collector Deployment differs only by the one Secret-backed env entry.
    dep_on = json.loads(json.dumps(on[("Deployment", "platform-otel-collector")]))
    test.assertEqual(dep_on["spec"]["template"]["spec"]["containers"][0].pop("env"), [EXPECT_SECRET_ENV])
    test.assertEqual(dep_on, off[("Deployment", "platform-otel-collector")], "collector Deployment changed outside its env")
    # The collector config differs only by the clickhouse exporter and its pipeline entries.
    cm_on, cm_off = on[("ConfigMap", "platform-otel-collector")], off[("ConfigMap", "platform-otel-collector")]
    test.assertEqual({**cm_on, "data": None}, {**cm_off, "data": None}, "collector ConfigMap changed outside its config")
    test.assertEqual(set(cm_on["data"]), set(cm_off["data"]))
    cfg_on, cfg_off = collector_config([cm_on]), collector_config([cm_off])
    test.assertIn("clickhouse", cfg_on["exporters"])
    del cfg_on["exporters"]["clickhouse"]
    for pipeline in cfg_on["service"]["pipelines"].values():
        if "clickhouse" in pipeline["exporters"]:
            pipeline["exporters"].remove("clickhouse")
    test.assertEqual(cfg_on, cfg_off, "collector config changed outside the clickhouse exporter")
    # The collector egress policy differs only by the one rule to the ClickHouse native port.
    eg_on = json.loads(json.dumps(on[("NetworkPolicy", "platform-otel-egress")]))
    extra = [r for r in eg_on["spec"]["egress"] if r not in off[("NetworkPolicy", "platform-otel-egress")]["spec"]["egress"]]
    test.assertEqual(len(extra), 1, extra)
    eg_on["spec"]["egress"].remove(extra[0])
    test.assertEqual(eg_on, off[("NetworkPolicy", "platform-otel-egress")], "collector egress policy changed outside one rule")
    if server:
        test.assertEqual(extra[0], {"to": [{"podSelector": {"matchLabels": {"app": "clickhouse"}}}], "ports": [{"port": 9000, "protocol": "TCP"}]})
        labels = server_labels(topology)
        for key in sorted(ADDED_BY_SERVER):
            test.assertEqual(on[key]["metadata"], {"name": key[1], "labels": labels[key]}, f"{key} metadata (exact labels, no annotations)")
        template = on[("Deployment", "clickhouse")]["spec"]["template"]["metadata"]
        test.assertEqual(template, {"labels": labels["pod"]}, "server pod template metadata (exact labels, no annotations)")
    else:
        test.assertEqual(extra[0]["ports"], [{"port": EXTERNAL_PORT, "protocol": "TCP"}])


EXTERNAL_HOST, EXTERNAL_PORT = "clickhouse.analytics.example.org", 9440
REPORT: dict = {"shipped_pack_off": {}, "pack_on": {}, "copy_changes": [], "refusals": {}}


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
    with tempfile.TemporaryDirectory(prefix="p5ch-tojson-") as tmp:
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


def fragment_text(enabled="true", server="true", image: str | None = IMAGE, host: str = "", port: int = 9000, username: str = "otel",
                  secret: str | None = json.dumps(SECRET)) -> str:
    lines = ["obs:", "  clickhouse:", f"    enabled: {enabled}", f"    username: {json.dumps(username)}"]
    if secret is not None:
        lines.append(f"    passwordSecretName: {secret}")
    lines += ["    server:", f"      enabled: {server}"]
    if image is not None:
        lines.append(f"      image: {json.dumps(image)}")
    lines += ["    external:", f"      host: {json.dumps(host)}", f"      port: {port}"]
    return "\n".join(lines) + "\n"


class ChartCopy:
    def __init__(self, fragment: str | None) -> None:
        self.tmp = tempfile.TemporaryDirectory(prefix="p5ch-chart-")
        self.path = Path(self.tmp.name) / "platform"
        shutil.copytree(CHART, self.path)
        if fragment is not None:
            (self.path / FRAGMENT).write_text(fragment)
            REPORT["copy_changes"].append(f"{FRAGMENT} replaced: {fragment.strip()!r}")

    def close(self) -> None:
        self.tmp.cleanup()


def render(chart: Path, topology: str, extra: tuple[str, ...] = ()) -> str:
    return helm("template", "platform", str(chart), "-f", str(chart / f"values-{topology}.yaml"), "--namespace", f"platform-{topology}", *extra)


def objects(docs: list[dict], kind: str, name: str) -> list[dict]:
    return [d for d in docs if d.get("kind") == kind and d.get("metadata", {}).get("name") == name]


def collector_config(docs: list[dict]) -> dict:
    cms = objects(docs, "ConfigMap", "platform-otel-collector")
    if len(cms) != 1:
        raise AssertionError(f"expected one platform-otel-collector ConfigMap, got {len(cms)}")
    try:
        return parse_yaml(cms[0]["data"]["otel-collector.yaml"], "platform-otel-collector")
    except AssertionError:
        raise
    except Exception as exc:
        # The subset parser refuses escapes, anchors and other forms it cannot read. A collector config
        # the tests cannot read is a failure, never an error to wave through (the text is not printed).
        raise AssertionError(f"platform-otel-collector config is not plain subset YAML ({type(exc).__name__})") from exc


def refusal(fn) -> str:
    try:
        fn()
    except RenderError as exc:
        return str(exc)
    raise AssertionError("render unexpectedly succeeded")


def kubeconform_schemas() -> Path:
    """The schema cache scripts/test_helm.sh pins (commit and checksums parsed from the script)."""
    script = (ROOT / "scripts" / "test_helm.sh").read_text(encoding="utf-8")
    commit = re.search(r"^schema_commit=([0-9a-f]{40})$", script, re.M).group(1)
    cache = Path(os.environ.get("KUBECONFORM_SCHEMA_CACHE") or Path(os.environ.get("TMPDIR", "/tmp")) / f"kubeconform-schemas-{commit}")
    sums = re.search(r"<<'SUMS'\n(.*?)\nSUMS", script, re.S).group(1)
    for line in sums.splitlines():
        digest, rel = line.split()
        target = cache / rel
        if not target.is_file() or hashlib.sha256(target.read_bytes()).hexdigest() != digest:
            target.parent.mkdir(parents=True, exist_ok=True)
            with urllib.request.urlopen(f"https://raw.githubusercontent.com/yannh/kubernetes-json-schema/{commit}/{rel}", timeout=30) as resp:
                target.write_bytes(resp.read())
        if hashlib.sha256(target.read_bytes()).hexdigest() != digest:
            raise AssertionError(f"schema checksum mismatch: {rel}")
    return cache


class ClickHousePackRenderTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        if not shutil.which("helm"):
            raise AssertionError("helm is required on PATH")
        version = subprocess.run(["helm", "version", "--short"], capture_output=True, text=True).stdout.strip()
        if not version.startswith("v4.3.0"):
            raise AssertionError(f"Helm 4.3.0 required, found {version!r}")
        if not shutil.which("kubeconform"):
            raise AssertionError("kubeconform is required on PATH")

    # --- F1: shipped chart, pack off --------------------------------------------------

    def test_pack_off_every_topology_renders_no_clickhouse(self):
        shipped = parse_yaml((CHART / FRAGMENT).read_text(encoding="utf-8"), FRAGMENT)
        self.assertIs(shipped["obs"]["clickhouse"]["enabled"], False)
        self.assertIs(shipped["obs"]["clickhouse"]["server"]["enabled"], False)
        for topology in NON_AIRGAP:
            with self.subTest(topology=topology, telemetry="on"):
                docs = to_json(render(CHART, topology, TELEMETRY_ON))
                cfg = collector_config(docs)
                self.assertNotIn("clickhouse", cfg["exporters"])
                for name, pipeline in cfg["service"]["pipelines"].items():
                    self.assertNotIn("clickhouse", pipeline["exporters"], name)
                self.assertNotIn("clickhouse", json.dumps(objects(docs, "ConfigMap", "platform-otel-collector")).lower())
                for kind in ("Deployment", "Service", "NetworkPolicy"):
                    self.assertEqual(objects(docs, kind, "clickhouse"), [], f"{kind} clickhouse rendered with the pack off")
                policy = objects(docs, "NetworkPolicy", "platform-otel-egress")[0]
                self.assertNotIn("9000", json.dumps(policy["spec"]["egress"]))
                collector = objects(docs, "Deployment", "platform-otel-collector")[0]["spec"]["template"]["spec"]["containers"][0]
                self.assertEqual(set(collector), COLLECTOR_CONTAINER_KEYS)
                self.assertEqual(credential_paths(collector), set())
                REPORT["shipped_pack_off"][topology] = {"exporters": sorted(cfg["exporters"]), "clickhouse_objects": 0}
        for topology in TOPOLOGIES:
            with self.subTest(topology=topology, telemetry="off"):
                docs = to_json(render(CHART, topology))
                for kind in ("Deployment", "Service", "NetworkPolicy", "ConfigMap"):
                    self.assertEqual(objects(docs, kind, "clickhouse"), [], f"{kind} clickhouse rendered with the pack off")
                # Only the P5 fragment ConfigMap (the verbatim fragment files) may mention the pack.
                others = [d for d in docs if d.get("metadata", {}).get("name") != "platform-p5-values"]
                self.assertNotIn("clickhouse", json.dumps(others).lower())

    # --- F2–F7: refusals ------------------------------------------------------------------

    def test_on_requires_telemetry(self):
        copy = ChartCopy(fragment_text())
        self.addCleanup(copy.close)
        message = refusal(lambda: render(copy.path, "local"))
        self.assertIn("obs.clickhouse.enabled requires telemetry.enabled", message)
        REPORT["refusals"]["F2"] = message

    def test_on_requires_destination(self):
        copy = ChartCopy(fragment_text(server="false", host=""))
        self.addCleanup(copy.close)
        message = refusal(lambda: render(copy.path, "local", TELEMETRY_ON))
        self.assertIn("obs.clickhouse: set server.enabled or external.host", message)
        REPORT["refusals"]["F3"] = message

    def test_server_local_ci_only(self):
        copy = ChartCopy(fragment_text())
        self.addCleanup(copy.close)
        for topology in ("staging", "prod-saas", "dedicated", "hybrid-control", "hybrid-dp"):
            with self.subTest(topology=topology):
                message = refusal(lambda: render(copy.path, topology, TELEMETRY_ON))
                self.assertIn("obs.clickhouse.server is local/ci only", message)
        for topology in ("local", "ci"):
            with self.subTest(topology=topology):
                docs = to_json(render(copy.path, topology, TELEMETRY_ON))
                self.assertEqual(len(objects(docs, "Deployment", "clickhouse")), 1)
        REPORT["refusals"]["F4"] = "server.enabled refused outside local/ci"

    def test_fragment_non_boolean_fails(self):
        for text, expect in ((fragment_text(enabled='"yes"'), "obs.clickhouse.enabled must be a boolean"),
                             (fragment_text(server='"on"'), "obs.clickhouse.server.enabled must be a boolean"),
                             (fragment_text(username="Otel; DROP"), "obs.clickhouse.username must match"),
                             ("obs: [not: a: mapping\n", "is not valid YAML")):
            copy = ChartCopy(text)
            self.addCleanup(copy.close)
            with self.subTest(expect=expect):
                message = refusal(lambda: render(copy.path, "local", TELEMETRY_ON))
                self.assertIn(expect, message)
        REPORT["refusals"]["F5"] = "non-boolean flag and invalid YAML refused"

    def test_on_requires_an_existing_secret_reference(self):
        # pack on (in-chart server or external) needs obs.clickhouse.passwordSecretName naming
        # a Secret; absent, empty, malformed or non-string, the render fails naming the setting. There
        # is no default.
        for server, host in (("true", ""), ("false", EXTERNAL_HOST)):
            for secret, expect in ((None, "obs.clickhouse.passwordSecretName must name an existing Secret"),
                                   ('""', "obs.clickhouse.passwordSecretName must name an existing Secret"),
                                   ('"Bad_Name"', "obs.clickhouse.passwordSecretName must name an existing Secret"),
                                   ('"a/b"', "obs.clickhouse.passwordSecretName must name an existing Secret"),
                                   (json.dumps("x" * 254), "obs.clickhouse.passwordSecretName must name an existing Secret"),
                                   ("5", "obs.clickhouse.passwordSecretName must be a string")):
                copy = ChartCopy(fragment_text(server=server, host=host, secret=secret))
                self.addCleanup(copy.close)
                with self.subTest(server=server, secret=secret):
                    message = refusal(lambda: render(copy.path, "local", TELEMETRY_ON))
                    self.assertIn(expect, message)
        # Pack off, the setting is not required (the shipped fragment carries none).
        copy = ChartCopy(fragment_text(enabled="false", server="false", secret=None))
        self.addCleanup(copy.close)
        self.assertNotIn("clickhouse", collector_config(to_json(render(copy.path, "local", TELEMETRY_ON)))["exporters"])
        REPORT["refusals"]["F16"] = "pack on without a valid passwordSecretName refused (server and external)"

    def test_server_image_must_be_digest_pinned(self):
        for image in ("docker.io/clickhouse/clickhouse-server:26.8.18.2", "docker.io/clickhouse/clickhouse-server:latest", ""):
            copy = ChartCopy(fragment_text(image=image))
            self.addCleanup(copy.close)
            with self.subTest(image=image):
                message = refusal(lambda: render(copy.path, "local", TELEMETRY_ON))
                self.assertIn("obs.clickhouse.server.image must be digest-pinned", message)
        REPORT["refusals"]["F6"] = "unpinned server image refused"

    def test_unknown_key_rejected_by_schema(self):
        message = refusal(lambda: render(CHART, "local", ("--set", "obs.clickhouse.zzUnknown=true")))
        self.assertIn("zzUnknown", message)
        self.assertIn("additional propert", message.lower())
        message = refusal(lambda: render(CHART, "local", ("--set", "obs.zzUnknown=true")))
        self.assertIn("zzUnknown", message)
        message = refusal(lambda: render(CHART, "local", ("--set-string", "obs.clickhouse.enabled=notabool")))
        self.assertIn("/obs/clickhouse/enabled", message)
        self.assertIn("want boolean", message)
        # A schema-valid -f/--set value is accepted but does not change rendering: the fragment
        # file is authoritative, so the shipped chart still renders no clickhouse exporter.
        docs = to_json(render(CHART, "local", TELEMETRY_ON + ("--set", "obs.clickhouse.enabled=true")))
        self.assertNotIn("clickhouse", collector_config(docs)["exporters"])
        REPORT["refusals"]["F7"] = "unknown or mistyped obs.clickhouse values refused by the closed schema"

    def test_schema_password_node_is_only_the_secret_reference(self):
        # No default anywhere: Helm never applies a schema default to
        # the fragment, so a default there would not render; the schema node is pinned exactly instead,
        # and nothing under obs (nor the shared secret definition) carries a default.
        schema = json.loads((CHART / "values.schema.json").read_text(encoding="utf-8"))
        node = schema["properties"]["obs"]["properties"]["clickhouse"]["properties"]["passwordSecretName"]
        self.assertEqual(node, {"$ref": "#/definitions/secret"})

        def keys(n) -> set:
            if isinstance(n, dict):
                return set(n) | {k for v in n.values() for k in keys(v)}
            if isinstance(n, list):
                return {k for v in n for k in keys(v)}
            return set()

        self.assertNotIn("default", keys(schema["properties"]["obs"]))
        self.assertNotIn("default", keys(schema["definitions"]["secret"]))

    # --- F8: pack on ------------------------------------------------------------------------

    def test_on_local_renders_exporter_and_server(self):
        copy = ChartCopy(fragment_text())
        self.addCleanup(copy.close)
        stream = render(copy.path, "local", TELEMETRY_ON)
        docs = to_json(stream)
        cfg = collector_config(docs)
        exporter = cfg["exporters"]["clickhouse"]
        self.assertEqual(exporter["endpoint"], EXPECT_ENDPOINT_LOCAL)
        self.assertEqual(exporter["username"], "otel")
        self.assertEqual(exporter["password"], "${env:CLICKHOUSE_PASSWORD}")
        self.assertEqual(exporter, expected_exporter(EXPECT_ENDPOINT_LOCAL))
        self.assertEqual(exporter["database"], "otel")
        self.assertIs(exporter["create_schema"], True)
        for name in ("traces", "metrics"):
            self.assertIn("clickhouse", cfg["service"]["pipelines"][name]["exporters"], name)
            self.assertIn("otlphttp", cfg["service"]["pipelines"][name]["exporters"], name)
        dep = objects(docs, "Deployment", "clickhouse")[0]
        pod = dep["spec"]["template"]["spec"]
        container = pod["containers"][0]
        self.assertEqual(container["image"], IMAGE)
        self.assertEqual(pod["securityContext"]["runAsNonRoot"], True)
        self.assertEqual(pod["securityContext"]["runAsUser"], 101)
        self.assertEqual(pod["securityContext"]["seccompProfile"], {"type": "RuntimeDefault"})
        self.assertEqual(pod["automountServiceAccountToken"], False)
        self.assertEqual(container["securityContext"], {"allowPrivilegeEscalation": False, "readOnlyRootFilesystem": True, "capabilities": {"drop": ["ALL"]}})
        mounts = {m["mountPath"] for m in container["volumeMounts"]}
        self.assertTrue({"/var/lib/clickhouse", "/var/log/clickhouse-server", "/tmp", "/etc/clickhouse-server/users.d"} <= mounts, mounts)
        self.assertEqual(container["env"], [{"name": "CLICKHOUSE_USER", "value": "otel"}, EXPECT_SECRET_ENV])
        self.assertEqual(container["command"], SERVER_COMMAND)
        self.assertEqual(container["args"], [SERVER_GUARD])
        self.assertEqual(set(container), SERVER_CONTAINER_KEYS)
        # The collector authenticates with the same Secret, through its environment only.
        collector = objects(docs, "Deployment", "platform-otel-collector")[0]["spec"]["template"]["spec"]
        self.assertEqual(len(collector["containers"]), 1)
        self.assertEqual(collector["containers"][0].get("env"), [EXPECT_SECRET_ENV])
        self.assertEqual(set(collector["containers"][0]), COLLECTOR_CONTAINER_KEYS | {"env"})
        self.assertNotIn("initContainers", collector)
        assert_pack_credentials(self, docs, server=True)
        assert_pack_surface(self, copy, fragment_text(enabled="false"), "local", server=True)
        self.assertEqual(len(pod["containers"]), 1)
        self.assertNotIn("initContainers", pod)
        self.assertTrue(all("emptyDir" in v for v in pod["volumes"]), pod["volumes"])
        self.assertEqual(container["readinessProbe"]["httpGet"], {"path": "/ping", "port": 8123})
        for obj in (dep, objects(docs, "Service", "clickhouse")[0]):
            labels = obj["metadata"]["labels"]
            self.assertEqual(labels["platform.agentguard.pingalert.io/topology"], "local")
            self.assertIn("app.kubernetes.io/version", labels)
        self.assertEqual(dep["spec"]["template"]["metadata"]["labels"]["app"], "clickhouse")
        svc = objects(docs, "Service", "clickhouse")[0]
        self.assertEqual({p["port"] for p in svc["spec"]["ports"]}, {9000, 8123})
        policy = objects(docs, "NetworkPolicy", "clickhouse")[0]["spec"]
        self.assertEqual(policy["podSelector"], {"matchLabels": {"app": "clickhouse"}})
        self.assertEqual(sorted(policy["policyTypes"]), ["Egress", "Ingress"])
        self.assertEqual(policy["ingress"], [{"from": [{"podSelector": {"matchLabels": {"app": "platform-otel-collector"}}}],
                                             "ports": [{"port": 9000, "protocol": "TCP"}]}])
        self.assertEqual([p["port"] for r in policy["egress"] for p in r["ports"]], [53, 53])
        collector_egress = objects(docs, "NetworkPolicy", "platform-otel-egress")[0]["spec"]["egress"]
        self.assertIn({"to": [{"podSelector": {"matchLabels": {"app": "clickhouse"}}}], "ports": [{"port": 9000, "protocol": "TCP"}]}, collector_egress)
        schemas = kubeconform_schemas()
        with tempfile.NamedTemporaryFile("w", suffix=".yaml", delete=False) as handle:
            handle.write(stream)
        try:
            for version in ("1.35.0", "1.36.0", "1.37.0"):
                proc = subprocess.run(["kubeconform", "-strict", "-summary", "-kubernetes-version", version, "-schema-location", str(schemas), handle.name],
                                      capture_output=True, text=True)
                self.assertEqual(proc.returncode, 0, f"kubeconform {version}: {proc.stdout} {proc.stderr}")
        finally:
            os.unlink(handle.name)
        REPORT["pack_on"]["local"] = {"exporter_endpoint": exporter["endpoint"], "pipelines": sorted(cfg["service"]["pipelines"]), "kubeconform": "1.35,1.36,1.37"}

    def test_on_external_renders_exporter_without_server(self):
        copy = ChartCopy(fragment_text(server="false", host=EXTERNAL_HOST, port=EXTERNAL_PORT))
        self.addCleanup(copy.close)
        for topology in ("staging", "dedicated", "hybrid-control"):
            with self.subTest(topology=topology):
                docs = to_json(render(copy.path, topology, TELEMETRY_ON))
                cfg = collector_config(docs)
                self.assertEqual(cfg["exporters"]["clickhouse"]["endpoint"], f"tcp://{EXTERNAL_HOST}:{EXTERNAL_PORT}?dial_timeout=10s")
                self.assertEqual(cfg["exporters"]["clickhouse"], expected_exporter(f"tcp://{EXTERNAL_HOST}:{EXTERNAL_PORT}?dial_timeout=10s"))
                collector = objects(docs, "Deployment", "platform-otel-collector")[0]["spec"]["template"]["spec"]["containers"][0]
                self.assertEqual(collector.get("env"), [EXPECT_SECRET_ENV])
                self.assertEqual(set(collector), COLLECTOR_CONTAINER_KEYS | {"env"})
                assert_pack_credentials(self, docs, server=False)
                assert_pack_surface(self, copy, fragment_text(enabled="false", server="false", host=EXTERNAL_HOST, port=EXTERNAL_PORT),
                                    topology, server=False)
                self.assertIn("clickhouse", cfg["service"]["pipelines"]["traces"]["exporters"])
                for kind in ("Deployment", "Service", "NetworkPolicy"):
                    self.assertEqual(objects(docs, kind, "clickhouse"), [])
                egress = objects(docs, "NetworkPolicy", "platform-otel-egress")[0]["spec"]["egress"]
                external = [r for r in egress if any(p.get("port") == EXTERNAL_PORT for p in r["ports"])]
                self.assertEqual(len(external), 1, egress)
                self.assertIn({"ipBlock": {"cidr": "0.0.0.0/0"}}, external[0]["to"])
        REPORT["pack_on"]["external"] = {"host": EXTERNAL_HOST, "port": EXTERNAL_PORT}

    # --- the composer verify names the flag -----------------------------------------------

    def test_fragment_is_a_known_p5_fragment(self):
        template = (CHART / "templates" / "p5-values-fragments.yaml").read_text(encoding="utf-8")
        self.assertIn('.Files.Get "values-fragments/clickhouse.yaml"', template)
        composer = (ROOT / "scripts" / "helm" / "compose_p5_values.py").read_text(encoding="utf-8")
        self.assertIn('"clickhouse.yaml"', composer)


if __name__ == "__main__":
    result = unittest.main(exit=False, verbosity=1).result
    report = os.environ.get("PLATFORM_CLICKHOUSE_RENDER_REPORT")
    if report:
        Path(report).write_text(json.dumps(REPORT, indent=2, sort_keys=True) + "\n")
    sys.exit(0 if result.wasSuccessful() else 1)
