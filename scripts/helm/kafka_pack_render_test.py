#!/usr/bin/env python3
""" render tests for the optional exec.events.kafka pack.

The pack flag and settings live in the chart fragment values-fragments/kafka.yaml (read with
.Files.Get by templates/kafka-publisher.yaml; never .Values). Shipped (pack off) the chart
renders no kafka-publisher object in any topology. Positive and refusal cases render a
temporary copy of the chart whose fragment turns the pack on; the real chart is never edited.
Run: python3 scripts/helm/kafka_pack_render_test.py
Rendered streams are converted to JSON by Helm itself (the scripts/test_helm.sh technique).
"""
from __future__ import annotations

import json
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts" / "helm"))
from compose_cx_values import parse_yaml  # noqa: E402

CHART = ROOT / "deploy" / "helm" / "platform"
FRAGMENT = "values-fragments/kafka.yaml"
TOPOLOGIES = ("local", "ci", "staging", "prod-saas", "dedicated", "hybrid-control", "hybrid-dp", "airgap")
NON_AIRGAP = tuple(t for t in TOPOLOGIES if t != "airgap")
IMAGE = "registry.example.org/platform/kafka-publisher@sha256:" + "ab" * 32
SECRET = "kafka-publisher-credentials"
BROKERS = ("kafka-0.kafka.example.org:9093", "kafka-1.kafka.example.org:9093", "kafka-2.kafka.example.org:9094")
OUTBOX_IMAGE = "registry.example.org/platform/outbox-publisher@sha256:" + "cd" * 32
OUTBOX_ON = ("--set", "outboxPublisher.enabled=true", "--set-string", "outboxPublisher.image=" + OUTBOX_IMAGE, "--set-string",
             "outboxPublisher.secretName=outbox-credentials", "--set-string", "outboxPublisher.sinkURL=https://sink.example.org",
             "--set-string", "outboxPublisher.sinkAllowedHost=sink.example.org")


# An operator value under exec.events.kafka is schema-checked but never read by a template: only
# the fragment file turns the pack on.
VALUES_ON = ("--set", "exec.events.kafka.enabled=true")
VALUES_ON_FULL = ("--set", "exec.events.kafka.enabled=true", "--set-string", "exec.events.kafka.image=" + IMAGE, "--set-string",
                  "exec.events.kafka.secretName=" + SECRET, "--set", "exec.events.kafka.brokers={kafka-0.kafka.example.org:9093}",
                  "--set", "exec.events.kafka.tls=true", "--set-string", "exec.events.kafka.saslMechanism=PLAIN")
CONTAINER_KEYS = ["env", "image", "imagePullPolicy", "name", "securityContext", "volumeMounts"]
APP_VERSION = re.search(r'^appVersion: "([^"]+)"$', (CHART / "Chart.yaml").read_text(encoding="utf-8"), re.M).group(1)


def expected_deployment(topology: str, **variant) -> dict:
    """the whole rendered kafka-publisher Deployment for one variant. Every value is
    exact (labels, container name, pull policy as well as the env list), so nothing on the
    object can carry a literal."""
    labels = {"app.kubernetes.io/version": APP_VERSION, "platform.agentguard.pingalert.io/topology": topology}
    return {
        "apiVersion": "apps/v1", "kind": "Deployment",
        "metadata": {"name": "kafka-publisher",
                     "labels": {"app.kubernetes.io/name": "kafka-publisher", "app.kubernetes.io/component": "event-fanout", **labels}},
        "spec": {
            "replicas": 1, "strategy": {"type": "Recreate"}, "selector": {"matchLabels": {"app": "kafka-publisher"}},
            "template": {
                "metadata": {"labels": {"app": "kafka-publisher", **labels}},
                "spec": {
                    "automountServiceAccountToken": False,
                    "securityContext": {"runAsNonRoot": True, "seccompProfile": {"type": "RuntimeDefault"}},
                    "containers": [{
                        "name": "publisher", "image": IMAGE, "imagePullPolicy": "IfNotPresent", "env": expected_env(**variant),
                        "volumeMounts": [{"name": "publisher-secrets", "mountPath": "/var/run/secrets/kafka-publisher", "readOnly": True}],
                        "securityContext": {"runAsNonRoot": True, "allowPrivilegeEscalation": False, "readOnlyRootFilesystem": True,
                                            "capabilities": {"drop": ["ALL"]}},
                    }],
                    "volumes": [{"name": "publisher-secrets", "secret": {"secretName": SECRET}}],
                },
            },
        },
    }


def expected_env(brokers=BROKERS, prefix="platform.events", tls=True, sasl="SCRAM-SHA-512") -> list[dict]:
    """the exact env list of the publisher container for one variant of the fragment."""
    env = [
        {"name": "KAFKA_PUBLISHER_ENABLED", "value": "true"},
        {"name": "KAFKA_PUBLISHER_TENANT_ID", "valueFrom": {"secretKeyRef": {"name": SECRET, "key": "tenant-id"}}},
        {"name": "KAFKA_PUBLISHER_BROKERS", "value": ",".join(brokers)},
        {"name": "KAFKA_PUBLISHER_TOPIC_PREFIX", "value": prefix},
    ]
    if not tls:
        env.append({"name": "KAFKA_PUBLISHER_PLAINTEXT", "value": "true"})
    if sasl:
        env.append({"name": "KAFKA_PUBLISHER_SASL_MECHANISM", "value": sasl})
    env.append({"name": "KAFKA_PUBLISHER_SECRET_DIR", "value": "/var/run/secrets/kafka-publisher"})
    return env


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
    with tempfile.TemporaryDirectory(prefix="p6kafka-tojson-") as tmp:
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


def fragment_text(enabled="true", image=IMAGE, secret=SECRET, brokers=BROKERS, prefix="platform.events", tls="true", sasl="SCRAM-SHA-512", extra="") -> str:
    lines = ["exec:", "  events:", "    kafka:", f"      enabled: {enabled}", f"      image: {json.dumps(image)}", f"      secretName: {json.dumps(secret)}"]
    if isinstance(brokers, (tuple, list)):
        lines.append("      brokers: [" + ", ".join(json.dumps(b) for b in brokers) + "]")
    else:
        lines.append(f"      brokers: {brokers}")
    lines += [f"      topicPrefix: {json.dumps(prefix)}", f"      tls: {tls}", f"      saslMechanism: {json.dumps(sasl)}"]
    if extra:
        lines.append(f"      {extra}")
    return "\n".join(lines) + "\n"


class ChartCopy:
    """A temporary copy of the chart with the Kafka fragment replaced (the real chart is untouched)."""

    def __init__(self, fragment: str) -> None:
        self.tmp = tempfile.TemporaryDirectory(prefix="p6kafka-chart-")
        self.path = Path(self.tmp.name) / "platform"
        shutil.copytree(CHART, self.path)
        (self.path / FRAGMENT).write_text(fragment)

    def close(self) -> None:
        self.tmp.cleanup()


def render(chart: Path, topology: str, extra: tuple[str, ...] = ()) -> str:
    return helm("template", "platform", str(chart), "-f", str(chart / f"values-{topology}.yaml"), "--namespace", f"platform-{topology}", *extra)


def named(docs: list[dict], name: str) -> list[dict]:
    return [d for d in docs if d.get("metadata", {}).get("name") == name]


def objects(docs: list[dict], kind: str, name: str) -> list[dict]:
    return [d for d in named(docs, name) if d.get("kind") == kind]


class KafkaPackRenderTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        if not shutil.which("helm"):
            raise AssertionError("helm is required on PATH")
        version = subprocess.run(["helm", "version", "--short"], capture_output=True, text=True).stdout.strip()
        if not version.startswith("v4.3.0"):
            raise AssertionError(f"Helm 4.3.0 required, found {version!r}")

    def copy(self, **kwargs) -> Path:
        chart = ChartCopy(fragment_text(**kwargs))
        self.addCleanup(chart.close)
        return chart.path

    def docs(self, chart: Path, topology: str, extra: tuple[str, ...] = ()) -> list[dict]:
        """Render that must succeed: a refused render is a test failure, not an error."""
        try:
            return to_json(render(chart, topology, extra))
        except RenderError as exc:
            self.fail(f"render of {topology} was refused: {exc}")

    def refusal(self, topology: str = "staging", extra: tuple[str, ...] = (), **kwargs) -> str:
        chart = self.copy(**kwargs)
        try:
            render(chart, topology, extra)
        except RenderError as exc:
            return str(exc)
        raise AssertionError(f"render unexpectedly succeeded for {kwargs}")

    def publisher(self, docs: list[dict], topology: str, **variant) -> dict:
        """The one publisher container of a pack-on render. The whole Deployment equals the
        expected object of the variant and the NetworkPolicy's metadata is exact:
        nothing on either can carry a setting or a literal."""
        deployments = objects(docs, "Deployment", "kafka-publisher")
        self.assertEqual(len(deployments), 1)
        self.assertEqual(deployments[0], expected_deployment(topology, **variant))
        policies = objects(docs, "NetworkPolicy", "kafka-publisher")
        self.assertEqual(len(policies), 1)
        self.assertEqual(policies[0]["metadata"], {"name": "kafka-publisher", "labels": {
            "app.kubernetes.io/version": APP_VERSION, "platform.agentguard.pingalert.io/topology": topology}})
        pod = deployments[0]["spec"]["template"]["spec"]
        self.assertEqual(sorted(pod), ["automountServiceAccountToken", "containers", "securityContext", "volumes"])
        self.assertEqual(len(pod["containers"]), 1)
        container = pod["containers"][0]
        self.assertEqual(sorted(container), CONTAINER_KEYS)
        self.assertEqual(container["env"], expected_env(**variant))
        self.assertEqual(pod["volumes"], [{"name": "publisher-secrets", "secret": {"secretName": SECRET}}])
        self.assertEqual(container["volumeMounts"], [{"name": "publisher-secrets", "mountPath": "/var/run/secrets/kafka-publisher", "readOnly": True}])
        return container

    # --- F3: shipped chart, pack off -------------------------------------------------------

    def test_pack_off_renders_nothing(self):
        shipped = parse_yaml((CHART / FRAGMENT).read_text(encoding="utf-8"), FRAGMENT)
        kafka = shipped["exec"]["events"]["kafka"]
        self.assertIs(kafka["enabled"], False)
        self.assertEqual((kafka["image"], kafka["secretName"], kafka["brokers"], kafka["saslMechanism"]), ("", "", [], ""))
        self.assertIs(kafka["tls"], True)
        for topology in TOPOLOGIES:
            for extra in ((), OUTBOX_ON) if topology != "airgap" else ((),):
                with self.subTest(topology=topology, outbox=bool(extra)):
                    docs = self.docs(CHART, topology, extra)
                    self.assertEqual(named(docs, "kafka-publisher"), [], "a kafka-publisher object rendered with the pack off")
                    # Only the P6 fragment ConfigMap (the verbatim fragment files) may mention the pack.
                    others = [d for d in docs if d.get("metadata", {}).get("name") != "platform-p6-values"]
                    self.assertNotIn("kafka", json.dumps(others).lower())
                    if topology != "airgap":
                        carried = objects(docs, "ConfigMap", "platform-p6-values")
                        self.assertEqual(len(carried), 1)
                        self.assertIs(parse_yaml(carried[0]["data"]["kafka.yaml"], "kafka.yaml")["exec"]["events"]["kafka"]["enabled"], False)
        # An explicit `enabled: false` fragment with every other setting filled in still renders nothing.
        chart = self.copy(enabled="false")
        self.assertEqual(named(self.docs(chart, "staging"), "kafka-publisher"), [])

    def test_operator_values_never_enable_the_pack(self):
        # Only the fragment flag turns the pack on. An operator value under exec.events.kafka
        # (--set or -f) passes the schema and changes nothing: the shipped chart, and a chart
        # whose fragment is complete but off, render no kafka-publisher object.
        filled_but_off = self.copy(enabled="false")
        for topology in TOPOLOGIES:
            for name, chart in (("shipped", CHART), ("filled-but-off", filled_but_off)):
                for extra in (VALUES_ON, VALUES_ON_FULL):
                    with self.subTest(topology=topology, chart=name, values=len(extra)):
                        docs = self.docs(chart, topology, extra)
                        self.assertEqual(named(docs, "kafka-publisher"), [], "an operator value enabled the pack")
                        # Only the P6 fragment ConfigMap (the verbatim fragment files) may mention the pack.
                        others = [d for d in docs if d.get("metadata", {}).get("name") != "platform-p6-values"]
                        self.assertNotIn("kafka", json.dumps(others).lower())

    # --- F23: pack on ------------------------------------------------------------------------

    def test_on_renders_publisher_and_policy(self):
        chart = self.copy()
        for topology in NON_AIRGAP:
            with self.subTest(topology=topology):
                docs = self.docs(chart, topology)
                self.assertEqual(sorted(d["kind"] for d in named(docs, "kafka-publisher")), ["Deployment", "NetworkPolicy"])
                deployment = objects(docs, "Deployment", "kafka-publisher")[0]
                spec = deployment["spec"]
                self.assertEqual((spec["replicas"], spec["strategy"]["type"]), (1, "Recreate"))
                pod = spec["template"]["spec"]
                self.assertIs(pod["automountServiceAccountToken"], False)
                self.assertEqual(len(pod["containers"]), 1)
                container = pod["containers"][0]
                self.assertEqual(container["image"], IMAGE)
                # closed sets. Nothing else on the pod or container can carry a setting:
                # no args, command, envFrom, lifecycle, init or sidecar container.
                self.assertEqual(sorted(deployment), ["apiVersion", "kind", "metadata", "spec"])
                self.assertEqual(sorted(spec), ["replicas", "selector", "strategy", "template"])
                self.assertEqual(sorted(spec["template"]), ["metadata", "spec"])
                self.assertEqual(sorted(pod), ["automountServiceAccountToken", "containers", "securityContext", "volumes"])
                self.assertEqual(pod["securityContext"], {"runAsNonRoot": True, "seccompProfile": {"type": "RuntimeDefault"}})
                self.assertEqual(sorted(container), CONTAINER_KEYS)
                self.assertEqual(container, self.publisher(docs, topology))
                self.assertEqual(container["env"], [
                    {"name": "KAFKA_PUBLISHER_ENABLED", "value": "true"},
                    {"name": "KAFKA_PUBLISHER_TENANT_ID", "valueFrom": {"secretKeyRef": {"name": SECRET, "key": "tenant-id"}}},
                    {"name": "KAFKA_PUBLISHER_BROKERS", "value": ",".join(BROKERS)},
                    {"name": "KAFKA_PUBLISHER_TOPIC_PREFIX", "value": "platform.events"},
                    {"name": "KAFKA_PUBLISHER_SASL_MECHANISM", "value": "SCRAM-SHA-512"},
                    {"name": "KAFKA_PUBLISHER_SECRET_DIR", "value": "/var/run/secrets/kafka-publisher"},
                ])
                self.assertEqual(sorted(deployment["metadata"]), ["labels", "name"])
                self.assertEqual(sorted(spec["template"]["metadata"]), ["labels"])
                self.assertEqual(sorted(deployment["metadata"]["labels"]), ["app.kubernetes.io/component", "app.kubernetes.io/name",
                                                                           "app.kubernetes.io/version", "platform.agentguard.pingalert.io/topology"])
                self.assertEqual(sorted(spec["template"]["metadata"]["labels"]), ["app", "app.kubernetes.io/version", "platform.agentguard.pingalert.io/topology"])
                self.assertEqual(spec["selector"], {"matchLabels": {"app": "kafka-publisher"}})
                self.assertEqual(container["securityContext"], {"runAsNonRoot": True, "allowPrivilegeEscalation": False,
                                                                "readOnlyRootFilesystem": True, "capabilities": {"drop": ["ALL"]}})
                env = {e["name"]: e for e in container["env"]}
                self.assertEqual(sorted(env), ["KAFKA_PUBLISHER_BROKERS", "KAFKA_PUBLISHER_ENABLED", "KAFKA_PUBLISHER_SASL_MECHANISM",
                                               "KAFKA_PUBLISHER_SECRET_DIR", "KAFKA_PUBLISHER_TENANT_ID", "KAFKA_PUBLISHER_TOPIC_PREFIX"])
                self.assertEqual(env["KAFKA_PUBLISHER_ENABLED"]["value"], "true")
                self.assertEqual(env["KAFKA_PUBLISHER_BROKERS"]["value"], ",".join(BROKERS))
                self.assertEqual(env["KAFKA_PUBLISHER_TOPIC_PREFIX"]["value"], "platform.events")
                self.assertEqual(env["KAFKA_PUBLISHER_SASL_MECHANISM"]["value"], "SCRAM-SHA-512")
                # The tenant and every credential come from the Secret by reference; no value is rendered.
                self.assertEqual(env["KAFKA_PUBLISHER_TENANT_ID"], {"name": "KAFKA_PUBLISHER_TENANT_ID",
                                                                    "valueFrom": {"secretKeyRef": {"name": SECRET, "key": "tenant-id"}}})
                self.assertEqual(pod["volumes"], [{"name": "publisher-secrets", "secret": {"secretName": SECRET}}])
                self.assertEqual(container["volumeMounts"], [{"name": "publisher-secrets", "mountPath": env["KAFKA_PUBLISHER_SECRET_DIR"]["value"], "readOnly": True}])
                self.assertEqual([d for d in docs if d.get("kind") == "Secret" and "kafka" in json.dumps(d).lower()], [])
                labels = spec["template"]["metadata"]["labels"]
                self.assertEqual(labels["app"], "kafka-publisher")
                self.assertEqual(labels["platform.agentguard.pingalert.io/topology"], topology)
                self.assertFalse(any("tenant" in key.lower() for key in {**labels, **deployment["metadata"]["labels"]}))

                policy_doc = objects(docs, "NetworkPolicy", "kafka-publisher")[0]
                self.assertEqual(sorted(policy_doc), ["apiVersion", "kind", "metadata", "spec"])
                self.assertEqual(sorted(policy_doc["metadata"]), ["labels", "name"])
                self.assertEqual(sorted(policy_doc["metadata"]["labels"]), ["app.kubernetes.io/version", "platform.agentguard.pingalert.io/topology"])
                self.assertEqual(sorted(k for k in policy_doc["spec"] if k != "ingress"), ["egress", "podSelector", "policyTypes"])
                policy = policy_doc["spec"]
                self.assertEqual(policy["podSelector"], {"matchLabels": {"app": "kafka-publisher"}})
                self.assertEqual(sorted(policy["policyTypes"]), ["Egress", "Ingress"])
                self.assertFalse(policy.get("ingress"))
                ports = sorted(p["port"] for rule in policy["egress"] for p in rule["ports"])
                self.assertEqual(ports, [53, 53, 5432, 9093, 9094])
                for rule in policy["egress"]:
                    self.assertTrue(rule["to"] and rule["ports"], rule)
                # Exactly one allow policy selects the workload (the scripts/test_helm.sh I3 rule).
                selecting = [d["metadata"]["name"] for d in docs if d.get("kind") == "NetworkPolicy" and d["metadata"]["name"] != "platform-default-deny"
                             and (d["spec"].get("podSelector") or {}).get("matchLabels")
                             and all(labels.get(k) == v for k, v in d["spec"]["podSelector"]["matchLabels"].items())]
                self.assertEqual(selecting, ["kafka-publisher"])

    def test_pack_on_adds_exactly_the_publisher_and_its_policy(self):
        # the pack's whole rendered surface is a closed set. Turning the pack on adds
        # exactly one Deployment and one NetworkPolicy and changes nothing else (only the
        # verbatim fragment carried in the P6 ConfigMap differs), so no second template can
        # render a Secret, ConfigMap or workload for the pack.
        on_chart = self.copy()
        off_chart = self.copy(enabled="false")
        key = lambda d: (d.get("kind"), d.get("metadata", {}).get("name"))  # noqa: E731
        for topology in NON_AIRGAP:
            with self.subTest(topology=topology):
                on, off = self.docs(on_chart, topology), self.docs(off_chart, topology)
                on_map, off_map = {key(d): d for d in on}, {key(d): d for d in off}
                self.assertEqual(len(on_map), len(on), "duplicate rendered objects")
                self.assertEqual(sorted(set(on_map) - set(off_map)), [("Deployment", "kafka-publisher"), ("NetworkPolicy", "kafka-publisher")])
                self.assertEqual(set(off_map) - set(on_map), set())
                # local/ci generate random store credentials on every render (P0 chart behaviour), so
                # Secrets are compared by name and key set; no Secret is added, removed or re-keyed.
                shape = lambda d: (sorted(d), sorted(d.get("data") or {}), sorted(d.get("stringData") or {}), d.get("type"))  # noqa: E731
                secrets = sorted(k for k in off_map if k[0] == "Secret")
                self.assertEqual(sorted(k for k in on_map if k[0] == "Secret"), secrets)
                for k in secrets:
                    self.assertEqual(shape(on_map[k]), shape(off_map[k]), k)
                changed = sorted(k for k in off_map if k[0] != "Secret" and on_map[k] != off_map[k])
                self.assertEqual(changed, [("ConfigMap", "platform-p6-values")])
                on_cm, off_cm = on_map[("ConfigMap", "platform-p6-values")], off_map[("ConfigMap", "platform-p6-values")]
                self.assertEqual({k: v for k, v in on_cm["data"].items() if k != "kafka.yaml"}, {k: v for k, v in off_cm["data"].items() if k != "kafka.yaml"})
                self.assertEqual(on_cm["data"]["kafka.yaml"].rstrip("\n"), fragment_text().rstrip("\n"))

    def test_env_list_is_closed_in_every_variant(self):
        # the publisher's env list is an exact list in every variant the template can
        # render, not only the TLS-on, SASL-on one: TLS on with each mechanism and with none, in
        # every topology that admits the pack, and TLS off (never with SASL) in local and ci. A
        # literal slipped into any branch of the template is refused.
        for sasl in ("SCRAM-SHA-512", "SCRAM-SHA-256", "PLAIN", ""):
            chart = self.copy(sasl=sasl)
            for topology in NON_AIRGAP:
                with self.subTest(tls=True, sasl=sasl, topology=topology):
                    self.publisher(self.docs(chart, topology), topology, sasl=sasl)
        chart = self.copy(tls="false", sasl="", brokers=("kafka:9092",), prefix="local.events")
        for topology in ("local", "ci"):
            with self.subTest(tls=False, topology=topology):
                self.publisher(self.docs(chart, topology), topology, tls=False, sasl="", brokers=("kafka:9092",), prefix="local.events")

    def test_both_publishers_render_together(self):
        # true fan-out. The HTTPS outbox publisher and the Kafka publisher are independent.
        chart = self.copy()
        docs = self.docs(chart, "staging", OUTBOX_ON)
        self.publisher(docs, "staging")
        for name in ("outbox-publisher", "kafka-publisher"):
            self.assertEqual(len(objects(docs, "Deployment", name)), 1, name)
            self.assertEqual(len(objects(docs, "NetworkPolicy", name)), 1, name)
        outbox = objects(docs, "Deployment", "outbox-publisher")[0]
        self.assertNotIn("kafka", json.dumps(outbox).lower())
        alone = self.docs(CHART, "staging", OUTBOX_ON)
        self.assertEqual(objects(alone, "Deployment", "outbox-publisher")[0], outbox, "the Kafka pack changed the HTTPS publisher")

    def test_plaintext_local_ci_only(self):
        for topology in ("staging", "prod-saas", "dedicated", "hybrid-control", "hybrid-dp"):
            with self.subTest(topology=topology):
                self.assertIn("exec.events.kafka.tls: false is local/ci only", self.refusal(topology, tls="false", sasl=""))
        chart = self.copy(tls="false", sasl="", brokers=("kafka:9092",))
        for topology in ("local", "ci"):
            with self.subTest(topology=topology):
                container = self.publisher(self.docs(chart, topology), topology, tls=False, sasl="", brokers=("kafka:9092",))
                self.assertEqual(sorted(container), CONTAINER_KEYS)
                self.assertEqual(container["env"], [
                    {"name": "KAFKA_PUBLISHER_ENABLED", "value": "true"},
                    {"name": "KAFKA_PUBLISHER_TENANT_ID", "valueFrom": {"secretKeyRef": {"name": SECRET, "key": "tenant-id"}}},
                    {"name": "KAFKA_PUBLISHER_BROKERS", "value": "kafka:9092"},
                    {"name": "KAFKA_PUBLISHER_TOPIC_PREFIX", "value": "platform.events"},
                    {"name": "KAFKA_PUBLISHER_PLAINTEXT", "value": "true"},
                    {"name": "KAFKA_PUBLISHER_SECRET_DIR", "value": "/var/run/secrets/kafka-publisher"},
                ])
                env = {e["name"]: e.get("value") for e in container["env"]}
                self.assertEqual(env["KAFKA_PUBLISHER_PLAINTEXT"], "true")
                self.assertNotIn("KAFKA_PUBLISHER_SASL_MECHANISM", env)
        # With TLS on (the default) the plaintext switch is never rendered.
        tls_on = objects(self.docs(self.copy(), "local"), "Deployment", "kafka-publisher")[0]
        self.assertNotIn("KAFKA_PUBLISHER_PLAINTEXT", json.dumps(tls_on))

    # --- F22: refusals -------------------------------------------------------------------------

    def test_on_requires_pinned_image(self):
        for image in ("", "registry.example.org/platform/kafka-publisher:1.0.0", "registry.example.org/platform/kafka-publisher@sha256:abc"):
            with self.subTest(image=image):
                self.assertIn("exec.events.kafka.image must be digest-pinned", self.refusal(image=image))

    def test_on_requires_secret(self):
        for secret in ("", "Not_A_Secret"):
            with self.subTest(secret=secret):
                self.assertIn("exec.events.kafka.secretName is required", self.refusal(secret=secret))

    def test_on_requires_brokers(self):
        self.assertIn("exec.events.kafka.brokers must list 1 to 32", self.refusal(brokers=()))
        self.assertIn("exec.events.kafka.brokers must list 1 to 32", self.refusal(brokers='"kafka:9092"'))
        self.assertIn("exec.events.kafka.brokers must list 1 to 32", self.refusal(brokers=tuple(f"kafka-{i}:9092" for i in range(33))))
        for broker in ("kafka", "kafka:", "kafka:port", "kafka://kafka:9092", "user:pw@kafka:9092", "Kafka:9092", "kafka:9092/x", "kafka:0", "kafka :9092"):
            with self.subTest(broker=broker):
                self.assertIn("every broker must be host:port", self.refusal(brokers=(broker,)))
        self.assertIn("port out of range", self.refusal(brokers=("kafka:65536",)))
        self.assertIn("every broker must be host:port", self.refusal(brokers="[9092]"))

    def test_sasl_requires_tls(self):
        self.assertIn("exec.events.kafka.saslMechanism requires tls: true", self.refusal("local", tls="false", sasl="PLAIN"))
        for mechanism in ("GSSAPI", "plain", "OAUTHBEARER"):
            with self.subTest(mechanism=mechanism):
                self.assertIn("exec.events.kafka.saslMechanism must be empty, PLAIN, SCRAM-SHA-256 or SCRAM-SHA-512", self.refusal(sasl=mechanism))
        self.assertIn("exec.events.kafka.topicPrefix must match", self.refusal(prefix="Bad Prefix"))

    def test_airgap_refused(self):
        self.assertIn("exec.events.kafka is not available on the airgap topology", self.refusal("airgap"))

    def test_fragment_non_boolean_fails(self):
        self.assertIn("exec.events.kafka.enabled must be a boolean", self.refusal(enabled='"yes"'))
        self.assertIn("exec.events.kafka.tls must be a boolean", self.refusal(tls='"no"'))
        chart = ChartCopy("exec: [not: a: mapping\n")
        self.addCleanup(chart.close)
        with self.assertRaises(RenderError) as caught:
            render(chart.path, "staging")
        self.assertIn("values-fragments/kafka.yaml is not valid YAML", str(caught.exception))
        # A fragment that drops the flag altogether is refused too (never treated as off or on).
        chart = ChartCopy("exec:\n  events:\n    kafka:\n      image: \"\"\n")
        self.addCleanup(chart.close)
        with self.assertRaises(RenderError) as caught:
            render(chart.path, "staging")
        self.assertIn("exec.events.kafka.enabled must be a boolean", str(caught.exception))

    def test_unknown_key_rejected_by_schema(self):
        for flag in ("exec.events.kafka.zz=true", "exec.events.zz=true", "exec.events.kafka.enabled=maybe", "exec.events.kafka.tls=maybe"):
            with self.subTest(flag=flag):
                with self.assertRaises(RenderError) as caught:
                    render(CHART, "staging", ("--set", flag))
                self.assertIn("exec", str(caught.exception))
                self.assertRegex(str(caught.exception), r"additional properties|additionalProperties|got string, want boolean|expected boolean|want boolean")
        # The composer validates the fragment itself against the same closed schema.
        chart = self.copy(enabled="false", extra="autoCreateTopics: true")
        proc = subprocess.run([sys.executable, str(ROOT / "scripts/helm/compose_p6_values.py"), "--base", str(chart / "values.yaml"),
                               "--glob", str(chart / "values-fragments/kafka.yaml"), "--check-key", "exec.events.kafka.enabled", "--check-only"],
                              capture_output=True, text=True)
        self.assertEqual(proc.returncode, 1, proc.stdout + proc.stderr)
        self.assertIn("exec.events.kafka.autoCreateTopics: additional property not allowed", proc.stderr)
        shipped = subprocess.run([sys.executable, str(ROOT / "scripts/helm/compose_p6_values.py"), "--base", str(CHART / "values.yaml"),
                                  "--glob", str(CHART / "values-fragments/kafka.yaml"), "--check-key", "exec.events.kafka.enabled", "--check-only"],
                                 capture_output=True, text=True)
        self.assertEqual(shipped.returncode, 0, shipped.stdout + shipped.stderr)
        self.assertIn("check-key exec.events.kafka.enabled = false", shipped.stdout)


if __name__ == "__main__":
    unittest.main(verbosity=2)
