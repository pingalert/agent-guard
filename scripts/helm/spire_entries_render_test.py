#!/usr/bin/env python3
""" render tests for templates/spire-entries.yaml (spec §4).

The template declares three spire-controller-manager ClusterSPIFFEID objects (the
tool-gw server SVID, the worker-temporal identity and, since, the control-api
service-listener SVID), and renders them only with SPIRE on and the ClusterSPIFFEID CRD served. Run: python3 scripts/helm/spire_entries_render_test.py

Render authority (spec §4 R2-A). The authoritative run renders the REAL chart, unmodified,
with the P4 composed values (compose_p4_values.compose over its KNOWN_FRAGMENTS, the composed path
 (C5) defines; helm schema validation on) for every canonical topology, and records
render_authoritative true. Templates read agp.* from the fragment files (C5-D2), and the shipped
values-fragments/agp-identity.yaml has agp.identity.enabled false, so that run must render the
entries exactly where the shipped fragments enable them (today: nowhere). The positive two-object
assertions run on an identity-on variant: a temporary copy with exactly one change
(agp.identity.enabled true), composed and rendered the same way, recorded under
identity_on_variant. If validate.yaml still carried the pre-C5 blanket governance refusal, the
real chart could not render and the test reports render_authoritative false.

Rendered streams are converted to JSON by Helm itself (the scripts/test_helm.sh technique), so
no system YAML library is needed. Set SPIRE_ENTRIES_RENDER_REPORT=<path> to write the run's
summary (render_authoritative, copy changes, per-topology counts) as JSON.
"""
from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
CHART = ROOT / "deploy" / "helm" / "platform"
DATAPLANE_CHART = ROOT / "deploy" / "helm" / "dataplane"
CRD_API = "spire.spiffe.io/v1alpha1/ClusterSPIFFEID"
TOPOLOGIES = ("local", "ci", "staging", "prod-saas", "dedicated", "hybrid-control", "hybrid-dp", "airgap")
SPIRE_TOPOLOGIES = ("staging", "prod-saas", "dedicated", "hybrid-control", "hybrid-dp")
EXPECTED = {
    "agent-guard-platform-tool-gw": "tool-gw",
    "agent-guard-platform-worker-temporal": "worker-temporal",
    # control-api's server SVID for its mTLS service listener.
    "agent-guard-platform-control-api": "control-api",
}
SPIFFE_ID_TEMPLATE = "spiffe://{{ .TrustDomain }}/ns/{{ .PodMeta.Namespace }}/sa/{{ .PodSpec.ServiceAccountName }}"
VALIDATE_REFUSAL = "product packs require independently delivered runtime dependencies"
TEST_WORKER_IMAGE = "example.org/agent-guard/worker@sha256:" + "a" * 64  # render-only placeholder
TEST_TENANT = "01999999-0000-7000-8000-000000000c21"

REPORT: dict = {"render_authoritative": None, "authoritative_per_topology": {}, "shipped_agp_identity_enabled": None,
          "identity_on_variant": {"copy_changes": [], "per_topology": {}}, "pod_templates": {}}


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
    with tempfile.TemporaryDirectory(prefix="c2-tojson-") as tmp:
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


def blanket_refusal(chart: Path) -> bool:
    validate = chart / "templates" / "validate.yaml"
    return validate.exists() and VALIDATE_REFUSAL in validate.read_text()


class ChartCopy:
    """A temporary chart copy. identity_on flips agp.identity.enabled to true (its only change);
    a pre-C5 blanket refusal in validate.yaml is also removed and recorded."""

    def __init__(self, identity_on: bool = True) -> None:
        self.tmp = tempfile.TemporaryDirectory(prefix="c2-spire-entries-")
        self.path = Path(self.tmp.name) / "platform"
        shutil.copytree(CHART, self.path)
        self.changes: list[str] = []
        if blanket_refusal(self.path):
            (self.path / "templates" / "validate.yaml").unlink()
            self.changes.append("templates/validate.yaml removed (pre-C5 blanket modules.governance refusal)")
        identity = self.path / "values-fragments" / "agp-identity.yaml"
        text = identity.read_text()
        if identity_on and re.search(r"(?m)^    enabled: false$", text):
            # the shipped fragment is on, so this is a no-op on the shipped chart.
            identity.write_text(re.sub(r"(?m)^    enabled: false$", "    enabled: true", text, count=1))
            self.changes.append("values-fragments/agp-identity.yaml agp.identity.enabled false -> true (identity-on variant)")
        elif not identity_on:
            if len(re.findall(r"(?m)^    enabled: true$", text)) != 1:
                raise AssertionError("values-fragments/agp-identity.yaml: expected exactly one 'enabled: true'")
            identity.write_text(re.sub(r"(?m)^    enabled: true$", "    enabled: false", text, count=1))
            self.changes.append("values-fragments/agp-identity.yaml agp.identity.enabled true -> false (identity-off variant)")

    def edit(self, relative: str, old: str, new: str) -> None:
        """Mutate one file of the copy (negative cases only)."""
        target = self.path / relative
        text = target.read_text()
        if old not in text:
            raise AssertionError(f"{relative}: {old!r} not found")
        target.write_text(text.replace(old, new, 1))

    def close(self) -> None:
        self.tmp.cleanup()


_COMPOSED: dict[Path, Path] = {}
_COMPOSED_DIR = tempfile.TemporaryDirectory(prefix="c2-composed-")


def composed_overlay(chart: Path) -> Path:
    """The P4 composed values for chart (base values.yaml plus every P4 fragment), written as
    JSON (a YAML subset) for helm -f. Composed fresh for each chart directory."""
    if chart not in _COMPOSED:
        sys.path.insert(0, str(ROOT / "scripts" / "helm"))
        import compose_p4_values  # noqa: E402  (scripts/helm is not a package)
        # The composer reads the chart next to its base, so it composes inside a throwaway copy of
        # chart whose values.yaml sets modules.governance.enabled true: the same single setting
        # every render passes with --set (AGP packs live inside governance). The chart under test
        # (the real one for the authoritative run) is never written; the overlay is data.
        work = Path(tempfile.mkdtemp(prefix="chart-", dir=_COMPOSED_DIR.name)) / "platform"
        shutil.copytree(chart, work)
        base_text = (work / "values.yaml").read_text()
        governed = re.sub(r"(?m)^(  governance:\n(?:    #.*\n)*    enabled: )false$", r"\1true", base_text, count=1)
        if governed == base_text:
            raise AssertionError("values.yaml: modules.governance.enabled false not found")
        (work / "values.yaml").write_text(governed)
        fragments = [str(work / "values-fragments" / name) for name in compose_p4_values.KNOWN_FRAGMENTS
                     if (work / "values-fragments" / name).exists()]
        try:
            composed = compose_p4_values.compose(work / "values.yaml", fragments, [])[0]
        except compose_p4_values.ComposeError as exc:
            raise RenderError(f"compose_p4_values: {exc}") from None
        out = work.parent / "p4-composed.json"
        out.write_text(json.dumps(composed))
        _COMPOSED[chart] = out
    return _COMPOSED[chart]


def render(chart: Path, topology: str, crd: bool = True, extra: tuple[str, ...] = (), composed: bool = True,
           governance: bool = True) -> list[dict]:
    """helm template of chart for topology with the P4 composed values (schema validation on).
    composed=False renders without the overlay (the template's own checks on the fragment file)."""
    # Composed overlay first, topology file second (the order C5's contract test renders in), so
    # the topology file's topology and stores win over the base values carried in the overlay.
    overlay = ["-f", str(composed_overlay(chart))] if composed else []
    args = ["template", "platform", str(chart), *overlay, "-f", str(chart / f"values-{topology}.yaml"),
            "--namespace", f"platform-{topology}", "--set", f"modules.governance.enabled={'true' if governance else 'false'}", *extra]
    if crd:
        args += ["--api-versions", CRD_API]
    return to_json(helm(*args))


def shipped_identity_on(chart: Path) -> bool:
    return bool(re.search(r"(?m)^    enabled: true$", (chart / "values-fragments" / "agp-identity.yaml").read_text()))


def entries(docs: list[dict]) -> dict[str, dict]:
    return {d["metadata"]["name"]: d for d in docs if d.get("kind") == "ClusterSPIFFEID"}


class SpireEntriesTest(unittest.TestCase):
    copy: ChartCopy

    @classmethod
    def setUpClass(cls) -> None:
        cls.copy = ChartCopy(identity_on=True)
        REPORT["identity_on_variant"]["copy_changes"] = list(cls.copy.changes)

    @classmethod
    def tearDownClass(cls) -> None:
        cls.copy.close()

    def mutated(self) -> ChartCopy:
        """A fresh identity-on copy for a negative case (never the shared one)."""
        copy = ChartCopy(identity_on=True)
        self.addCleanup(copy.close)
        return copy

    def test_spire_entries_render_authoritative(self) -> None:
        """TestSpireEntriesRender (authoritative): the REAL chart, unmodified, with the P4
        composed values renders in every canonical topology (schema validation on) and carries
        the entries exactly where the shipped fragments enable SPIRE and identity."""
        self.assertFalse(blanket_refusal(CHART), "validate.yaml still refuses governance: C5 not merged")
        identity_on = shipped_identity_on(CHART)
        REPORT["shipped_agp_identity_enabled"] = identity_on
        for topology in TOPOLOGIES:
            with self.subTest(topology=topology):
                found = entries(render(CHART, topology))
                REPORT["authoritative_per_topology"][topology] = sorted(found)
                expected = set(EXPECTED) if identity_on and topology in SPIRE_TOPOLOGIES else set()
                self.assertEqual(set(found), expected, f"{topology}: entries {sorted(found)} (shipped agp.identity.enabled={identity_on})")
        REPORT["render_authoritative"] = True

    def test_spire_entries_render(self) -> None:
        """TestSpireEntriesRender (identity-on variant): three exact objects in every SPIRE topology,
        none elsewhere, rendered with the composed values."""
        chart = self.copy.path
        for topology in TOPOLOGIES:
            with self.subTest(topology=topology):
                docs = render(chart, topology)
                found = entries(docs)
                REPORT["identity_on_variant"]["per_topology"][topology] = sorted(found)
                if topology not in SPIRE_TOPOLOGIES:
                    self.assertEqual(found, {}, f"{topology} runs no SPIRE but rendered entries")
                    continue
                self.assertEqual(set(found), set(EXPECTED), f"{topology}: entries {sorted(found)}")
                for name, app in EXPECTED.items():
                    obj = found[name]
                    self.assertEqual(obj["apiVersion"], "spire.spiffe.io/v1alpha1")
                    self.assertNotIn("namespace", obj["metadata"], "ClusterSPIFFEID is cluster-scoped")
                    spec = obj["spec"]
                    self.assertEqual(set(spec), {"className", "spiffeIDTemplate", "workloadSelectorTemplates", "ttl", "jwtTtl",
                                                 "hint", "namespaceSelector", "podSelector"}, f"{name}: unexpected spec keys")
                    self.assertEqual(spec["className"], "agent-guard")
                    self.assertEqual(spec["spiffeIDTemplate"], SPIFFE_ID_TEMPLATE)
                    self.assertEqual(spec["workloadSelectorTemplates"], [f"k8s:sa:{app}"])
                    self.assertEqual(spec["ttl"], "600s")
                    self.assertEqual(spec["jwtTtl"], "300s")
                    self.assertEqual(spec["hint"], f"agent-guard:platform:{app}")
                    self.assertEqual(spec["namespaceSelector"], {"matchLabels": {"kubernetes.io/metadata.name": f"platform-{topology}"}})
                    self.assertEqual(spec["podSelector"], {"matchLabels": {"app": app}})
                    self.assertNotIn("/tenant/", spec["spiffeIDTemplate"], "platform entries carry no tenant path; agent entries are separate")
                self.assertFalse([d for d in docs if d.get("kind") == "Job" and "spire" in d["metadata"]["name"]],
                                 "no SPIRE hook Job")

    def test_spire_entries_default_topologies(self) -> None:
        """F1: the shipped chart, unmodified, with governance on renders the SPIRE
        server and the three platform entries in every SPIRE topology and nothing in the others."""
        for topology in TOPOLOGIES:
            with self.subTest(topology=topology):
                docs = render(CHART, topology)
                spire = [d for d in docs if d.get("kind") == "StatefulSet" and d["metadata"]["name"] == "spire-server"]
                found = entries(docs)
                if topology in SPIRE_TOPOLOGIES:
                    self.assertEqual(len(spire), 1, f"{topology}: SPIRE server")
                    self.assertEqual(set(found), set(EXPECTED), f"{topology}: entries")
                else:
                    self.assertEqual((spire, found), ([], {}), f"{topology}: SPIRE renders only in SPIRE topologies")

    def test_identity_inert_without_governance(self) -> None:
        """F2: with modules.governance off the shipped identity-on fragment is inert in every
        topology: the render succeeds and holds no SPIRE object and no entry."""
        for topology in TOPOLOGIES:
            with self.subTest(topology=topology):
                docs = render(CHART, topology, governance=False, composed=False)
                spireish = [d for d in docs if "spire" in (d.get("metadata", {}).get("name") or "") or d.get("kind") == "ClusterSPIFFEID"]
                self.assertEqual([(d["kind"], d["metadata"]["name"]) for d in spireish], [], f"{topology}: SPIRE object without governance")

    def test_identity_topology_contract(self) -> None:
        """F3: identity on, governance on, SPIRE off in a topology that requires it fails the render
        (topology contract); prod-saas does not require SPIRE and renders without it."""
        for topology in ("staging", "dedicated", "hybrid-control", "hybrid-dp"):
            with self.subTest(topology=topology):
                copy = self.mutated()
                copy.edit("values-fragments/spire.yaml", "    spire:\n      enabled: true", "    spire:\n      enabled: false")
                with self.assertRaises(RenderError) as raised:
                    render(copy.path, topology)
                self.assertIn("topology contract", str(raised.exception))
        copy = self.mutated()
        copy.edit("values-fragments/spire.yaml", "    spire:\n      enabled: true", "    spire:\n      enabled: false")
        docs = render(copy.path, "prod-saas")
        self.assertEqual([d for d in docs if d.get("kind") == "StatefulSet" and d["metadata"]["name"] == "spire-server"], [])

    def test_spire_entries_render_refusals(self) -> None:
        """TestSpireEntriesRender: unknown/extra entries, a foreign ServiceAccount, bad TTLs and a
        non-boolean switch fail the render; platformEntries off renders nothing."""
        template = "templates/spire-entries.yaml"
        fragment = "values-fragments/spire.yaml"
        pair = '(dict "name" "worker-temporal" "serviceAccount" "worker-temporal")'
        cases = {
            # control-api became the third known entry; an extra entry is still refused.
            "extra_entry": (template, pair, pair + ' (dict "name" "eval-grader" "serviceAccount" "eval-grader")', "unknown platform entry"),
            "unknown_entry": (template, pair, '(dict "name" "worker-eval" "serviceAccount" "worker-temporal")', "unknown platform entry"),
            "foreign_service_account": (template, '(dict "name" "tool-gw" "serviceAccount" "tool-gw")',
                                        '(dict "name" "tool-gw" "serviceAccount" "default")', "must use ServiceAccount"),
            "ttl_over_cap": (fragment, 'x509SvidTTL: "600s"', 'x509SvidTTL: "901s"', "900s"),
            "ttl_not_seconds": (fragment, 'jwtSvidTTL: "300s"', 'jwtSvidTTL: "5m"', "whole seconds"),
            "ttl_zero": (fragment, 'jwtSvidTTL: "300s"', 'jwtSvidTTL: "0s"', "whole seconds"),
            "switch_not_boolean": (fragment, "      platformEntries:\n        enabled: true", "      platformEntries:\n        enabled: \"yes\"",
                                   "expected boolean"),
        }
        for name, (relative, old, new, message) in cases.items():
            with self.subTest(case=name):
                copy = self.mutated()
                copy.edit(relative, old, new)
                with self.assertRaises(RenderError) as raised:
                    render(copy.path, "staging")
                self.assertIn(message, str(raised.exception))
        # The template refuses a non-boolean switch on its own too (render without the composed
        # overlay, so C5's composer schema check is not what stops it).
        with self.subTest(case="switch_not_boolean_template"):
            copy = self.mutated()
            copy.edit(fragment, "      platformEntries:\n        enabled: true", "      platformEntries:\n        enabled: \"yes\"")
            with self.assertRaises(RenderError) as raised:
                render(copy.path, "staging", composed=False)
            self.assertIn("must be a boolean", str(raised.exception))
        with self.subTest(case="platform_entries_off"):
            copy = self.mutated()
            copy.edit(fragment, "      platformEntries:\n        enabled: true", "      platformEntries:\n        enabled: false")
            self.assertEqual(entries(render(copy.path, "staging")), {})

    def test_spire_entries_require_crd(self) -> None:
        """TestSpireEntriesRequireCRD: without the ClusterSPIFFEID API nothing renders (and the
        render still succeeds); with agp.identity off nothing renders either."""
        chart = self.copy.path
        for topology in SPIRE_TOPOLOGIES:
            with self.subTest(topology=topology, crd=False):
                self.assertEqual(entries(render(chart, topology, crd=False)), {})
        with self.subTest(identity="off"):
            copy = ChartCopy(identity_on=False)
            self.addCleanup(copy.close)
            self.assertEqual(entries(render(copy.path, "staging")), {})
        with self.subTest(spire="off"):
            copy = self.mutated()
            copy.edit("values-fragments/spire.yaml", "    spire:\n      enabled: true", "    spire:\n      enabled: false")
            # prod-saas: SPIRE is optional there (staging refuses identity without SPIRE).
            self.assertEqual(entries(render(copy.path, "prod-saas")), {})

    def test_spire_entries_select_pod_templates(self) -> None:
        """TestSpireEntriesSelectPodTemplates: each entry's podSelector matches the labels of
        the pod template it is for, as rendered; a platform pod template that sets a
        ServiceAccount must set the entry's (else the SPIFFE ID would drift)."""
        chart = self.copy.path
        found = entries(render(chart, "staging"))
        selectors = {app: found[name]["spec"]["podSelector"]["matchLabels"] for name, app in EXPECTED.items()}
        # with agp.identity and temporal on the agent SPIRE entries writer renders and requires
        # the API server CIDRs (named out-of-boundary edit; render inputs only).
        platform = render(chart, "staging", extra=("--set", "temporal.enabled=true", "--set", f"temporal.worker.image={TEST_WORKER_IMAGE}",
                                                   "--set", "temporal.worker.spireEntries.apiServerCIDRs={172.18.0.2/32}"))
        dataplane = to_json(helm("template", "dataplane", str(DATAPLANE_CHART), "--namespace", "hybrid-dp",
                                 "-f", str(CHART / "values-hybrid-dp.yaml"), "--set", f"hybrid.tenantID={TEST_TENANT}",
                                 "--set", "hybrid.dataplaneID=c2-dp", "--set", "mtls.localInsecureSelfSigned=true"))
        pods = {
            "worker-temporal": [("platform", d) for d in platform if d.get("kind") == "Deployment" and d["metadata"]["name"] == "worker-temporal"],
            "tool-gw": [("platform", d) for d in platform if d.get("kind") == "Deployment" and d["metadata"]["name"] == "tool-gw"]
            + [("dataplane", d) for d in dataplane if d.get("kind") == "Deployment" and d["metadata"]["name"] == "tool-gw"],
            "control-api": [("platform", d) for d in platform if d.get("kind") == "Deployment" and d["metadata"]["name"] == "control-api"],
        }
        for app, workloads in pods.items():
            with self.subTest(entry=app):
                self.assertTrue(workloads, f"no rendered {app} pod template to select")
                for chart_name, workload in workloads:
                    template = workload["spec"]["template"]
                    labels = (template.get("metadata") or {}).get("labels") or {}
                    for key, value in selectors[app].items():
                        self.assertEqual(labels.get(key), value, f"{chart_name} {app} pod template labels {labels} do not match {selectors[app]}")
                    account = template["spec"].get("serviceAccountName")
                    note = "label matches"
                    if chart_name == "platform":
                        if account is not None:
                            self.assertEqual(account, app, f"platform {app} pod runs as {account}, entry pins {app}")
                            note += f"; serviceAccountName {account}"
                        else:
                            note += "; serviceAccountName not set yet: no SVID until then (fail closed)"
                    REPORT["pod_templates"].setdefault(app, {})[chart_name] = note


def main() -> int:
    result = unittest.main(exit=False, verbosity=2).result
    report_path = os.environ.get("SPIRE_ENTRIES_RENDER_REPORT")
    if report_path:
        Path(report_path).write_text(json.dumps(REPORT, indent=2, sort_keys=True) + "\n")
    print(json.dumps({"render_authoritative": REPORT["render_authoritative"], "shipped_agp_identity_enabled": REPORT["shipped_agp_identity_enabled"],
                      "identity_on_variant_changes": REPORT["identity_on_variant"]["copy_changes"]}, sort_keys=True))
    return 0 if result.wasSuccessful() else 1


if __name__ == "__main__":
    sys.exit(main())
