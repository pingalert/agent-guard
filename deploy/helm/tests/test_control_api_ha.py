""" render tests: control-api runs at least 2 replicas in prod-saas, dedicated and hybrid-control, spread
across zones (ScheduleAnyway, so a single-zone cluster still schedules), with a PodDisruptionBudget and, in prod-saas, a CPU
HorizontalPodAutoscaler; local, ci, staging and hybrid-dp keep one replica; airgap renders none of it. The platform chart
and the control chart (deploy/helm/control) are rendered with the pinned helm. Zone spread itself cannot be shown on
a single-zone kind cluster: these tests pin the rendered fields.

Run: python3 -B -m unittest discover -s deploy/helm/tests -p test_control_api_ha.py
"""
import shutil, subprocess, unittest
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[3]
PLATFORM = ROOT / "deploy/helm/platform"
CONTROL = ROOT / "deploy/helm/control"
HELM = shutil.which("helm")
KUBE = ["--kube-version", "1.37.0"]
SPREAD = [{"maxSkew": 1, "topologyKey": "topology.kubernetes.io/zone", "whenUnsatisfiable": "ScheduleAnyway",
           "labelSelector": {"matchLabels": {"app": "control-api"}}}]
ONE = ("local", "ci", "staging", "hybrid-dp")
FLOOR = ("prod-saas", "dedicated", "hybrid-control")


def render(chart, values, *sets):
    cmd = [HELM, "template", "r", str(chart), *KUBE]
    if values:
        cmd += ["-f", str(chart / values)]
    for s in sets:
        cmd += ["--set", s]
    return subprocess.run(cmd, capture_output=True, text=True)


def objects(out):
    docs = [d for d in yaml.safe_load_all(out) if d]
    return {(d["kind"], d["metadata"]["name"]): d for d in docs}


@unittest.skipUnless(HELM, "helm not on PATH: control-api replica render tests skipped")
class ControlApiReplicas(unittest.TestCase):
    def ok(self, topology, *sets, chart=PLATFORM):
        out = render(chart, f"values-{topology}.yaml", *sets)
        self.assertEqual(out.returncode, 0, out.stderr)
        return objects(out.stdout)

    def refused(self, topology, *sets):
        out = render(PLATFORM, f"values-{topology}.yaml", *sets)
        self.assertNotEqual(out.returncode, 0, f"{topology} {sets} rendered")
        return out.stderr

    def test_one_replica_topologies_render_no_budget_hpa_or_spread(self):
        for topology in ONE:
            objs = self.ok(topology)
            api = objs[("Deployment", "control-api")]
            self.assertEqual(api["spec"]["replicas"], 1, topology)
            self.assertNotIn("topologySpreadConstraints", api["spec"]["template"]["spec"], topology)
            self.assertNotIn(("PodDisruptionBudget", "control-api"), objs, topology)
            self.assertNotIn(("HorizontalPodAutoscaler", "control-api"), objs, topology)

    def test_prod_saas_scales_on_cpu_and_leaves_replicas_to_the_hpa(self):
        objs = self.ok("prod-saas")
        api = objs[("Deployment", "control-api")]
        self.assertNotIn("replicas", api["spec"])
        self.assertEqual(api["spec"]["template"]["spec"]["topologySpreadConstraints"], SPREAD)
        hpa = objs[("HorizontalPodAutoscaler", "control-api")]["spec"]
        self.assertEqual(hpa["scaleTargetRef"], {"apiVersion": "apps/v1", "kind": "Deployment", "name": "control-api"})
        self.assertEqual((hpa["minReplicas"], hpa["maxReplicas"]), (2, 6))
        self.assertEqual(hpa["metrics"], [{"type": "Resource", "resource": {"name": "cpu", "target": {"type": "Utilization", "averageUtilization": 70}}}])
        pdb = objs[("PodDisruptionBudget", "control-api")]["spec"]
        self.assertEqual(pdb, {"maxUnavailable": 1, "selector": {"matchLabels": {"app": "control-api"}}})

    def test_dedicated_and_hybrid_control_run_two_fixed_replicas(self):
        for topology in ("dedicated", "hybrid-control"):
            objs = self.ok(topology)
            api = objs[("Deployment", "control-api")]
            self.assertEqual(api["spec"]["replicas"], 2, topology)
            self.assertEqual(api["spec"]["template"]["spec"]["topologySpreadConstraints"], SPREAD, topology)
            self.assertEqual(objs[("PodDisruptionBudget", "control-api")]["spec"]["maxUnavailable"], 1, topology)
            self.assertNotIn(("HorizontalPodAutoscaler", "control-api"), objs, topology)

    def test_schema_refuses_fewer_than_two_replicas_where_d7_requires_two(self):
        for topology in FLOOR:
            self.assertIn("/controlApi/replicas': minimum: got 1, want 2", self.refused(topology, "controlApi.replicas=1"), topology)
            self.assertIn("/controlApi/autoscaling/minReplicas': minimum: got 1, want 2", self.refused(topology, "controlApi.autoscaling.minReplicas=1"), topology)

    def test_two_replicas_in_staging_get_budget_and_spread(self):
        objs = self.ok("staging", "controlApi.replicas=2")
        self.assertEqual(objs[("Deployment", "control-api")]["spec"]["replicas"], 2)
        self.assertEqual(objs[("Deployment", "control-api")]["spec"]["template"]["spec"]["topologySpreadConstraints"], SPREAD)
        self.assertIn(("PodDisruptionBudget", "control-api"), objs)

    def test_hpa_guards(self):
        on = "controlApi.autoscaling.enabled=true"
        objs = self.ok("staging", on)
        self.assertNotIn("replicas", objs[("Deployment", "control-api")]["spec"])
        self.assertIn(("HorizontalPodAutoscaler", "control-api"), objs)
        self.assertIn("maxReplicas must be at least", self.refused("staging", on, "controlApi.autoscaling.minReplicas=4", "controlApi.autoscaling.maxReplicas=3"))
        self.assertIn("requests.cpu", self.refused("staging", on, "controlApi.resources.requests.cpu=null"))

    def test_airgap_renders_no_control_api_budget_or_hpa(self):
        out = render(PLATFORM, "values-airgap.yaml", "controlApi.replicas=2", "controlApi.autoscaling.enabled=true")
        self.assertEqual(out.returncode, 0, out.stderr)
        objs = objects(out.stdout)
        for key in (("Deployment", "control-api"), ("PodDisruptionBudget", "control-api"), ("HorizontalPodAutoscaler", "control-api")):
            self.assertNotIn(key, objs)

    def test_control_chart_runs_two_replicas_with_budget_and_spread(self):
        out = render(CONTROL, None)
        self.assertEqual(out.returncode, 0, out.stderr)
        objs = objects(out.stdout)
        api = objs[("Deployment", "control-api")]
        self.assertEqual(api["spec"]["replicas"], 2)
        self.assertEqual(api["spec"]["template"]["spec"]["topologySpreadConstraints"], SPREAD)
        self.assertEqual(objs[("PodDisruptionBudget", "control-api")]["spec"],
                         {"maxUnavailable": 1, "selector": {"matchLabels": {"app": "control-api"}}})


if __name__ == "__main__":
    unittest.main()
