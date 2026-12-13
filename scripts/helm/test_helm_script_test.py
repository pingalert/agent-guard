"""Runner-level tests for scripts/test_helm.sh: parallel stages, deterministic order, exit semantics."""
import os
import pathlib
import shutil
import subprocess
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[2]
SCRIPT = ROOT / "scripts" / "test_helm.sh"
CHART = ROOT / "deploy" / "helm" / "platform"
NAMES = ["local", "ci", "staging", "prod-saas", "dedicated", "hybrid-control", "hybrid-dp", "airgap"]
HAVE_TOOLS = bool(shutil.which("helm") and shutil.which("kubeconform"))


def run(values, jobs=None, extra=()):
    env = dict(os.environ)
    if jobs is not None:
        env["HELM_TEST_JOBS"] = str(jobs)
    args = ["bash", str(SCRIPT), "--chart", str(CHART), "--values", ",".join(values),
            "--kubernetes", "1.35,1.36,1.37", *extra]
    return subprocess.run(args, capture_output=True, text=True, env=env, cwd=ROOT)


def canonical():
    return [str(CHART / f"values-{n}.yaml") for n in NAMES]


class UsageTests(unittest.TestCase):
    def test_bad_arguments_exit_2(self):
        r = subprocess.run(["bash", str(SCRIPT), "--chart"], capture_output=True, text=True)
        self.assertEqual(r.returncode, 2)

    def test_wrong_value_count_exits_2(self):
        r = run(canonical()[:3])
        self.assertEqual(r.returncode, 2)


@unittest.skipUnless(HAVE_TOOLS, "helm and kubeconform are required")
class ParallelRunTests(unittest.TestCase):
    def test_bad_jobs_value_exits_2(self):
        self.assertEqual(run(canonical(), jobs="zero").returncode, 2)

    def test_output_order_is_deterministic_and_matches_serial(self):
        parallel = run(canonical(), jobs=8)
        serial = run(canonical(), jobs=1)
        self.assertEqual(parallel.returncode, 0, parallel.stderr)
        self.assertEqual(serial.returncode, 0, serial.stderr)
        self.assertEqual(parallel.stdout, serial.stdout)
        passes = [l for l in parallel.stdout.splitlines() if l.startswith("PASS canonical")]
        self.assertEqual([p.split()[2] for p in passes], canonical())
        self.assertTrue(parallel.stdout.rstrip().endswith("PASS migrations and telemetry fixtures"))

    def test_no_dataplane_stage_runs(self):
        """helm-test runs the no-dataplane render test (scripts/helm/no_dataplane_render_test.py)."""
        r = run(canonical(), jobs=8)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("PASS no-dataplane renders", r.stdout.splitlines())

    def test_failing_set_fails_with_earlier_output_in_order(self):
        with tempfile.TemporaryDirectory() as d:
            bad = pathlib.Path(d) / "values-bad.yaml"
            text = (CHART / "values-staging.yaml").read_text()
            bad.write_text(text + "\nunknownChartSetting: true\n")
            values = canonical()
            values[2] = str(bad)
            r = run(values, jobs=8)
        self.assertNotEqual(r.returncode, 0)
        passes = [l.split()[2] for l in r.stdout.splitlines() if l.startswith("PASS canonical")]
        self.assertEqual(passes, canonical()[:2])
        self.assertIn("FAIL: stage canonical", r.stderr)


if __name__ == "__main__":
    unittest.main()
