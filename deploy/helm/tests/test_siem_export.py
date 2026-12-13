""" render tests: controlApi.siemExport. Off in every committed values file (no variable, no Secret
volume, no delivery egress); on, it renders the four CONTROL_API_SIEM_EXPORT* variables, the read-only Secret mount, the
Secret volume and a TCP egress rule on exactly the listed ports, with the delivery attempts read from the chart
fragment values-fragments/audit-archive.yaml; the template refuses it without the audit trail, hosts, the Secret or
ports, and the schema refuses a malformed host or port. Rendered with the pinned helm.

Run: python3 -B -m unittest discover -s deploy/helm/tests -p test_siem_export.py
"""
import shutil, subprocess, unittest
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[3]
PLATFORM = ROOT / "deploy/helm/platform"
FRAGMENT = PLATFORM / "values-fragments/audit-archive.yaml"
HELM = shutil.which("helm")
KUBE = ["--kube-version", "1.37.0"]
COMMITTED = ("local", "ci", "staging", "prod-saas", "dedicated", "hybrid-control", "hybrid-dp")
ON = ("controlApi.siemExport.enabled=true", "controlApi.siemExport.allowedHosts={splunk.example.com,hec.example.org}",
      "controlApi.siemExport.secretName=siem-export", "controlApi.siemExport.egressPorts={443,8088}")
MOUNT = "/var/run/secrets/control-api-siem-export"


def render(values, *sets):
    cmd = [HELM, "template", "r", str(PLATFORM), *KUBE, "-f", str(PLATFORM / values)]
    for s in sets:
        cmd += ["--set", s]
    return subprocess.run(cmd, capture_output=True, text=True)


def objects(out):
    docs = [d for d in yaml.safe_load_all(out) if d]
    return {(d["kind"], d["metadata"]["name"]): d for d in docs}


def container(deployment):
    return next(c for c in deployment["spec"]["template"]["spec"]["containers"] if c["name"] == "control-api")


def siem_env(deployment):
    return {e["name"]: e.get("value") for e in container(deployment).get("env", []) if e["name"].startswith("CONTROL_API_SIEM_EXPORT")}


def egress_ports(policy):
    return [sorted((p["port"], p["protocol"]) for p in rule.get("ports", [])) for rule in policy["spec"].get("egress", [])]


@unittest.skipUnless(HELM, "helm not on PATH: SIEM export render tests skipped")
class SIEMExportRender(unittest.TestCase):
    def ok(self, values, *sets):
        out = render(values, *sets)
        self.assertEqual(out.returncode, 0, out.stderr)
        return objects(out.stdout)

    def refused(self, values, *sets):
        out = render(values, *sets)
        self.assertNotEqual(out.returncode, 0, f"{values} {sets} rendered")
        return out.stderr

    def test_off_in_every_committed_values_file(self):
        checked = 0
        for topology in COMMITTED:
            objs = self.ok(f"values-{topology}.yaml")
            api = objs.get(("Deployment", "control-api"))
            if api is None:
                continue
            checked += 1
            self.assertEqual(siem_env(api), {}, topology)
            volumes = [v["name"] for v in api["spec"]["template"]["spec"].get("volumes", [])]
            self.assertNotIn("control-api-siem-export", volumes, topology)
            mounts = [m["name"] for m in container(api).get("volumeMounts", [])]
            self.assertNotIn("control-api-siem-export", mounts, topology)
            policy = objs.get(("NetworkPolicy", "control-api"))
            if policy is not None:
                for ports in egress_ports(policy):
                    self.assertNotIn(8088, [p for p, _ in ports], topology)
        self.assertGreaterEqual(checked, 6)

    def test_on_renders_env_secret_mount_and_egress(self):
        objs = self.ok("values-dedicated.yaml", *ON)
        api = objs[("Deployment", "control-api")]
        self.assertEqual(siem_env(api), {
            "CONTROL_API_SIEM_EXPORT": "enabled",
            "CONTROL_API_SIEM_EXPORT_ALLOWED_HOSTS": "splunk.example.com,hec.example.org",
            "CONTROL_API_SIEM_EXPORT_SECRET_DIR": MOUNT,
            "CONTROL_API_SIEM_EXPORT_MAX_ATTEMPTS": "3",
        })
        mounts = [m for m in container(api)["volumeMounts"] if m["name"] == "control-api-siem-export"]
        self.assertEqual(mounts, [{"name": "control-api-siem-export", "mountPath": MOUNT, "readOnly": True}])
        volumes = [v for v in api["spec"]["template"]["spec"]["volumes"] if v["name"] == "control-api-siem-export"]
        self.assertEqual(volumes, [{"name": "control-api-siem-export", "secret": {"secretName": "siem-export"}}])
        self.assertIn([(443, "TCP"), (8088, "TCP")], egress_ports(objs[("NetworkPolicy", "control-api")]))

    def test_attempts_come_from_the_fragment(self):
        self.assertIn("\n    maxAttempts: 3\n", FRAGMENT.read_text())
        api = self.ok("values-dedicated.yaml", *ON)[("Deployment", "control-api")]
        self.assertEqual(siem_env(api)["CONTROL_API_SIEM_EXPORT_MAX_ATTEMPTS"], "3")

    def test_refusals(self):
        self.assertIn("requires controlApi.auditTrail", self.refused("values-staging.yaml", *ON))
        no_hosts = [s for s in ON if "allowedHosts" not in s]
        self.assertIn("allowedHosts is required", self.refused("values-dedicated.yaml", *no_hosts))
        no_secret = [s for s in ON if "secretName" not in s]
        self.assertIn("secretName is required", self.refused("values-dedicated.yaml", *no_secret))
        self.assertIn("egressPorts is required", self.refused("values-dedicated.yaml", *ON, "controlApi.siemExport.egressPorts=null"))
        self.refused("values-dedicated.yaml", *ON, "controlApi.siemExport.allowedHosts={Splunk.Example.com}")
        self.refused("values-dedicated.yaml", *ON, "controlApi.siemExport.egressPorts={0}")


if __name__ == "__main__":
    unittest.main()
