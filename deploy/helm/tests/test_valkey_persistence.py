""" render tests: the in-chart Valkey (local and ci) is one StatefulSet replica on a 1Gi
ReadWriteOnce claim, as the in-chart Postgres; prod-saas, dedicated and hybrid-dp require an external managed Valkey
over TLS (the schema refuses the in-chart one, TLS off and an empty CA Secret name); valkey.externalPort moves an
external Valkey's address and the egress rules, and the default stays 6379. The platform chart is rendered with the
pinned helm. A real managed TLS Valkey is not exercised here (task map row: real cloud).

Run: python3 -B -m unittest discover -s deploy/helm/tests -p test_valkey_persistence.py
"""
import shutil, subprocess, unittest
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[3]
PLATFORM = ROOT / "deploy/helm/platform"
HELM = shutil.which("helm")
KUBE = ["--kube-version", "1.37.0"]
CLAIM = [{"metadata": {"name": "data"}, "spec": {"accessModes": ["ReadWriteOnce"], "resources": {"requests": {"storage": "1Gi"}}}}]
IN_CHART = ("local", "ci")
EXTERNAL_TLS = ("prod-saas", "dedicated", "hybrid-dp")


def render(topology, *sets):
    cmd = [HELM, "template", "r", str(PLATFORM), "-f", str(PLATFORM / f"values-{topology}.yaml"), *KUBE]
    for s in sets:
        cmd += ["--set", s]
    return subprocess.run(cmd, capture_output=True, text=True)


def objects(out):
    return {(d["kind"], d["metadata"]["name"]): d for d in yaml.safe_load_all(out) if d}


def api_env(objs):
    pod = objs[("Deployment", "control-api")]["spec"]["template"]["spec"]
    return {e["name"]: e.get("value") for e in pod["containers"][0]["env"]}


def egress_ports(objs):
    """The ports of the control-api egress rule that is the Valkey one (the rule reaching the valkey pods or any peer
    on a Valkey port): every port of every rule, for the two Valkey ports only."""
    rules = objs[("NetworkPolicy", "control-api")]["spec"]["egress"]
    return {p["port"] for r in rules for p in r.get("ports", []) if p["port"] in (6379, 6380)}


@unittest.skipUnless(HELM, "helm not on PATH: Valkey persistence render tests skipped")
class ValkeyPersistence(unittest.TestCase):
    def ok(self, topology, *sets):
        out = render(topology, *sets)
        self.assertEqual(out.returncode, 0, out.stderr)
        return objects(out.stdout)

    def refused(self, topology, *sets):
        out = render(topology, *sets)
        self.assertNotEqual(out.returncode, 0, f"{topology} {sets} rendered")
        return out.stderr

    def test_in_chart_valkey_is_one_replica_on_a_one_gi_claim(self):
        for topology in IN_CHART:
            objs = self.ok(topology)
            self.assertNotIn(("Deployment", "valkey"), objs, topology)
            sts = objs[("StatefulSet", "valkey")]["spec"]
            self.assertEqual((sts["replicas"], sts["serviceName"]), (1, "valkey"), topology)
            self.assertEqual(sts["volumeClaimTemplates"], CLAIM, topology)
            pod = sts["template"]["spec"]
            self.assertEqual(pod["securityContext"]["fsGroup"], 10001, topology)
            self.assertNotIn("volumes", pod, f"{topology}: /data must not be an emptyDir")
            mounts = {m["name"]: m["mountPath"] for m in pod["containers"][0]["volumeMounts"]}
            self.assertEqual(mounts, {"data": "/data"}, topology)
            self.assertIn("--dir /data", pod["containers"][0]["args"][0], topology)
            self.assertIn(("Service", "valkey"), objs)
            self.assertIn(("NetworkPolicy", "valkey"), objs)

    def test_prod_topologies_render_no_in_chart_valkey_and_reach_a_tls_host(self):
        for topology in EXTERNAL_TLS:
            objs = self.ok(topology)
            for kind in ("Deployment", "StatefulSet", "Service", "NetworkPolicy"):
                self.assertNotIn((kind, "valkey"), objs, f"{topology} {kind}")
            env = api_env(objs)
            self.assertEqual(env["CONTROL_API_VALKEY_TLS"], "enabled", topology)
            self.assertEqual(env["CONTROL_API_VALKEY_TLS_CA_FILE"], "/var/run/secrets/valkey-tls-ca/ca.crt", topology)
            self.assertTrue(env["CONTROL_API_VALKEY_ADDR"].endswith(":6379"), topology)
            self.assertNotEqual(env["CONTROL_API_VALKEY_ADDR"].split(":")[0], "valkey", topology)
            pod = objs[("Deployment", "control-api")]["spec"]["template"]["spec"]
            vol = {v["name"]: v for v in pod["volumes"]}["valkey-tls-ca"]
            self.assertEqual(vol["secret"], {"secretName": "valkey-tls-ca", "items": [{"key": "ca.crt", "path": "ca.crt"}]}, topology)

    def test_schema_refuses_in_chart_valkey_and_missing_tls_in_the_prod_topologies(self):
        for topology in EXTERNAL_TLS:
            self.assertIn("/valkey/enabled': value must be false", self.refused(topology, "valkey.enabled=true"), topology)
            self.assertIn("/valkey/tls/enabled': value must be true", self.refused(topology, "valkey.tls.enabled=false"), topology)
            self.assertIn("/valkey/tls/caSecretName': minLength", self.refused(topology, "valkey.tls.caSecretName="), topology)

    def test_staging_hybrid_control_and_the_local_topologies_are_unconstrained(self):
        # staging keeps either store (a ruling of the controller); hybrid-control is not named by.
        self.ok("staging", "valkey.enabled=true")
        self.assertNotIn("CONTROL_API_VALKEY_TLS", api_env(self.ok("staging")))
        self.assertNotIn("CONTROL_API_VALKEY_TLS", api_env(self.ok("hybrid-control")))
        self.assertIn("valkey.tls.enabled", self.refused("local", "valkey.tls.enabled=true", "valkey.tls.caSecretName=x"))

    def test_external_port_moves_the_address_and_the_egress_rule(self):
        for topology in ("staging", "prod-saas"):
            objs = self.ok(topology)
            self.assertTrue(api_env(objs)["CONTROL_API_VALKEY_ADDR"].endswith(":6379"), topology)
            self.assertEqual(egress_ports(objs), {6379}, topology)
            objs = self.ok(topology, "valkey.externalPort=6380")
            self.assertTrue(api_env(objs)["CONTROL_API_VALKEY_ADDR"].endswith(":6380"), topology)
            self.assertEqual(egress_ports(objs), {6380}, topology)

    def test_external_port_is_ignored_by_the_in_chart_valkey(self):
        objs = self.ok("local", "valkey.externalPort=6380")
        self.assertEqual(api_env(objs)["CONTROL_API_VALKEY_ADDR"], "valkey:6379")
        self.assertEqual(egress_ports(objs), {6379})

    def test_external_port_range(self):
        self.assertIn("/valkey/externalPort': minimum", self.refused("staging", "valkey.externalPort=0"))
        self.assertIn("/valkey/externalPort': maximum", self.refused("staging", "valkey.externalPort=65536"))


if __name__ == "__main__":
    unittest.main()
