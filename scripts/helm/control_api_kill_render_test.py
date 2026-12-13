#!/usr/bin/env python3
""" render tests: control-api's kill publisher wiring in the platform chart (spec §5, F21-F24).

values-fragments/kill.yaml is authoritative (templates read it with .Files.Get), so every kill-on case
renders a temporary chart copy whose fragment is edited by exact strings (the tool-gw render test edits
the same strings). Rendered streams are converted to JSON by Helm itself. Run:
  python3 -m unittest scripts/helm/control_api_kill_render_test.py -v
"""
from __future__ import annotations

import subprocess
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from spire_entries_render_test import ChartCopy, to_json  # noqa: E402

ROOT = Path(__file__).resolve().parents[2]
CHART = ROOT / "deploy" / "helm" / "platform"
KILL = "values-fragments/kill.yaml"
TOPOLOGIES = ("local", "ci", "staging", "prod-saas", "dedicated", "hybrid-control", "hybrid-dp", "airgap")
RENDERING = tuple(t for t in TOPOLOGIES if t != "airgap")

KEY_ID = "kill-2026-10"
SIGNING_SECRET = "kill-signing-key"
PUBLIC_SECRET = "tool-gw-kill-public-key"
KEY_FILE = "/etc/control-api/kill-signing/private-key.pem"
FALLBACK_DIR = "/var/lib/control-api/kill-fallback"
KILL_VARS = ("CONTROL_API_KILL_SIGNING_KEY_FILE", "CONTROL_API_KILL_KEY_ID", "CONTROL_API_KILL_FALLBACK_DIR",
             "CONTROL_API_KILL_TTL_SECONDS")
KILL_VOLUMES = {"kill-signing", "kill-fallback"}

# The exact strings this test and platform_toolgw_render_test.py edit; the fragment must keep them.
ENABLED_OFF, ENABLED_ON = "kill:\n  enabled: false", "kill:\n  enabled: true"
KEY_ID_OFF, KEY_ID_ON = 'keyId: ""', f'keyId: "{KEY_ID}"'
PUBLIC_OFF, PUBLIC_ON = 'publicKeySecretName: ""', f'publicKeySecretName: "{PUBLIC_SECRET}"'
SIGNING_OFF, SIGNING_ON = 'signingKeySecretName: ""', f'signingKeySecretName: "{SIGNING_SECRET}"'

MSG_SECRET = ("kill.signingKeySecretName (values-fragments/kill.yaml) must be a DNS label naming the Secret with "
              "control-api's kill signing key (private-key.pem)")
MSG_KEY_ID = "kill.signing.keyId (values-fragments/kill.yaml) must be 1..64 of A-Za-z0-9._- for control-api's kill publisher"
MSG_TTL = "kill.ttlSeconds (values-fragments/kill.yaml) must be within 1..30 for control-api's kill publisher"

# the control-api Deployment's complete Secret-sourced inputs with kill on, per topology:
# env secretKeyRef entries ("NAME<-secret/key") and Secret volumes ("volume=secret[key>path,...]").
SECRET_ENV = {"OBJECT_STORE_BUCKET<-object-store-credentials/bucket"}
DB = "control-api-db=control-api-credentials[database-url>database-url]"
VALKEY = "control-api-valkey=valkey-credentials[password>password]"
ROLE_MAP = "role-map=control-api-role-map[]"
OIDC = "control-api-oidc=oidc-client-secret[client-secret>client-secret]"
OBJECTS = "control-api-objects=object-store-credentials[access-key>access-key,secret-key>secret-key]"
MODEL_KEYS = "control-api-model-keys=model-gateway-keys[demo-chat>demo-chat]"
# prod-saas, dedicated and hybrid-dp reach an external Valkey over TLS with this CA Secret.
VALKEY_CA = "valkey-tls-ca=valkey-tls-ca[ca.crt>ca.crt]"
KILL_SIGNING = f"kill-signing={SIGNING_SECRET}[private-key.pem>private-key.pem]"
HYBRID = {"dataplane-mtls=control-api-dataplane-mtls[]", "dataplane-revocations=control-api-dataplane-revocations[]",
          "hybrid-cursor-key=control-api-hybrid-cursor-key[cursor-key>cursor-key]"}
# the verdict signing key and, beside it, the verdict public keyring, outside local (ci included).
VERDICT = {"verdict-signing=verdict-signing-key[seed>seed]", "verdict-keyring=verdict-public-keyring[keyring.json>keyring.json]"}
SECRET_VOLUMES = {
    "local": {DB, VALKEY, ROLE_MAP, OIDC, KILL_SIGNING},
    "ci": {DB, VALKEY, ROLE_MAP, OBJECTS, KILL_SIGNING, *VERDICT},
    "staging": {DB, VALKEY, ROLE_MAP, OIDC, OBJECTS, KILL_SIGNING, *VERDICT},
    "prod-saas": {DB, VALKEY, VALKEY_CA, ROLE_MAP, OIDC, OBJECTS, KILL_SIGNING, *VERDICT},
    "dedicated": {DB, VALKEY, VALKEY_CA, ROLE_MAP, OIDC, OBJECTS, MODEL_KEYS, KILL_SIGNING, *VERDICT},
    "hybrid-control": {DB, VALKEY, ROLE_MAP, OIDC, OBJECTS, MODEL_KEYS, KILL_SIGNING, *HYBRID, *VERDICT},
    "hybrid-dp": {DB, VALKEY, VALKEY_CA, ROLE_MAP, OBJECTS, KILL_SIGNING, *VERDICT},
}

_CACHE: dict[tuple, object] = {}


def helm(chart: Path, topology: str) -> subprocess.CompletedProcess:
    return subprocess.run(["helm", "template", "platform", str(chart), "-f", str(chart / f"values-{topology}.yaml"),
                           "--namespace", f"platform-{topology}"], capture_output=True, text=True)


def render(chart: Path, topology: str) -> list[dict]:
    key = (str(chart), topology, (chart / KILL).read_text())
    if key not in _CACHE:
        proc = helm(chart, topology)
        if proc.returncode != 0:
            raise AssertionError(f"render {topology} failed: {proc.stderr.strip()}")
        _CACHE[key] = to_json(proc.stdout)
    return _CACHE[key]  # type: ignore[return-value]


def api_pod(docs: list[dict]) -> dict | None:
    for d in docs:
        if d.get("kind") == "Deployment" and d["metadata"]["name"] == "control-api":
            return d["spec"]["template"]["spec"]
    return None


def env_of(spec: dict) -> dict[str, dict]:
    return {e["name"]: e for e in spec["containers"][0].get("env") or []}


def volumes_of(spec: dict) -> dict[str, dict]:
    return {v["name"]: v for v in spec.get("volumes") or []}


def mounts_of(spec: dict) -> dict[str, dict]:
    return {m["name"]: m for m in spec["containers"][0].get("volumeMounts") or []}


def secret_sources(spec: dict) -> tuple[set[str], set[str]]:
    env = set()
    for e in spec["containers"][0].get("env") or []:
        ref = (e.get("valueFrom") or {}).get("secretKeyRef")
        if ref is not None:
            env.add(f'{e["name"]}<-{ref["name"]}/{ref["key"]}')
    vols = set()
    for v in spec.get("volumes") or []:
        if "secret" in v:
            items = ",".join(f'{i["key"]}>{i["path"]}' for i in v["secret"].get("items") or [])
            vols.add(f'{v["name"]}={v["secret"]["secretName"]}[{items}]')
        if "projected" in v:
            for src in v["projected"].get("sources") or []:
                if "secret" in src:
                    vols.add(f'{v["name"]}=projected:{src["secret"]["name"]}')
    return env, vols


class ControlApiKillRenderTest(unittest.TestCase):
    maxDiff = None

    def kill_on(self, ttl: str | None = None) -> ChartCopy:
        copy = ChartCopy()
        self.addCleanup(copy.close)
        for old, new in ((ENABLED_OFF, ENABLED_ON), (KEY_ID_OFF, KEY_ID_ON), (PUBLIC_OFF, PUBLIC_ON), (SIGNING_OFF, SIGNING_ON)):
            copy.edit(KILL, old, new)
        if ttl is not None:
            copy.edit(KILL, "ttlSeconds: 30", f"ttlSeconds: {ttl}")
        return copy

    def test_control_api_kill_render_truthy_enabled(self) -> None:
        """control-api accepts a non-boolean truthy kill.enabled exactly as kill-fallback and
        the worker do, so the three templates agree on one predicate."""
        copy = self.kill_on()
        copy.edit(KILL, ENABLED_ON, "kill:\n  enabled: 1")
        for topology in ("local", "staging"):
            with self.subTest(topology=topology):
                docs = render(copy.path, topology)
                env = env_of(api_pod(docs))
                self.assertTrue(set(KILL_VARS) <= set(env), f"{topology}: control-api lost its kill settings")
                self.assertTrue([d for d in docs if d.get("kind") == "ConfigMap" and "kill" in d["metadata"]["name"]],
                                f"{topology}: kill-fallback ConfigMap")

    def test_control_api_kill_render_off(self) -> None:
        """F21: the shipped fragment is off; no kill variable, volume or mount is rendered."""
        text = (CHART / KILL).read_text()
        for exact in (ENABLED_OFF, KEY_ID_OFF, PUBLIC_OFF, SIGNING_OFF, "ttlSeconds: 30"):
            self.assertEqual(text.count(exact), 1, f"{KILL} must keep {exact!r} exactly once")
        for topology in RENDERING:
            with self.subTest(topology=topology):
                spec = api_pod(render(CHART, topology))
                self.assertIsNotNone(spec, f"{topology}: control-api not rendered")
                self.assertEqual([n for n in env_of(spec) if n.startswith("CONTROL_API_KILL_")], [])
                self.assertEqual(KILL_VOLUMES & set(volumes_of(spec)), set())
                self.assertEqual(KILL_VOLUMES & set(mounts_of(spec)), set())
        self.assertIsNone(api_pod(render(CHART, "airgap")))

    def test_control_api_kill_render_on(self) -> None:
        """F22: exactly the four kill variables, the signing-key Secret item and the fallback emptyDir."""
        on, ttl7 = self.kill_on(), self.kill_on(ttl="7")
        for topology in RENDERING:
            with self.subTest(topology=topology):
                off_spec, spec = api_pod(render(CHART, topology)), api_pod(render(on.path, topology))
                env = env_of(spec)
                # This change adds only the four kill variables and two volumes (no database or Valkey variable).
                self.assertEqual(set(env) - set(env_of(off_spec)), set(KILL_VARS))
                self.assertEqual(set(env_of(off_spec)) - set(env), set())
                self.assertEqual(set(volumes_of(spec)) - set(volumes_of(off_spec)), KILL_VOLUMES)
                self.assertEqual(set(mounts_of(spec)) - set(mounts_of(off_spec)), KILL_VOLUMES)
                self.assertEqual({n: env[n] for n in KILL_VARS}, {
                    "CONTROL_API_KILL_SIGNING_KEY_FILE": {"name": "CONTROL_API_KILL_SIGNING_KEY_FILE", "value": KEY_FILE},
                    "CONTROL_API_KILL_KEY_ID": {"name": "CONTROL_API_KILL_KEY_ID", "value": KEY_ID},
                    "CONTROL_API_KILL_FALLBACK_DIR": {"name": "CONTROL_API_KILL_FALLBACK_DIR", "value": FALLBACK_DIR},
                    "CONTROL_API_KILL_TTL_SECONDS": {"name": "CONTROL_API_KILL_TTL_SECONDS", "value": "30"},
                })
                vols, mounts = volumes_of(spec), mounts_of(spec)
                self.assertEqual(vols["kill-signing"], {"name": "kill-signing", "secret": {
                    "secretName": SIGNING_SECRET, "items": [{"key": "private-key.pem", "path": "private-key.pem"}]}})
                self.assertEqual(mounts["kill-signing"], {"name": "kill-signing", "mountPath": "/etc/control-api/kill-signing", "readOnly": True})
                self.assertEqual(vols["kill-fallback"], {"name": "kill-fallback", "emptyDir": {"sizeLimit": "16Mi"}})
                self.assertEqual(mounts["kill-fallback"], {"name": "kill-fallback", "mountPath": FALLBACK_DIR})
                # The variables resolve to the mounted item and the writable directory.
                self.assertEqual(KEY_FILE, mounts["kill-signing"]["mountPath"] + "/" + vols["kill-signing"]["secret"]["items"][0]["path"])
                self.assertEqual(FALLBACK_DIR, mounts["kill-fallback"]["mountPath"])
                self.assertIs(spec["containers"][0]["securityContext"]["readOnlyRootFilesystem"], True)
                self.assertEqual(env_of(api_pod(render(ttl7.path, topology)))["CONTROL_API_KILL_TTL_SECONDS"]["value"], "7")
        self.assertIsNone(api_pod(render(on.path, "airgap")))

    def test_control_api_kill_render_refusals(self) -> None:
        """F23: an invalid Secret name, key ID or TTL fails the render with control-api's own message."""
        cases = {
            "secret_name_empty": ((SIGNING_ON, SIGNING_OFF), MSG_SECRET),
            "secret_name_invalid": ((SIGNING_ON, 'signingKeySecretName: "Kill_Key"'), MSG_SECRET),
            "key_id_empty": ((KEY_ID_ON, KEY_ID_OFF), MSG_KEY_ID),
            "key_id_invalid": ((KEY_ID_ON, 'keyId: "kill key"'), MSG_KEY_ID),
            "key_id_65": ((KEY_ID_ON, f'keyId: "{"k" * 65}"'), MSG_KEY_ID),
            "ttl_0": (("ttlSeconds: 30", "ttlSeconds: 0"), MSG_TTL),
            "ttl_31": (("ttlSeconds: 30", "ttlSeconds: 31"), MSG_TTL),
        }
        for name, ((old, new), message) in cases.items():
            with self.subTest(case=name):
                copy = self.kill_on()
                copy.edit(KILL, old, new)
                if name.startswith("ttl_"):
                    # kill-fallback.yaml refuses the same TTL first; remove it so control-api's own refusal is reached.
                    full = helm(copy.path, "staging")
                    self.assertNotEqual(full.returncode, 0, f"{name}: the chart rendered")
                    self.assertIn("kill.ttlSeconds", full.stderr)
                    (copy.path / "templates" / "kill-fallback.yaml").unlink()
                for topology in ("ci", "staging"):
                    proc = helm(copy.path, topology)
                    self.assertNotEqual(proc.returncode, 0, f"{name} {topology}: rendered")
                    self.assertIn(message, proc.stderr, f"{name} {topology}")
                    self.assertIn("templates/control-api.yaml", proc.stderr, f"{name} {topology}")
        # A TTL key that is present but zero is refused (hasKey, not default), and an absent key is 30.
        copy = self.kill_on()
        copy.edit(KILL, "  ttlSeconds: 30\n", "")
        self.assertEqual(env_of(api_pod(render(copy.path, "ci")))["CONTROL_API_KILL_TTL_SECONDS"]["value"], "30")

    def test_control_api_kill_render_credential_allowlist(self) -> None:
        """F24: the complete set of Secret-sourced env entries and Secret volumes, per topology."""
        on = self.kill_on()
        self.assertEqual(set(SECRET_VOLUMES), set(RENDERING))
        for topology in RENDERING:
            with self.subTest(topology=topology):
                env, vols = secret_sources(api_pod(render(on.path, topology)))
                self.assertEqual(env, SECRET_ENV)
                self.assertEqual(vols, SECRET_VOLUMES[topology])


if __name__ == "__main__":
    unittest.main()
