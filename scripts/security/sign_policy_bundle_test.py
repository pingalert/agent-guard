#!/usr/bin/env python3
"""Tests for scripts/security/sign_policy_bundle.sh.

Needs cosign v3.1.3 on PATH (the pinned toolchain; CI checks the same pin). A fresh key pair
is generated per test run with `cosign generate-key-pair` in a temporary directory; no key
material is committed. Fake `cosign` executables prove the version pin is enforced.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import stat
import subprocess
import tempfile
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
SCRIPT = REPO / "scripts/security/sign_policy_bundle.sh"
COSIGN_VERSION = "3.1.3"
TENANT = "01928f4e-2b3c-7d4e-8f5a-6b7c8d9e0f1a"
BUNDLE = "01928f4e-2b3c-7d4e-9f5a-6b7c8d9e0f2b"


def real_cosign() -> str:
    path = shutil.which("cosign")
    if not path:
        raise AssertionError(f"cosign v{COSIGN_VERSION} is required on PATH for this test")
    out = subprocess.run([path, "version"], capture_output=True, text=True).stdout
    if f"GitVersion:    v{COSIGN_VERSION}" not in out.splitlines():
        raise AssertionError(f"cosign on PATH is not v{COSIGN_VERSION}")
    return path


class SignPolicyBundleTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.cosign = real_cosign()
        cls.keys = Path(tempfile.mkdtemp(prefix="p5-bundle-keys-"))
        env = dict(os.environ, COSIGN_PASSWORD="")
        subprocess.run([cls.cosign, "generate-key-pair", "--output-key-prefix", "bundle"], cwd=cls.keys, env=env,
                       check=True, capture_output=True)
        cls.private = (cls.keys / "bundle.key").read_text()
        cls.public = cls.keys / "bundle.pub"

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.keys, ignore_errors=True)

    def setUp(self):
        self.work = Path(tempfile.mkdtemp(prefix="p5-bundle-"))
        self.addCleanup(shutil.rmtree, self.work, True)
        self.archive = self.work / "policy.tar.zst"
        self.archive.write_bytes(b"\x28\xb5\x2f\xfd fixture policy archive")
        self.out = self.work / "out"

    def args(self, **over):
        base = {"--tenant-id": TENANT, "--bundle-id": BUNDLE, "--version": "4", "--archive": str(self.archive),
                "--not-before": "2026-09-01T00:00:00Z", "--expires-at": "2026-10-01T00:00:00Z",
                "--key": "env://COSIGN_PRIVATE_KEY", "--out": str(self.out)}
        base.update(over)
        argv = []
        for k, v in base.items():
            if v is not None:
                argv += [k, v]
        return argv

    def run_script(self, argv, entitlements=("agp.hybrid", "agp.tools"), paths=("governance/tools.rego",), path_env=None,
                   key_env=True):
        for e in entitlements:
            argv += ["--entitlement", e]
        for p in paths:
            argv += ["--policy-path", p]
        env = dict(os.environ, COSIGN_PASSWORD="")
        env.pop("COSIGN_PRIVATE_KEY", None)
        if key_env:
            env["COSIGN_PRIVATE_KEY"] = self.private
        if path_env is not None:
            env["PATH"] = path_env
        return subprocess.run(["bash", str(SCRIPT), *argv], capture_output=True, text=True, env=env)

    def outputs(self):
        return sorted(p.relative_to(self.out).as_posix() for p in self.out.rglob("*") if p.is_file()) if self.out.exists() else []

    def fake_cosign(self, body: str) -> str:
        bindir = self.work / "fakebin"
        bindir.mkdir(exist_ok=True)
        fake = bindir / "cosign"
        fake.write_text("#!/usr/bin/env bash\n" + body)
        fake.chmod(fake.stat().st_mode | stat.S_IEXEC)
        # Keep bash, coreutils and python; drop the directory that holds the real cosign.
        real_dir = str(Path(self.cosign).parent)
        rest = [d for d in os.environ.get("PATH", "").split(os.pathsep) if d and d != real_dir]
        return os.pathsep.join([str(bindir), *rest])

    def test_signs_canonical_manifest_verified_by_cosign(self):
        res = self.run_script(self.args(**{"--public-key": str(self.public)}))
        self.assertEqual(res.returncode, 0, res.stderr)
        prefix = f"bundles/{TENANT}/{BUNDLE}/4"
        self.assertEqual(self.outputs(), [f"{prefix}.json", f"{prefix}.json.sig", f"{prefix}.tar.zst"])
        manifest = (self.out / f"{prefix}.json").read_bytes()
        digest = hashlib.sha256(self.archive.read_bytes()).hexdigest()
        expected = json.dumps({"tenant_id": TENANT, "bundle_id": BUNDLE, "version": 4, "digest": "sha256:" + digest,
                               "not_before": "2026-09-01T00:00:00Z", "expires_at": "2026-10-01T00:00:00Z",
                               "entitlements": ["agp.hybrid", "agp.tools"], "policy_paths": ["governance/tools.rego"]},
                              separators=(",", ":")).encode()
        # Byte-identical to internal/shared/bundle PolicyBundleV1.Canonical (compact, fixed order).
        self.assertEqual(manifest, expected)
        self.assertEqual((self.out / f"{prefix}.tar.zst").read_bytes(), self.archive.read_bytes())
        sig = (self.out / f"{prefix}.json.sig").read_text().strip()
        self.assertRegex(sig, r"^[A-Za-z0-9+/]+=*$")
        verify = subprocess.run([self.cosign, "verify-blob", "--key", str(self.public), "--signature", f"{prefix}.json.sig",
                                 "--insecure-ignore-tlog=true", f"{prefix}.json"], cwd=self.out, capture_output=True, text=True)
        self.assertIn("Verified OK", verify.stdout + verify.stderr)
        # Tampering with the manifest breaks the signature (bad signature -> deny).
        (self.out / f"{prefix}.json").write_bytes(manifest.replace(b'"version":4', b'"version":5'))
        tampered = subprocess.run([self.cosign, "verify-blob", "--key", str(self.public), "--signature", f"{prefix}.json.sig",
                                   "--insecure-ignore-tlog=true", f"{prefix}.json"], cwd=self.out, capture_output=True, text=True)
        self.assertNotEqual(tampered.returncode, 0)
        # Existing outputs are never overwritten.
        again = self.run_script(self.args())
        self.assertEqual(again.returncode, 2)
        self.assertIn("refusing to overwrite", again.stderr)

    def test_wrong_public_key_fails_and_leaves_nothing(self):
        other = self.work / "other"
        other.mkdir()
        subprocess.run([self.cosign, "generate-key-pair", "--output-key-prefix", "o"], cwd=other,
                       env=dict(os.environ, COSIGN_PASSWORD=""), check=True, capture_output=True)
        res = self.run_script(self.args(**{"--public-key": str(other / "o.pub")}))
        self.assertEqual(res.returncode, 4, res.stderr)
        self.assertEqual(self.outputs(), [])

    def test_only_cosign_3_1_3_may_sign(self):
        for name, body in {
            "older cosign": 'if [[ "$1" == version ]]; then echo "GitVersion:    v3.1.2"; exit 0; fi\necho SIGNED >&2; exit 0\n',
            "newer cosign": 'if [[ "$1" == version ]]; then echo "GitVersion:    v3.1.30"; exit 0; fi\nexit 0\n',
            "version in another field": 'if [[ "$1" == version ]]; then echo "GitCommit:    v3.1.3"; exit 0; fi\nexit 0\n',
        }.items():
            with self.subTest(name):
                res = self.run_script(self.args(), path_env=self.fake_cosign(body))
                self.assertEqual(res.returncode, 3, res.stderr)
                self.assertIn(f"v{COSIGN_VERSION}", res.stderr)
                self.assertEqual(self.outputs(), [])
        with self.subTest("no cosign"):
            empty = self.work / "empty"
            empty.mkdir(exist_ok=True)
            real_dir = str(Path(self.cosign).parent)
            rest = [d for d in os.environ.get("PATH", "").split(os.pathsep) if d and d != real_dir and not (Path(d) / "cosign").exists()]
            res = self.run_script(self.args(), path_env=os.pathsep.join([str(empty), *rest]))
            self.assertEqual(res.returncode, 3, res.stderr)
            self.assertEqual(self.outputs(), [])

    def test_script_invokes_no_other_signing_cli(self):
        text = SCRIPT.read_text()
        code = "\n".join(line for line in text.splitlines() if not line.lstrip().startswith("#"))
        for tool in ("openssl", "gpg", "minisign", "signify", "ssh-keygen", "notation", "sigstore-python", "age "):
            self.assertNotIn(tool, code, f"{tool} invoked by the signing script")
        self.assertEqual(re.findall(r'COSIGN_VERSION="([^"]+)"', text), [COSIGN_VERSION])
        self.assertIn("cosign sign-blob", code)

    def test_rejects_invalid_inputs_before_signing(self):
        cases = {
            "file key reference": (self.args(**{"--key": str(self.keys / "bundle.key")}), {}),
            "k8s key reference": (self.args(**{"--key": "k8s://ns/secret"}), {}),
            "empty key env": (self.args(), {"key_env": False}),
            "tenant not uuidv7": (self.args(**{"--tenant-id": TENANT.replace("-7d4e-", "-4d4e-")}), {}),
            "uppercase bundle id": (self.args(**{"--bundle-id": BUNDLE.upper()}), {}),
            "version zero": (self.args(**{"--version": "0"}), {}),
            "version leading zero": (self.args(**{"--version": "04"}), {}),
            "fractional seconds": (self.args(**{"--not-before": "2026-09-01T00:00:00.5Z"}), {}),
            "offset timestamp": (self.args(**{"--expires-at": "2026-10-01T00:00:00+00:00"}), {}),
            "expires before not_before": (self.args(**{"--expires-at": "2026-08-01T00:00:00Z"}), {}),
            "expires equals not_before": (self.args(**{"--expires-at": "2026-09-01T00:00:00Z"}), {}),
            "missing archive": (self.args(**{"--archive": str(self.work / "absent")}), {}),
            "no entitlements": (self.args(), {"entitlements": ()}),
            "duplicate entitlement": (self.args(), {"entitlements": ("agp.hybrid", "agp.hybrid")}),
            "bad entitlement": (self.args(), {"entitlements": ('agp.hybrid","x',)}),
            "traversal policy path": (self.args(), {"paths": ("governance/../secrets.rego",)}),
            "absolute policy path": (self.args(), {"paths": ("/etc/passwd",)}),
            "json injection in path": (self.args(), {"paths": ('a"],"x":["b',)}),
            "unknown flag": (self.args() + ["--force", "1"], {}),
        }
        for name, (argv, kw) in cases.items():
            with self.subTest(name):
                res = self.run_script(list(argv), **kw)
                self.assertEqual(res.returncode, 2, f"{name}: {res.returncode} {res.stderr}")
                self.assertEqual(self.outputs(), [])
                if name.endswith("key reference"):
                    self.assertIn("must be an env:// reference", res.stderr)


if __name__ == "__main__":
    unittest.main(verbosity=2)
