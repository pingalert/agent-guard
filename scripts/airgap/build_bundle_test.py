"""Tests for scripts/airgap/build_bundle.sh and the offline verify step of
scripts/airgap/kind_offline_install.sh.

Hermetic: each test copies the scripts, deploy/images.lock, deploy/toolchain.toml and the
chart into a temporary repository and puts stub docker/syft/cosign executables first on PATH.
The cosign stub binds a "signature" to sha256(blob) so tampering is detected exactly as with
real verify-blob; real Cosign/Syft/Docker runs are covered by the Go integration test.

Run: python3 scripts/airgap/build_bundle_test.py
"""

import hashlib
import json
import os
import re
import shutil
import subprocess
import tarfile
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
VALKEY = "docker.io/valkey/valkey:9.1.2@sha256:c123e3715db63d06d4ad6964884037aa0d5d4d703939b9929954112889708e1d"
KIND_NODE = "kindest/node:v1.37.0@sha256:a1ed56cfb0e7b93589bdf97c8cd566405a265939e3620fc4f5de89adff580ae5"

DOCKER_STUB = r'''#!/usr/bin/env python3
import io, json, os, sys, tarfile
a = sys.argv[1:]
if a[:2] == ["image", "inspect"]:
    sys.exit(0)
if a[0] == "save":
    ref, out = a[1], a[a.index("-o") + 1]
    digest = os.environ.get("STUB_SAVED_DIGEST") or ref.rpartition("@")[2]
    index = {"schemaVersion": 2, "mediaType": "application/vnd.oci.image.index.v1+json",
             "manifests": [{"mediaType": "application/vnd.oci.image.index.v1+json", "digest": digest, "size": 1216}]}
    with tarfile.open(out, "w") as t:
        for name, body in (("oci-layout", b'{"imageLayoutVersion":"1.0.0"}'), ("index.json", json.dumps(index).encode()),
                           ("manifest.json", b"[]")):
            info = tarfile.TarInfo(name); info.size = len(body); info.mtime = 0
            t.addfile(info, io.BytesIO(body))
    sys.exit(0)
sys.exit("docker stub: unexpected " + " ".join(a))
'''

SYFT_STUB = r'''#!/usr/bin/env python3
import json, os, sys
a = sys.argv[1:]
if a == ["version"]:
    print("Application:   syft\nVersion:       " + os.environ.get("STUB_SYFT_VERSION", "1.52.0")); sys.exit(0)
if a[0] == "scan":
    dest = a[a.index("-o") + 1].split("=", 1)[1]
    json.dump({"spdxVersion": "SPDX-2.3", "packages": [{"licenseDeclared": "BSD-3-Clause"}, {"licenseConcluded": "NOASSERTION"},
               {"licenseDeclared": "MIT", "licenseConcluded": "MIT"}]}, open(dest, "w"))
    sys.exit(0)
sys.exit("syft stub: unexpected")
'''

COSIGN_STUB = r'''#!/usr/bin/env python3
import base64, hashlib, os, sys
a = sys.argv[1:]
def sig(blob): return base64.b64encode(hashlib.sha256(open(blob, "rb").read()).digest()).decode()
if a == ["version"]:
    print("GitVersion:    v" + os.environ.get("STUB_COSIGN_VERSION", "3.1.3")); sys.exit(0)
if a[0] == "sign-blob":
    out = a[a.index("--output-signature") + 1]
    open(out, "w").write(sig(a[-1])); sys.exit(0)
if a[0] == "verify-blob":
    s = open(a[a.index("--signature") + 1]).read().strip()
    if os.environ.get("STUB_REJECT_ALL") or s != sig(a[-1]):
        print("Error: invalid signature"); sys.exit(1)
    print("Verified OK"); sys.exit(0)
sys.exit("cosign stub: unexpected")
'''


def sha(path):
    return "sha256:" + hashlib.sha256(Path(path).read_bytes()).hexdigest()


def stub_sig(path):
    import base64
    return base64.b64encode(hashlib.sha256(Path(path).read_bytes()).digest()).decode()


class BundleBase(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="p6-airgap-test-"))
        self.addCleanup(shutil.rmtree, self.tmp)
        self.repo = self.tmp / "repo"
        for rel in ("scripts/airgap/build_bundle.sh", "scripts/airgap/kind_offline_install.sh", "deploy/images.lock",
                    "deploy/toolchain.toml"):
            (self.repo / rel).parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(ROOT / rel, self.repo / rel)
        shutil.copytree(ROOT / "deploy/helm/platform", self.repo / "deploy/helm/platform")
        self.bin = self.tmp / "bin"
        self.bin.mkdir()
        for name, body in (("docker", DOCKER_STUB), ("syft", SYFT_STUB), ("cosign", COSIGN_STUB)):
            (self.bin / name).write_text(body)
            (self.bin / name).chmod(0o755)
        self.env = dict(os.environ, PATH=f"{self.bin}:{os.environ['PATH']}")
        for k in ("STUB_SAVED_DIGEST", "STUB_SYFT_VERSION", "STUB_COSIGN_VERSION", "STUB_REJECT_ALL"):
            self.env.pop(k, None)

    def build(self, *args, env=None, check=True):
        p = subprocess.run(["bash", str(self.repo / "scripts/airgap/build_bundle.sh"), *args], capture_output=True, text=True,
                           env=env or self.env)
        if check and p.returncode != 0:
            self.fail(f"build_bundle.sh {args} exit {p.returncode}: {p.stderr}")
        return p

    def full_build(self, out, version="1", extra=(), env=None, check=True):
        return self.build("--out", str(out), "--version", version, "--signing-key", str(self.tmp / "release.key"),
                          "--image", "Valkey", "--created-at", "2026-10-01T00:00:00Z", *extra, env=env, check=check)

    def make_pack(self, directory, tamper=False):
        directory.mkdir()
        archive = directory / "platform-authz-1.tar.zst"
        archive.write_bytes(b"policy archive")
        manifest = {"tenant_id": "01890a5d-ac96-774b-bcce-b302099a8057", "bundle_id": "01890a5d-ac96-774b-bcce-b302099a8058",
                    "version": 1, "digest": sha(archive), "not_before": "2026-01-01T00:00:00Z", "expires_at": "2099-01-01T00:00:00Z",
                    "entitlements": ["agp.core"], "policy_paths": ["authz.rego"]}
        (directory / "platform-authz-1.json").write_text(json.dumps(manifest, separators=(",", ":")))
        (directory / "platform-authz-1.json.sig").write_text("tampered" if tamper else stub_sig(directory / "platform-authz-1.json"))
        return directory


class DryRunTest(BundleBase):
    def test_dry_run_plan_is_every_lock_pin_with_cosign_and_syft_only(self):
        plan_raw = self.build("--dry-run").stdout
        plan = json.loads(plan_raw)
        self.assertEqual(plan_raw, json.dumps(plan, separators=(",", ":")) + "\n", "plan must be canonical compact JSON")
        lock = [line.rpartition(" ") for line in (ROOT / "deploy/images.lock").read_text().splitlines()
                if line.strip() and not line.startswith("#")]
        self.assertEqual([{"name": n, "ref": r} for n, _, r in lock], plan["images"])
        self.assertEqual({"cosign": "3.1.3", "syft": "1.52.0"}, plan["tools"])
        self.assertEqual(sha(ROOT / "deploy/images.lock"), plan["images_lock_sha256"])
        self.assertEqual(sha(ROOT / "deploy/toolchain.toml"), plan["version_contract_sha256"])
        self.assertNotIn("minio", plan_raw.lower())

    def test_image_subset_and_unknown_image(self):
        plan = json.loads(self.build("--dry-run", "--image", "Valkey").stdout)
        self.assertEqual([{"name": "Valkey", "ref": VALKEY}], plan["images"])
        p = self.build("--dry-run", "--image", "Grype scanner", check=False)
        self.assertEqual(2, p.returncode)
        self.assertIn("not pinned in deploy/images.lock", p.stderr)

    def test_minio_pin_is_refused(self):
        with open(self.repo / "deploy/images.lock", "a") as f:
            f.write("MinIO docker.io/minio/minio:RELEASE.2025-09-07T16-13-09Z@sha256:" + "0" * 64 + "\n")
        p = self.build("--dry-run", check=False)
        self.assertEqual(2, p.returncode)
        self.assertIn("MinIO (AGPL", p.stderr)

    def test_invented_or_changed_tool_pin_is_refused(self):
        contract = self.repo / "deploy/toolchain.toml"
        text = contract.read_text()
        for old, new in (('"Cosign" = "3.1.3"', '"Cosign" = "3.1.4"'), ('"Syft" = "1.52.0"', '"Syft" = "1.53.0"')):
            contract.write_text(text.replace(old, new, 1))
            p = self.build("--dry-run", check=False)
            self.assertEqual(2, p.returncode, old)
            self.assertIn("version contract must pin Cosign 3.1.3 and Syft 1.52.0", p.stderr)
        contract.write_text(text)

    def test_unpinned_lock_line_is_refused(self):
        with open(self.repo / "deploy/images.lock", "a") as f:
            f.write("Scanner docker.io/anchore/grype:latest\n")
        self.assertEqual(2, self.build("--dry-run", check=False).returncode)

    def test_kind_node_pin_in_installer_matches_lock(self):
        script = (ROOT / "scripts/airgap/kind_offline_install.sh").read_text()
        self.assertIn(f'KIND_NODE="{KIND_NODE}"', script)
        self.assertIn(f"kind node image {KIND_NODE}\n", (ROOT / "deploy/images.lock").read_text())


class BuildTest(BundleBase):
    def test_build_writes_signed_manifest_bound_to_every_file(self):
        out = self.tmp / "bundle-v1"
        packs = self.make_pack(self.tmp / "packs")
        self.full_build(out, extra=("--pack-dir", str(packs), "--pack-key", str(self.tmp / "pack.pub")))
        raw = (out / "bundle-manifest.json").read_bytes()
        m = json.loads(raw)
        self.assertEqual(raw, json.dumps(m, separators=(",", ":")).encode())
        self.assertEqual(["schema", "version", "created_at", "images", "packs", "chart", "images_lock", "version_contract",
                          "licenses", "tools"], list(m))
        self.assertEqual({"cosign": "3.1.3", "syft": "1.52.0"}, m["tools"])
        self.assertEqual("contract/toolchain.toml", m["version_contract"]["path"])
        self.assertEqual((ROOT / "deploy/toolchain.toml").read_bytes(), (out / "contract/toolchain.toml").read_bytes())
        self.assertEqual(stub_sig(out / "bundle-manifest.json"), (out / "bundle-manifest.json.sig").read_text())
        refs = [m["chart"], m["images_lock"], m["version_contract"], m["licenses"]]
        refs += [r for i in m["images"] for r in (i["archive"], i["sbom"])]
        refs += [r for p in m["packs"] for r in (p["manifest"], p["signature"], p["archive"])]
        self.assertEqual(9, len(refs))
        for r in refs:
            self.assertEqual(sha(out / r["path"]), r["sha256"], r["path"])
        with tarfile.open(out / "images/valkey.tar") as t:
            index = json.load(t.extractfile("index.json"))
        names = sorted(d["annotations"]["io.containerd.image.name"] for d in index["manifests"])
        self.assertEqual(["docker.io/valkey/valkey:9.1.2", "docker.io/valkey/valkey@" + VALKEY.rpartition("@")[2]], names)
        self.assertTrue(all(d["digest"] == VALKEY.rpartition("@")[2] for d in index["manifests"]))
        lic = json.loads((out / "licenses/third-party.json").read_text())
        self.assertEqual([{"name": "Valkey", "ref": VALKEY, "licenses": ["BSD-3-Clause", "MIT"]}], lic["images"])
        with tarfile.open(out / "chart/platform.tgz") as t:
            self.assertIn("platform/values-airgap.yaml", t.getnames())
            self.assertIn("platform/templates/airgap-networkpolicy.yaml", t.getnames())
        self.assertTrue((self.tmp / "bundle-v1.tar").is_file())

    def test_build_is_deterministic(self):
        a, b = self.tmp / "a" / "bundle", self.tmp / "b" / "bundle"
        a.parent.mkdir(); b.parent.mkdir()
        self.full_build(a)
        self.full_build(b)
        self.assertEqual(sha(a.with_name("bundle.tar")), sha(b.with_name("bundle.tar")))

    def test_saved_archive_for_another_digest_is_refused(self):
        env = dict(self.env, STUB_SAVED_DIGEST="sha256:" + "d" * 64)
        p = self.full_build(self.tmp / "bundle", env=env, check=False)
        self.assertEqual(1, p.returncode)
        self.assertIn("does not target the pinned digest", p.stderr)

    def test_wrong_tool_versions_are_refused(self):
        for key, value in (("STUB_SYFT_VERSION", "1.53.0"), ("STUB_COSIGN_VERSION", "3.1.4")):
            p = self.full_build(self.tmp / f"bundle-{key}", env=dict(self.env, **{key: value}), check=False)
            self.assertEqual(2, p.returncode, key)
            self.assertFalse((self.tmp / f"bundle-{key}").exists())

    def test_unsigned_policy_pack_is_refused(self):
        packs = self.make_pack(self.tmp / "packs", tamper=True)
        p = self.full_build(self.tmp / "bundle", extra=("--pack-dir", str(packs), "--pack-key", str(self.tmp / "pack.pub")), check=False)
        self.assertEqual(1, p.returncode)
        self.assertIn("rejected the P5 signature", p.stderr)

    def test_output_inside_repository_or_existing_is_refused(self):
        p = self.full_build(self.repo / "bundle", check=False)
        self.assertEqual(2, p.returncode)
        self.assertIn("outside the repository", p.stderr)
        (self.tmp / "exists").mkdir()
        p = self.full_build(self.tmp / "exists", check=False)
        self.assertEqual(2, p.returncode)
        self.assertIn("never overwritten", p.stderr)

    def test_usage_errors(self):
        for args in (["--out", str(self.tmp / "x")], ["--dry-run", "--version", "1"], ["--bogus"],
                     ["--out", str(self.tmp / "x"), "--version", "0", "--signing-key", "k"]):
            self.assertEqual(2, self.build(*args, check=False).returncode, args)


class InstallerVerifyTest(BundleBase):
    """kind_offline_install.sh verify: the installer's offline deny path."""

    def setUp(self):
        super().setUp()
        self.out = self.tmp / "bundle-v1"
        self.packs = self.make_pack(self.tmp / "packs")
        self.full_build(self.out, extra=("--pack-dir", str(self.packs), "--pack-key", str(self.tmp / "pack.pub")))
        self.license = self.tmp / "license.json"
        self.write_license()

    def write_license(self, **over):
        lic = {"issuer": "licensing.agent-guard.example", "not_before": "2026-01-01T00:00:00Z", "expires_at": "2099-01-01T00:00:00Z",
               "sku": "airgap", "digest": sha(self.out / "bundle-manifest.json")}
        lic.update(over)
        self.license.write_text(json.dumps(lic, separators=(",", ":")))
        Path(str(self.license) + ".sig").write_text(stub_sig(self.license))

    def verify(self, env=None):
        return subprocess.run(["bash", str(self.repo / "scripts/airgap/kind_offline_install.sh"), "verify", "--bundle", str(self.out),
                               "--license", str(self.license), "--license-sig", str(self.license) + ".sig",
                               "--bundle-key", "bundle.pub", "--license-key", "license.pub", "--pack-key", "pack.pub"],
                              capture_output=True, text=True, env=env or self.env)

    def test_valid_bundle_and_license_verify(self):
        p = self.verify()
        self.assertEqual(0, p.returncode, p.stderr)
        self.assertIn("verified bundle version 1: 1 images, 1 packs", p.stdout)

    def test_expired_license_is_denied(self):
        self.write_license(not_before="2025-01-01T00:00:00Z", expires_at="2026-01-01T00:00:00Z")
        p = self.verify()
        self.assertEqual(1, p.returncode)
        self.assertIn("license outside its validity window", p.stderr)

    def test_hybrid_license_is_denied(self):
        self.write_license(sku="hybrid")
        self.assertIn("license SKU is not airgap", self.verify().stderr)

    def test_license_for_another_bundle_is_denied(self):
        self.write_license(digest="sha256:" + "a" * 64)
        self.assertIn("license does not cover this bundle", self.verify().stderr)

    def test_non_canonical_license_is_denied(self):
        self.license.write_text(self.license.read_text().replace('"sku":"airgap"', '"sku":"hybrid","sku":"airgap"'))
        Path(str(self.license) + ".sig").write_text(stub_sig(self.license))
        self.assertEqual(1, self.verify().returncode)

    def test_tampered_file_is_denied(self):
        with open(self.out / "sboms/valkey.spdx.json", "a") as f:
            f.write(" ")
        p = self.verify()
        self.assertEqual(1, p.returncode)
        self.assertIn("sboms/valkey.spdx.json does not match the signed manifest", p.stderr)

    def test_bad_signatures_are_denied(self):
        (self.out / "bundle-manifest.json.sig").write_text("forged")
        self.assertIn("bundle-manifest.json signature does not verify", self.verify().stderr)
        self.out.joinpath("bundle-manifest.json.sig").write_text(stub_sig(self.out / "bundle-manifest.json"))
        Path(str(self.license) + ".sig").write_text("forged")
        self.assertIn("license.json signature does not verify", self.verify().stderr)

    def test_unsigned_pack_in_bundle_is_denied(self):
        (self.out / "packs/platform-authz-1.json.sig").write_text("forged")
        # The manifest pins the pack signature's sha256, so the content check denies first.
        self.assertEqual(1, self.verify().returncode)

    def test_wrong_cosign_is_blocked(self):
        p = self.verify(env=dict(self.env, STUB_COSIGN_VERSION="2.6.0"))
        self.assertEqual(3, p.returncode)
        self.assertIn("cosign v3.1.3 is required", p.stderr)

    def test_cluster_name_is_constrained(self):
        p = subprocess.run(["bash", str(self.repo / "scripts/airgap/kind_offline_install.sh"), "delete", "--name", "kind",
                            "--kubeconfig", "/dev/null"], capture_output=True, text=True, env=self.env)
        self.assertEqual(2, p.returncode)
        self.assertTrue(re.search(r"p6-airgap-", p.stderr))


class InstallerTypeChecksTest(InstallerVerifyTest):
    """The shell verify applies the Go verifier's type checks."""

    def resign(self, mutate):
        m = json.loads((self.out / "bundle-manifest.json").read_bytes())
        mutate(m)
        (self.out / "bundle-manifest.json").write_bytes(json.dumps(m, separators=(",", ":")).encode())
        (self.out / "bundle-manifest.json.sig").write_text(stub_sig(self.out / "bundle-manifest.json"))
        self.write_license()

    def test_non_integer_or_out_of_range_version_is_denied(self):
        for bad in ("BASH_VERSINFO[0]+100", "2", 0, -1, True, 1.5, 10 ** 10):
            def mutate(m, bad=bad):
                m["version"] = bad
            self.resign(mutate)
            p = self.verify()
            self.assertEqual(1, p.returncode, f"version {bad!r} accepted: {p.stdout}")
            self.assertIn("version", p.stderr)

    def test_offset_or_fractional_license_timestamp_is_denied(self):
        for over in ({"expires_at": "2099-01-01T01:00:00+01:00"}, {"not_before": "2026-01-01T00:00:00.5Z"},
                     {"expires_at": "2099-01-01 00:00:00Z"}):
            self.write_license(**over)
            self.assertEqual(1, self.verify().returncode, over)

    def test_non_string_or_malformed_license_fields_are_denied(self):
        for over in ({"issuer": "a b"}, {"issuer": 7}, {"digest": "sha256:ABC"}, {"sku": ["airgap"]}):
            self.write_license(**over)
            self.assertEqual(1, self.verify().returncode, over)

    def test_offset_created_at_is_denied(self):
        self.resign(lambda m: m.__setitem__("created_at", "2026-10-01T00:00:00+00:00"))
        self.assertEqual(1, self.verify().returncode)

    def test_zero_pack_bundle_is_denied(self):
        self.resign(lambda m: m.__setitem__("packs", []))
        p = self.verify()
        self.assertEqual(1, p.returncode)
        self.assertIn("at least one signed policy pack", p.stderr)

    def test_pack_signature_is_checked_against_the_manifest_listed_pack(self):
        # the listed pack manifest is unsigned, but the listed signature's sibling file
        # (platform-authz-1.json) is validly signed. The Go verifier checks the signature against
        # the listed manifest; so must the shell verify.
        forged = json.loads((self.out / "packs/platform-authz-1.json").read_bytes())
        forged["entitlements"] = ["agp.core", "agp.everything"]
        (self.out / "packs/forged.json").write_text(json.dumps(forged, separators=(",", ":")))

        def mutate(m):
            m["packs"][0]["manifest"] = {"path": "packs/forged.json", "sha256": sha(self.out / "packs/forged.json")}
        self.resign(mutate)
        p = self.verify()
        self.assertEqual(1, p.returncode, p.stdout + p.stderr)
        self.assertIn("policy pack packs/forged.json signature does not verify", p.stderr)

    def test_pack_signature_for_another_listed_name_verifies_when_it_signs_the_listed_manifest(self):
        # The pairing comes from the manifest, not from file names: a signature file whose name is
        # unrelated to the pack manifest still verifies when it signs exactly that manifest.
        os.rename(self.out / "packs/platform-authz-1.json.sig", self.out / "packs/authz-signature.sig")

        def mutate(m):
            m["packs"][0]["signature"] = {"path": "packs/authz-signature.sig", "sha256": sha(self.out / "packs/authz-signature.sig")}
        self.resign(mutate)
        p = self.verify()
        self.assertEqual(0, p.returncode, p.stderr)

    def test_symlinked_bundle_directory_is_denied(self):
        real = self.tmp / "sboms-elsewhere"
        (self.out / "sboms").rename(real)
        (self.out / "sboms").symlink_to(real)
        p = self.verify()
        self.assertEqual(1, p.returncode)
        self.assertIn("symlink", p.stderr)


EGRESS_DOCKER_STUB = r'''#!/usr/bin/env python3
# docker stub for cut-egress: `inspect` answers the node addresses; `exec NODE sh -ec SCRIPT` runs
# SCRIPT locally with iptables/ip6tables stubs that log each call; /proc/net/if_inet6 is swapped
# for a test path so both the IPv6 and the no-IPv6 node can be exercised on any host.
import os, subprocess, sys
a = sys.argv[1:]
if a[0] == "inspect":
    fmt = a[a.index("--format") + 1]
    print(os.environ.get("STUB_IP6", "") if "GlobalIPv6Address" in fmt else "172.18.0.2"); sys.exit(0)
if a[0] == "exec":
    cmd = a[2:]
    if cmd[:2] == ["sh", "-ec"]:
        cmd = ["sh", "-ec", cmd[2].replace("/proc/net/if_inet6", os.environ["STUB_INET6"])]
    sys.exit(subprocess.run(cmd).returncode)
sys.exit("docker stub: unexpected " + " ".join(a))
'''

TABLES_STUB = r'''#!/usr/bin/env python3
import os, sys
open(os.environ["STUB_LOG"], "a").write(os.path.basename(sys.argv[0]) + " " + " ".join(sys.argv[1:]) + "\n")
sys.exit(1 if os.path.basename(sys.argv[0]) in os.environ.get("STUB_FAIL", "").split(",") else 0)
'''


class CutEgressTest(BundleBase):
    """cut-egress installs the IPv6 chain next to the IPv4 one."""

    def setUp(self):
        super().setUp()
        (self.bin / "docker").write_text(EGRESS_DOCKER_STUB)
        for name in ("iptables", "ip6tables"):
            (self.bin / name).write_text(TABLES_STUB)
            (self.bin / name).chmod(0o755)
        self.log = self.tmp / "calls.log"
        self.log.write_text("")
        self.inet6 = self.tmp / "if_inet6"
        self.inet6.write_text("")
        self.env = dict(self.env, STUB_LOG=str(self.log), STUB_INET6=str(self.inet6))

    def cut(self, **env):
        return subprocess.run(["bash", str(self.repo / "scripts/airgap/kind_offline_install.sh"), "cut-egress", "--name", "p6-airgap-qa"],
                              capture_output=True, text=True, env=dict(self.env, **env))

    def calls(self, tool):
        return [line.split(" ", 1)[1] for line in self.log.read_text().splitlines() if line.split(" ", 1)[0] == tool]

    def test_ipv6_chain_rejects_all_but_established_loopback_and_node(self):
        p = self.cut(STUB_IP6="fc00:f853:ccd:e793::2")
        self.assertEqual(0, p.returncode, p.stderr)
        v6 = self.calls("ip6tables")
        self.assertEqual(["-N AIRGAP-EGRESS",
                          "-A AIRGAP-EGRESS -m conntrack --ctstate ESTABLISHED,RELATED -j RETURN",
                          "-A AIRGAP-EGRESS -o lo -j RETURN",
                          "-A AIRGAP-EGRESS -d ::1/128 -j RETURN",
                          "-A AIRGAP-EGRESS -d fc00:f853:ccd:e793::2/128 -j RETURN",
                          "-A AIRGAP-EGRESS -j REJECT",
                          "-I OUTPUT 1 -j AIRGAP-EGRESS",
                          "-I FORWARD 1 -j AIRGAP-EGRESS",
                          "-S AIRGAP-EGRESS"], v6)
        v4 = self.calls("iptables")
        self.assertIn("-A AIRGAP-EGRESS -j REJECT", v4)
        self.assertIn("-I OUTPUT 1 -j AIRGAP-EGRESS", v4)

    def test_ipv6_chain_without_a_node_ipv6_address(self):
        p = self.cut()
        self.assertEqual(0, p.returncode, p.stderr)
        v6 = self.calls("ip6tables")
        self.assertEqual(["-d ::1/128"], [c.split("AIRGAP-EGRESS ", 1)[1].removesuffix(" -j RETURN") for c in v6 if " -d " in c])
        self.assertIn("-A AIRGAP-EGRESS -j REJECT", v6)

    def test_ip6tables_failure_fails_the_step(self):
        p = self.cut(STUB_FAIL="ip6tables")
        self.assertEqual(1, p.returncode)
        self.assertIn("could not install the IPv6 egress rules", p.stderr)

    def test_node_without_ipv6_stack_is_not_an_error(self):
        self.inet6.unlink()
        p = self.cut()
        self.assertEqual(0, p.returncode, p.stderr)
        self.assertEqual([], self.calls("ip6tables"))
        self.assertIn("no IPv6 stack on the node", p.stdout)

    def test_malformed_node_ipv6_address_is_refused(self):
        p = self.cut(STUB_IP6="fc00::2; touch /tmp/x")
        self.assertEqual(1, p.returncode)
        self.assertIn("could not read the node IPv6 address", p.stderr)
        self.assertEqual([], self.calls("ip6tables"))


STUB_KUBECTL = r'''#!/usr/bin/env python3
import os, sys
a = sys.argv[1:]
open(os.environ["STUB_LOG"], "a").write("kubectl " + " ".join(a) + "\n")
if "get" in a and "configmap" in a:
    v = os.environ.get("STUB_INSTALLED", "")
    if not v:
        sys.exit(1)
    print(v); sys.exit(0)
if "apply" in a:
    sys.stdin.read()
sys.exit(0)
'''

STUB_HELM = r'''#!/usr/bin/env python3
import os, sys
open(os.environ["STUB_LOG"], "a").write("helm " + " ".join(sys.argv[1:]) + "\n")
'''


class InstallerUpgradeTest(BundleBase):
    """Upgrade never evaluates manifest data as shell arithmetic, is bound to a verified
    bundle, and a refused upgrade exits non-zero under bash 5 and macOS /bin/bash 3.2."""

    def setUp(self):
        super().setUp()
        for name, body in (("kubectl", STUB_KUBECTL), ("helm", STUB_HELM)):
            (self.bin / name).write_text(body)
            (self.bin / name).chmod(0o755)
        self.log = self.tmp / "calls.log"
        self.log.write_text("")
        self.pwned = self.tmp / "PWNED"
        self.env = dict(self.env, STUB_LOG=str(self.log), STUB_INSTALLED="1")

    def upgrade(self, bundle, shell="bash", extra=()):
        return subprocess.run([shell, str(self.repo / "scripts/airgap/kind_offline_install.sh"), "upgrade", "--name", "p6-airgap-qa",
                               "--kubeconfig", "/dev/null", "--bundle", str(bundle), "--namespace", "ns", *extra],
                              capture_output=True, text=True, env=self.env)

    def qa_repro_bundle(self, version):
        bundle = self.tmp / "evil"
        (bundle / "chart").mkdir(parents=True)
        shutil.copy2(self.repo / "deploy/helm/platform/values-airgap.yaml", self.tmp / "values-airgap.yaml")
        with tarfile.open(bundle / "chart/platform.tgz", "w:gz") as t:
            t.add(self.tmp / "values-airgap.yaml", arcname="platform/values-airgap.yaml")
        (bundle / "bundle-manifest.json").write_text(json.dumps({"version": version}))
        return bundle

    def assert_not_executed(self, p):
        self.assertNotEqual(0, p.returncode, p.stdout + p.stderr)
        self.assertFalse(self.pwned.exists(), "manifest data was executed by the shell")
        self.assertNotIn("helm upgrade", self.log.read_text())

    def test_qa_repro_injection_is_refused_without_execution(self):
        bundle = self.qa_repro_bundle(f"BASH_VERSINFO[$(touch {self.pwned})]")
        for shell in ("bash", "/bin/bash"):
            self.assert_not_executed(self.upgrade(bundle, shell))

    def test_qa_repro_downgrade_and_unbound_are_refused(self):
        for version in ("BASH_VERSINFO[0]+100", "a[0]"):
            bundle = self.qa_repro_bundle(version)
            for shell in ("bash", "/bin/bash"):
                self.assert_not_executed(self.upgrade(bundle, shell))
            shutil.rmtree(bundle)

    def signed_bundle(self, version):
        out = self.tmp / f"bundle-v{version}"
        packs = self.tmp / f"packs-{version}"
        self.make_pack(packs)
        self.full_build(out, version=str(version), extra=("--pack-dir", str(packs), "--pack-key", str(self.tmp / "pack.pub")))
        lic = {"issuer": "licensing.agent-guard.example", "not_before": "2026-01-01T00:00:00Z", "expires_at": "2099-01-01T00:00:00Z",
               "sku": "airgap", "digest": sha(out / "bundle-manifest.json")}
        path = self.tmp / f"license-v{version}.json"
        path.write_text(json.dumps(lic, separators=(",", ":")))
        Path(str(path) + ".sig").write_text(stub_sig(path))
        return out, ("--license", str(path), "--license-sig", str(path) + ".sig", "--bundle-key", "b.pub",
                     "--license-key", "l.pub", "--pack-key", "p.pub")

    def test_upgrade_requires_verification_arguments(self):
        out, _ = self.signed_bundle(2)
        p = self.upgrade(out)
        self.assertEqual(2, p.returncode, p.stderr)
        self.assertNotIn("helm upgrade", self.log.read_text())

    def test_verified_newer_bundle_upgrades_and_same_version_is_refused(self):
        out, verify = self.signed_bundle(2)
        for shell in ("bash", "/bin/bash"):
            self.log.write_text("")
            p = self.upgrade(out, shell, verify)
            self.assertEqual(0, p.returncode, p.stderr)
            self.assertIn("helm upgrade platform", self.log.read_text())
        self.env["STUB_INSTALLED"] = "2"
        for shell in ("bash", "/bin/bash"):
            self.log.write_text("")
            p = self.upgrade(out, shell, verify)
            self.assertEqual(1, p.returncode, p.stderr)
            self.assertIn("is not newer than installed 2", p.stderr)
            self.assertNotIn("helm upgrade", self.log.read_text())

    def test_corrupt_installed_record_is_refused(self):
        out, verify = self.signed_bundle(2)
        self.env["STUB_INSTALLED"] = "BASH_VERSINFO[0]"
        p = self.upgrade(out, "/bin/bash", verify)
        self.assertEqual(1, p.returncode, p.stderr)
        self.assertNotIn("helm upgrade", self.log.read_text())


if __name__ == "__main__":
    unittest.main(verbosity=2)
