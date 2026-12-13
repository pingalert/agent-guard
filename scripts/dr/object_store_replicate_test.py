#!/usr/bin/env python3
"""Tests for scripts/dr/object_store_replicate.sh.

Hermetic: no Docker, network or cloud account. The real replication drill is the Go
integration test TestObjectStoreReplicaMatchesSourceDigest (plan command 8).
"""
from __future__ import annotations

import copy
import hashlib
import json
import os
import re
import subprocess
import tempfile
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent.parent
SCRIPT = HERE / "object_store_replicate.sh"
TENANT = "01999999-0000-7000-8000-000000000001"


def digest(entries):
    h = hashlib.sha256()
    for e in sorted(entries, key=lambda e: e["key"]):
        h.update(("%s\x00%s\x00%d\n" % (e["key"], e["sha256"], e["size"])).encode())
    return h.hexdigest()


def manifest():
    entries = [
        {"key": "datasets/gold/manifest.json", "sha256": hashlib.sha256(b'{"v":1}').hexdigest(), "size": 7},
        {"key": "payloads/r1.json", "sha256": hashlib.sha256(b"record one").hexdigest(), "size": 10},
    ]
    return {"schema": "ObjectStoreReplicaManifestV1", "tenant_id": TENANT, "enabled": True, "src": "primary",
            "dst": "dr-replica", "digest": digest(entries), "rpo_s": 2, "objects": 2, "copied": 2, "pruned": 0,
            "started_at": "2026-09-29T12:00:00Z", "completed_at": "2026-09-29T12:00:02Z", "entries": entries}


def run(*args, env=None):
    return subprocess.run(["bash", str(SCRIPT), *args], cwd=ROOT, capture_output=True, text=True, timeout=60,
                          env={**os.environ, **(env or {})})


class DigestContract(unittest.TestCase):
    def test_recorded_vector_matches_go_manifest_digest(self):
        # Same vector as TestManifestDigestIsOrderIndependentAndBound in replicate_test.go.
        entries = [{"key": "a", "sha256": "1" * 64, "size": 1}, {"key": "b", "sha256": "2" * 64, "size": 2}]
        self.assertEqual("52dd8338808c791ce5c94dec323fc4ee63c4788d03cf072c148d7d6d8ed97f52", digest(entries))


class Verify(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)

    def write(self, doc):
        path = Path(self.tmp.name) / "manifest.json"
        path.write_text(json.dumps(doc))
        return str(path)

    def test_valid_manifest_verifies(self):
        result = run("verify", "--manifest", self.write(manifest()), "--max-rpo-s", "900")
        self.assertEqual(0, result.returncode, result.stderr)
        self.assertTrue(json.loads(result.stdout)["verified"])

    def test_rejections_fail_closed(self):
        cases = {}
        doc = manifest(); doc["digest"] = "0" * 64; cases["tampered digest"] = doc
        doc = manifest(); doc["entries"][0]["size"] = 8; cases["entry changed after digest"] = doc
        doc = manifest(); del doc["rpo_s"]; cases["missing rpo_s"] = doc
        doc = manifest(); doc["extra"] = 1; cases["unknown field"] = doc
        doc = manifest(); doc["enabled"] = False; cases["disabled pass"] = doc
        doc = manifest(); doc["tenant_id"] = "tenant-a"; cases["bad tenant"] = doc
        doc = manifest(); doc["dst"] = "https://user:pw@replica.example"; cases["endpoint as label"] = doc
        doc = manifest(); doc["dst"] = "primary"; cases["src equals dst"] = doc
        doc = manifest(); doc["entries"].reverse(); cases["unsorted entries"] = doc
        doc = manifest(); doc["entries"][0]["key"] = "../escape.json"; doc["digest"] = digest(doc["entries"]); cases["traversal key"] = doc
        doc = manifest(); doc["entries"][0]["key"] = "tenants/%s/x" % TENANT; doc["digest"] = digest(doc["entries"]); cases["absolute key"] = doc
        doc = manifest(); doc["objects"] = 3; cases["count mismatch"] = doc
        doc = manifest(); doc["rpo_s"] = True; cases["boolean rpo"] = doc
        for name, bad in cases.items():
            with self.subTest(name):
                result = run("verify", "--manifest", self.write(bad))
                self.assertEqual(1, result.returncode, result.stdout + result.stderr)
                self.assertIn("manifest rejected", result.stderr)
        path = Path(self.tmp.name) / "broken.json"
        path.write_text("{not json")
        self.assertEqual(1, run("verify", "--manifest", str(path)).returncode)

    def test_rpo_target_enforced(self):
        doc = manifest(); doc["rpo_s"] = 1200
        result = run("verify", "--manifest", self.write(doc), "--max-rpo-s", "900")
        self.assertEqual(1, result.returncode)
        self.assertIn("exceeds target", result.stderr)


class Drill(unittest.TestCase):
    def test_staging_is_blocked_and_writes_nothing(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "result.json"
            for mode in ("staging", "prod-saas", "prod"):
                result = run("drill", "--mode", mode, "--result", str(out))
                self.assertEqual(3, result.returncode, result.stderr)
                self.assertIn("blocked", result.stderr)
                self.assertFalse(out.exists())

    def test_usage_errors(self):
        for args in ((), ("bogus",), ("verify",), ("drill", "--mode", "local"), ("drill", "--mode", "cloud", "--result", "x.json"),
                     ("drill", "--mode", "local", "--result", "x.json", "--objects", "0"),
                     ("verify", "--manifest", "m.json", "--max-rpo-s", "-1")):
            with self.subTest(args):
                self.assertEqual(2, run(*args).returncode)

    def test_refuses_a_result_that_is_not_json(self):
        result = run("drill", "--mode", "local", "--result", "results.txt")
        self.assertEqual(2, result.returncode)
        self.assertIn("--result must end in .json", result.stderr)


class Toolchain(unittest.TestCase):
    def test_no_invented_replicator_pins(self):
        # Named failure case: invented PITR/replicator pins fail toolchain.
        text = SCRIPT.read_text()
        for tool in ("rclone", "s5cmd", "aws s3", "mc mirror", "mc cp", "minio/mc", "velero", "restic"):
            self.assertNotIn(tool, text)
        # Private, lock-verified fixture tag; never the shared tag.
        self.assertIn('tag="ent-harness/minio-fixture:pitr-', text)
        self.assertIn('lock["oci_archive_sha256"]', text)
        self.assertIn('docker image rm "$minio_loaded"', text)
        self.assertRegex(text, re.escape("-run '^TestObjectStoreReplicaMatchesSourceDigest$'"))


if __name__ == "__main__":
    unittest.main(verbosity=2)
