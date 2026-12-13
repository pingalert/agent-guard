#!/usr/bin/env python3
"""Recovery-manifest validation units for.

Run: python3 -m unittest scripts/dr/test_validate_manifest.py -v
"""
from __future__ import annotations

import copy
import hashlib
import importlib.util
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
RUNBOOK = ROOT / "docs/runbooks/recovery.md"
VALID = HERE / "testdata/recovery-manifest-valid.json"
MISSING_RPO = HERE / "testdata/recovery-manifest-missing-rpo.json"


def load_validator():
    spec = importlib.util.spec_from_file_location("dr_validate_manifest", HERE / "validate_manifest.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def reseal(doc: dict) -> dict:
    body = {key: value for key, value in doc.items() if key != "digest"}
    raw = json.dumps(body, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()
    doc["digest"] = "sha256:" + hashlib.sha256(raw).hexdigest()
    return doc


class RecoveryManifestValidationTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.v = load_validator()
        cls.schema = cls.v.load_schema(RUNBOOK)

    def valid(self) -> dict:
        return json.loads(VALID.read_text(encoding="utf-8"))

    def errors(self, doc: dict, **kwargs) -> list[str]:
        return self.v.validate_manifest(doc, self.schema, **kwargs)

    def test_valid_fixture_passes(self):
        self.assertEqual([], self.errors(self.valid()))

    def test_missing_rpo_fixture_fails_with_named_error(self):
        doc = json.loads(MISSING_RPO.read_text(encoding="utf-8"))
        self.assertEqual(["missing_field:rpo_s"], self.errors(doc))

    def test_missing_rto_fails(self):
        doc = self.valid()
        del doc["rto_s"]
        self.assertIn("missing_field:rto_s", self.errors(reseal(doc)))

    def test_every_top_level_field_is_required(self):
        for field in ("topology", "rpo_s", "rto_s", "postgres_backup", "object_backup", "taken_at", "digest"):
            doc = self.valid()
            del doc[field]
            if field != "digest":
                reseal(doc)
            with self.subTest(field=field):
                self.assertIn(f"missing_field:{field}", self.errors(doc))

    def test_unknown_field_rejected(self):
        doc = self.valid()
        doc["note"] = "extra"
        self.assertIn("unknown_field:note", self.errors(reseal(doc)))

    def test_nested_required_fields(self):
        for section, field in (("postgres_backup", "dump_sha256"), ("postgres_backup", "migration_ledger"),
                               ("object_backup", "tree_sha256"), ("object_backup", "kms_key_ref")):
            doc = self.valid()
            del doc[section][field]
            with self.subTest(section=section, field=field):
                self.assertIn(f"missing_field:{section}.{field}", self.errors(reseal(doc)))

    def test_rpo_rto_bounded_by_approved_targets(self):
        doc = self.valid()
        doc["rpo_s"] = 86401
        self.assertIn("rpo_exceeds_target:staging", self.errors(reseal(doc)))
        doc = self.valid()
        doc["rto_s"] = 14401
        self.assertIn("rto_exceeds_target:staging", self.errors(reseal(doc)))
        doc = self.valid()
        doc["rpo_s"] = 0
        self.assertIn("invalid_rpo_s", self.errors(reseal(doc)))
        doc = self.valid()
        doc["rto_s"] = "14400"
        self.assertIn("invalid_rto_s", self.errors(reseal(doc)))
        doc = self.valid()
        doc["rpo_s"] = True
        self.assertIn("invalid_rpo_s", self.errors(reseal(doc)))

    def test_prod_saas_uses_tighter_target(self):
        doc = self.valid()
        doc["topology"] = "prod-saas"
        self.assertIn("rpo_exceeds_target:prod-saas", self.errors(reseal(doc)))
        doc["rpo_s"] = 3600
        self.assertEqual([], self.errors(reseal(doc)))

    def test_legacy_prod_canonicalizes_to_prod_saas(self):
        doc = self.valid()
        doc["topology"] = "prod"
        doc["rpo_s"] = 3600
        self.assertEqual([], self.errors(reseal(doc)))
        self.assertEqual("prod-saas", self.v.canonical_topology("prod"))

    def test_approved_targets_are_exact(self):
        want = {
            "staging": (86400, 14400),
            "prod-saas": (3600, 14400),
            "dedicated": (3600, 7200),
            "hybrid-control": (3600, 14400),
            "hybrid-dp": (900, 14400),
        }
        got = {name: (t["rpo_s"], t["rto_s"]) for name, t in self.schema["topologies"].items()}
        self.assertEqual(want, got)

    def test_unknown_and_airgap_topologies_rejected_without_blocking(self):
        for topology in ("airgap", "Staging", "", "prod-saas "):
            doc = self.valid()
            doc["topology"] = topology
            with self.subTest(topology=topology):
                self.assertIn("invalid_topology", self.errors(reseal(doc)))
        self.assertNotIn("airgap", self.schema["topologies"])

    def test_digest_tamper_detected(self):
        doc = self.valid()
        doc["object_backup"]["object_count"] = 7
        self.assertIn("digest_mismatch", self.errors(doc))
        doc = self.valid()
        doc["digest"] = "md5:abc"
        self.assertIn("digest_mismatch", self.errors(doc))

    def test_taken_at_must_be_utc_rfc3339(self):
        for value in ("2026-09-29 10:00:00", "2026-09-29T10:00:00+02:00", "yesterday", 1759140000):
            doc = self.valid()
            doc["taken_at"] = value
            with self.subTest(value=value):
                self.assertIn("invalid_taken_at", self.errors(reseal(doc)))
        doc = self.valid()
        doc["taken_at"] = "2026-09-29T10:00:00.123456Z"
        self.assertEqual([], self.errors(reseal(doc)))

    def test_paths_must_stay_inside_backup_root(self):
        for value in ("../postgres/platform.dump", "/etc/passwd", "s3://bucket/x", "postgres/../../x", "", "http://169.254.169.254/latest"):
            doc = self.valid()
            doc["postgres_backup"]["dump_path"] = value
            with self.subTest(value=value):
                self.assertIn("unsafe_path:postgres_backup.dump_path", self.errors(reseal(doc)))

    def test_credentials_never_accepted_in_manifest(self):
        for field, value in (("kms_key_ref", "AKIAABCDEFGHIJKLMNOP"), ("kms_key_ref", "password=hunter2"),
                             ("bucket", "https://user:pass@minio:9000/tenant-objects"),
                             ("kms_key_ref", "-----BEGIN PRIVATE KEY-----")):
            doc = self.valid()
            doc["object_backup"][field] = value
            with self.subTest(field=field, value=value):
                errs = self.errors(reseal(doc))
                self.assertTrue(any(e.startswith("secret_like_value") or e.startswith("invalid_") for e in errs), errs)

    def test_postgres_version_and_formats_pinned(self):
        doc = self.valid()
        doc["postgres_backup"]["server_version"] = "16.4"
        self.assertIn("invalid_postgres_backup.server_version", self.errors(reseal(doc)))
        doc = self.valid()
        doc["postgres_backup"]["format"] = "sql"
        self.assertIn("invalid_postgres_backup.format", self.errors(reseal(doc)))
        doc = self.valid()
        doc["object_backup"]["tenant_prefix"] = "data/"
        self.assertIn("invalid_object_backup.tenant_prefix", self.errors(reseal(doc)))
        doc = self.valid()
        doc["postgres_backup"]["dump_sha256"] = "ABC"
        self.assertIn("invalid_postgres_backup.dump_sha256", self.errors(reseal(doc)))
        doc = self.valid()
        doc["postgres_backup"]["migration_ledger"] = {"dataeval": 1}
        self.assertIn("invalid_postgres_backup.migration_ledger", self.errors(reseal(doc)))
        doc = self.valid()
        doc["object_backup"]["object_count"] = -1
        self.assertIn("invalid_object_backup.object_count", self.errors(reseal(doc)))

    def test_artifact_hashes_verified_when_root_given(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            (root / "postgres").mkdir()
            (root / "objects/tenants/t").mkdir(parents=True)
            (root / "postgres/platform.dump").write_bytes(b"dump")
            (root / "postgres/globals.sql").write_bytes(b"globals")
            (root / "objects/tenants/t/a.json").write_bytes(b"{}")
            doc = self.valid()
            doc["postgres_backup"]["dump_sha256"] = hashlib.sha256(b"dump").hexdigest()
            doc["postgres_backup"]["globals_sha256"] = hashlib.sha256(b"globals").hexdigest()
            doc["object_backup"]["tree_sha256"] = self.v.tree_digest(root / "objects")
            reseal(doc)
            self.assertEqual([], self.errors(doc, artifact_root=root))
            (root / "postgres/platform.dump").write_bytes(b"tampered")
            self.assertIn("artifact_sha_mismatch:postgres_backup.dump_path", self.errors(doc, artifact_root=root))
            (root / "objects/tenants/t/b.json").write_bytes(b"late")
            self.assertIn("artifact_sha_mismatch:object_backup.tree_path", self.errors(doc, artifact_root=root))
            (root / "postgres/globals.sql").unlink()
            self.assertIn("artifact_missing:postgres_backup.globals_path", self.errors(doc, artifact_root=root))

    def test_tree_digest_is_order_independent_and_content_bound(self):
        with tempfile.TemporaryDirectory() as temp:
            a, b = Path(temp, "a"), Path(temp, "b")
            for base, order in ((a, ("x", "y/z")), (b, ("y/z", "x"))):
                for name in order:
                    (base / name).parent.mkdir(parents=True, exist_ok=True)
                    (base / name).write_bytes(name.encode())
            self.assertEqual(self.v.tree_digest(a), self.v.tree_digest(b))
            (b / "x").write_bytes(b"changed")
            self.assertNotEqual(self.v.tree_digest(a), self.v.tree_digest(b))

    def test_schema_doc_must_carry_targets_and_match_table(self):
        text = RUNBOOK.read_text(encoding="utf-8")
        with tempfile.TemporaryDirectory() as temp:
            broken = Path(temp, "recovery.md")
            broken.write_text(text.replace("<!-- recovery-manifest-schema:v1 -->", ""), encoding="utf-8")
            with self.assertRaises(self.v.SchemaDocError):
                self.v.load_schema(broken)
            # A human table that drifts from the machine block is rejected.
            drift = text.replace("| `staging` | 24h | 4h |", "| `staging` | 12h | 4h |")
            self.assertNotEqual(drift, text, "runbook target table row for staging not found")
            broken.write_text(drift, encoding="utf-8")
            with self.assertRaises(self.v.SchemaDocError):
                self.v.load_schema(broken)
            # Missing RPO in the approved targets is itself a named failure.
            schema_doc = json.loads(self.v.extract_schema_block(text))
            bad = copy.deepcopy(schema_doc)
            del bad["topologies"]["prod-saas"]["rpo_s"]
            broken.write_text(text.replace(self.v.extract_schema_block(text), json.dumps(bad, indent=2)), encoding="utf-8")
            with self.assertRaises(self.v.SchemaDocError):
                self.v.load_schema(broken)

    def test_cli_exit_codes(self):
        script = HERE / "validate_manifest.py"
        ok = subprocess.run([sys.executable, str(script), "--schema-doc", str(RUNBOOK), "--fixture", str(VALID)],
                            capture_output=True, text=True, check=False)
        self.assertEqual(0, ok.returncode, ok.stdout + ok.stderr)
        self.assertEqual("pass", json.loads(ok.stdout)["result"])
        bad = subprocess.run([sys.executable, str(script), "--schema-doc", str(RUNBOOK), "--fixture", str(MISSING_RPO)],
                             capture_output=True, text=True, check=False)
        self.assertEqual(1, bad.returncode, bad.stdout + bad.stderr)
        report = json.loads(bad.stdout)
        self.assertEqual("fail", report["result"])
        self.assertEqual(["missing_field:rpo_s"], report["errors"])
        usage = subprocess.run([sys.executable, str(script), "--fixture", str(VALID)], capture_output=True, text=True, check=False)
        self.assertEqual(2, usage.returncode)


if __name__ == "__main__":
    unittest.main()
