#!/usr/bin/env python3
"""Validate a RecoveryManifestV1 against the schema carried by docs/runbooks/recovery.md.

The runbook is the single source of truth for the approved
topology RPO/RTO targets and the manifest field contract: it carries a JSON
block introduced by the marker `<!-- recovery-manifest-schema:v1 -->`, and a
human-readable target table that must agree with that block.

RecoveryManifestV1 = {topology, rpo_s, rto_s, postgres_backup, object_backup,
taken_at, digest}. `digest` is "sha256:" + SHA-256 of the canonical JSON
(sorted keys, compact separators, UTF-8) of every other field.

Usage:
    validate_manifest.py --schema-doc docs/runbooks/recovery.md --fixture MANIFEST [--artifact-root DIR]
    validate_manifest.py --schema-doc docs/runbooks/recovery.md --seal MANIFEST
    validate_manifest.py --tree-digest DIR

Exit status: 0 valid, 1 invalid manifest, 2 usage error or invalid schema document.
Standard library only.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
from pathlib import Path, PurePosixPath

SCHEMA_MARKER = "<!-- recovery-manifest-schema:v1 -->"
TOP_LEVEL = ("topology", "rpo_s", "rto_s", "postgres_backup", "object_backup", "taken_at", "digest")
LEGACY_TOPOLOGIES = {"prod": "prod-saas"}
SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
DIGEST_RE = re.compile(r"^sha256:[0-9a-f]{64}$")
TAKEN_AT_RE = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,9})?Z$")
REF_RE = re.compile(r"^[a-z0-9][a-z0-9._/-]{0,127}$")
NAME_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{0,62}$")
DURATION_RE = re.compile(r"^(\d+)([smhd])$")
DURATION_UNITS = {"s": 1, "m": 60, "h": 3600, "d": 86400}
TABLE_ROW_RE = re.compile(r"^\|\s*`([a-z-]+)`\s*\|\s*(\d+[smhd])\s*\|\s*(\d+[smhd])\s*\|")
SECRET_RE = re.compile(
    r"(bearer\s|(password|passwd|secret|token|api[_-]?key|authorization)\s*[:=]|ghp_|gho_|github_pat_|"
    r"sk[_-]live|AKIA[0-9A-Z]{12,}|-----BEGIN|://[^/\s]*@)",
    re.IGNORECASE,
)


class SchemaDocError(ValueError):
    """The runbook does not carry a usable RecoveryManifestV1 schema."""


def canonical_topology(value: object) -> object:
    return LEGACY_TOPOLOGIES.get(value, value) if isinstance(value, str) else value


def extract_schema_block(text: str) -> str:
    index = text.find(SCHEMA_MARKER)
    if index < 0:
        raise SchemaDocError(f"schema marker {SCHEMA_MARKER} not found")
    match = re.compile(r"\s*```json\n(.*?)\n```", re.DOTALL).match(text, index + len(SCHEMA_MARKER))
    if not match:
        raise SchemaDocError("schema marker must be followed by a ```json block")
    return match.group(1)


def _duration(raw: str) -> int:
    match = DURATION_RE.match(raw)
    if not match:
        raise SchemaDocError(f"invalid duration {raw!r}")
    return int(match.group(1)) * DURATION_UNITS[match.group(2)]


def _positive_int(value: object) -> bool:
    return isinstance(value, int) and not isinstance(value, bool) and value > 0


def load_schema(doc_path: Path) -> dict:
    text = Path(doc_path).read_text(encoding="utf-8")
    try:
        schema = json.loads(extract_schema_block(text))
    except json.JSONDecodeError as error:
        raise SchemaDocError(f"schema block is not JSON: {error}") from error
    if not isinstance(schema, dict) or schema.get("schema") != "RecoveryManifestV1":
        raise SchemaDocError("schema block must declare schema RecoveryManifestV1")
    if schema.get("required") != list(TOP_LEVEL):
        raise SchemaDocError(f"required fields must be exactly {list(TOP_LEVEL)}")
    for section in ("postgres_backup", "object_backup"):
        fields = schema.get(section)
        if not isinstance(fields, dict) or not isinstance(fields.get("required"), list) or not fields["required"]:
            raise SchemaDocError(f"{section}.required must be a non-empty list")
    topologies = schema.get("topologies")
    if not isinstance(topologies, dict) or not {"staging", "prod-saas"} <= set(topologies):
        raise SchemaDocError("topologies must include staging and prod-saas")
    for name, target in topologies.items():
        if not isinstance(target, dict):
            raise SchemaDocError(f"topology {name} target must be an object")
        for key in ("rpo_s", "rto_s"):
            if not _positive_int(target.get(key)):
                raise SchemaDocError(f"topology {name} is missing a positive {key}")
    table = {}
    for line in text.splitlines():
        row = TABLE_ROW_RE.match(line.strip())
        if row:
            table[row.group(1)] = {"rpo_s": _duration(row.group(2)), "rto_s": _duration(row.group(3))}
    expected = {name: {"rpo_s": t["rpo_s"], "rto_s": t["rto_s"]} for name, t in topologies.items()}
    if table != expected:
        raise SchemaDocError(f"runbook target table {table} disagrees with schema block {expected}")
    return schema


def manifest_digest(manifest: dict) -> str:
    body = {key: value for key, value in manifest.items() if key != "digest"}
    raw = json.dumps(body, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    return "sha256:" + hashlib.sha256(raw).hexdigest()


def tree_digest(root: Path) -> str:
    """SHA-256 over sorted '<sha256>  <relative posix path>' lines of every regular file."""
    root = Path(root)
    lines = []
    for path in sorted(p for p in root.rglob("*") if p.is_file() and not p.is_symlink()):
        relative = path.relative_to(root).as_posix()
        lines.append(f"{hashlib.sha256(path.read_bytes()).hexdigest()}  {relative}\n")
    return hashlib.sha256("".join(sorted(lines, key=lambda line: line[66:])).encode("utf-8")).hexdigest()


def file_sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with Path(path).open("rb") as stream:
        for chunk in iter(lambda: stream.read(1 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _safe_relative(value: object) -> bool:
    if not isinstance(value, str) or not value or "\\" in value or ":" in value:
        return False
    path = PurePosixPath(value)
    return not path.is_absolute() and ".." not in path.parts and all(part not in ("", ".") for part in path.parts)


def _walk_strings(value: object, prefix: str):
    if isinstance(value, dict):
        for key, item in value.items():
            yield from _walk_strings(item, f"{prefix}.{key}" if prefix else key)
    elif isinstance(value, list):
        for index, item in enumerate(value):
            yield from _walk_strings(item, f"{prefix}[{index}]")
    elif isinstance(value, str):
        yield prefix, value


def _section_errors(manifest: dict, section: str, schema: dict) -> list[str]:
    value = manifest.get(section)
    if not isinstance(value, dict):
        return [f"invalid_{section}"]
    errors: list[str] = []
    required = schema[section]["required"]
    for field in required:
        if field not in value:
            errors.append(f"missing_field:{section}.{field}")
    for field in value:
        if field not in required:
            errors.append(f"unknown_field:{section}.{field}")
    rules = schema[section].get("const", {})
    for field, want in rules.items():
        if field in value and value[field] != want:
            errors.append(f"invalid_{section}.{field}")
    enums = schema[section].get("enum", {})
    for field, allowed in enums.items():
        if field in value and value[field] not in allowed:
            errors.append(f"invalid_{section}.{field}")
    for field in required:
        if field not in value:
            continue
        item = value[field]
        if field.endswith("_sha256") and not (isinstance(item, str) and SHA256_RE.match(item)):
            errors.append(f"invalid_{section}.{field}")
        elif field.endswith("_path") and not _safe_relative(item):
            errors.append(f"unsafe_path:{section}.{field}")
        elif field.endswith("_ref") and not (isinstance(item, str) and REF_RE.match(item)):
            errors.append(f"invalid_{section}.{field}")
        elif field in ("database", "bucket") and not (isinstance(item, str) and NAME_RE.match(item)):
            errors.append(f"invalid_{section}.{field}")
        elif field == "object_count" and not (isinstance(item, int) and not isinstance(item, bool) and item >= 0):
            errors.append(f"invalid_{section}.{field}")
        elif field == "migration_ledger":
            ok = isinstance(item, dict) and "shared" in item and all(
                isinstance(k, str) and NAME_RE.match(k) and _positive_int(v) for k, v in item.items())
            if not ok:
                errors.append(f"invalid_{section}.{field}")
    return errors


def _artifact_errors(manifest: dict, root: Path) -> list[str]:
    errors: list[str] = []
    pg, obj = manifest.get("postgres_backup") or {}, manifest.get("object_backup") or {}
    for section, doc, path_field, sha_field in (
        ("postgres_backup", pg, "dump_path", "dump_sha256"),
        ("postgres_backup", pg, "globals_path", "globals_sha256"),
    ):
        if not _safe_relative(doc.get(path_field)):
            continue
        target = root / doc[path_field]
        if not target.is_file():
            errors.append(f"artifact_missing:{section}.{path_field}")
        elif file_sha256(target) != doc.get(sha_field):
            errors.append(f"artifact_sha_mismatch:{section}.{path_field}")
    if _safe_relative(obj.get("tree_path")):
        target = root / obj["tree_path"]
        if not target.is_dir():
            errors.append("artifact_missing:object_backup.tree_path")
        elif tree_digest(target) != obj.get("tree_sha256"):
            errors.append("artifact_sha_mismatch:object_backup.tree_path")
    return errors


def validate_manifest(manifest: object, schema: dict, artifact_root: Path | None = None) -> list[str]:
    if not isinstance(manifest, dict):
        return ["invalid_manifest"]
    errors: list[str] = []
    for field in TOP_LEVEL:
        if field not in manifest:
            errors.append(f"missing_field:{field}")
    for field in manifest:
        if field not in TOP_LEVEL:
            errors.append(f"unknown_field:{field}")
    topology = canonical_topology(manifest.get("topology"))
    targets = schema["topologies"]
    if "topology" in manifest and topology not in targets:
        errors.append("invalid_topology")
    for field in ("rpo_s", "rto_s"):
        if field not in manifest:
            continue
        value = manifest[field]
        if not _positive_int(value):
            errors.append(f"invalid_{field}")
        elif topology in targets and value > targets[topology][field]:
            errors.append(f"{field[:3]}_exceeds_target:{topology}")
    if "taken_at" in manifest and not (isinstance(manifest["taken_at"], str) and TAKEN_AT_RE.match(manifest["taken_at"])):
        errors.append("invalid_taken_at")
    for section in ("postgres_backup", "object_backup"):
        if section in manifest:
            errors.extend(_section_errors(manifest, section, schema))
    for location, value in _walk_strings({k: v for k, v in manifest.items() if k != "digest"}, ""):
        if SECRET_RE.search(value):
            errors.append(f"secret_like_value:{location}")
    if "digest" in manifest:
        digest = manifest["digest"]
        if not (isinstance(digest, str) and DIGEST_RE.match(digest)) or digest != manifest_digest(manifest):
            errors.append("digest_mismatch")
    if artifact_root is not None and not errors:
        errors.extend(_artifact_errors(manifest, Path(artifact_root)))
    return errors


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("--schema-doc", type=Path)
    parser.add_argument("--fixture", "--manifest", dest="manifest", type=Path)
    parser.add_argument("--artifact-root", type=Path)
    parser.add_argument("--seal", type=Path, help="write the canonical digest into this manifest, then validate it")
    parser.add_argument("--tree-digest", type=Path, help="print the tree digest of a directory and exit")
    args = parser.parse_args(argv)
    if args.tree_digest:
        if not args.tree_digest.is_dir():
            print(json.dumps({"result": "error", "errors": ["tree_missing"]}))
            return 2
        print(tree_digest(args.tree_digest))
        return 0
    target = args.seal or args.manifest
    if not args.schema_doc or not target:
        parser.print_usage(sys.stderr)
        print("error: --schema-doc and --fixture/--manifest (or --seal) are required", file=sys.stderr)
        return 2
    try:
        schema = load_schema(args.schema_doc)
    except (OSError, SchemaDocError) as error:
        print(json.dumps({"result": "error", "errors": [f"schema_doc:{error}"]}))
        return 2
    try:
        manifest = json.loads(target.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as error:
        print(json.dumps({"result": "fail", "errors": [f"unreadable_manifest:{type(error).__name__}"]}))
        return 1
    if args.seal and isinstance(manifest, dict):
        manifest["digest"] = manifest_digest(manifest)
        target.write_text(json.dumps(manifest, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    errors = validate_manifest(manifest, schema, artifact_root=args.artifact_root)
    report = {
        "result": "fail" if errors else "pass",
        "errors": errors,
        "manifest": str(target),
        "topology": canonical_topology(manifest.get("topology")) if isinstance(manifest, dict) else None,
        "approved_target": schema["topologies"].get(canonical_topology(manifest.get("topology"))) if isinstance(manifest, dict) else None,
        "artifacts_verified": args.artifact_root is not None and not errors,
    }
    print(json.dumps(report, sort_keys=True))
    return 1 if errors else 0


if __name__ == "__main__":
    sys.exit(main())
