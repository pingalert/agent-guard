#!/usr/bin/env python3
"""Spectral-equivalent lint for the frozen platform.v1 ErrorV1 catalog.

No Spectral binary is installed or pinned (deploy/toolchain.toml has no
Spectral/Schemathesis pin, and none is invented here). This module
implements the same class of checks a Spectral ruleset would enforce against
api/openapi/platform-v1.yaml's `components.schemas.ErrorV1`, driven by the
rule descriptions in ci/contracts/spectral-rules.yaml:

  * ErrorV1 schema is present, closed (additionalProperties: false), and its
    required fields match the catalog.
  * The catalog's error codes are exactly the OpenAPI enum (no addition,
    removal, or rename).
  * Every response example that sets ErrorV1.code has a numeric response
    status that matches the catalog's http_status for that code (drift).
  * The catalog is frozen: its (code, http_status, retryable, fields) content
    hash must match the pinned hash for its declared version in
    ci/contracts/spectral-rules.yaml. A content change without a matching new
    pinned version+hash is a breaking API change without a version bump.

Exit code is 0 when every check passes, 1 otherwise (never partial success).
"""
from __future__ import annotations

import argparse
import hashlib
import json
import sys
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml

REQUIRED_CATALOG_TOP_KEYS = ("version", "errors")
REQUIRED_ERROR_ENTRY_KEYS = ("code", "http_status", "retryable", "fields")


@dataclass
class LintResult:
    ok: bool
    findings: list[str] = field(default_factory=list)
    checks: dict[str, str] = field(default_factory=dict)
    catalog_version: str = ""
    catalog_hash: str = ""

    def fail(self, check: str, message: str) -> None:
        self.ok = False
        self.checks[check] = "fail"
        self.findings.append(message)

    def ok_check(self, check: str, message: str = "pass") -> None:
        self.checks.setdefault(check, message)


class CatalogFormatError(ValueError):
    """Catalog JSON does not have the documented ErrorCatalogV1 shape."""


def load_json(path: str) -> Any:
    with open(path, "r", encoding="utf-8") as handle:
        return json.load(handle)


def load_yaml(path: str) -> Any:
    with open(path, "r", encoding="utf-8") as handle:
        return yaml.safe_load(handle)


def load_openapi(path: str) -> Any:
    """OpenAPI documents are YAML; JSON test fixtures parse identically."""
    return load_yaml(path)


def validate_catalog_shape(catalog: Any) -> list[str]:
    problems: list[str] = []
    if not isinstance(catalog, dict):
        return ["catalog root must be a JSON object"]
    for key in REQUIRED_CATALOG_TOP_KEYS:
        if key not in catalog:
            problems.append(f"catalog missing required top-level key '{key}'")
    if not isinstance(catalog.get("version"), str) or not catalog.get("version"):
        problems.append("catalog 'version' must be a non-empty string")
    errors = catalog.get("errors")
    if not isinstance(errors, list) or not errors:
        problems.append("catalog 'errors' must be a non-empty array")
        return problems
    for index, entry in enumerate(errors):
        if not isinstance(entry, dict):
            problems.append(f"errors[{index}] must be an object")
            continue
        for key in REQUIRED_ERROR_ENTRY_KEYS:
            if key not in entry:
                problems.append(f"errors[{index}] missing required key '{key}'")
        if "http_status" in entry and not isinstance(entry["http_status"], int):
            problems.append(f"errors[{index}].http_status must be an integer")
        if "retryable" in entry and not isinstance(entry["retryable"], bool):
            problems.append(f"errors[{index}].retryable must be a boolean")
        if "fields" in entry and (
            not isinstance(entry["fields"], list)
            or not all(isinstance(f, str) for f in entry["fields"])
        ):
            problems.append(f"errors[{index}].fields must be an array of strings")
    return problems


def extract_error_schema(openapi_doc: Any) -> dict[str, Any]:
    """Pulls components.schemas.ErrorV1 out of a parsed OpenAPI document."""
    schema = (
        (openapi_doc or {})
        .get("components", {})
        .get("schemas", {})
        .get("ErrorV1")
    )
    if not isinstance(schema, dict):
        raise CatalogFormatError("components.schemas.ErrorV1 is missing from the OpenAPI document")
    code_prop = (schema.get("properties") or {}).get("code") or {}
    return {
        "codes": list(code_prop.get("enum") or []),
        "required": list(schema.get("required") or []),
        "additional_properties": schema.get("additionalProperties", True),
    }


def canonical_hash(errors: list[dict[str, Any]]) -> str:
    """Deterministic sha256 over (code, http_status, retryable, sorted fields)."""
    normalized = sorted(
        (
            entry["code"],
            entry["http_status"],
            bool(entry["retryable"]),
            tuple(sorted(entry["fields"])),
        )
        for entry in errors
    )
    canonical = json.dumps(normalized, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def iter_response_error_examples(openapi_doc: Any):
    """Yields (path, method, status_str, example_dict) for every response
    example anywhere in `paths` that carries an ErrorV1-shaped `code` field.
    """
    paths = (openapi_doc or {}).get("paths") or {}
    for path, item in paths.items():
        if not isinstance(item, dict):
            continue
        for method, op in item.items():
            if method not in ("get", "post", "put", "patch", "delete") or not isinstance(op, dict):
                continue
            for status, resp in (op.get("responses") or {}).items():
                if not isinstance(resp, dict):
                    continue
                content = resp.get("content") or {}
                for _ctype, cobj in content.items():
                    if not isinstance(cobj, dict):
                        continue
                    examples = []
                    if isinstance(cobj.get("example"), dict):
                        examples.append(cobj["example"])
                    for named in (cobj.get("examples") or {}).values():
                        if isinstance(named, dict) and isinstance(named.get("value"), dict):
                            examples.append(named["value"])
                    for example in examples:
                        if "code" in example:
                            yield path, method, str(status), example


def run_lint(catalog: Any, openapi_doc: Any, rules: Any) -> LintResult:
    result = LintResult(ok=True)

    shape_problems = validate_catalog_shape(catalog)
    if shape_problems:
        for problem in shape_problems:
            result.fail("catalog-shape", problem)
        return result
    result.ok_check("catalog-shape")

    result.catalog_version = catalog["version"]
    errors = catalog["errors"]
    result.catalog_hash = canonical_hash(errors)

    catalog_codes = {entry["code"] for entry in errors}
    if len(catalog_codes) != len(errors):
        result.fail("error-v1-codes-match-proto", "catalog contains duplicate error codes")

    try:
        error_schema = extract_error_schema(openapi_doc)
    except CatalogFormatError as exc:
        result.fail("error-v1-schema-present", str(exc))
        return result
    result.ok_check("error-v1-schema-present")

    openapi_codes = set(error_schema["codes"])
    added = catalog_codes - openapi_codes
    removed = openapi_codes - catalog_codes
    if added or removed:
        detail = []
        if added:
            detail.append(f"in catalog but not in OpenAPI enum: {sorted(added)}")
        if removed:
            detail.append(f"in OpenAPI enum but not in catalog: {sorted(removed)}")
        result.fail(
            "error-v1-codes-match-proto",
            "ErrorV1 code set drift (rename/add/remove without an accompanying "
            "catalog update): " + "; ".join(detail),
        )
    else:
        result.ok_check("error-v1-codes-match-proto")

    if error_schema["additional_properties"] is not False:
        result.fail(
            "error-v1-schema-present",
            "components.schemas.ErrorV1 must set additionalProperties: false",
        )

    expected_required = sorted(error_schema["required"])
    field_problems = []
    for entry in errors:
        if sorted(entry["fields"]) != expected_required:
            field_problems.append(
                f"{entry['code']}: fields {sorted(entry['fields'])} != OpenAPI ErrorV1.required {expected_required}"
            )
    if field_problems:
        for problem in field_problems:
            result.fail("error-v1-required-fields-present", problem)
    else:
        result.ok_check("error-v1-required-fields-present")

    catalog_status_by_code = {entry["code"]: entry["http_status"] for entry in errors}
    drift_problems = []
    for path, method, status, example in iter_response_error_examples(openapi_doc):
        code = example.get("code")
        expected_status = catalog_status_by_code.get(code)
        if expected_status is None:
            continue
        try:
            actual_status = int(status)
        except ValueError:
            continue
        if actual_status != expected_status:
            drift_problems.append(
                f"{method.upper()} {path} response '{status}' example code {code} "
                f"expects http_status {expected_status} per catalog, found {actual_status}"
            )
    if drift_problems:
        for problem in drift_problems:
            result.fail("error-v1-http-status-drift", problem)
    else:
        result.ok_check("error-v1-http-status-drift")

    freeze = (rules or {}).get("freeze") or {}
    pinned_hash = freeze.get(result.catalog_version)
    if pinned_hash is None:
        result.fail(
            "error-catalog-frozen",
            f"catalog version '{result.catalog_version}' has no pinned freeze hash in "
            "ci/contracts/spectral-rules.yaml; a version bump must add one deliberately",
        )
    elif pinned_hash != result.catalog_hash:
        result.fail(
            "error-catalog-frozen",
            f"unfrozen error catalog: version '{result.catalog_version}' content hash "
            f"{result.catalog_hash} does not match the pinned freeze hash {pinned_hash}; "
            "breaking catalog change without a deliberate version bump",
        )
    else:
        result.ok_check("error-catalog-frozen")

    return result


def write_report(path: str, result: LintResult, args: argparse.Namespace) -> None:
    report = {
        "tool": "lint_error_catalog",
        "catalog": args.catalog,
        "openapi": args.openapi,
        "rules": args.rules,
        "catalog_version": result.catalog_version,
        "catalog_hash": result.catalog_hash,
        "checks": result.checks,
        "findings": result.findings,
        "result": "pass" if result.ok else "fail",
    }
    out = Path(path)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--catalog", required=True)
    parser.add_argument("--openapi", required=True)
    parser.add_argument("--rules", required=True)
    parser.add_argument("--report", required=False)
    args = parser.parse_args(argv)

    catalog = load_json(args.catalog)
    openapi_doc = load_openapi(args.openapi)
    rules = load_yaml(args.rules)

    result = run_lint(catalog, openapi_doc, rules)

    if args.report:
        write_report(args.report, result, args)

    if result.ok:
        print(f"lint_error_catalog: pass (version={result.catalog_version} hash={result.catalog_hash})")
        return 0

    print(f"lint_error_catalog: FAIL (version={result.catalog_version} hash={result.catalog_hash})", file=sys.stderr)
    for finding in result.findings:
        print(f"  - {finding}", file=sys.stderr)
    return 1


if __name__ == "__main__":
    sys.exit(main())
