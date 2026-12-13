#!/usr/bin/env python3
"""Schemathesis-style nightly contract replay against recorded fixtures.

No Schemathesis package is installed or pinned (deploy/toolchain.toml
has no Schemathesis entry, and none is invented here). This module
implements the property Schemathesis nightly runs check for a response-body
contract test: every recorded response body must validate against the
response schema api/openapi/platform-v1.yaml declares for its (path, method,
status). It never makes a network call and never calls a paid model API —
it replays scripts/contracts/testdata/staging-recorded.json, a fixture this
task recorded locally from this repository's own OpenAPI examples because no
staging environment exists (see that file's `fixture_kind`/`provenance`
fields; it is never presented as a live staging capture).

A minimal JSON Schema (Draft 2020-12 subset used by this OpenAPI document)
validator is implemented locally: type, enum, const, pattern, format (uuid,
date-time), minLength/maxLength, minimum, minItems, uniqueItems, required,
properties, additionalProperties, and $ref into components.schemas.
"""
from __future__ import annotations

import argparse
import json
import re
import sys
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml

_UUID_RE = re.compile(r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$")
_DATE_TIME_RE = re.compile(
    r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d+)?(Z|[+-]\d{2}:\d{2})$"
)


class FixtureFormatError(ValueError):
    """The recorded fixture or a referenced schema is malformed."""


def load_json(path: str) -> Any:
    with open(path, "r", encoding="utf-8") as handle:
        return json.load(handle)


def load_openapi(path: str) -> Any:
    with open(path, "r", encoding="utf-8") as handle:
        return yaml.safe_load(handle)


def resolve_ref(doc: Any, ref: str) -> Any:
    if not ref.startswith("#/"):
        raise FixtureFormatError(f"unsupported $ref target: {ref}")
    node = doc
    for part in ref[2:].split("/"):
        if not isinstance(node, dict) or part not in node:
            raise FixtureFormatError(f"$ref {ref} does not resolve")
        node = node[part]
    return node


def _type_ok(instance: Any, declared: Any) -> bool:
    types = declared if isinstance(declared, list) else [declared]
    for t in types:
        if t == "object" and isinstance(instance, dict):
            return True
        if t == "array" and isinstance(instance, list):
            return True
        if t == "string" and isinstance(instance, str):
            return True
        if t == "integer" and isinstance(instance, int) and not isinstance(instance, bool):
            return True
        if t == "number" and isinstance(instance, (int, float)) and not isinstance(instance, bool):
            return True
        if t == "boolean" and isinstance(instance, bool):
            return True
        if t == "null" and instance is None:
            return True
    return False


def validate(instance: Any, schema: Any, doc: Any, path: str = "$") -> list[str]:
    """Returns a list of human-readable violations; empty means valid."""
    if not isinstance(schema, dict):
        return [f"{path}: schema is not an object"]

    if "$ref" in schema:
        try:
            resolved = resolve_ref(doc, schema["$ref"])
        except FixtureFormatError as exc:
            return [f"{path}: {exc}"]
        return validate(instance, resolved, doc, path)

    problems: list[str] = []

    if "type" in schema and not _type_ok(instance, schema["type"]):
        problems.append(f"{path}: expected type {schema['type']}, got {type(instance).__name__}")
        return problems  # further checks are meaningless on a type mismatch

    if "const" in schema and instance != schema["const"]:
        problems.append(f"{path}: expected const {schema['const']!r}, got {instance!r}")

    if "enum" in schema and instance not in schema["enum"]:
        problems.append(f"{path}: {instance!r} not in enum {schema['enum']}")

    if isinstance(instance, str):
        if "minLength" in schema and len(instance) < schema["minLength"]:
            problems.append(f"{path}: length {len(instance)} < minLength {schema['minLength']}")
        if "maxLength" in schema and len(instance) > schema["maxLength"]:
            problems.append(f"{path}: length {len(instance)} > maxLength {schema['maxLength']}")
        if "pattern" in schema and not re.search(schema["pattern"], instance):
            problems.append(f"{path}: {instance!r} does not match pattern {schema['pattern']}")
        fmt = schema.get("format")
        if fmt == "uuid" and not _UUID_RE.match(instance):
            problems.append(f"{path}: {instance!r} is not a UUID")
        if fmt == "date-time" and not _DATE_TIME_RE.match(instance):
            problems.append(f"{path}: {instance!r} is not RFC3339 date-time")

    if isinstance(instance, (int, float)) and not isinstance(instance, bool):
        if "minimum" in schema and instance < schema["minimum"]:
            problems.append(f"{path}: {instance} < minimum {schema['minimum']}")
        if "maximum" in schema and instance > schema["maximum"]:
            problems.append(f"{path}: {instance} > maximum {schema['maximum']}")

    if isinstance(instance, list):
        if "minItems" in schema and len(instance) < schema["minItems"]:
            problems.append(f"{path}: {len(instance)} items < minItems {schema['minItems']}")
        if schema.get("uniqueItems") and len(instance) != len({json.dumps(i, sort_keys=True) for i in instance}):
            problems.append(f"{path}: items are not unique")
        item_schema = schema.get("items")
        if item_schema is not None:
            for index, item in enumerate(instance):
                problems.extend(validate(item, item_schema, doc, f"{path}[{index}]"))

    if isinstance(instance, dict):
        required = schema.get("required") or []
        for key in required:
            if key not in instance:
                problems.append(f"{path}: missing required property '{key}'")
        properties = schema.get("properties") or {}
        additional = schema.get("additionalProperties", True)
        for key, value in instance.items():
            if key in properties:
                problems.extend(validate(value, properties[key], doc, f"{path}.{key}"))
            elif additional is False:
                problems.append(f"{path}.{key}: not permitted (additionalProperties: false)")
            elif isinstance(additional, dict):
                problems.extend(validate(value, additional, doc, f"{path}.{key}"))

    return problems


def resolve_response_schema(openapi_doc: Any, entry_path: str, method: str, status: int) -> Any:
    if entry_path.startswith("components.responses."):
        response_name = entry_path.split(".", 2)[2]
        response = ((openapi_doc.get("components") or {}).get("responses") or {}).get(response_name)
        if response is None:
            raise FixtureFormatError(f"components.responses.{response_name} not found in OpenAPI document")
    else:
        item = (openapi_doc.get("paths") or {}).get(entry_path)
        if item is None:
            raise FixtureFormatError(f"path {entry_path} not found in OpenAPI document")
        op = item.get(method)
        if op is None:
            raise FixtureFormatError(f"method {method} not found for path {entry_path}")
        response = (op.get("responses") or {}).get(str(status))
        if response is None:
            raise FixtureFormatError(f"status {status} not found for {method.upper()} {entry_path}")
    schema = ((response.get("content") or {}).get("application/json") or {}).get("schema")
    if schema is None:
        raise FixtureFormatError(f"no application/json schema for {method.upper()} {entry_path} {status}")
    return schema


@dataclass
class ReplayResult:
    ok: bool = True
    total: int = 0
    failures: list[dict[str, Any]] = field(default_factory=list)


def replay(fixture: Any, openapi_doc: Any) -> ReplayResult:
    if fixture.get("fixture_kind") != "recorded/local":
        raise FixtureFormatError(
            "staging-recorded.json must declare fixture_kind: recorded/local; "
            "this nightly never claims a live staging capture"
        )
    if fixture.get("paid_model_api_called") or fixture.get("live_network_call"):
        raise FixtureFormatError(
            "fixture declares a paid model API call or a live network call; "
            "default CI must not call paid model APIs (invariant #10) — nightly refuses to replay it"
        )
    result = ReplayResult()
    for entry in fixture.get("entries") or []:
        result.total += 1
        path = entry["path"]
        method = entry["method"]
        status = entry["status"]
        body = entry["body"]
        try:
            schema = resolve_response_schema(openapi_doc, path, method, status)
        except FixtureFormatError as exc:
            result.ok = False
            result.failures.append({"path": path, "method": method, "status": status, "errors": [str(exc)]})
            continue
        violations = validate(body, schema, openapi_doc)
        if violations:
            result.ok = False
            result.failures.append({"path": path, "method": method, "status": status, "errors": violations})
    return result


def write_report(report_path: str, fixture_path: str, openapi_path: str, result: ReplayResult) -> None:
    report = {
        "tool": "schemathesis_nightly",
        "fixture": fixture_path,
        "openapi": openapi_path,
        "paid_model_api_called": False,
        "network_calls_made": 0,
        "entries_replayed": result.total,
        "failures": result.failures,
        "result": "pass" if result.ok else "fail",
    }
    out = Path(report_path)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--openapi", required=True)
    parser.add_argument("--fixture", required=True)
    parser.add_argument("--report", required=False)
    args = parser.parse_args(argv)

    openapi_doc = load_openapi(args.openapi)
    fixture = load_json(args.fixture)

    try:
        result = replay(fixture, openapi_doc)
    except FixtureFormatError as exc:
        print(f"schemathesis_nightly: FAIL ({exc})", file=sys.stderr)
        if args.report:
            write_report(
                args.report,
                args.fixture,
                args.openapi,
                ReplayResult(ok=False, total=0, failures=[{"path": "", "method": "", "status": 0, "errors": [str(exc)]}]),
            )
        return 1

    if args.report:
        write_report(args.report, args.fixture, args.openapi, result)

    if result.ok:
        print(f"schemathesis_nightly: pass ({result.total} recorded entries replayed)")
        return 0

    print(f"schemathesis_nightly: FAIL ({len(result.failures)} of {result.total} entries)", file=sys.stderr)
    for failure in result.failures:
        print(f"  - {failure['method'].upper()} {failure['path']} {failure['status']}: {failure['errors']}", file=sys.stderr)
    return 1


if __name__ == "__main__":
    sys.exit(main())
