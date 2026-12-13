#!/usr/bin/env python3
"""Validate Helm values against the platform chart's values.schema.json (stdlib only).

The Helm values contract, shared by the six per-phase
composers (scripts/helm/compose_{p2,p3,p4,p5,p6,cx}_values.py): each one validates its
composed values with this module before it reports success or writes --output, so a
composed value that helm would reject fails the composer first, with the same paths.

It interprets the draft-07 subset the chart schema uses: type, properties,
additionalProperties (false or a schema), patternProperties, required, enum, const,
pattern, minLength/maxLength, minimum/maximum (and the exclusive forms),
items/minItems/maxItems/uniqueItems, $ref to a local JSON pointer, allOf/anyOf/oneOf/not
and if/then/else. Annotations (description, title, default, examples, $comment, $schema,
and the root definitions container) never change a result. Any other keyword, an unknown
type name or an unresolvable $ref raises SchemaUnsupported: the checker fails closed
instead of silently passing what it cannot interpret.

Values are compared as JSON values: a boolean is never a number (true is not 1), and a
float with no fractional part is an integer, as in JSON Schema.
"""
from __future__ import annotations

import json
import math
import re
from pathlib import Path

SCHEMA_FILE = "values.schema.json"
# E3 / C5-D2: a schema description containing this phrase marks a key that templates read
# from its chart fragment file; composers print it so a no-op -f override is visible.
NOTE_MARKER = "does not change rendering"

ANNOTATIONS = {"description", "title", "default", "examples", "$comment", "$schema"}
KEYWORDS = {
    "type", "properties", "additionalProperties", "patternProperties", "required", "enum",
    "const", "pattern", "minLength", "maxLength", "minimum", "maximum", "exclusiveMinimum",
    "exclusiveMaximum", "items", "minItems", "maxItems", "uniqueItems", "$ref", "allOf",
    "anyOf", "oneOf", "not", "if", "then", "else",
}
TYPES = {"object", "array", "string", "integer", "number", "boolean", "null"}


class SchemaError(Exception):
    """Values do not satisfy the schema (or the schema file is unusable)."""

    def __init__(self, message: str, errors: list[str] | None = None):
        super().__init__(message)
        self.errors = list(errors or [])


class SchemaUnsupported(SchemaError):
    """The schema uses something this checker does not interpret (fail closed)."""


def json_type(value) -> str:
    if value is None:
        return "null"
    if isinstance(value, bool):
        return "boolean"
    if isinstance(value, int):
        return "integer"
    if isinstance(value, float):
        return "number"
    if isinstance(value, str):
        return "string"
    if isinstance(value, list):
        return "array"
    if isinstance(value, dict):
        return "object"
    raise SchemaUnsupported(f"value of Python type {type(value).__name__} is not JSON")


def is_type(value, name: str) -> bool:
    actual = json_type(value)
    if name == "number":
        return actual in ("integer", "number")
    if name == "integer":
        return actual == "integer" or (actual == "number" and math.isfinite(value) and float(value).is_integer())
    return actual == name


def canonical(value):
    """A hashable JSON-equality key (true != 1, 1 == 1.0)."""
    kind = json_type(value)
    if kind in ("integer", "number"):
        return ("number", float(value))
    if kind == "array":
        return ("array", tuple(canonical(item) for item in value))
    if kind == "object":
        return ("object", tuple(sorted((key, canonical(item)) for key, item in value.items())))
    return (kind, value)


def describe(value) -> str:
    return json.dumps(value, sort_keys=True)


def join(path: str, key) -> str:
    if isinstance(key, int):
        return f"{path}[{key}]"
    return f"{path}.{key}" if path else str(key)


def resolve_ref(ref: str, root: dict):
    if not isinstance(ref, str) or not ref.startswith("#"):
        raise SchemaUnsupported(f"$ref {ref!r}: only local JSON pointers are supported")
    node = root
    pointer = ref[1:]
    if pointer:
        if not pointer.startswith("/"):
            raise SchemaUnsupported(f"$ref {ref!r}: malformed JSON pointer")
        for part in pointer[1:].split("/"):
            part = part.replace("~1", "/").replace("~0", "~")
            if not isinstance(node, dict) or part not in node:
                raise SchemaUnsupported(f"$ref {ref!r} does not resolve")
            node = node[part]
    if not isinstance(node, (dict, bool)):
        raise SchemaUnsupported(f"$ref {ref!r} does not resolve to a schema")
    return node


def errors(schema, document, root: dict | None = None, path: str = "") -> list[str]:
    """Every violation of schema by document, as '<dotted.path>: <reason>' strings."""
    root = schema if root is None else root
    return _check(schema, document, root, path)


def _check(schema, value, root: dict, path: str) -> list[str]:
    where = path or "(root)"
    if schema is True:
        return []
    if schema is False:
        return [f"{where}: not allowed"]
    if not isinstance(schema, dict):
        raise SchemaUnsupported(f"{where}: schema node is not an object")
    for keyword in schema:
        if keyword in ANNOTATIONS or keyword in KEYWORDS:
            continue
        if keyword == "definitions" and schema is root:
            continue
        raise SchemaUnsupported(f"{where}: unsupported schema keyword {keyword!r}")
    out: list[str] = []

    if "$ref" in schema:
        out += _check(resolve_ref(schema["$ref"], root), value, root, path)

    if "type" in schema:
        names = schema["type"] if isinstance(schema["type"], list) else [schema["type"]]
        for name in names:
            if name not in TYPES:
                raise SchemaUnsupported(f"{where}: unknown type {name!r}")
        if not any(is_type(value, name) for name in names):
            # A type mismatch makes every other keyword at this node meaningless.
            return out + [f"{where}: expected {' or '.join(names)}, got {json_type(value)}"]

    if "enum" in schema:
        if canonical(value) not in {canonical(item) for item in schema["enum"]}:
            out.append(f"{where}: {describe(value)} is not one of {describe(schema['enum'])}")
    if "const" in schema and canonical(value) != canonical(schema["const"]):
        out.append(f"{where}: must be {describe(schema['const'])}, got {describe(value)}")

    kind = json_type(value)
    if kind == "string":
        if "minLength" in schema and len(value) < schema["minLength"]:
            out.append(f"{where}: shorter than minLength {schema['minLength']}")
        if "maxLength" in schema and len(value) > schema["maxLength"]:
            out.append(f"{where}: longer than maxLength {schema['maxLength']}")
        if "pattern" in schema:
            try:
                matched = re.search(schema["pattern"], value)
            except re.error as exc:
                raise SchemaUnsupported(f"{where}: pattern {schema['pattern']!r} does not compile: {exc}") from None
            if not matched:
                out.append(f"{where}: {describe(value)} does not match pattern {schema['pattern']}")
    if kind in ("integer", "number"):
        if "minimum" in schema and value < schema["minimum"]:
            out.append(f"{where}: {value} is below minimum {schema['minimum']}")
        if "maximum" in schema and value > schema["maximum"]:
            out.append(f"{where}: {value} is above maximum {schema['maximum']}")
        if "exclusiveMinimum" in schema and value <= schema["exclusiveMinimum"]:
            out.append(f"{where}: {value} is not above exclusiveMinimum {schema['exclusiveMinimum']}")
        if "exclusiveMaximum" in schema and value >= schema["exclusiveMaximum"]:
            out.append(f"{where}: {value} is not below exclusiveMaximum {schema['exclusiveMaximum']}")

    if kind == "object":
        properties = schema.get("properties", {})
        patterns = schema.get("patternProperties", {})
        additional = schema.get("additionalProperties", True)
        if not isinstance(additional, (bool, dict)):
            raise SchemaUnsupported(f"{where}: additionalProperties must be a boolean or a schema")
        for name in schema.get("required", []):
            if name not in value:
                out.append(f"{join(path, name)}: required property is missing")
        for key, item in value.items():
            child = join(path, key)
            matched = False
            if key in properties:
                matched = True
                out += _check(properties[key], item, root, child)
            for pattern, sub in patterns.items():
                if re.search(pattern, key):
                    matched = True
                    out += _check(sub, item, root, child)
            if not matched:
                if additional is False:
                    out.append(f"{child}: additional property not allowed")
                elif isinstance(additional, dict):
                    out += _check(additional, item, root, child)

    if kind == "array":
        if "minItems" in schema and len(value) < schema["minItems"]:
            out.append(f"{where}: fewer than minItems {schema['minItems']}")
        if "maxItems" in schema and len(value) > schema["maxItems"]:
            out.append(f"{where}: more than maxItems {schema['maxItems']}")
        if schema.get("uniqueItems") is True:
            keys = [canonical(item) for item in value]
            if len(keys) != len(set(keys)):
                out.append(f"{where}: items are not unique (uniqueItems)")
        if "items" in schema:
            if not isinstance(schema["items"], dict):
                raise SchemaUnsupported(f"{where}: only a single items schema is supported")
            for index, item in enumerate(value):
                out += _check(schema["items"], item, root, join(path, index))

    for sub in schema.get("allOf", []):
        out += _check(sub, value, root, path)
    if "anyOf" in schema and not any(not _check(sub, value, root, path) for sub in schema["anyOf"]):
        out.append(f"{where}: matches none of the anyOf alternatives")
    if "oneOf" in schema:
        passing = sum(1 for sub in schema["oneOf"] if not _check(sub, value, root, path))
        if passing != 1:
            out.append(f"{where}: matches {passing} oneOf alternatives, expected exactly 1")
    if "not" in schema and not _check(schema["not"], value, root, path):
        out.append(f"{where}: must not match {describe(schema['not'])}")
    if "if" in schema:
        branch = "then" if not _check(schema["if"], value, root, path) else "else"
        if branch in schema:
            out += _check(schema[branch], value, root, path)
    return out


def load_schema(chart: Path) -> dict:
    """The chart's schema; missing, invalid or open (root not closed) is an error."""
    try:
        schema = json.loads((Path(chart) / SCHEMA_FILE).read_text(encoding="utf-8"))
    except OSError:
        raise SchemaError(f"{SCHEMA_FILE} is missing from {chart}") from None
    except ValueError as exc:
        raise SchemaError(f"{SCHEMA_FILE} is not valid JSON: {exc}") from None
    if not isinstance(schema, dict) or schema.get("additionalProperties") is not False:
        raise SchemaError(f"{SCHEMA_FILE} must be a closed object schema (additionalProperties: false)")
    return schema


def load_values(path: Path):
    """Parse a values YAML file with the composers' dependency-free subset parser."""
    from compose_cx_values import parse_yaml  # local import: compose_cx_values imports this module

    return parse_yaml(Path(path).read_text(encoding="utf-8"), str(path))


def validate(document, schema: dict) -> None:
    """Raise SchemaError listing every violation; return None when valid."""
    found = errors(schema, document, root=schema)
    if found:
        raise SchemaError(f"{SCHEMA_FILE} rejects the composed values:\n  " + "\n  ".join(found), found)


def notes(schema: dict, document) -> list[str]:
    """E3 notes for composed keys that templates read from their fragment files.

    Reported for top-level keys and for the children of agp (one per pack subtree)."""
    out: list[str] = []
    if not isinstance(document, dict):
        return out
    properties = schema.get("properties", {})

    def note(path: str, node) -> None:
        text = node.get("description", "") if isinstance(node, dict) else ""
        if NOTE_MARKER in text:
            out.append(f"note: {path}: {text}")

    for key in sorted(document):
        node = properties.get(key)
        note(key, node)
        children = node.get("properties", {}) if isinstance(node, dict) else {}
        value = document[key]
        if key == "agp" and isinstance(value, dict):
            for child in sorted(value):
                note(f"agp.{child}", children.get(child))
    return out


def validate_chart(chart: Path, document) -> list[str]:
    """Validate document against the chart schema; return the E3 notes to print."""
    schema = load_schema(chart)
    validate(document, schema)
    return notes(schema, document)
