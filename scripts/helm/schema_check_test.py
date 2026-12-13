#!/usr/bin/env python3
"""Tests for scripts/helm/schema_check.py.

The checker is the stdlib draft-07 subset every composer uses to validate its composed
values against deploy/helm/platform/values.schema.json. These cases pin each keyword it
supports, the error paths it reports, and that it fails closed on anything it cannot
interpret.
"""
from __future__ import annotations

import json
import sys
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(Path(__file__).resolve().parent))
import schema_check  # noqa: E402

CHART = REPO / "deploy/helm/platform"
DIGEST = "registry.example.invalid/x@sha256:" + "a" * 64


def obj(properties: dict, **extra) -> dict:
    return {"type": "object", "additionalProperties": False, "properties": properties, **extra}


class SchemaCheckTest(unittest.TestCase):
    def assertValid(self, schema: dict, document) -> None:
        self.assertEqual(schema_check.errors(schema, document), [])

    def assertInvalid(self, schema: dict, document, *fragments: str) -> list[str]:
        found = schema_check.errors(schema, document)
        self.assertTrue(found, f"{document!r} unexpectedly valid")
        joined = "\n".join(found)
        for fragment in fragments:
            self.assertIn(fragment, joined)
        return found

    def test_type_enum(self):
        schema = obj({
            "flag": {"type": "boolean"},
            "count": {"type": "integer", "minimum": 1, "maximum": 10},
            "ratio": {"type": "number"},
            "name": {"type": "string", "minLength": 2, "maxLength": 4, "pattern": "^[a-z]+$"},
            "mode": {"enum": ["in-process", "kubernetes"]},
            "pack": {"const": "dep.core"},
            "nothing": {"type": "null"},
            "either": {"type": ["string", "null"]},
        })
        self.assertValid(schema, {"flag": True, "count": 3, "ratio": 0.5, "name": "abc", "mode": "kubernetes",
                                  "pack": "dep.core", "nothing": None, "either": None})
        self.assertValid(schema, {"count": 10.0})  # JSON: 10.0 is an integer
        self.assertInvalid(schema, {"flag": "true"}, "flag", "boolean")
        self.assertInvalid(schema, {"flag": 1}, "flag")
        self.assertInvalid(schema, {"count": True}, "count", "integer")  # a boolean is never a number
        self.assertInvalid(schema, {"count": 1.5}, "count")
        self.assertInvalid(schema, {"count": 0}, "count", "minimum")
        self.assertInvalid(schema, {"count": 11}, "count", "maximum")
        self.assertInvalid(schema, {"ratio": False}, "ratio")
        self.assertInvalid(schema, {"name": "a"}, "name", "minLength")
        self.assertInvalid(schema, {"name": "abcde"}, "name", "maxLength")
        self.assertInvalid(schema, {"name": "AB"}, "name", "pattern")
        self.assertInvalid(schema, {"mode": "docker"}, "mode", "not one of")
        self.assertInvalid(schema, {"mode": None}, "mode")
        self.assertInvalid(schema, {"pack": "dep.eval"}, "pack", "must be")
        self.assertInvalid(schema, {"either": 3}, "either")
        # enum/const compare JSON values: true is not 1 and 1 is not true.
        self.assertInvalid({"enum": [1]}, True)
        self.assertInvalid({"const": True}, 1)
        self.assertValid({"enum": [False, "enabled"]}, False)

    def test_closed_objects(self):
        schema = obj({"a": obj({"b": {"type": "string"}})}, required=["a"])
        self.assertValid(schema, {"a": {"b": "x"}})
        self.assertInvalid(schema, {"a": {"b": "x"}, "z": 1}, "z", "not allowed")
        self.assertInvalid(schema, {"a": {"b": "x", "c": 1}}, "a.c", "not allowed")
        self.assertInvalid(schema, {}, "a", "required")
        self.assertInvalid(schema, [], "object")
        pattern = {"type": "object", "additionalProperties": False,
                   "patternProperties": {"^[0-9a-f-]{36}$": {"type": "string"}}}
        self.assertValid(pattern, {"0190aaaa-0000-7000-8000-000000000000": "{}"})
        self.assertInvalid(pattern, {"tenant": "{}"}, "tenant", "not allowed")
        self.assertInvalid(pattern, {"0190aaaa-0000-7000-8000-000000000000": 3}, "string")
        typed_extra = {"type": "object", "additionalProperties": {"type": "integer"}}
        self.assertValid(typed_extra, {"x": 1})
        self.assertInvalid(typed_extra, {"x": "1"}, "x", "integer")

    def test_ref_digest(self):
        schema = json.loads((CHART / "values.schema.json").read_text(encoding="utf-8"))
        digest = {"$ref": "#/definitions/digest"}
        self.assertEqual(schema_check.errors(digest, DIGEST, root=schema), [])
        for bad in ("registry.example.invalid/x:latest", "registry.example.invalid/x@sha256:abc",
                    DIGEST.upper(), "", 7):
            self.assertTrue(schema_check.errors(digest, bad, root=schema), bad)
        # An unresolvable or non-local $ref fails closed instead of passing.
        with self.assertRaises(schema_check.SchemaUnsupported):
            schema_check.errors({"$ref": "#/definitions/missing"}, "x", root=schema)
        with self.assertRaises(schema_check.SchemaUnsupported):
            schema_check.errors({"$ref": "https://example.org/schema.json"}, "x")

    def test_if_then(self):
        schema = obj(
            {"runtime": {"enum": ["in-process", "kubernetes"]},
             "kubernetes": obj({"namespace": {"type": "string", "minLength": 1}})},
            allOf=[{"if": {"properties": {"runtime": {"const": "kubernetes"}}, "required": ["runtime"]},
                    "then": {"required": ["kubernetes"], "properties": {"kubernetes": {"required": ["namespace"]}}},
                    "else": {"properties": {"kubernetes": {"properties": {"namespace": {"maxLength": 0}}}}}}],
        )
        self.assertValid(schema, {"runtime": "kubernetes", "kubernetes": {"namespace": "platform"}})
        self.assertValid(schema, {"runtime": "in-process"})
        self.assertValid(schema, {})
        self.assertInvalid(schema, {"runtime": "kubernetes"}, "kubernetes", "required")
        self.assertInvalid(schema, {"runtime": "kubernetes", "kubernetes": {}}, "kubernetes.namespace", "required")
        self.assertInvalid(schema, {"runtime": "in-process", "kubernetes": {"namespace": "x"}}, "maxLength")
        self.assertInvalid({"not": {"const": "exec.temporal"}}, "exec.temporal", "must not")
        self.assertInvalid({"anyOf": [{"type": "string"}, {"type": "integer"}]}, True, "anyOf")
        self.assertInvalid({"oneOf": [{"type": "integer"}, {"minimum": 0}]}, 3, "oneOf")

    def test_items(self):
        schema = obj({"hosts": {"type": "array", "minItems": 1, "maxItems": 2, "uniqueItems": True,
                                "items": {"type": "string", "pattern": "^[a-z.]+:[0-9]+$"}},
                      "entries": {"type": "array", "items": obj({"name": {"type": "string"}}, required=["name"])}})
        self.assertValid(schema, {"hosts": ["a.example:443"], "entries": [{"name": "x"}]})
        self.assertInvalid(schema, {"hosts": []}, "hosts", "minItems")
        self.assertInvalid(schema, {"hosts": ["a:1", "b:2", "c:3"]}, "maxItems")
        self.assertInvalid(schema, {"hosts": ["a:1", "a:1"]}, "uniqueItems")
        self.assertInvalid(schema, {"hosts": ["A:1"]}, "hosts[0]", "pattern")
        self.assertInvalid(schema, {"hosts": "a:1"}, "hosts", "array")
        self.assertInvalid(schema, {"entries": [{"name": "x", "bogus": 1}]}, "entries[0].bogus", "not allowed")
        self.assertInvalid(schema, {"entries": [{}]}, "entries[0].name", "required")
        # uniqueItems uses JSON equality: 1 and true are distinct items.
        self.assertValid({"type": "array", "uniqueItems": True}, [1, True])

    def test_error_paths(self):
        schema = obj({"agp": obj({"identity": obj({"spire": obj({"enabled": {"type": "boolean"}})})})})
        found = schema_check.errors(schema, {"agp": {"identity": {"spire": {"enabled": "yes", "bogus": 1}}}})
        self.assertEqual(sorted(found), sorted([
            "agp.identity.spire.bogus: additional property not allowed",
            "agp.identity.spire.enabled: expected boolean, got string",
        ]))
        self.assertEqual(schema_check.errors({"type": "object"}, "x"), ["(root): expected object, got string"])
        with self.assertRaises(schema_check.SchemaError) as ctx:
            schema_check.validate({"agp": {"bogus": True}}, schema)
        self.assertIn("agp.bogus: additional property not allowed", str(ctx.exception))
        self.assertEqual(ctx.exception.errors, ["agp.bogus: additional property not allowed"])

    def test_fails_closed_on_unsupported_keywords(self):
        for keyword, value in (("format", "uri"), ("dependentRequired", {}), ("propertyNames", {}),
                               ("unevaluatedProperties", False), ("$defs", {}), ("contains", {})):
            with self.subTest(keyword=keyword), self.assertRaises(schema_check.SchemaUnsupported):
                schema_check.errors({keyword: value}, {})
        with self.assertRaises(schema_check.SchemaUnsupported):
            schema_check.errors({"type": "widget"}, {})
        with self.assertRaises(schema_check.SchemaUnsupported):
            schema_check.errors({"additionalProperties": "no"}, {})
        # Annotations never change the result.
        self.assertEqual(schema_check.errors({"description": "d", "title": "t", "default": 1, "$comment": "c"}, 2), [])

    def test_chart_schema_is_supported(self):
        """Every keyword in the real chart schema is one the checker interprets."""
        schema = schema_check.load_schema(CHART)
        base = json.loads(json.dumps(schema_check.load_values(CHART / "values.yaml")))
        self.assertEqual(schema_check.errors(schema, base, root=schema), [])
        schema_check.validate(base, schema)
        with self.assertRaises(schema_check.SchemaError):
            schema_check.validate({**base, "unknownChartSetting": True}, schema)

    def test_load_schema_fails_closed(self):
        import tempfile
        with tempfile.TemporaryDirectory() as tmp:
            with self.assertRaises(schema_check.SchemaError):
                schema_check.load_schema(Path(tmp))
            (Path(tmp) / "values.schema.json").write_text("{not json", encoding="utf-8")
            with self.assertRaises(schema_check.SchemaError):
                schema_check.load_schema(Path(tmp))
            (Path(tmp) / "values.schema.json").write_text('{"type": "object"}', encoding="utf-8")
            with self.assertRaises(schema_check.SchemaError):
                schema_check.load_schema(Path(tmp))  # an open root schema is refused


if __name__ == "__main__":
    unittest.main(verbosity=2)
