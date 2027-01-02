"""Check console call paths and response fields against OpenAPI."""
import argparse
import json
from pathlib import Path
import re

import yaml

ROOT = Path(__file__).resolve().parents[2]


def load_gaps(text: str) -> set[tuple[str, str]]:
    gaps = set()
    for line in text.splitlines():
        parts = line.split()
        if len(parts) >= 4 and parts[0] == "unspecified" and parts[1] == "control-api":
            gaps.add((parts[2], parts[3]))
    return gaps


def find_operation(spec: dict, method: str, path: str) -> dict | None:
    return spec.get("paths", {}).get(path, {}).get(method.lower())


def _resolve(spec, schema, hops):
    while isinstance(schema, dict) and "$ref" in schema:
        ref = schema["$ref"]
        if not hops or not isinstance(ref, str) or not ref.startswith("#/"):
            return None, 0
        hops -= 1
        schema = spec
        for token in ref[2:].split('/'):
            key = token.replace('~1', '/').replace('~0', '~')
            if isinstance(schema, dict):
                schema = schema.get(key)
            elif isinstance(schema, list) and key.isdecimal() and int(key) < len(schema):
                schema = schema[int(key)]
            else:
                return None, 0
    return schema, hops


def has_field(spec: dict, schemas: list, field: str) -> bool:
    def contains(schema, segments, hops):
        schema, hops = _resolve(spec, schema, hops)
        if not isinstance(schema, dict):
            return False
        for part in schema.get("allOf", []):
            if contains(part, segments, hops):
                return True
        if 'items' in schema and contains(schema['items'], segments, hops):
            return True
        props = schema.get('properties', {})
        key = segments[0]
        return key in props and (len(segments) == 1 or contains(props[key], segments[1:], hops))

    return any(contains(schema, field.split('.'), 32) for schema in schemas)


def _schemas(spec, operation):
    for status, response in operation.get('responses', {}).items():
        if not re.fullmatch(r'2(?:[0-9]{2}|XX)', str(status)):
            continue
        response, _ = _resolve(spec, response, 32)
        if isinstance(response, dict):
            media = response.get('content', {}).get('application/json', {})
            if isinstance(media.get('schema'), dict):
                yield media['schema']


def _valid(entry):
    return (isinstance(entry, dict)
            and all(isinstance(entry.get(k), str) and entry[k] for k in ('id', 'method', 'path'))
            and entry['method'] in ('GET', 'POST', 'PUT', 'PATCH', 'DELETE')
            and isinstance(entry.get('fields'), list)
            and all(isinstance(f, str) and f for f in entry['fields']))


def problems(spec: dict, usage: list, gaps: set[tuple[str, str]]) -> list[str]:
    found = []
    for n, entry in enumerate(usage, 1):
        if not _valid(entry):
            found.append(f'usage.json entry {n} is malformed')
            continue
        method, path = entry['method'], entry['path']
        label = f"{entry['id']}: {method} {path}"
        operation = find_operation(spec, method, path)
        if operation is None:
            if (method, path) in gaps:
                continue
            found.append(f'{label} is not in the spec')
            continue
        schemas = list(_schemas(spec, operation))
        if entry['fields'] and not schemas:
            found.append(f'{label} has no 2xx JSON response')
            continue
        for field in entry['fields']:
            if not has_field(spec, schemas, field):
                found.append(f'{label} has no field {field}')
    return found


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--spec', type=Path, default=ROOT / 'api/openapi/platform-v1.yaml')
    parser.add_argument('--usage', type=Path, default=ROOT / 'console/lib/api/usage.json')
    args = parser.parse_args(argv)
    text = args.spec.read_text()
    spec = yaml.load(text, Loader=getattr(yaml, "CSafeLoader", yaml.SafeLoader))
    gap_file = args.spec.with_name('route-gaps.txt')
    gaps = load_gaps(gap_file.read_text()) if gap_file.exists() else set()
    found = problems(spec, json.loads(args.usage.read_text()), gaps)
    for problem in found:
        print(problem)
    return 1 if found else 0


if __name__ == '__main__':
    raise SystemExit(main())
