# Event catalogue

`catalogue.json` lists every CloudEvent type the platform emits to the outbox, one entry per type. Each entry points
at a JSON Schema (draft 2020-12) for the whole event: `envelope.schema.json` holds the attributes every event shares,
and `schemas/<type>.schema.json` adds that type's `type`, `dataschema` and `data` rules plus one complete example.
The catalogue is data. Nothing reads it at runtime yet: `eventsub` still checks subscription type names by shape, and
no emitter, outbox write or delivery loop consults it. The drift test keeps it in step with the code.

## Layout

- `catalogue.json`: `{"version":1,"envelope":"envelope.schema.json","events":[...]}`, entries sorted by `type`, one per
  line. An entry has `type`, `version` (1), `schema`, `dataschema` (the URL the emitters set today), `emitters` (the
  package directories, relative to the repository root, whose non-test code holds the type; list every package that
  emits it, for example `agp.agent.run.started` is emitted by `internal/exec/runtime` and
  `internal/modules/governance/agent`) and a one-sentence `description`.
- `envelope.schema.json`: the CloudEvent envelope.
- `schemas/<type>.schema.json`: one schema per type.

## OCSF records

An entry with `"format":"ocsf"` is not a CloudEvent. Its schema describes a record delivered without an envelope to
an event subscription of format `ocsf`: `platform.audit.recorded` is one row of the tenant's audit chain as an OCSF
1.3.0 API Activity record. Its `dataschema` is the URL the stream body
names for its records, and its emitter is the package that builds them. The drift test checks it as any other entry;
the schema test validates its example and refuses a record of another class or without its metadata or chain
position, and does not apply the CloudEvent contract to it.

## Finding a schema

Find a schema by `type` through `catalogue.json` (`schemas/<type>.schema.json`). Never dereference an event's
`dataschema`: those URLs are family-wide (one per emitting package, shared by its types) and are not served. Per-type
`dataschema` URLs are a follow-up.

The `$id` of a schema is `https://schemas.agentguard.pingalert.io/v1/events/<type>.json`, and of the envelope
`https://schemas.agentguard.pingalert.io/v1/events/envelope.json`. The `$id` is not the event's `dataschema`.

## Versioning

`catalogue.json` and every entry are version 1. Within a version a change is additive only: a new optional `data` key
or a new catalogue entry. Removing or renaming a key, changing its type, adding it to `required` or removing a type is
breaking, and then needs a new event type name until a ruling defines coexisting versions. The test refuses any entry
version other than 1, so a bump cannot slip in without that ruling.

The `data` rules describe what the emitter sets: `required` holds only keys set on every emission, every key is typed
(the emitters build `data` from string maps), and `additionalProperties` is true so later additive keys do not break
strict consumers.

## Adding a type

1. Add the type constant (or the composed value) to the emitting package, with the `dataschema` the package uses.
2. Add the entry to `catalogue.json` in sorted position, one line, with its emitters and a description.
3. Add `schemas/<type>.schema.json` from an existing schema: `$id`, `title`, `const` `type`, `const` `dataschema`,
   the `data` rules read from the emit call, and one example that passes `contracts.ParseCloudEventJSON` (UUIDv7 `id`
   and `tenantid`, a UTC `time`, a non-zero trace and span id, placeholder values only).
4. Run `go test ./internal/shared/contracts/ -run 'TestEventCatalogue|TestCatalogue|TestCollectSource'`.

A type built from a constant whose name has no `event` in it, or by concatenation, is listed in `composedTypes` in
the test; a consumed-only type goes in `notEmitted` with its reason.

## Drift test

`internal/shared/contracts/eventcatalogue_test.go` parses the Go sources under `internal/` and `cmd/` and fails when
code emits a type with no entry, an entry names a type no code emits, a package builds CloudEvents but no entry names
it, an entry's `dataschema` is not used by its emitters, an entry is malformed, or a schema does not compile, accepts a
wrong event or has an example the Go contract refuses.
