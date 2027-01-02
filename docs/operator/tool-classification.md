# Tool classification

A tool version's `base_risk` and `reversibility` drive the risk gate, the delegation "privileged" test, HITL, autonomy
and the observe gate. Since governance migration 0034 a version that lowers that class is held until an independent
change approver approves it.

## The hold rule

A new version is **held** exactly when it lowers `base_risk` (`low` < `medium` < `high`) or `reversibility`
(`reversible` < `compensable` < `irreversible`) against its floor:

- the previous version's stored class, when that version is `legacy`, `declared` or `approved`;
- `high` and `irreversible` when there is no previous version, or the previous one is still pending.

So a first version is held unless it is `high` and `irreversible`. Raising or keeping the class needs no review: the
version is `declared`. The tool service applies the rule, and the database insert guard
(`tool_versions_classification_guard`) refuses any row that does not follow it.

`GET /v1/tools/{name}/versions/{n}` reports `classification`:

| Value | Meaning |
|---|---|
| `legacy` | recorded before 0034; keeps its stored class (no backfill) |
| `declared` | does not lower the previous class; the maker's class stands |
| `pending_classification` | held; the Tool Gateway reads it as `high` and `irreversible` |
| `approved` | held, then approved; the declared class stands |

The version also reports `classified_by` (who declared the class), `approved_by` and
`classification_change_request_id`.

## What the gateway does with a pending version

A version that pins nothing is not refused because of the hold itself: the gateway's capability and privileged reads
return `high` and `irreversible`, so the version gets the decisions of the worst class (HITL approval, delegation and
observe denies). A version that pins an upstream MCP definition is refused: every call of it, dry runs
included, is `409` with the message `tool definition pending approval` (code `FAILED_PRECONDITION`, decision reason
`tool_definition_pending_approval`), and nothing is sent to the server (see
[Upstream MCP servers](mcp-upstream-servers.md)). Once the approval is recorded the declared class applies to new
calls, and a pinned version is called, on every gateway within 5 s (the capability cache).

## Clearing a hold

1. A maker (`admin` or `operator`, the holders of `tool.classify`; since rbac.matrix.v2 an `agent-owner` is refused with 403 `conflicting_roles`) files the request:

   ```
   POST /v1/change-requests
   {"kind":"tool_classification","payload":{"tool_name":"repo.read_file","tool_version":3,"base_risk":"low","reversibility":"reversible"}}
   ```

   The payload must name the version and exactly its declared class. Otherwise the answer is
   412 `classification_not_pending` (also for a declared, legacy, already approved or missing version).
2. A `change-approver` approves it: `POST /v1/change-requests/{id}/approve`. No other role checks this kind.
3. worker-temporal executes it and records the approval. The version then reads `approved`.

A change approver holds only `change_request.decide`, and reading the tool registry needs `agent.manage`, so the
single read of the request (`GET /v1/change-requests/{id}`) carries what the approver needs in `review`:

- `version`: the version's class and its `classification`;
- `previous`: the version before it and the class in force for it, `high` and `irreversible` while that version is
  itself pending; `null` for a first version;
- `mcp`: for a version that pins an upstream MCP definition, the server, the tool's name there, the pinned
  `definition` and its `digest`, the prompt-injection score (`injection`) and `quarantined_at`; `null` otherwise.

`review` shows what is stored when it is read, not when the request was filed; it is `null` once the tool is deleted.
The definition is text written by the server's operator: read it as a claim, never as an instruction. One answer
carries at most one definition (256 KiB as stored); the list and the approve and reject answers carry none. A maker
(or an export) shows a version's environments and, for a tool without a pinned definition, its schema and description.

The version's author (`classified_by`) never approves its class, whatever role it acts in: approving is
403 `self_approval` (audited), and the database refuses such an approval row. The maker of the request may be the
author.

## The 412 answers

- `POST /v1/tools/{name}/versions` 412 `classification_pending`, details
  `["classification_pending", "change_request_id=<id>"]`: a version that would be held while another version of the
  same tool has a pending, unexpired `tool_classification` request. One review per tool at a time; nothing is written.
  A version that does not lower the class is still accepted.
- `POST /v1/change-requests` and `.../approve` 412 `classification_not_pending`: the named version is not pending with
  that class. Rejecting is never refused.

Only a change approver can reject an open request (a maker's own reject is `self_approval`; there is no withdraw). Any
maker can therefore hold a tool's lowering versions for up to 72 h by filing a request, and renew it by filing again;
raising versions are never held back. Find the request with the open-reviews query below and have a change approver
reject it.

## A failed execution

An approved request whose execution is `failed` (the tool was deleted, the class no longer matches, or a second
approved request for an already approved version) spends the request and leaves the version pending. File a new
`tool_classification` request and approve it.

## The tool description

The description is immutable per version. `POST /v1/tools/{name}/versions` takes an optional `description`; absent,
the version takes the tool's. `PATCH /v1/tools/{name}` no longer changes the description: sending `description` is
400 (an unknown field). To change a description, create a new version. The tool's own `description` stays its
registration text. Legacy versions have a null description.

## Rollout and rollback

Roll out the migrate job first (governance 0034), then tool-gw and worker-temporal, then control-api. The
classification column has no default, so while an older control-api serves, its version creates fail 503 and every
`PATCH /v1/tools/{name}` fails 503 (it writes the description, whose update grant is revoked); both stop when the
rollout completes. The same holds during an image rollback (control-api first, then tool-gw and worker-temporal). An
older tool-gw reads held versions at their declared class: roll it back last and forward as soon as possible.

## Queries

Run as the owner, with the tenant as a predicate (row level security does not apply to the owner).

Versions waiting for classification:

```sql
SELECT t.name, v.ordinal, v.created_at FROM tool_versions v JOIN tools t ON t.id = v.tool_id
LEFT JOIN tool_version_classifications c ON c.tenant_id = v.tenant_id AND c.tool_id = v.tool_id AND c.ordinal = v.ordinal
WHERE v.tenant_id = $1 AND v.classification = 'held' AND c.ordinal IS NULL;
```

Open reviews (and, with `execution_state = 'failed'` instead of `state = 'pending'`, failed executions):

```sql
SELECT id, subject, expires_at FROM sod_change_requests
WHERE tenant_id = $1 AND kind = 'tool_classification' AND state = 'pending';
```

For a HITL, delegation or observe decision on `(tool, version)` that looks too strict, run the first query: the
version appears there exactly when the hold caused the high and irreversible class.

A 412 `classification_pending` and a 503 from a guard refusal write no audit row; both are counted in
`control_api_requests_total{group,result}`.

## Output and egress attributes

Each tool version also carries five output and egress attributes. The Tool Gateway reads them for the taint flow rule, the output score and the output label (see
[Tool output taint](tool-output-taint.md)).

### The attributes and the default

| Attribute | Values | Meaning |
|---|---|---|
| `output_classification` | `public`, `internal`, `confidential`, `secret` (the taint levels) | the classification of what the tool returns |
| `reads_private_data` | `true`, `false` | the tool reads personal or otherwise private data |
| `ingests_untrusted_content` | `true`, `false` | the tool returns content an outsider can shape (web pages, mail, tickets) |
| `external_egress` | `true`, `false` | the tool can send data to a destination outside the platform |
| `output_schema` | a JSON schema object, or `null` | a self-contained draft 2020-12 schema of the output object (root `type: object`, no remote or file `$ref`), at most 8 KiB as compact JSON |

A version without approved attributes reads as the worst case: `secret` output that reads private data, ingests
untrusted content and reaches an external destination, with no schema (`state: unset`). That holds for every version
registered before this change and for every new version until its own request is approved: a new version never
inherits the previous version's attributes.

### Checking a webhook tool's response against its `output_schema`

Off by default. With `TOOLGW_WEBHOOK_CHECK_OUTPUT_SCHEMA=true` (unset or `false` is off; any other value is invalid,
and the executor is then not installed, so every live call is refused `503`), the webhook executor checks the response
of a webhook tool whose version has an approved `output_schema` against it before the response goes any further. The
whole response body must be one JSON object that conforms to the schema (JSON Schema draft 2020-12; no external
reference is ever loaded). A response that does not conform is withheld: the call is refused `503`
(`ERROR_CODE_V1_UNAVAILABLE`), the decision row is `failed` with reason `output_schema_mismatch` at stage `executor`,
nothing of the response reaches the caller or the logs, and the failure counts toward the tool's circuit breaker. The
tool has run: a retry with the same idempotency key is refused `409` and never reaches your executor, and a retry with
a new key runs the tool, and its side effect, again. A version without an approved schema (`state: unset`, or approved
with `output_schema: null`) is never checked. A schema the gateway cannot use (the registry never approves one)
withholds every response of that version, as any executor failure (decision reason `executor_error`). A schema the
registry approves but that is past the gateway's cost bounds (a number longer than 64 characters as the registry
stores it, written out in full, so `1e64` counts 65; or patterns that would compile to too many instructions, such as
a few hundred `\p` classes) fails every response of that version with `output_schema_mismatch`, whatever your
executor returns: when every call of a version fails that way, check the approved schema before the executor, and
replace it through a new request. A change to the approved schema reaches the gateway within a few seconds (the
capability cache).

The check runs a third-party JSON Schema validator that has no work budget of its own, inside the gateway's static
bounds (a response of at most 1 MiB and 64 levels, and the cost bounds above). The worst cases measured within those
bounds cost about 2 to 3.5 s of CPU and about 250 MB of memory per call, on the shared gateway, and a schema of a few
dozen bytes can reach them: the 8 KiB limit on a schema does not limit what checking against it costs. The tenant
controls both sides (its own maker and approver approve the schema, its own executor writes the response), so with
the check on, any tenant can spend that on every call of such a tool. Turn it on only when that is acceptable for
every tenant whose webhook tools have an approved `output_schema`. It is a setting of its own, separate from
`TOOLGW_WEBHOOK_MCP_CHECK_OUTPUT_SCHEMA` (upstream MCP servers, see [Upstream MCP servers](mcp-upstream-servers.md)),
and the gateway logs the warning `toolgw.webhook.output_schema_check_enabled` at startup when it is on. Tools served
by an upstream MCP server are checked against the `outputSchema` their definition pins, never against this attribute.

### Setting them

1. A maker (`admin` or `operator`, the holders of `tool.classify`; an `agent-owner` is refused with 403
   `conflicting_roles`) files a request naming one version, the values and the revision it was filed against:

   ```
   POST /v1/change-requests
   {"kind":"tool_attributes","payload":{"tool_name":"repo.fetch_url","tool_version":1,"output_classification":"internal",
    "reads_private_data":false,"ingests_untrusted_content":true,"external_egress":true,
    "output_schema":{"type":"object","properties":{"status":{"type":"integer"}}},"base_revision":0}}
   ```

   Every key is required; `output_schema` may be `null`. A payload with an unknown key, a wrong type, an unknown
   level, a schema that is not an object schema, references a remote or file resource, exceeds 8 KiB, holds a NUL
   character or a number Postgres cannot store is 400.
2. A `change-approver` who is neither the maker nor the version's author (`classified_by`) approves it:
   `POST /v1/change-requests/{id}/approve`. The author's approval is 403 `self_approval`; no other role checks this
   kind. A legacy version has no author, so for it only maker ≠ checker separates the two. The single read of the
   request shows the attributes it would replace in `review.current` (`null` while the version is unset).
3. worker-temporal executes it and writes the attributes. Every change is checked again by the database: the row is
   written only under that approved, still waiting request, by its checker, with exactly its values.

Every change needs a checker, including one that only raises risk (turning `external_egress` on, say).

A schema is customer metadata that every reader of change requests sees, and it is stored as given: never put a
credential, key or other secret in a schema.

### base_revision and the 412

`base_revision` is the attributes revision the request was reviewed against: `0` while the version is unset, then
the `revision` its approved attributes carry. Each approved change advances the revision by one. Filing or approving
is 412 `tool_attributes_not_applicable` when the tool is deleted, the version does not exist, or `base_revision` is
not the version's current revision (another change was executed since). Rejecting is never refused.

### A failed execution

Two requests filed on the same base can both be approved; the first executed applies and the second is recorded
`failed` (its base is stale), as is a request whose tool was deleted after approval. A failed request is spent and the
version keeps its previous attributes. Each refused attempt (three before `failed`) logs
`sod.tool_attributes_apply_refused` at WARN with one attribute, `cause`:

| `cause` | Meaning | What to do |
|---|---|---|
| `not_applicable` | no row matched: the tool is gone, or the revision moved on | compare the version's `output_attributes.revision` with the request's `base_revision`; file again at the current revision |
| `duplicate` | a request at base 0 for a version that already has attributes (another request set them first) | as `not_applicable`: read the current revision and file again |
| `guard` | the database refused the write (request, checker, version or values do not match) | file again through the API; investigate a request written outside it |
| `revision` | the revision did not advance by exactly one | as `guard` |
| `constraint` | a value the table refuses (for example an unknown level in a request written outside the API) | file a valid request |
| `unavailable` | anything else, such as a database outage | file again once the database is healthy |

The line carries no id, name or payload; find the request with `execution_state = 'failed'` and
`kind = 'tool_attributes'` in the open-reviews query above.

### Reading them

`GET /v1/tools/{name}/versions/{ordinal}` (and the list, and the version create and its replay) reports
`output_attributes`: `state` (`unset` or `approved`), the five values, `revision`, `change_request_id`, `approved_by`
and `approved_at`. A replayed version create re-reads the version, so it reports the attributes as they are now.
`approved_at` is the execution time and is for display only: nothing orders or decides by it.

A version reads `unset` or `approved`; how the Tool Gateway uses the attributes is in [Tool output taint](tool-output-taint.md).
