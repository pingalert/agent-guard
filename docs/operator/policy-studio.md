# Policy Studio: templates, overlays and signed policy versions

This guide covers the control-plane half of the Policy Studio: how a tenant changes the policy that the Tool Gateway's first gate enforces, up to a signed, immutable policy version.

- A tenant never writes policy code. The product ships policy **templates**; a tenant edits an **overlay**, structured settings that a template reads as data.
- A change is drafted, tested on the server, proposed by one person, approved by another, and published as a signed **version**.
- The Tool Gateway enforces the tenant's current version in its first gate, within ten seconds of the publish and with no restart. The section "Enforcement by the Tool Gateway" says what it verifies and what happens when a version cannot be enforced.

All routes are served by the control API under pack `agp.policy`. With the pack off every path is the same 404. Tenant and caller come only from the verified identity.

## Templates

A template is four files under `policies/templates/<id>/`:

| File | Content |
|---|---|
| `policy.rego` | the policy module, in its own package |
| `policy_test.rego` | its Rego tests |
| `overlay.schema.json` | the JSON schema (draft 2020-12) of its overlay; the schema's root `default` is the template's default overlay |
| `template.json` | `id`, `title`, `description`, `version`, `entrypoint` and `list_keys` |

The binaries embed a byte-identical copy (`internal/shared/contracts/policytemplates/files/`); a test fails on any difference, and `go test ./internal/shared/contracts/policytemplates -run TestEmbeddedCopies -update-embedded` rewrites the copies after an edit. Because `opa test ./policies` compiles the whole tree together, a template is never a second module of an existing package, and its directory name is not its package path (the JSON files beside it are loaded by that run as `data.templates["<id>"]`).

A template's **digest** is `sha256:` and the hex SHA-256 of `policy.rego`. It changes exactly when the code that decides changes.

### `tool-access`

The first template is the local demo policy made configurable. Package `templates.tool_access`, entrypoint `data.templates.tool_access.decision`, overlay read from `data.overlay`. It keeps the platform policy's first three checks verbatim (the input is the authorization subset of the envelope, no label carries a token, risk level HIGH is denied) and answers with the reasons the gateway's evaluator already accepts: `allow` / `capability_allowed`, or `deny` / `unmatched`, `risk_high`, `input_not_authorization_subset`, `secret_in_input`. It never answers `require_approval`.

The overlay:

```json
{
  "capabilities": [
    {"capability": "kb.search", "principal_types": ["agent", "user"], "max_risk": "medium"},
    {"capability": "billing.lookup", "principal_types": ["agent"], "max_risk": "low", "environments": ["local", "staging"]}
  ],
  "deny_capabilities": ["crm.export"],
  "deny_agent_capabilities": [{"agent_id": "<agent principal id>", "capability": "kb.search"}],
  "pre_approvals": [{"agent_id": "<agent principal id>", "capability": "billing.lookup", "max_per_day": 20}]
}
```

| Property | Meaning |
|---|---|
| `capabilities` (required) | One rule per capability. `principal_types`: any of `agent`, `user`, `service`. `max_risk`: `low` (LOW only) or `medium` (LOW or MEDIUM); HIGH is always denied. `environments`: optional; omitted means every environment, otherwise any of `local`, `ci`, `staging`, `prod-saas`, `dedicated`, `hybrid-control`, `hybrid-dp`, `airgap`. |
| `deny_capabilities` | Capabilities denied for every caller. A deny wins over a rule. |
| `deny_agent_capabilities` | One capability denied for one agent (matched on the calling principal's id). A deny wins over a rule. |
| `pre_approvals` | Capped pre-approvals `{agent_id, capability, max_per_day}` (1 to 10000). The policy ignores them; they are stored for the gateway's risk gate. |

Everything not listed is denied `unmatched`, and so is every call when there is no overlay. The default overlay is `{"capabilities": []}`: deny everything. Each list holds at most 200 items; two items of `capabilities`, `deny_agent_capabilities` or `pre_approvals` may not share their key fields (`list_keys`), so there is one rule per capability.

The overlay equivalent to the local demo policy (`deploy/local/policy/authz_demo.rego`) is:

```json
{
  "capabilities": [
    {"capability": "kb.search", "principal_types": ["agent", "user"], "max_risk": "medium"},
    {"capability": "repo.read_file", "principal_types": ["agent", "user"], "max_risk": "medium"},
    {"capability": "billing.lookup", "principal_types": ["agent", "user"], "max_risk": "medium"},
    {"capability": "coding.exec", "principal_types": ["agent", "user"], "max_risk": "medium"},
    {"capability": "coding.shell", "principal_types": ["agent", "user"], "max_risk": "medium"}
  ],
  "deny_capabilities": ["crm.export"]
}
```

`TestDemoOverlayDecidesLikeTheDemoPolicy` proves the two give the same decision through the gateway's evaluator for 29,400 inputs, and a second test for 248 raw input documents.

## The lifecycle

| Step | Who | What happens |
|---|---|---|
| Draft | `policy.draft` | An overlay for one template, with the tenant's test cases. Editable while its state is `draft`. |
| Test run | `policy.draft` | On the server, in a sandbox: the template's own Rego tests over the draft's overlay, and each case through the evaluator the gateway uses. The result is stored with the digests it ran against. |
| Propose | admin or operator | Needs a passing run of exactly the draft's content and cases. Files a change request (`policy_change`, target `policy_overlay`) that names the draft by digest. The draft is frozen. |
| Approve | a change-approver, never the proposer | On the existing change-request routes (`POST /v1/change-requests/{id}/approve`). |
| Publish | the maker-checker workflow's execute step, in `worker-temporal` | Re-checks the draft, signs the tenant's next version and inserts it, marks the draft `published`. All in one transaction, or nothing. |
| Rollback | admin or operator, then a change-approver | The same kind of change request for the content of an earlier version, republished as a new version. |

Who may do what:

| Action | Roles |
|---|---|
| Read templates, drafts, versions and diffs | a role with `agent.manage`, `audit.read` or `change_request.decide` (admin, operator, agent-owner, auditor, change-approver) |
| Create, edit, test, delete and reopen a draft | a human with `policy.draft` (admin, operator, agent-owner) |
| Propose and roll back | a human admin or operator (the makers of `policy_change`) |
| Approve or reject | a change-approver who is not the proposer |

Every write needs an `Idempotency-Key` header (1 to 200 of `A-Za-z0-9._:/-`, not starting with `sod-`). The same key with the same request returns the same result; the same key for another request, or from another principal, is 409 `idempotency_key_reused`.

A draft's `state` is `draft`, `proposed` or `published`. A proposed draft returns to `draft` in two ways: the publish step refuses it (the draft then carries `publish_failure`), or its change request is rejected, expires or fails and someone calls `reopen`.

## Routes

Errors are `{"code", "message", "request_id", "details": []}`. `details[0]` is a fixed reason; for an invalid overlay or test case the JSON pointers of what is wrong follow it.

### Templates

`GET /v1/policy/templates` returns `{"items": [Template]}`; `GET /v1/policy/templates/{id}` returns one (404 for an unknown id). Read-only.

```json
{
  "id": "tool-access",
  "title": "Tool access",
  "description": "Which capabilities the Tool Gateway allows: ...",
  "version": 1,
  "digest": "sha256:af9c9ca434df0880765f72d87526daa1b2d8b7b6c1249d8fee574bc6999f490f",
  "entrypoint": "data.templates.tool_access.decision",
  "data_key": "overlay",
  "source": "<policy.rego>",
  "tests": "<policy_test.rego>",
  "schema": {"$schema": "https://json-schema.org/draft/2020-12/schema", "type": "object", "...": "..."},
  "default_overlay": {"capabilities": []},
  "list_keys": {"capabilities": ["capability"], "deny_agent_capabilities": ["agent_id", "capability"], "pre_approvals": ["agent_id", "capability"]}
}
```

### Drafts

`POST /v1/policy/drafts` starts a draft (201). The body names where its overlay comes from:

```json
{"source": "template", "template_id": "tool-access"}
{"source": "current"}
{"source": "version", "version": 1}
```

`current` is the tenant's current version (412 `no_published_version` when it has none); `version` is one of its earlier versions (404 when missing). A tenant holds at most 50 drafts that are not published (412 `too_many_drafts`).

A version is copied only when the control plane verifies it (`signature_status: verified`, see "Versions"). Otherwise nothing is written and the answer is 412 `current_version_unverified` for `current`, or 412 `source_version_unverified` for a `version` the caller named, the current one included. A control API without the public key cannot verify any version, so it answers the same for every copy. A draft from a template needs no version and always works. See "When the current version fails verification".

The `Draft` every draft route returns:

```json
{
  "id": "01a12af0-7e1d-7d28-a0d8-6554711995e7",
  "template_id": "tool-access",
  "template_digest": "sha256:af9c9ca434df0880765f72d87526daa1b2d8b7b6c1249d8fee574bc6999f490f",
  "overlay": {"capabilities": []},
  "overlay_digest": "sha256:3f7314e610ee311b51e46134b6c0f530632273eaadfe0b3cbd28d43299b6b0f5",
  "content_digest": "sha256:10ac11b8c848810bb76fcc4584717d66de03bb6e6bd7d9e4c4133bbf4200864c",
  "test_cases": [],
  "cases_digest": "sha256:4f53cda18c2baa0c0354bb5f9a3ecbe5ed12ab4d8e11ba873c2f11161202b945",
  "test_run": null,
  "base_version": 0,
  "source_version": 0,
  "state": "draft",
  "change_request_id": null,
  "published_version": null,
  "publish_failure": null,
  "can_propose": false,
  "revision": 1,
  "created_by": "01900000-0000-7000-8000-0000000000c1",
  "updated_by": "01900000-0000-7000-8000-0000000000c1",
  "created_at": "2026-10-11T12:29:26.282138Z",
  "updated_at": "2026-10-11T12:29:26.282138Z"
}
```

- `overlay` is returned in canonical form (keys sorted).
- `content_digest` binds the template and the overlay; it is what a change request approves.
- `base_version` is the tenant's version when the draft was created (0: none). `source_version` is the earlier version a rollback draft republishes unchanged, or 0.
- `can_propose` is true when the draft is editable and holds a passing run of its current content and cases.
- `revision` advances by one on every change, including a test run.

`GET /v1/policy/drafts[?state=draft|proposed|published]` returns `{"items": [Draft]}`, most recently changed first (at most 200). `GET /v1/policy/drafts/{id}` returns one.

`PUT /v1/policy/drafts/{id}` replaces the overlay and the test cases (200):

```json
{
  "revision": 1,
  "overlay": {
    "capabilities": [{"capability": "kb.search", "principal_types": ["agent", "user"], "max_risk": "medium"}],
    "deny_capabilities": ["crm.export"]
  },
  "test_cases": [
    {
      "name": "kb.search is allowed for an agent",
      "input": {
        "principal": {"id": "01900000-0000-7000-8000-0000000000c7", "type": "PRINCIPAL_TYPE_V1_AGENT"},
        "purpose": "support.agent",
        "capability": "kb.search",
        "resource": {"type": "tool", "id": "01900000-0000-7000-8000-0000000000e1"},
        "environment": "local",
        "classification": ["internal"],
        "risk": {"level": "RISK_LEVEL_V1_LOW", "score": 0}
      },
      "expected_outcome": "allow",
      "expected_reason": "capability_allowed"
    }
  ]
}
```

A test case is a `name` (1 to 80 characters, unique in the draft), an `input` in the gateway's policy input shape (`principal{id,type}`, `delegation_chain[]`, `purpose`, `capability`, `resource{type,id}`, `environment`, `classification[]`, `labels{}`, `risk{level,score}`; any other field is refused), the `expected_outcome` (`allow`, `deny` or `require_approval`) and an optional `expected_reason` from the evaluator's allowlist.

| Case | Status |
|---|---|
| The overlay violates the schema | 400 `overlay_invalid`, then pointers: `["overlay_invalid", "/capabilities/0/max_risk", "/capabilities/0/principal_types/0"]` |
| A test case is malformed | 400 `test_cases_invalid`, then one pointer: `["test_cases_invalid", "/test_cases/0/input"]` |
| `revision` is not the draft's | 409 `revision_conflict` |
| The draft is proposed or published | 412 `draft_not_editable` |

`DELETE /v1/policy/drafts/{id}` removes a draft in state `draft` (204); a proposed or published draft is retained (412 `draft_not_editable`).

`GET /v1/policy/drafts/{id}/diff` is the difference from the current version (or from the platform default) to the draft: what approving it would change. See "Diffs".

### Draft from a document

`POST /v1/policy/drafts/from-document` starts a new draft from a policy written in prose. It needs what starting any draft needs (`policy.draft`, a person, an `Idempotency-Key`). Body:

```json
{"title": "Support agent policy", "text": "Never allow crm.export. Require approval for repo.push.", "source_name": "support.md"}
```

`title` is 1 to 120 characters on one line; `text` is 1 byte to 64 KiB of UTF-8 (a longer text is 400 `document_too_large`); `source_name` is optional, at most 200 characters on one line (anything else is 400 `document_invalid`).

What is drafted is the enforceable form: a template of the catalogue and its overlay, with test cases. How depends on the installation:

- **With a model** (`CONTROL_API_POLICY_DRAFT_MODEL` names a model of the model gateway: one of `CONTROL_API_MODEL_GATEWAY_FILE`'s models, or `mock-echo` with the local mock), the server sends one versioned prompt (`policy-draft-from-document.v4`) through the model gateway under the caller's tenant (the gateway's budget and its own `agp.model.complete` audit row apply; the prompt is stored under `policy-drafts/prompts/` in the tenant's object-store prefix). The prompt carries the template catalogue: each template's id, description, the outcomes a test may expect (tool-access: `allow`, `deny`) and its `overlay.schema.json`, and the tenant's current overlay (the version in force, else the first template's default), which the model is told to edit: its overlay replaces the current one entirely, so entries the document does not change are kept (v3; v2 never showed it the current overlay). The model must answer one JSON object `{template_id, overlay, tests: [{name, input, expect}], notes, rego?}`; `rego` is an optional sketch for the reviewer, stored with the notes, never compiled as a gate and never enforced. A gateway failure is 503 `policy_model_unavailable` and nothing is saved. A name the gateway does not serve is a start error, and so is a configured name when the model gateway or the object store is not configured: a configured model is never silently replaced by the template matcher.
- **Without a model**, the rule-template matcher (`policy-draft-template.v2`) reads the document one sentence at a time. It starts from the base overlay and adds the capability id of every unconditional "never allow W" or "deny W" (exactly an id the schema accepts, such as `crm.export`) to `deny_capabilities`, with one test case expecting `deny` each; a deny wins over every allow rule. A conditional deny ("deny X when Y"), an approval ("require approval for Z": tool-access has no approval outcome, the hold belongs to the risk gate) and a sentence without a capability id are reported as `not_expressible` (pointer `/sentences/<n>`, 1-based) and listed in the notes; nothing is added to the allow rules.

Either answer is validated before it is saved: the template must be in the catalogue (else `template_unknown`) and the overlay must validate against its schema and list keys (else `overlay_invalid`, one error per schema violation, pointer `/overlay/...`); every test must parse as a test case (`test_invalid`) and expect an outcome the template can produce (`test_expect_unsupported`, pointer `/tests/<i>/expect`); at least one test must parse (`tests_missing`). Then the server runs the template's own tests and every case on the content it stores, as `POST /test` does, and stores that run as the draft's first test run (`test_mismatch`, `test_not_run`, `template_tests_failed` when something fails). A failure of any check is not a refusal: the draft is saved with `document.status` `needs_review` and the errors. When the template or the overlay could not be used, the draft is saved with the base overlay instead (`document.overlay_from` `base`). `validated` means: the drafted overlay is the draft's overlay (`overlay_from` `document`), there is no error, and the stored run passed.

The answer is 201 with the new draft (state `draft`, never proposed). Its base is the current version (when it verifies) or the template default, like any new draft (`base_version`); its overlay is the drafted one or that base; the tests that parse are its test cases; its `test_run` is the run above, so `can_propose` is true when that run passed. The draft carries the record in `document`, written once and never changed (governance 0021):

```json
"document": {"title": "Support agent policy", "source_name": "support.md", "status": "needs_review", "overlay_from": "document",
  "errors": [{"code": "not_expressible", "pointer": "/sentences/2"}], "notes": "...", "rego": "<model answers only, optional>",
  "prompt": "...", "answer": "...",
  "provenance": {"method": "template", "prompt_version": "policy-draft-template.v2", "prompt_sha256": "<hex>",
    "response_sha256": "<hex>", "created_by": "<principal id>"}}
```

`provenance.method` is `model` (with `model_id`) or `template`; the two digests are SHA-256 of the exact prompt and answer bytes (for the template matcher, the document text and its answer). A list of drafts leaves `prompt`, `answer` and `rego` out. Every other draft has `"document": null`.

### Test run

`POST /v1/policy/drafts/{id}/test` (empty body) runs the tests and returns the draft with its `test_run` (200, whether the run passed or not):

```json
{
  "passed": true,
  "ran_at": "2026-10-11T12:29:26.282138Z",
  "content_digest": "sha256:8cbef2ac65c96abb886550dd1bc1c98f1e2f122532cfe219315e8cfbc114b8d7",
  "cases_digest": "sha256:aedaa34f9385074dd6ca39d4e56c1945ab3ba603ec47e1280bbb88cdd5c52402",
  "current": true,
  "template_tests": [
    {"name": "test_a_capability_deny_wins_over_its_rule", "outcome": "pass"},
    {"name": "test_overlay_denied_capabilities_are_never_allowed", "outcome": "pass"}
  ],
  "cases": [
    {
      "name": "kb.search is allowed for an agent",
      "status": "passed",
      "expected_outcome": "allow",
      "expected_reason": "capability_allowed",
      "actual": {"outcome": "allow", "reasons": ["capability_allowed"], "obligations": []}
    }
  ],
  "template_failed": 0,
  "cases_failed": 0,
  "timed_out": false
}
```

- `template_tests` are the template's own Rego tests, run over the draft's overlay; `outcome` is `pass`, `fail`, `error` or `timeout`. The tests named `test_overlay_*` check the draft's overlay itself (at most the first 25 entries of each list).
- A case's `status` is `passed`, `failed` or `not_run` (the run's time ended first); `actual` is the decision its input got, through the same Go checks and reason allowlist as a gateway call, so a case can also expect `invalid_input` or `secret_in_input`.
- `current` is false as soon as the overlay or the cases change after the run.
- 409 `revision_conflict` when the draft changed while its tests ran; 503 `policy_test_busy` when the process is already evaluating its maximum number of runs.

### Propose and reopen

`POST /v1/policy/drafts/{id}/propose` (empty body) returns the draft in state `proposed` with its `change_request_id` (200). The change request it files, as `GET /v1/change-requests/{id}` shows it:

```json
{
  "kind": "policy_change",
  "subject": "policy-overlay:01a12af0-7e1d-7d28-a0d8-6554711995e7",
  "payload": {
    "target": "policy_overlay",
    "action": "publish",
    "template_id": "tool-access",
    "template_digest": "af9c9ca434df0880765f72d87526daa1b2d8b7b6c1249d8fee574bc6999f490f",
    "draft_id": "01a12af0-7e1d-7d28-a0d8-6554711995e7",
    "content_digest": "8cbef2ac65c96abb886550dd1bc1c98f1e2f122532cfe219315e8cfbc114b8d7",
    "base_version": 0,
    "source_version": 0,
    "summary": "capabilities +2 -0 ~0; deny_capabilities +1 -0; pre_approvals +1 -0 ~0"
  },
  "maker_principal_id": "01900000-0000-7000-8000-0000000000c1",
  "maker_role": "operator",
  "state": "pending",
  "execution_state": "waiting"
}
```

The payload references the draft and never embeds it. `summary` is generated: section names and counts (`+` added, `-` removed, `~` changed) of the difference from `base_version`, the tenant's version when the proposal was made. The approver reads the full difference at `GET /v1/policy/drafts/{draft_id}/diff`.

The difference is taken from what the current version's row holds now, recomputed, never from its digest columns. When that row does not verify, the summary opens with a fixed sentence:

```text
current version failed verification; compared with its stored content: deny_capabilities +1 -1
current version failed verification; compared with its stored content: no changes
current version failed verification; its stored content cannot be compared
```

An approver who reads `current version failed verification` is being told that the counts after it are measured against a row that is not what was published, so they say little; `no changes` there means the draft holds exactly what the altered row holds. Decide such a request on the draft's own content (`GET /v1/policy/drafts/{draft_id}`) and on where it came from (`source_version` for a rollback), not on the counts. Against an unverified current version no content is "no change", so `no_change` is never answered.

| Case | Status |
|---|---|
| No test run | 412 `test_run_missing` |
| The overlay, the cases or the template's code changed since the run | 412 `test_run_stale` |
| The last run failed | 412 `test_run_failed` |
| The content equals the current version, and that version verifies | 412 `no_change` |
| The draft is a reopened rollback and the version it names (`source_version`) no longer verifies | 412 `source_version_unverified` |
| The draft is proposed or published | 412 `draft_not_editable` |
| The caller is not an admin or operator (an agent-owner, for instance) | 403 `conflicting_roles` |
| No public signing key is configured in the control API | 503 `policy_signing_unavailable` |
| The maker-checker module is not available (no Temporal, or its packs are off) | 503 `change_requests_unavailable` |

`POST /v1/policy/drafts/{id}/reopen` (empty body) returns a proposed draft to `draft` once its change request is closed without publishing (200); `publish_failure` is then `change_rejected`, `change_expired`, `execution_failed` or `execution_stranded`. `execution_stranded` is a request that was approved but is still waiting to execute 15 minutes after the decision: the execute step (which retries its all-or-nothing transaction up to three times, so a transient failure neither burns the approval nor strands it) and the record of its failure both failed. The reopened draft no longer names that request, so the request can never publish it. While the request is pending, or approved and not yet executed within those 15 minutes, it is 412 `change_request_pending`; a draft that is not proposed is 412 `draft_not_proposed`.

After an approval the draft becomes `published` with its `published_version`, or, when the publish step refuses it, `draft` with a `publish_failure`:

| `publish_failure` | Meaning |
|---|---|
| `signing_unavailable` | the worker holds no signing key |
| `template_changed` | the worker's template code is not the code the draft was tested and approved for |
| `draft_changed` | the stored draft is not the content the change request names |
| `test_run_missing` | the draft holds no passing run of its content |
| `rollback_source_changed` | the version a rollback names does not hold that content |
| `source_version_unverified` | the version a rollback names holds that content but fails the worker's check of its digests or its signature. Propose again once that version verifies, or edit the draft: it is then an ordinary change and no longer a rollback. |
| `current_version_unverified` | the tenant's current version fails the worker's check of its digests or its signature, and the change request was proposed without the sentence `current version failed verification`: the row was altered after the proposal, so the approver was not told. Nothing is published on that approval. Propose the draft again: the new request's summary says so, and a second person approves it knowing. |
| `base_changed` | another version was published after this change was proposed, so the tenant's current version is no longer the request's `base_version`. The approval was for the difference from that version; publishing now could undo the other change. Read `GET /v1/policy/drafts/{id}/diff` (it is against the current version), edit the draft if the other change must be kept, then propose it again: the new request carries the new `base_version` and a new `summary`, and needs a new approval. |

A refused publish ends the change request `approved` with `execution_state: failed`; it is never executed again. After a refusal of this table the draft is already back in `draft` (no `reopen` call is needed). Propose the draft again for a new request.

#### When the pack is off: `pack_off`

The worker publishes a policy only while the pack `agp.policy` is on in two places: `agp.policy` must be in `temporal.entitledPacks` in your values file, and the pack must be on for the tenant, in the database. A pack whose state the worker cannot read counts as off. With the pack off, an approved change publishes nothing:

- The change request ends `approved` with `execution_state: failed`, and it is never executed again.
- The draft stays `proposed` and still names that request, and its `publish_failure` is `null`. The reason `pack_off` is in the audit trail only, on the `agp.policy.version.publish` row with the outcome `refused`.

To publish the policy after all:

1. Turn the pack on where it is off: [Turn the Temporal worker on](worker-governance-workflows.md#turn-the-temporal-worker-on) has the value, and [Turn agent governance on](tool-gateway.md#turn-agent-governance-on) the statement for the tenant. While the pack is off for the tenant, `reopen` is a 404 like every other path of this page.
2. Call `POST /v1/policy/drafts/{id}/reopen`. The draft returns to `draft`, with `publish_failure: execution_failed`.
3. Propose the draft again. The new request needs a new approval.

### Versions

`GET /v1/policy/versions/current` answers what is in force (200 either way):

```json
{"source": "platform_default", "version": null}
```

```json
{
  "source": "tenant",
  "version": {
    "version": 1,
    "template_id": "tool-access",
    "template_digest": "sha256:af9c9ca434df0880765f72d87526daa1b2d8b7b6c1249d8fee574bc6999f490f",
    "overlay": {"capabilities": [{"capability": "kb.search", "max_risk": "medium", "principal_types": ["agent", "user"]}], "deny_capabilities": ["crm.export"]},
    "overlay_digest": "sha256:a8ec0dc1f85c1e4c44e4da417506909e60afdef07879b5c43ed25a0764ffb782",
    "content_digest": "sha256:8cbef2ac65c96abb886550dd1bc1c98f1e2f122532cfe219315e8cfbc114b8d7",
    "signing_key_id": "6fb4ef19da0d148f3b3701487177450df7cac7ee634c5fbe8a3a2b3525eddff7",
    "signature": "MEMCIAzMP+J2acedF/5+UNpv9CGA7kgivT3UhVdsqgRVYpS2Ah8h7czdGPESMb9DaQV1i5h4jsgXWkryAUn0Yf2hLI8W",
    "signature_status": "verified",
    "change_request_id": "01a12af0-8248-782d-b1c5-c9f39fdf1c99",
    "draft_id": "01a12af0-7e1d-7d28-a0d8-6554711995e7",
    "source_version": null,
    "published_at": "2026-10-11T12:29:26.282138Z",
    "published_by": "01900000-0000-7000-8000-0000000000c1",
    "approved_by": "01900000-0000-7000-8000-0000000000c4",
    "current": true
  }
}
```

`platform_default` means the tenant has published nothing: the gateway enforces the platform's own policy for it.

- `published_by` proposed the change; `approved_by`, a different person, approved it.
- `source_version` is the earlier version a rollback republished, or null.
- `signature_status` is the control plane's own check: `verified`, `invalid`, `unknown_key` (signed by a key the control API does not hold) or `not_configured` (the control API holds no public key).

`GET /v1/policy/versions` returns `{"items": [Version]}`, newest first (at most 200), without `overlay` and `signature_status`. `GET /v1/policy/versions/{n}` returns one with both (404 when missing).

`POST /v1/policy/versions/{n}/rollback` (empty body) files the change request that republishes version `n`'s content as the next version, and returns the new draft in state `proposed` with `source_version: n` (201). Its payload has `"action": "rollback"` and `"source_version": n`. The earlier overlay is first validated against the template shipped now and the template's tests are run over it: 412 `overlay_invalid` or 412 `test_run_failed` when it no longer holds. Rolling back to content that is already current is 412 `no_change`. Version `n` must verify: 412 `source_version_unverified` otherwise, and nothing is filed. The current version need not: a rollback to a verified version is the repair for a current version that fails verification, it is then never `no_change`, and its summary opens with `current version failed verification`. The other refusals are those of propose. A rollback is published only while the version that was current when it was proposed (`base_version`) still is: overtaken by another publish it is refused with `publish_failure: base_changed`, like any other change. Propose the rollback draft again unchanged (it stays a rollback to version `n`, now against the current version), or delete it and roll back anew.

### Diffs

`GET /v1/policy/versions/{a}/diff/{b}` is the structured difference of two versions' overlays, from `a` to `b`. `a` may be `0`: the platform default, an empty overlay. `GET /v1/policy/drafts/{id}/diff` is the same from the current version to a draft.

```json
{
  "from": {"version": 1, "draft_id": null, "template_id": "tool-access", "template_digest": "sha256:af9c...490f", "content_digest": "sha256:8cbe...b8d7", "signature_status": "verified"},
  "to": {"version": 2, "draft_id": null, "template_id": "tool-access", "template_digest": "sha256:af9c...490f", "content_digest": "sha256:e233...c29a", "signature_status": "verified"},
  "identical": false,
  "template_changed": false,
  "sections": [
    {
      "property": "capabilities",
      "kind": "keyed",
      "key_fields": ["capability"],
      "added": [{"capability": "repo.read_file", "max_risk": "medium", "principal_types": ["agent", "user"]}],
      "removed": [{"capability": "billing.lookup", "environments": ["local", "staging"], "max_risk": "low", "principal_types": ["agent"]}],
      "changed": []
    },
    {"property": "deny_capabilities", "kind": "set", "added": [], "removed": ["crm.export"], "changed": []}
  ],
  "summary": "capabilities +1 -1 ~0; deny_capabilities +0 -1"
}
```

Only properties that changed have a section. `kind` is `keyed` (a list of objects paired by the template's key fields; `changed` items carry `key`, `from` and `to`), `set` (a list of scalars) or `value` (anything else, compared whole). A side with `version: 0` and no `draft_id` is the platform default; a draft side has `version: 0` and its `draft_id`.

A version side carries `signature_status`, the control plane's check of that row as it is stored now (`verified`, `invalid`, `unknown_key` or `not_configured`, as on a version read). A draft side and the platform default have no such field. Anything but `verified` means the overlay compared on that side is not known to be what was published.

- The draft diff is computed exactly as `propose` computes it, so the two agree: `identical: true` is the case `propose` refuses as `no_change`, and `summary` is the summary the change request would carry. When `from.signature_status` is not `verified`, `identical` is always `false` and `summary` opens with `current version failed verification` (see "Propose and reopen"); the sections are then the difference from the stored overlay, and are empty when it cannot be compared.
- The diff of two versions compares the two stored overlays. `identical` and `summary` say only that; read the two `signature_status` values to know whether either side can be trusted.

## Audit and events

Every write commits one audit row and one outbox event with it. Neither carries an id or any of the overlay: a draft appears as a digest of its id, with the template id and the content digests.

| Write | Audit action | Event |
|---|---|---|
| create a draft | `agp.policy.draft.create` | `agp.policy.draft.created` |
| create a draft from a document (with `method`, `status`, `model_id`, `prompt_version`, `prompt_sha256`, `response_sha256`, `errors`) | `agp.policy.draft.create_from_document` | `agp.policy.draft.created` |
| draft from a document refused (outcome `refused`, with `reason` and `method`) | `agp.policy.draft.create_from_document` | none |
| update | `agp.policy.draft.update` | `agp.policy.draft.updated` |
| delete | `agp.policy.draft.delete` | `agp.policy.draft.deleted` |
| test run (outcome `passed` or `failed`) | `agp.policy.draft.test` | `agp.policy.draft.tested` |
| propose | `agp.policy.draft.propose` | `agp.policy.draft.proposed` |
| reopen | `agp.policy.draft.reopen` | `agp.policy.draft.reopened` |
| roll back (the proposal) | `agp.policy.version.rollback` | `agp.policy.version.rollback-proposed` |
| publish (outcome `success`) | `agp.policy.version.publish` | `agp.policy.version.published` |
| publish refused (outcome `refused`, with `reason`) | `agp.policy.version.publish` | none |

The change request itself is audited by the maker-checker module as before (`agp.change.request`, `.approve`, `.reject`, `.execute`).

## The signing key

A version is signed where the maker-checker workflow executes an approved change: in `worker-temporal`. The control API never signs.

| Process | Variable | Content |
|---|---|---|
| `worker-temporal` | `WORKER_POLICY_SIGNING_KEY_FILE` | one PEM block holding an ECDSA P-256 private key, PKCS#8 (`PRIVATE KEY`) or SEC 1 (`EC PRIVATE KEY`). Only read when the maker-checker workflow is requested in `TEMPORAL_WORKFLOWS`; set otherwise, or malformed, it is a start error that names the variable. |
| `worker-temporal` | `WORKER_POLICY_PUBLIC_KEY_FILE` | the same one to eight PKIX `PUBLIC KEY` PEM blocks as `CONTROL_API_POLICY_PUBLIC_KEY_FILE`. It must hold the public half of `WORKER_POLICY_SIGNING_KEY_FILE` and is a start error without that key, malformed, or without that half. Unset beside a signing key, the worker starts with one WARN (`worker.policy_public_keys_unset`). |
| `control-api` | `CONTROL_API_POLICY_PUBLIC_KEY_FILE` | one to eight PKIX `PUBLIC KEY` PEM blocks, each a P-256 key: the current key and any being rotated out. Validated at start. |

There is no key id to configure: a key's id is the lower-case hex SHA-256 of its public key's PKIX DER encoding.

Keep the private key file readable by its owner only (mode 0600 or 0400). When it is readable by group or others the worker logs `worker.policy_signing_key_mode` at WARN once at start, with the variable's name and the mode, and uses the key all the same. Neither the path nor the key is logged.

Both are optional, and publishing fails closed without them:

- No public key in the control API: `propose` and `rollback` answer 503 `policy_signing_unavailable`, so no change request is filed that could never be published. Drafts, test runs, templates and reads of versions work; a version reads `signature_status: not_configured`. Because no version can be verified, none is copied: a draft from `current` or from a `version` is 412 (`current_version_unverified`, `source_version_unverified`), and so is a Policy Advisor conversion that would start a draft from the current version. A draft from a template works.
- No private key in the worker: an approved change publishes nothing. It ends `execution_state: failed`, the draft returns to `draft` with `publish_failure: signing_unavailable`, and the refusal is audited. Configure the key and propose again.

Generate a pair for a non-production installation:

```sh
openssl ecparam -name prime256v1 -genkey -noout | openssl pkcs8 -topk8 -nocrypt -out policy-signing.pem
openssl pkey -in policy-signing.pem -pubout -out policy-signing-public.pem
```

To rotate, add the new public key to the control API's file and to the file of every gateway (`TOOLGW_POLICY_PUBLIC_KEY_FILE`), restart them, then replace the worker's private key. Old versions stay verifiable while their key stays in the file. Remove an old key from the gateway's file only when no tenant's current version is signed with it: the gateway refuses a tenant whose current version names a key it does not trust. Production key management for this key is out of scope of this work.

Keep an old key in the control API's file for as long as any version signed with it may be rolled back to or used as the source of a draft. Once the key is removed those versions read `unknown_key`, and the studio copies nothing from a version it cannot verify.

The worker holds only the current private key. With `WORKER_POLICY_PUBLIC_KEY_FILE` (the chart and the local stack mount it) it verifies every stored version it checks, the current version it publishes over and the version a rollback republishes, with every trusted key, as the control API and the gateway do: a row signed with a key outside the file, or whose signature does not verify, is refused. Without that file it verifies only rows signed with its own key and holds a row signed with an earlier key to its overlay digest and content digest; the control API made the full check when the change was proposed and when the content was copied. A rotation adds the new public key to the file first, as for the other services.

## The local stack

The local Compose stack (`deploy/local/docker-compose.yml`, profile `demo`; see [local-demo.md](local-demo.md)) runs the whole path, and its seed publishes a first version.

- **Keys.** `scripts/local_compose.py init-env` generates the pair with `scripts/local/demokeys`, beside the other key files in `deploy/local/`: `.env.policy-signing.pem` (the private key, SEC 1) and `.env.policy-signing-public.pem` (its PKIX public half). Both are 0600, ignored by git and by the build context, never printed, and checked as a pair before any Compose action. A checkout that ran the stack before this pair existed keeps its other key files and gains the pair on the next `init-env`.
- **Who mounts what.** `worker-temporal` mounts the private key as `WORKER_POLICY_SIGNING_KEY_FILE` and is the only service that does; it also mounts the public key as `WORKER_POLICY_PUBLIC_KEY_FILE`. `control-api` mounts the public key as `CONTROL_API_POLICY_PUBLIC_KEY_FILE`. `tool-gw` mounts the same public key as `TOOLGW_POLICY_PUBLIC_KEY_FILE` and verifies with it the version it enforces.
- **What else it needs** is already there in the demo profile: Temporal and `worker-temporal` with `agp.identity.MakerCheckerWorkflow`, MinIO for the change request's evidence object, and pack `agp.policy` in the demo entitlements both services mount.
- **The seeded version.** The demo seed (`deploy/local/demo/seed/`, story `policy_studio`) makes version 1 the way a tenant would: Olivia Park (operator) creates a draft from `tool-access`, saves the overlay equivalent to the local demo policy (above) with four test cases, runs the tests and proposes; Morgan Ellis (change approver) approves; the worker publishes and signs. The seeder then requires `GET /v1/policy/versions/current` to read `source: tenant` and `signature_status: verified`. A later pass reads the version in force and writes nothing.
- **Enforcement.** `tool-gw` enforces the demo tenant's current version, as described in "Enforcement by the Tool Gateway" below. Every decision it records names the version: `tool-access-v1@sha256:<content digest>` once version 1 is published and the gateway's cache time (10 s) has passed. Version 1 holds the same rules as `deploy/local/policy/authz_demo.rego` (`TOOLGW_POLICY_FILE`), so the calls of the demo are decided as before; that file now decides only for a tenant that has published nothing. The stack keeps the default cache time: the next call after a publish can still be decided by the previous version for up to 10 s.
- **Traffic and the advisor.** After the seed, `deploy/local/demo/up.sh` makes real calls through the gateway (`toolcall.py traffic`) so that the decision log and the [Policy Advisor](policy-advisor.md) have something to show, and runs the advisor once. The advisor's periodic runner stays off in the stack (`CONTROL_API_POLICY_ADVISOR` is unset); a person runs it.
- **A new key pair.** Removing the two policy key files and running `init-env` makes a new pair. The versions a seeded database already holds were signed with the old key and then read `signature_status: unknown_key`. Nothing can be copied from them: a draft from `current`, a draft from a `version` and a rollback are 412. Make the next version from a template (or reseed): its change request says `current version failed verification`, and once it is published the current version verifies again.

## Enforcement by the Tool Gateway

The Tool Gateway's first gate decides every call with the calling tenant's current version: the highest number in `policy_versions`, read from the gateway's own database. `docs/operator/tool-gateway.md`, "Tenant policy versions", is the operator's guide (settings, logs, metrics, upgrades); this section is the contract.

- **Within ten seconds.** A gateway reuses what it resolved for a tenant for at most 10 s (`TOOLGW_POLICY_VERSION_CACHE_TTL`), then reads again. A published version is enforced within that time with no restart; until then the previous version, or the platform default, decides. Each gateway replica has its own cache.
- **No version.** A tenant that has published nothing is decided by the platform's own policy, as before, under the platform's label.
- **The label.** Every decision under a version carries `<template_id>-v<version>@sha256:<content digest>` as its `policy_bundle`: on the audit rows, on the decision row and in the run timeline.
- **The pack.** The gateway enforces a published version whether or not the tenant's `agp.policy` pack is on now. The pack gates publishing and these routes, not enforcement.
- **Pre-approvals.** The risk gate reads `pre_approvals` from the verified current version (`docs/operator/tool-gateway.md`, "Capped pre-approvals").
- **Hybrid tenants.** A gateway reads its own database. In a hybrid installation the data-plane gateway reads the data plane's database, which has no version rows, so a version published here is shown as current and verified by the control plane while data-plane calls are still decided by the data plane's own policy. Nothing is bypassed and the audit labels say which policy decided, but the studio does not enforce on a hybrid data plane today.
- **The key.** The gateway verifies with `TOOLGW_POLICY_PUBLIC_KEY_FILE`, the same public key file as the control API's. A gateway without it cannot verify any version and refuses every tenant that has one. Give the gateway the key before the worker gets its signing key.

A version that cannot be enforced is never replaced by something else: not by the platform default, not by an earlier version, not by what the gateway had cached. Every call of the tenant is denied at the first gate until the cause is repaired, with one of three reasons:

| Reason | When |
|---|---|
| `policy_version_invalid` | A check of the row failed: the overlay or a digest does not fit, the signature does not verify or names an unknown key, no key is configured, the overlay does not satisfy the shipped schema, or the template does not compile over it. |
| `policy_template_unavailable` | The version names a template, or a template digest, that the gateway does not ship (after a release changed `policy.rego`). The gateway never evaluates the shipped template against an overlay approved for another digest. Publish again: a rollback or a new proposal re-signs the content under the shipped digest. |
| `policy_version_rewound` | The current version in the database is below one the gateway already verified for the tenant (rows were removed). The gateway keeps this memory per process; it does not survive a restart. |

If the gateway cannot read the version at all, the call answers 503.

The gateway checks a row in this order: the row is the bound tenant's; the stored overlay against the overlay digest; the content digest against the template id, template digest and overlay digest; the signature, with the tenant taken from the verified caller; the template id and digest against the templates it ships; the overlay against the shipped schema.

A version is one row of `policy_versions` (governance migration 0019), readable by the application role under the tenant's row-level security:

| Column | Content |
|---|---|
| `tenant_id`, `version` | the primary key; versions start at 1 and grow by exactly one per tenant; the current version is the highest |
| `template_id`, `template_digest` | the template and `sha256:<hex of SHA-256(policy.rego)>` |
| `overlay` | the overlay, `jsonb` |
| `overlay_digest` | `sha256:<hex of SHA-256(canonical overlay)>` |
| `content_digest` | binds template id, template digest and overlay digest (not signed: a function of three signed fields) |
| `signing_key_id` | 64 lower-case hex: SHA-256 of the signing key's public PKIX DER |
| `signature` | standard base64 of an ASN.1 DER ECDSA P-256 signature |
| `change_request_id`, `draft_id`, `source_version` | the approval, the draft, and for a rollback the version republished |
| `published_at`, `published_by`, `approved_by` | when, the proposer and the approver (always different) |

The signature is over SHA-256 of this message, seven lines of ASCII each ended by one line feed:

```text
ent-harness/policy-version/v1
tenant_id=01a12af0-7d8a-76c1-a2a2-a893e1603db5
version=1
template_id=tool-access
template_digest=sha256:af9c9ca434df0880765f72d87526daa1b2d8b7b6c1249d8fee574bc6999f490f
overlay_digest=sha256:a8ec0dc1f85c1e4c44e4da417506909e60afdef07879b5c43ed25a0764ffb782
published_at=2026-10-11T12:29:26.282138Z
```

`published_at` is UTC with exactly six fractional digits. The package `internal/shared/contracts/policyversion` (standard library only) holds all of it: `Signed.Canonical`, `Verifier.Verify`, `ParsePublicKeysPEM`, `KeyID`, `CanonicalJSON`, `OverlayDigest`, and a committed test vector (`testdata/vector.json`).

`jsonb` keeps neither key order nor spacing, so a verifier never hashes the stored text. It canonicalises the overlay again (`policyversion.OverlayDigest`: keys sorted by bytes, no white space, integers only, no HTML escaping) and compares the result with the signed `overlay_digest`, then verifies the signature. Any failure means there is no usable version.

The templates are in `internal/shared/contracts/policytemplates` (`Get(id)` returns the source, the entrypoint, the digest and `Validate` for an overlay). To evaluate a verified version: compile the template whose digest the row names with the sandbox restrictions (`policy.NewSandboxed` in `internal/shared/policy`: the network, runtime, time and randomness built-ins are compile errors, a failing built-in is an evaluation error), query the template's `entrypoint`, and load the overlay as the base document `data.overlay`.

## When the current version fails verification

A row of `policy_versions` cannot be changed by the application role (the guard trigger of migration 0019 refuses every update and delete). If one is changed all the same, by a database superuser or by a restore that mixes rows, the signature exists so that the altered content is never enforced. `GET /v1/policy/versions/current` then reads `signature_status: invalid` (or `unknown_key`), and the gateway refuses every call of the tenant with `policy_version_invalid`.

The studio never works from such a row:

| What | With a verified row | With a row that does not verify |
|---|---|---|
| A draft from `current`, or from a `version` | copies the overlay | 412 `current_version_unverified` / `source_version_unverified`, nothing written |
| A rollback to version `n` | republishes its content | 412 `source_version_unverified` when `n` does not verify |
| A Policy Advisor conversion with no draft being edited | starts a draft from the current version | 412 `current_version_unverified`, the proposal stays open |
| `propose` and `rollback` compared with the current version | 412 `no_change` for equal content; the summary is the diff | never `no_change`; the summary opens with `current version failed verification` |
| The draft diff | `identical` and `summary` as `propose` would decide | `identical: false`, the same sentence, `from.signature_status` says why |
| The publish step | publishes | publishes only a change request whose summary carries the sentence; any other ends `publish_failure: current_version_unverified` |

**To repair the tenant, roll back to the last version that verifies.** Find it with `GET /v1/policy/versions/{n}` (`signature_status: verified`), then `POST /v1/policy/versions/{n}/rollback`. The request is filed even when version `n` holds exactly the content the altered row claims to hold (the same `content_digest`). Its summary opens with `current version failed verification`; a second person approves it; the worker publishes the next version, signed, and the tenant's current version verifies again. The gateway serves the tenant within its cache time.

Two other ways lead to the same place, each through a second person who is told: a draft made from a verified earlier version (`{"source": "version", "version": n}`), edited or not, and a draft made from a template.

What does not work, on purpose: starting from the altered row. Its overlay is never copied into a draft, so it can only be published if a person types it into a draft by hand, and then the change request says that the current version failed verification and, when the draft equals the altered row, `compared with its stored content: no changes`.

Drafts and pending change requests created before the alteration was noticed carry no mark. After the tenant is repaired, review the open drafts that were started from the altered version, and reject the pending change requests filed while it was in force rather than approving them.

A summary names only the properties of the template's schema. Every other key of the stored overlay is counted together under the word `other` (for example `other +1 -0 ~0`), so no stored key text reaches a summary and a key the maker-checker module would refuse cannot block the repair.

A change that was approved before the row was altered is not published on that approval (`current_version_unverified`, above): propose it again. Also find out what changed the row; compare it with the change request it names (`change_request_id`) and with the publish audit row (`agp.policy.version.publish`, which carries the overlay digest and the content digest that were signed).

The altered row itself stays where it is, as evidence. Version reads of a row whose overlay has no canonical form (a number that is not an integer, for instance) answer 200 without the overlay, with `overlay_unreadable: true` and `signature_status: invalid`; the list `GET /v1/policy/versions` and the repair above work as for any altered row.

## Limits

| Limit | Value |
|---|---|
| Overlay, as received and in canonical form | 64 KiB |
| Items in each overlay list (`tool-access`) | 200 |
| Test cases in a draft | 50 |
| One case's input | 4 KiB |
| Request body | 384 KiB |
| One case's decision | 1 s (the gateway's own evaluation timeout) |
| One Rego test of the template | 5 s |
| A whole test run | 15 s |
| Test runs evaluated at once in one control API process | 4 (then 503 `policy_test_busy`) |
| Open (unpublished) drafts of a tenant | 50 |
| A list response | 200 items |
| Change request payload | under 1 KiB of the module's 16 KiB (the draft is referenced, never embedded) |

Evaluation never reaches the network, the process environment, the clock or a random source: `http.send`, `net.lookup_ip_addr`, `net.cidr_expand`, `opa.runtime`, `time.now_ns`, `rand.intn`, `uuid.rfc4122`, `trace`, `print`, `io.jwt.encode_sign`, `io.jwt.encode_sign_raw` and `io.jwt.decode_verify` are refused when a module is compiled, for the test run and for the template's Rego tests alike.

## Things to know

- A template change in a new release changes the template's digest. Drafts are re-stamped the next time they are edited or tested and need a new test run. Versions published earlier keep the digest they were signed with, and a gateway of the new release refuses them (`policy_template_unavailable`) until the tenant publishes again. Roll out the control plane and republish each tenant's version before, or together with, the gateway (`docs/operator/tool-gateway.md`, "Upgrading a template").
- The publish step runs where the maker-checker workflow runs. Without `worker-temporal` (or with `exec.temporal` or `agp.identity` off for the tenant) a draft can be edited and tested but not proposed.
- Of several changes proposed against the same version, only the first to be executed is published. Each of the others is refused with `base_changed` when it is executed, whenever it was approved, and is proposed again against the new current version. An approved change therefore never replaces a version its approver did not see.
- Proposing and rolling back file the change request first, in the maker-checker module's own transaction, and then write the draft in the studio's transaction (the draft must hold the request's id, so the request cannot be filed last). If that second transaction fails, the request stays pending and names a draft that does not exist (rollback) or one that is still a draft (propose). Approving it fails closed (`draft_missing`, or the draft is not proposed for that request), so nothing is published; the request is rejected or left to expire, and the operator proposes again. control-api logs `policystudio.write_failed_after_change_request_filed` with the route and the request id when this happens.
- A change request filed directly on `POST /v1/change-requests` with target `policy_overlay` publishes nothing: only a draft the studio marked proposed for that request, holding a passing run, is published. The store enforces the same on `policy_versions`.
