# Per-tenant maker-checker matrix

## What it is

Every high-consequence control-plane change (`POST /v1/change-requests`) is made by one principal and checked by another. The platform decides who may make and who may check each kind with one table, the **platform floor** (`internal/modules/governance/sod/matrix.go`, mirrored by `policies/governance/maker_checker.rego`). A tenant may make that table **stricter, never looser**, to match its own change board: fewer roles that may file a kind, and more distinct checkers who must approve it.

Every tenant starts at the floor. Nothing changes for a tenant until its first matrix is written.

## The floor

One checker approves every kind. The checker is always a `change-approver` who is not the maker; beyond the break-glass renewal cap only a `security-lead` checks `break_glass`. An auditor never checks, and auditor, security-lead and change-approver never make.

| Kind | Makers | Checkers |
|---|---|---|
| `policy_change` | admin, operator | change-approver |
| `break_glass` | operator | change-approver (security-lead beyond the cap) |
| `entitlement_prod` | admin | change-approver |
| `kill_recovery` | operator | change-approver |
| `audit_admin` | admin | change-approver |
| `tool_classification` | admin, operator | change-approver |
| `trusted_issuer` | admin | change-approver |
| `tool_attributes` | admin, operator | change-approver |
| `sod_matrix` | admin | change-approver |

The floor checks run first on every filing and decision, in Go and in the Rego policy, whatever the tenant has set. The tenant's matrix is checked after them and can only refuse.

## What a tenant may set

Per kind, two things:

- `makers`: a non-empty, non-repeating subset of the floor's makers for that kind;
- `required_checkers`: how many distinct checkers must approve, a whole number from 1 (the floor) to 3.

The checkers stay the floor's: a tenant cannot name a checker. A kind the document does not name keeps its floor row. An unknown kind, an unknown key, a `checkers` key, a maker the floor refuses, an empty or repeated list, or a count outside 1 to 3 is 400.

Example document: only admins file policy changes, and two change-approvers must approve them; three must approve a kill recovery.

```json
{"policy_change": {"makers": ["admin"], "required_checkers": 2},
 "kill_recovery": {"makers": ["operator"], "required_checkers": 3}}
```

## Changing the matrix

A matrix change is itself a maker-checker change of kind `sod_matrix`: an admin files it (`entitlement.manage`) and a change-approver who is not the maker approves it. Its payload is the whole proposed document and the version it replaces:

```json
{"kind": "sod_matrix", "payload": {
  "matrix": {"policy_change": {"makers": ["admin"], "required_checkers": 2}},
  "base_version": 0}}
```

On approval the execute step writes the document as the next version. Governance 0045 refuses any other writer: a version is stored only for an approved `sod_matrix` request of the same tenant, with exactly its document, its checker as approver, and `base_version` one below the new version. Versions are never changed or removed.

**Bootstrap.** A tenant without a matrix is at the floor, so its first matrix is filed by an admin with `base_version` 0 and approved by one change-approver under the floor, like any other change. No seed, Helm value or direct write sets a matrix.

**Current version.** Every `agp.change.*` audit row of the tenant carries `sod_matrix_version`; an admin reads the latest with `audit.read`. A `sod_matrix` change whose `base_version` is not the current version is refused with 412 `sod_matrix_not_applicable`, at filing and at approval; re-file it on the current version. Rejecting it still works.

**Decided under the matrix it replaces.** A matrix change is decided under the matrix in force, including that matrix's own `sod_matrix` row. Loosening a matrix that requires two checkers therefore needs two checkers.

## More than one checker

When the tenant's matrix requires N > 1 checkers for a kind:

- each approval before the N-th answers **200 with `state: pending`**. The approval is recorded and audited as `agp.change.co_approve`; there is no event and no workflow signal. A client that treats any 200 from `/approve` as approved is wrong for such tenants: a request is approved only when its `state` is `approved`;
- the N-th distinct checker approves the request;
- the same checker approving again is 409. Reusing a recorded approval's idempotency key for another request, to reject or to file is also 409;
- one checker rejects, as at the floor. Rejection is never refused by the tenant's narrowing of makers, so a request filed before a narrowing can still be rejected (approving it is 403 `conflicting_roles`).

Only earlier approvals that still qualify count: not the maker, not the deciding checker, one per principal, and a recorded role the floor accepts as checker now. Recorded approvals count under the matrix in force at the final approval, whatever matrix they were recorded under. A recorded approval keeps counting with its recorded role for the rest of the request's window, even if the principal has since lost the role; the remedy is that any checker rejects the pending request.

**Expiry in the middle of a co-approval.** The window does not extend. An expired request keeps its recorded approvals as history, and a re-filed request starts again at zero.

## Lock-out

Requiring more checkers than the tenant has change-approvers stops that kind, including `sod_matrix` itself: no request of the kind can be approved, so they expire.

- **Detect it.** Each recorded approval's `agp.change.co_approve` row carries `approvals` and `required_checkers`. An `agp.change.expire` row with `approvals` below `required_checkers` (for example `"2"` of `"3"`) is a request that expired short of its checkers. An admin reads both with `audit.read`.
- **Recover.** In the identity provider, add people to a group that is already mapped to `change-approver`, let them sign in, then re-file. That is not a maker-checker action, so it cannot be locked out. Mapping another group to the role is a change request itself once setup is finished (kind `role_mapping`). There is no platform override.
- **Break glass.** Beyond the break-glass cap only security-leads count, so a `break_glass` row with N > 1 needs N security-leads beyond the cap.

## What the audit rows carry

Every filing, decision, recorded approval, deny and expiry binds the matrix it used:

- `sod_matrix_digest`: SHA-256 of the canonical effective matrix;
- `sod_matrix_source`: `floor`, `tenant` or `tenant_degraded`;
- `sod_matrix_version`: the stored version (0 at the floor);
- `required_checkers`: the count required for the kind.

`agp.change.approve` and `agp.change.co_approve` add `approvals` (the count with this approval); `agp.change.expire` adds `approvals` (the approvals recorded). The `agp.change.execute` row of an applied `sod_matrix` change names the version written and the digest of the matrix now in force. The evidence object of a decision gains the digest, the version and the earlier checkers that counted, each with its role.

## Log lines

- **`sod.tenant_matrix_invalid`** (`version`, `kind`). A later release left a row of the tenant's latest matrix that no longer parses strictly (it dropped the kind, narrowed the floor's makers or lowered the maximum). The matrix is read row by row and marked `tenant_degraded`; it never reads looser than the floor or than what the row still says:
  - a kind the platform no longer knows is ignored;
  - makers are the stored makers the floor still lists; if none remain, no one may file that kind;
  - the count is clamped to 1..3 (1 when it is not a whole number);
  - a row that is not an object reads as the floor row.

  Logged once per degraded row on every filing, decision and expiry of the tenant. Repair: file a `sod_matrix` change on the current version.
- **`sod.tenant_matrix_unreadable`** (`table`: `sod_tenant_matrices` or `sod_change_request_approvals`). A read failed and the operation was refused, writing nothing. Until the read works, filing and deciding every kind answer 503, rejection, `break_glass` and `kill_recovery` included, and expiry is retried by the workflow. A kill already in force stays in force. Restore the grant or the table.
- **`sod.tenant_matrix_apply_refused`** (`kind`, `cause`, `version`: the version it would have written). An approved `sod_matrix` change could not be written; it is retried, logged once per attempt (three), and recorded `failed`. The tenant keeps its current matrix. Causes:
  - `guard`: governance 0045's guard refused the write;
  - `version`: another change moved the version past `base_version`;
  - `check`: the document is over 8 KiB;
  - `other`: anything else.

  Re-file on the current version.

## Rolling deploys

During a rolling deploy an older worker can execute an approved `sod_matrix` change without writing it: its execution state is `recorded`, not `executed`, and the tenant keeps its previous matrix. A `sod_matrix` change recorded but not executed was not applied; re-file it on the current base.

## What it does not govern

The checkers stay the floor's. Human-in-the-loop approvals of tool calls (the two-approver rule for high-consequence calls) are not governed by this matrix.
