# RBAC role bindings and agent sets

Resource-scoped role bindings narrow three fail-safe actions of the agent-owner to the agents it owns, and let an
admin widen that set to a team's agents. Code: `internal/shared/rbac/binding`; table `role_bindings` (shared
migration 0026); API fragment `api/openapi/fragments/cx-role-bindings.yaml`.

## The model

- **Three fail-safe actions** (`rbac.matrix.v2`): `approval.deny`, `delegation.revoke` and `riskcontext.reject`.
  Admin and operator hold them across the tenant. The agent-owner holds them only **scoped**: on a resource whose
  agent it covers.
- **A caller covers an agent** when the agent's sponsor is the caller itself (its login principal, or its SCIM
  user), or when one of its live role bindings names an agent set the sponsor is in.
- **A role binding** is `{subject: principal | group, role, scope: agent_set(owner group)}`:
  - the subject is an active SCIM user (`principal`) or an active SCIM group (`group`) holding the caller's SCIM
    user;
  - the agent set is the agents whose sponsor is a member of one active SCIM **owner group**;
  - only `agent-owner` may be bound, and only the `agent_set` scope exists (no tool sets, no tenant scope: the
    tenant scope stays the IdP role map);
  - a binding counts only for a caller whose own role-map role is the binding's role. It never widens a role: an
    auditor bound "as agent-owner" gains nothing.

What the agent-owner may do:

| Agent-owner action | Allowed when |
|---|---|
| Deny a held call | the call's agent is one it sponsors, or is in an agent set a binding names for it |
| Revoke a delegation | the grantee agent is covered (same rule) |
| Reject a trust-score proposal | the proposal's agent is covered (same rule) |
| Reject a blast-radius proposal | never (a tool is in no agent set); admin or operator rejects |
| Approve, co-approve, grant, approve a proposal | never, scoped or not |

Elsewhere the agent-owner's deny, revoke or reject is 403 `ERROR_CODE_V1_PERMISSION_DENIED`, and an admin or operator
acts instead. A coverage lookup that fails is 503 and nothing is written.

## The API

Writes need `entitlement.manage` (admin) and an `Idempotency-Key`; reads need `entitlement.manage` or `audit.read`
(admin, auditor). Every write is audited (`rbac.role_binding.create`, `rbac.role_binding.revoke`) with a CloudEvent
(`platform.rbac.role-binding.created`, `.revoked`); their data holds kinds, the role and digests, never an id or a
name. There is no maker-checker on binding writes: a binding confers only fail-safe actions.

Create (201; a replay of the key returns the binding in its current state):

```
POST /v1/rbac/role-bindings
Idempotency-Key: bind-payments-owners-1
{"subject": {"kind": "group", "id": "<SCIM group id>"}, "role": "agent-owner",
 "scope": {"kind": "agent_set", "owner_group_id": "<SCIM owner group id>"}}
```

List the live bindings (`limit` 1..200, default 100; `cursor` is the `next_cursor` of the previous page):

```
GET /v1/rbac/role-bindings?limit=50
-> {"items": [{"id", "subject", "role", "scope", "state": "active", "created_by", "created_at"}], "next_cursor": null}
```

Read one, live or revoked (a revoked one carries `revoked_by` and `revoked_at`):

```
GET /v1/rbac/role-bindings/<id>
```

Revoke (204; one-way; takes effect at the next request, since nothing is cached; a replay of the key is 204):

```
DELETE /v1/rbac/role-bindings/<id>
Idempotency-Key: unbind-payments-owners-1
```

A duplicate live binding is 409; an unknown, inactive or wrong-kind subject or owner group is 400; another tenant's id
is 404. The SCIM groups to bind are listed by `GET /v1/principals?kind=group`.

## SCIM requirements

- **Bindings need SCIM on.** Subjects and owner groups are SCIM principals. SCIM is off in every topology's values
  today, so until a tenant enables it only sponsorship covers.
- **SCIM groups have no membership update route today** (`POST`, `GET` and `DELETE /scim/v2/Groups` only). A
  group's members are fixed at creation; a change means a new group and new bindings.
- **SCIM self needs SCIM `externalId` = the OIDC `sub`.** A caller is matched to its SCIM user only by
  `external_id` = its session's subject; its user name never grants. Where the IdP's SCIM client writes another
  `externalId`, no SCIM user is the caller's, bindings do nothing for it, and only a sponsor that is the caller's
  login id covers. SCIM self assumes one login issuer: wiring SAML or a second OIDC issuer must
  first key it by issuer.
- **Owner-group membership is taken as the tenant's SCIM client states it.** A member that is not a SCIM user (for
  example a login principal id) brings into the agent set the agents it sponsors. Only the tenant's IdP can write
  members, so this is admin-equivalent; it is also the only bridge for agents sponsored by a login id. On the
  subject side only the caller's SCIM user counts: a group whose members hold a login id never makes that login a
  binding subject.

## Explaining effective access

`GET /v1/rbac/effective` explains who may do what. For every action of `rbac.matrix.v2` (or the one named by
`action`) it returns the decision and what decided it, from the same two checks the call sites make:

| Decision | When | What the answer carries |
|---|---|---|
| `allow` | the role holds the action tenant-wide | `grant: {role, scope: "tenant"}` |
| `scoped` | the role holds it only on covered agents (the three fail-safe actions of the agent-owner) | `grant: {role, scope: "covered_agents"}`, plus `coverage` |
| `deny` | the role holds it neither way | `reason: "not_granted"` |

A decision is the reviewed RBAC matrix's; pack entitlements, separation-of-duties checks and module rules may still
refuse a call. The answer carries `bundle_id`, the digest of the exact reviewed matrix it was decided against.

Who may ask, about whom:

- **Yourself**: any matrix role, with no `principal` (or your own id) and no `role`. You are explained in your
  session's role (`role_source: session`); a `role` parameter is 400, so nobody can explain itself in a role it does
  not hold.
- **Another principal**: only `entitlement.manage` or `audit.read` (admin, auditor), with `principal` and `role`
  both given. Any other role gets 403. The platform stores no principal's role (the IdP's groups give it at each
  login), so the asker names it and the answer says `role_source: asserted`: it reads "what could this person do in
  this role", not "this person holds this role". Check the role against the IdP's group report.
- An agent principal gets 403. A service identity gets 403 unless a deployment's service allowlist names the route;
  such a caller acts as auditor, may explain any principal of its tenant, and every call is audited by
  `serviceGuard`. A session caller's call is not audited; nothing is cached or written.

```
GET /v1/rbac/effective?principal=<SCIM user id>&role=agent-owner&action=approval.deny
-> {"matrix_version": "rbac.matrix.v2", "bundle_id": "rbac.matrix.v2:sha256:...",
    "principal": {"id": "<SCIM user id>", "role": "agent-owner", "role_source": "asserted"},
    "actions": [{"action": "approval.deny", "decision": "scoped", "grant": {"role": "agent-owner", "scope": "covered_agents"}}],
    "coverage": {"sponsors": ["<SCIM user id>"], "bindings": [{"id", "subject", "scope"}], "truncated": false,
                 "resolved": "scim_user"}}
```

`coverage` is present only when a decision is scoped (otherwise `null`, and the route reads no table). It is what a
scoped action holds on, read through the same query `Covers` decides with:

- `sponsors`: the principal's own ids; an agent whose sponsor is one of them is covered;
- `bindings`: the live bindings that count for it (its own role, an active subject holding its SCIM user, an active
  owner group), each with its id, the subject that matched and its agent set; an agent whose sponsor is a member of
  one of their owner groups is covered. At most 200 are listed, by id; `truncated` is true when more count;
- `resolved`: how the principal was found: `session` (yourself: your login id plus your session's SCIM user),
  `scim_user` (another principal, found as this tenant's SCIM user) or `none` (no SCIM user of this tenant: a login
  id, an unknown id or another tenant's id, all answered alike; no binding can be listed for it).

Explain a person by their SCIM user id; a login id lists no bindings; `resolved` says which.

A bad, unknown, repeated or empty parameter, or a query that does not parse, is 400; a read error is 503 and no
partial answer is returned.

## Known limits

- **A dead binding.** A binding whose subject (user or group) or owner group is deactivated grants nothing, though
  the list still shows it `active`. Revoke it and create a new one. `GET /v1/rbac/effective` shows which bindings
  count: a live binding missing from the subject's `coverage.bindings` grants nothing.
- **Two identity spaces.** Agents sponsored by a login principal id (the UI's default "me") are in no SCIM
  agent set unless an owner group's members hold that id; only their sponsor covers them otherwise.
- **Tenant-wide `agent.manage`.** Any `agent.manage` holder can change an agent's sponsor and so move it into
  its own scope; the change is audited (`agp.agent.update`). Restricting sponsor changes is not supported yet.
- Agent-owners still read every approval, delegation and proposal of the tenant.
- **Another principal's login id is not resolved.** Explaining another principal finds its SCIM
  self from its SCIM user id; agents it sponsors under its login principal id are not counted as its own, and a
  login id lists no bindings (`resolved: none`). SCIM self is not keyed by issuer yet.
- **No resource-level explanation.** The route explains a principal, not one agent, approval or delegation.
  Combine the agent's sponsor (`GET /v1/agents/{id}`) with `coverage`. A resource that names no agent (a
  blast-radius proposal) is never covered.
- **Bindings that do not count are not listed with a reason.** Compare `GET /v1/rbac/role-bindings` with the
  subject's `coverage.bindings`; a live binding missing there grants nothing.
- **The explanation does not apply the SCIM login gate.** A deactivated SCIM user cannot log in, while its
  explanation still shows its sponsorship (an over-report, the safe direction for an access review).

## How to revoke

1. List the live bindings (`GET /v1/rbac/role-bindings`) and find the one by subject and owner group.
2. `DELETE /v1/rbac/role-bindings/<id>` with a fresh `Idempotency-Key`, as an admin.
3. The next deny, revoke or reject of the subject's members on that set is 403.

Rollback of the feature is a revert of the binaries; the table stays and its rows are simply unused.
