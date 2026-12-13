# Incident Response: Runaway Agent

**Runbook ID:** `ir-runaway-agent`
**Run by:** the on-call security/platform lead, with the on-call SRE/FinOps owner for cost signals
**Trigger:** an agent, agent version, tool, or purpose is looping, escalating cost/token spend, or otherwise executing beyond its expected bound, and an operator needs to halt it and preserve evidence.
**Status:** partially executable — step 3 (engage the real kill switch) is live today; steps that reference automated runaway *detection* (cost/loop-count anomaly) are not — see Preconditions.
**Depends on:** the kill switch (`POST /v1/kill`, `kill_records`, migration `0008_kill_records`). This runbook uses its public HTTP contract only.

## Preconditions

- The kill fabric (`internal/shared/kill`) is Shared Plane, always-on, and serves the kill API: `POST /v1/kill` (`EngageRoute` in `internal/shared/kill/http.go`), `GET /v1/kill`, `GET /v1/kill/{id}`, `POST /v1/kill/{id}/ack` and `POST /v1/kill/{id}/reenable` (`internal/shared/kill/recovery.go`). `kill_records` is an append-only ledger; a kill is undone by acknowledging and re-enabling it (see [kill-recovery.md](kill-recovery.md)), never by deleting the row.
- Engaging a kill requires an authenticated principal whose RBAC role holds `kill.engage` (`operator` or `admin`; `internal/shared/kill/http.go:operatorRole`). A caller without that role gets `403`; a caller for another tenant gets `404` (cross-tenant is indistinguishable from not-found).
- Automated runaway *detection* (cost spike, loop-count anomaly) is not built. Nothing in the codebase pages an operator automatically today: this runbook assumes a human (dashboard review, support escalation, or a suspicious audit trail) already identified the runaway resource.
- `internal/shared/ratelimit` is code-complete but not mounted on any live route (confirmed: no non-test caller of `RegisterIngestEval` in this repository). It cannot be relied on to have already throttled the runaway agent.
- This is a break-glass action. Get explicit authorization from the on-call security/platform lead before engaging a kill against anything beyond the specific implicated scope.

## Recovery Steps

1. **Confirm the signal.** Correlate the report against telemetry and audit only — never act on a raw tenant identifier alone, and never page on a dashboard that is itself leaking raw tenant/customer IDs (escalate that as a separate defect instead). Identify the exact resource: which `agent_version_id`, `agent_id`, `tool` name, `purpose`, or (last resort) `tenant_id` is actually looping or overspending.
2. **Pick the narrowest scope.** The kill fabric supports exactly five scopes (`kill_records` CHECK constraint): `agent_version`, `agent`, `tool`, `purpose`, `tenant`. Always choose the narrowest scope that actually contains the runaway behavior — killing a whole tenant to stop one agent version is not bounded and is not authorized without the security/platform lead's explicit sign-off. An `agent` kill also stops the tool calls of every agent acting through the killed agent's delegation (reason `killed_upstream`); with `agp.identity` off this is best effort, because an agent's delegation chain is then not proven (see [The policy decision log](../operator/policy-decisions.md), Limitations). An `agent_version` kill stops every call of that agent whose SVID does not prove its version, whatever version it claims (reason `version_unproven`), and every call delegated through it; only an SVID that names the version proves it, and only at a Tool Gateway in environment `local` (the local issuer mints such SVIDs; hosted verifiers refuse them today), so in hosted topologies the kill stops the whole agent. The model gateway, the runtime, PeerCalls and approval resumes treat every version as unproven, so there too the kill stops the whole agent. Engage it only once every gateway runs a release that supports version kills (see [Kill snapshot publisher](../operator/kill-publisher.md), "Version kills and the upgrade order"). An `agent` kill, and an `agent_version` kill through the agent its version belongs to, also suspends every active, unexpired PeerCall that agent made: the tool gateway denies them (`a2a_peer_call_suspended`) and every hop resting on them (`a2a_source_suspended`), and they stay suspended after the kill expires. Only re-enabling a kill on that agent (acknowledge, then re-enable) restores them, once no other live kill names the agent, and a PeerCall revoked meanwhile stays revoked. An expired kill cannot be re-enabled (412). To restore PeerCalls an expired kill left suspended, engage a new `agent` kill on the agent with a short `expires_at`, acknowledge it and re-enable it before it expires (the agent is stopped meanwhile). Alternatively, revoke them and have the root principal create new ones.
3. **Engage the kill switch.** Call the real, authenticated endpoint — do not invent an ad hoc flag flip:
   ```
   POST /v1/kill
   { "scope": "agent_version", "scope_id": "<uuidv7>", "reason": "<incident id + short description>" }
   ```
   Send an idempotency key so a retried request against a network timeout replays instead of double-engaging (same key + same body -> the original record, HTTP 200; same key + different body -> `409`). Record the response: `201` (newly engaged) vs `200` (idempotent replay of an existing kill), the returned kill record id, and the exact request body sent (redact nothing from your own incident notes, but never log the raw request past what `internal/shared/audit` already redacts).
4. **If the API is unreachable, unauthorized, or the incident does not map to a valid scope/scope_id, fall back to manual interim containment** by hand (scale the implicated Deployment to zero replicas, or apply a narrowly-scoped egress-denying NetworkPolicy). State explicitly in the incident record that this was manual containment, not the product kill switch, and why the API path did not apply.
5. **Verify containment.** Confirm the kill took effect: query `kill_records` for the new row (tenant-scoped, RLS-visible only to the owning tenant), and confirm the signed Valkey snapshot `kill:{tenant_id}` (or its file fallback) republishes within the heartbeat interval. Confirm no further tool calls, outbox events, or audit entries are produced for the contained scope after the verified cutoff time.
6. **Preserve evidence before any further action.** Capture the audit event chain for both `kill.engage` and, if the runaway loop also produced malformed outbox traffic, any `outbox.quarantine` audit events and `outbox_quarantine` ledger rows correlated by request/trace id. Evidence capture happens before root-cause work disturbs state.
7. **Root-cause and report honestly.** State what was actually observed (telemetry/audit) versus what was inferred. Do not claim an automated cost/loop-count detector flagged this incident — none exists today, so assume a human found it.
8. **Recovery is a person's decision.** Nothing re-enables a kill automatically. When the cause is understood and fixed, acknowledge and re-enable the kill through `POST /v1/kill/{id}/ack` and `POST /v1/kill/{id}/reenable`, as [kill-recovery.md](kill-recovery.md) describes; never invent a `DELETE`/`PATCH` call this API does not expose. If manual interim containment was used instead (step 4), restore the recorded prior replica count/NetworkPolicy state only after the security/platform lead approves.

## Verification

The implicated `agent_version`/`agent`/`tool`/`purpose`/`tenant` produces no further tool calls, outbox events, or audit entries after the recorded cutoff; `kill_records` (or the manual containment's Deployment/NetworkPolicy state) reflects the change; the incident record names the exact scope, scope_id, reason, kill record id (or manual containment resource), and verifying operator.

## Rollback

Rollback of a kill is acknowledge then re-enable, per [kill-recovery.md](kill-recovery.md), after the cause is understood; an expired kill cannot be re-enabled (412) and has stopped denying on its own. Manual containment (step 4) rolls back by restoring the recorded prior replica count or NetworkPolicy state, only after the security/platform lead approves and root cause is understood.

## Evidence

Kill-engagement evidence is the `kill_records`/`audit_events`/outbox rows named in step 6. `scripts/chaos/run_staging_experiment.py` can execute this runbook's checklist against a recorded fixture; a live staging run has not been done.
