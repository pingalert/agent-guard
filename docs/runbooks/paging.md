# P0 Golden-Signal Paging

<!-- RunbookV1 frontmatter. It is placed after the H1 (not before it) because
     scripts/runbooks/validate.py requires the H1 to be the file's first non-blank line; see the
     module docstring in scripts/runbooks/validate_runbooks.py. -->
---
schema: "RunbookV1"
id: "paging"
title: "P0 Golden-Signal Paging"
owner: "on-call SRE (primary), escalate to the service owner named in the Grafana dashboard"
trigger: "a P0 golden-signal alert (request rate, error rate, latency, saturation, dependency readiness, or outbox backlog) crosses its threshold"
preconditions: "the platform chart renders the PrometheusRule (with the Prometheus Operator CRD) and an Alertmanager route only for staging and prod-saas, and deploys no Prometheus or Alertmanager server; where no externally operated Alertmanager consumes them, treat any confirmed breach as equivalent to a page; confirm environment before acting"
recovery_steps:
  - "open the golden-signals dashboard and confirm which signal breached"
  - "check control-api health/readiness and recent deploys/migrations"
  - "if the breach traces to a failed migration, use failed-migration.md instead"
  - "if compromise or a runaway agent loop is suspected, use ir-runaway-agent.md instead"
  - "for an ordinary breach, mitigate with bounded, reversible scaling only"
  - "record incident ID, signal, environment, operator, start time, and action taken"
  - "escalate per the service owner if not recovered within SLO budget"
verification: "the breached signal returns below threshold and stays there for at least one full scrape/aggregation window; health/readiness report ready; no new correlated errors"
rollback: "revert any interim scaling change to its prior replica count once the root cause is fixed"
alertname: "P0GoldenSignalBreach"
url: "https://github.com/pingalert/agent-guard/blob/main/docs/runbooks/paging.md"
severity: "critical"
---

**Runbook ID:** `paging`
**Owner:** on-call SRE (primary), escalate to the service owner named in the Grafana dashboard
**Trigger:** a P0 golden-signal alert (request rate, error rate, latency, saturation, dependency readiness, or outbox backlog — the signal classes emitted by `internal/shared/telemetry` and rendered in `deploy/grafana/p0-golden-signals.json`) crosses its threshold.
**Status:** partially executable: the triage steps below work against the telemetry the services emit today. For `staging` and `prod-saas` the chart renders the PrometheusRule (when the Prometheus Operator CRD is present) and an Alertmanager route and receiver configuration (`deploy/helm/platform/templates/prometheusrules.yaml`, `deploy/helm/platform/templates/alertmanager-config.yaml`); it deploys no Prometheus or Alertmanager server, so a page reaches on-call only if your own Alertmanager consumes that configuration.

## Preconditions

The chart deploys no Prometheus or Alertmanager server; an externally operated Alertmanager must consume the rendered configuration. Where none does, treat any golden-signal breach discovered via dashboard or manual query as equivalent to a page: do not wait for a receiver notification that may never come. Confirm you are looking at the correct environment (local/CI only run synthetic load; staging/prod-saas are the environments that matter for a real page) before acting. Metrics and alert labels must never carry raw tenant/customer identifiers or unbounded label cardinality.

## Recovery Steps

1. Open the golden-signals dashboard (`deploy/grafana/p0-golden-signals.json`) for the affected service and confirm which signal breached: request rate, error rate, latency, saturation, dependency readiness, or outbox backlog.
2. Check control-api health/readiness (the endpoints served alongside the OTel instrumentation) and recent deploys/migrations for the affected namespace: `kubectl -n <namespace> get pods`, `kubectl -n <namespace> describe pod/<name>`, `kubectl -n <namespace> logs deployment/<name> --since=15m`.
3. If the breach traces to a failed or stuck migration Job, stop here and follow [failed-migration.md](failed-migration.md) instead of improvising a database fix from this runbook.
4. If the breach traces to a resource under active investigation for compromise or a runaway agent loop, do not attempt containment from this runbook either: use [ir-runaway-agent.md](ir-runaway-agent.md) instead.
5. For an ordinary capacity/latency/error breach, mitigate with existing, bounded, reversible primitives only (scale the affected Deployment's replica count within its existing HPA bounds; do not edit RBAC, NetworkPolicies, or entitlement/pack configuration from this runbook).
6. Record: incident ID, alert/signal name, environment, operator, start time, and mitigation action taken, correlated by the request/action/audit/event IDs surfaced in telemetry.
7. Escalate per the service owner named on the dashboard if the signal has not recovered within the service's stated SLO budget.

## Verification

The breached signal returns below threshold on the dashboard and stays there for at least one full scrape/aggregation window; health/readiness report ready; no new correlated errors in logs.

## Rollback

Revert any interim scaling change to its prior replica count once the root cause is fixed; a scaling mitigation is never left in place as a permanent fix without a reviewed change.

## Evidence

A synthetic alert reaching a test receiver is exercised locally with `scripts/test_alerts.sh` and `deploy/monitoring/test-receiver.yaml`. No dedicated paging evidence from a hosted environment exists. `scripts/runbooks/validate.py` writes the runbook check's report to the file named by its `--evidence` option.

## Gateway freshness signals (tool-gw)

The same `P0GoldenSignalBreach` alert also carries `service: tool-gw` and three `signal` values. Treat each as a page for a hybrid data plane or a platform gateway.

1. `signal: kill_fetch` (`toolgw_kill_fetch_total{result!="stored"}`): the data plane's kill snapshot fetch is failing. Read the `result` label: `unverifiable` means a signature, key or tenant mismatch (an older gateway refusing a snapshot with `agent_id`, see [Kill snapshot publisher](../operator/kill-publisher.md)); `unavailable` or `error` means the control plane's data-plane listener or the mTLS client is unreachable; `store_failed` means the fallback directory is not writable; `oversize` means the response exceeded 4 MiB.
2. `signal: kill_snapshot_age` (`toolgw_kill_snapshot_age_seconds` above 30): the newest verified snapshot is older than one TTL. Once it passes TTL plus skew (35 seconds by default) the gateway answers 503 to every call of that tenant before any side effect. Check that a publisher (control-api or worker-temporal) is running its heartbeat, then the fetch alert above.
3. `signal: bundle_age` (`toolgw_bundle_cache_age_seconds` above 180): the gateway serves its last verified policy bundle because the control plane has not answered for three refresh intervals. Check control-plane reachability; the cached copy is refused when its signed expiry passes (412 `bundle_stale`).

Do not engage or clear a kill from this section; use [kill-recovery.md](kill-recovery.md) for that.

## SLO burn-rate signals

The same `P0GoldenSignalBreach` alert also carries twelve burn-rate `signal` values, one per objective and window pair, defined in [Service level objectives](../operator/service-level-objectives.md). Each fires when the error budget is burning faster than the sustainable rate over a long window and a short window at once; the short window is what lets it clear soon after the cause is fixed.

1. `signal: gateway_availability_burn_1h` and `gateway_availability_burn_6h` (`severity: critical`; tool calls answered 503 `unavailable`, `toolgw_invocations_total{result="unavailable"}`): the gateway is failing calls now. Read the `stage` label of `toolgw_invocations_total{result="unavailable"}` to see where, then the freshness signals in the section above (kill snapshot, bundle age), the Valkey and Postgres dependencies, and the executor.
2. `signal: control_api_availability_burn_1h` and `control_api_availability_burn_6h` (`severity: critical`; `control_api_http_requests_total{status_class="5xx"}`): control-api is answering 5xx. Follow the recovery steps above; check `control_api_dependency_ready` first.
3. `signal: gateway_availability_burn_1d`, `gateway_availability_burn_3d`, `control_api_availability_burn_1d` and `control_api_availability_burn_3d` (`severity: warning`): a slow burn. Open a ticket and find the cause within the working day; nothing is failing hard right now. Alertmanager routes every `P0GoldenSignalBreach` to the same receiver today, so these arrive on the same channel as a page.
4. `signal: gateway_latency_burn_1h`, `_6h`, `_1d` and `_3d` (`severity: warning`; share of tool calls slower than 1 second, `toolgw_invocation_duration_seconds_bucket{le="1"}`): the call time includes the tool's own upstream time, so a slow tool is not a gateway fault. Compare `toolgw_stage_duration_seconds{stage="execute"}` with the other stages before acting.

A burn-rate alert never says a customer commitment was missed: the objectives are engineering targets, not an SLA. Do not engage or clear a kill from this section; use [kill-recovery.md](kill-recovery.md) for that.

## Kill containment signals (control-api)

The same `P0GoldenSignalBreach` alert also carries `service: control-api` and two `signal` values for the kill switch's engage consumer ([Kill snapshot publisher](../operator/kill-publisher.md), "Containment on engage"). Only that consumer ends runs that were already running when a kill was engaged, so treat each as a page while a kill is live.

1. `signal: kill_containment_stalled` (`control_api_kill_containment_total{kind="pass",result="done"}` has not grown for 5 minutes): no control-api replica finishes a containment pass. Check that control-api runs with kill configured, then the `pass` series by `result`: `standby` only means every replica finds the pass lock taken (a stuck session holding the advisory lock), `failed` with `control-api.kill_contain_failed` stage `lock` or `tenants` means Postgres is unreachable, and stage `deadline` means passes are cut before they reach every tenant (a large backlog is worked off over several passes).
2. `signal: kill_containment_failed` (`control_api_kill_containment_total{result="failed"}` grew for 10 minutes): passes run but a step keeps failing. Read the `kind` label and the `stage` attribute of `control-api.kill_contain_failed`: `kills` (a tenant's kills unreadable), `approval` (a request that cannot be settled stays open and is retried each pass), `run` (a run end failed), `record` (a `kill.contain` audit row was not written; the settlements' own events still record what was done).

Do not engage or clear a kill from this section; use [kill-recovery.md](kill-recovery.md) for that.

## SCIM deprovision signal (control-api)

The same `P0GoldenSignalBreach` alert also carries `service: control-api` and one `signal` value for people whom the identity provider deactivates ([SCIM provisioning](scim-provisioning.md), "Which logins a deactivation covers").

1. `signal: scim_deprovision_logins_unclear` (`control_api_scim_deprovision_logins_total{result="unclear"}` grew in the last hour): a deactivated user had sign-ins that nothing proves to be theirs. The control plane ends nothing on a guess, so the delegations, open approvals and agents under them are still in force, and a session can be live. List them and decide with [SCIM provisioning](scim-provisioning.md), section 7. The alert does not say which tenant it is: run the query of section 7 for every tenant that uses SCIM. While it fires, further cases send no new one, and it ends by itself after an hour whether or not somebody decided; the list of section 7 does not.
