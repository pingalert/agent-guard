# Service level objectives

Status: engineering objectives for the vendor-operated and operator-run platform. They are targets the paging rules measure against, not a service level agreement, not a commitment to any customer and not a basis for credits. No uptime figure here is a claim about past or future availability.

Source of the numbers: the repository has no earlier objective for these journeys (the only availability figure in it, 99.9%, is the `agp.sre` pack's own target in `internal/modules/governance/sre/slo.go`, about a different service). The values below are chosen to be conservative, and the operator may tighten or relax them by editing this page and the rule table together.

## Objectives

Each objective is measured over a rolling 30 days.

| Journey | Indicator (good events over all events) | Objective | Basis |
|---|---|---|---|
| Tool call through the gateway: availability | calls not answered 503 `unavailable`, over all calls (`toolgw_invocations_total{result}`) | 99.9% | Chosen conservatively. 4xx results (denied, invalid, rate limited, steered, precondition) are correct answers, not failures. |
| Tool call through the gateway: latency | calls finished within 1 second, over all calls (`toolgw_invocation_duration_seconds`) | 99% | Chosen conservatively. The 1 second bound is the one the existing control-api latency alert uses (p99 above 1 second). The time includes the tool's own upstream time. |
| Control-plane API request: availability | requests not answered 5xx, over all requests (`control_api_http_requests_total{status_class}`) | 99.9% | Chosen conservatively; the existing 5xx alert (above 5% for 5 minutes) is the page for a hard outage, the burn-rate alerts watch the budget. |

The error budget is one minus the objective: 0.1% of events for the 99.9% objectives, 1% for the latency objective.

## Alerts

Burn rate is the observed bad-event ratio divided by the budget. An alert fires only while both its long and its short window are above the threshold (the multi-window, multi-burn-rate pairs of the SRE workbook).

| Long window | Short window | Burn rate | Budget gone in | Availability severity | Latency severity |
|---|---|---|---|---|---|
| 1h | 5m | 14.4 | about 2 days | critical (page) | warning |
| 6h | 30m | 6 | about 5 days | critical (page) | warning |
| 1d | 2h | 3 | about 10 days | warning (ticket) | warning |
| 3d | 6h | 1 | 30 days | warning (ticket) | warning |

Rules live in `deploy/monitoring/rules/p0.yaml` (group `p0-slo-burn-rate`, twelve rules, mirrored by hand into `deploy/helm/platform/templates/prometheusrules.yaml`). The `signal` label is `<journey>_burn_<long window>`, for example `gateway_availability_burn_1h`. The runbook is `docs/runbooks/paging.md`. Latency is warning only because the call time includes the tool's own upstream time.

## Not covered yet

- Kill effective time, approval round trip and outbox lag: no metric for them exists. The kill snapshot freshness alerts cover the kill path's health instead.
- The model gateway (`modelgw_requests_total`): its public surface is still being built.
- Per-tenant objectives: no metric carries a tenant label, by design.
- A fleet-wide view by default: `/status` shows this server's own readings, unless control-api has `CONTROL_API_STATUS_PROMETHEUS_URL` set to a Prometheus base URL. Then request rate, error rate, p99 latency, saturation and dependency readiness are the fleet's (5 minute rates, the alert rules' questions) and the tile says so; any tile Prometheus does not answer stays per-server. The Helm chart does not set the variable yet.
- A ticket route: Alertmanager sends every `P0GoldenSignalBreach` to one receiver, so a warning arrives where a page does.
