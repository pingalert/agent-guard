# Editions

PingAlert Agent Guard is one binary with two editions.

- **Open source.** Without a licence, the installation runs the open-source core under the Apache License, Version
  2.0 (`LICENSE`).
- **Enterprise.** A signed licence key, verified offline at start (`PLATFORM_LICENCE_FILE`), turns on the enterprise
  features it lists.

## The licence rule

This product is licensed under the Apache License, Version 2.0 (see LICENSE), except the ee/ directory and every path
listed in ee/PATHS, which are licensed under the PingAlert Agent Guard Enterprise Licence (see ee/LICENSE). Enterprise
features run only with a valid licence key; see this page. `ee/LICENSE` is a draft that requires legal review before
use.

## The open-source edition

The open-source edition includes:

- the agent registry and agent approval;
- local shadow discovery, the generic SaaS adapter included;
- the policy engine and policy templates;
- the tool gateway and MCP enforcement;
- the kill switch;
- basic human approvals (HITL, co-approve included);
- the audit log query and the evidence trail;
- the risk engine;
- the SDKs and attach adapters;
- the local demo stack;
- OpenTelemetry;
- SSO (OIDC, SAML) and SCIM protocol support;
- signed verdicts and replay;
- high availability (replicas and HPA; not gated);
- change requests of every kind except `break_glass` and `sod_matrix`: `policy_change`, `kill_recovery`,
  `tool_classification`, `trusted_issuer`, `tool_attributes`, `entitlement_prod` and `audit_admin`.

## Enterprise features

Every feature not in this table is in the open-source edition.

| Feature id | What | Code paths (ee/PATHS or ee/) | Routes and settings | Gate |
|---|---|---|---|---|
| `inventory.cross_vendor` | AWS and Google agent registry connectors | `ee/` | the AWS and Google shadow connector kinds | `inventorykinds` seam  |
| `identity.vendor_connectors` | vendor-specific SSO and SCIM connectors | none yet | none | none (no code) |
| `oversight.maker_checker` | break-glass (recorded only, no effect yet) and tenant SoD matrices | `sod/tenant_matrix.go` | change-request kinds `break_glass`, `sod_matrix` | `sod.WithKindAllowed` |
| `tenancy.multi_tenant` | more than one tenant; organisation admin | none (gate only) | `POST /api/v1/tenants` | route |
| `evidence.signed_packs` | signed compliance packs | `governance/compliance/` | `/v1/compliance/report`, `/verify` | route |
| `siem.sinks` | Sentinel, SecOps, OCSF stream, SIEM exports | `adapters/siemsink/`, `archive/exports*.go`, `archive/ocsf.go`, `eventsub/sink.go`, `eventsub/stream*.go`, `siem_export.go` | `/v1/audit/exports*`; stream routes; formats `ocsf`, `sentinel`, `secops`; `CONTROL_API_SIEM_EXPORT` | routes, `eventsub.WithStreams`, boot |
| `audit.object_lock` | audit archive Object Lock retention | `archive/objectlock.go`, `archive/segment_sweep.go` | `cmd/audit-archive` | none yet |
| `hybrid.data_planes` | hybrid, sovereign and air-gap data planes | `governance/hybrid/`, `exec/hybrid/`, `governance/bundle/`, `govsnapshot/`, `airgap/`, toolgw bundle files, `mount_dataplane.go`, `dataplane_mtls.go`, `hybrid_*.go` | `/v1/hybrid/dataplanes*`, `/v1/policy-bundles*`, `CONTROL_API_DATAPLANE_ADDR` | routes, boot |
| `ops.fleet_status` | fleet-wide status | `status_fleet.go` | `CONTROL_API_STATUS_PROMETHEUS_URL` | boot |
| `quota.editions` | per-tenant edition quota profiles | none yet (`ratelimit.EditionLimits` takes one fixed profile) | none | none (no code) |

### How a gate refuses

- **Routes.** A gated control-api route of an installation without the feature answers 403 on the human and the
  service listener alike, after authentication (an anonymous request still gets 401) and before the pack check:

  ```json
  {"code":"ERROR_CODE_V1_PERMISSION_DENIED","message":"enterprise licence required","request_id":"<UUIDv7>",
   "details":["feature:<id>"],"reason_code":"enterprise_licence_required"}
  ```

  The gated routes: `GET /v1/compliance/report` and `POST /v1/compliance/report/verify` (`evidence.signed_packs`);
  `POST /v1/policy-bundles`, `GET /v1/policy-bundles/{bundle_id}/versions/{version}` and the three
  `/v1/hybrid/dataplanes` routes (`hybrid.data_planes`); the three `/v1/audit/exports` routes and the two
  event-subscription stream routes (`siem.sinks`); `POST /api/v1/tenants` (`tenancy.multi_tenant`).
- **Module seams.** A change request of kind `break_glass` or `sod_matrix` (`oversight.maker_checker`), and an event
  subscription of format `ocsf`, `sentinel` or `secops` (`siem.sinks`), are refused at create with the same body.
  Plain `cloudevents` subscriptions stay open source.
- **Background parts.** Without the feature, control-api does not start the SIEM export worker
  (`CONTROL_API_SIEM_EXPORT`, `siem.sinks`), the fleet status sampler (`CONTROL_API_STATUS_PROMETHEUS_URL`,
  `ops.fleet_status`) or the data-plane mTLS listener (`CONTROL_API_DATAPLANE_ADDR`, `hybrid.data_planes`), and logs
  one warning for each.
- **Single tenant.** The open-source edition creates no tenant through the API: `POST /api/v1/tenants` needs
  `tenancy.multi_tenant`. A tenant created otherwise (the development seed's SQL) is not refused, and every other
  tenant lifecycle route stays open source.
- **Cross-vendor connectors.** Without a licence, a vendor-kind connector-config create answers 400 (unknown kind)
  rather than the 403: the `inventorykinds` seam works at registration, so the kind is simply not registered.

`GET /v1/edition` shows the installation's edition, its status (`oss`, `invalid`, `not_yet_valid`, `active`, `grace`
or `expired`), its trust (`production` or `development`), the licence fields and each feature's state.

## When a licence lapses

- A licence fault (missing, unreadable, oversized, malformed or wrongly signed) runs the installation as the
  open-source edition from the next start, and enterprise routes then answer 403. Fix the file, then restart: the
  licence is read once, at start.
- An expired licence keeps its features for 14 days of grace, shown as status `grace` in `GET /v1/edition`.
- After the grace period, routes and module seams lock at `expires_at` plus 14 days. The parts started under the
  licence (the SIEM export worker, the fleet status sampler, the data-plane listener) keep running until the next
  restart.
- A tenant's `sod_matrix`, always stricter than the platform floor, stays in force after a lapse. Without a licence
  it cannot be changed.
- Event subscriptions of a stream format (`ocsf`, `sentinel`, `secops`) that already exist keep delivering after a
  lapse, and on an installation without a licence: `outbox-publisher` delivers them and checks no licence. Only
  creating one is gated (`siem.sinks`); `DELETE /v1/event-subscriptions/{id}` stops one.

## Development

`demokeys licence` mints a development licence for the local stack (`ee/README.md`). The local stack mounts it, so
the demo runs with every feature on. A development licence is honoured only when `CONTROL_API_ENVIRONMENT` is
explicitly `local` or `ci`. The development licence works only in development builds (the local stack, built with the Go tag `devlicence`);
release images never accept it, and a binary built by hand with plain `go build` is a release build.
