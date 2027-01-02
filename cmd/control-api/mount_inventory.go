package main

// Mount inventory (spec §2). Every exported HTTP constructor on main is either an entry here
// (mounted behind its pack and module service) or a reasoned exclusion. TestMountInventoryComplete
// scans internal/modules and internal/shared by AST for every exported function that returns
// http.Handler or takes a *http.ServeMux and fails on anything missing from both.
//
// Standing ruling: a later branch that adds a constructor adds exactly one entry here and
// its mount lines in its plane group's mount_*.go file. hitl's arguments route
// is mounted below. hybrid.NewRegistryHandler (here) and hybrid.NewDataplaneHandler
// (dataplaneInventory) are entries. The data plane's (dataeval) rows left with
// it.

import (
	"github.com/pingalert/agent-guard/internal/exec/modelgw"
	"github.com/pingalert/agent-guard/internal/exec/modelgw/openai"
	"github.com/pingalert/agent-guard/internal/modules/governance/a2a"
	"github.com/pingalert/agent-guard/internal/modules/governance/agent"
	"github.com/pingalert/agent-guard/internal/modules/governance/autonomy"
	"github.com/pingalert/agent-guard/internal/modules/governance/compliance"
	"github.com/pingalert/agent-guard/internal/modules/governance/contextfw"
	"github.com/pingalert/agent-guard/internal/modules/governance/eventsub"
	"github.com/pingalert/agent-guard/internal/modules/governance/graph"
	"github.com/pingalert/agent-guard/internal/modules/governance/marketplace"
	"github.com/pingalert/agent-guard/internal/modules/governance/risk/preview"
	"github.com/pingalert/agent-guard/internal/modules/governance/riskcontext"
	"github.com/pingalert/agent-guard/internal/modules/governance/shadow"
	"github.com/pingalert/agent-guard/internal/modules/governance/sod"
	"github.com/pingalert/agent-guard/internal/modules/governance/sod/policyadvisor"
	"github.com/pingalert/agent-guard/internal/modules/governance/sod/policystudio"
	"github.com/pingalert/agent-guard/internal/modules/governance/sre"
	"github.com/pingalert/agent-guard/internal/modules/governance/tool"
	"github.com/pingalert/agent-guard/internal/modules/governance/trustedissuer"
	"github.com/pingalert/agent-guard/internal/modules/governance/verdicts"
	"github.com/pingalert/agent-guard/internal/shared/audit/archive"
	"github.com/pingalert/agent-guard/internal/shared/audit/decisionlog"
	shareddelegation "github.com/pingalert/agent-guard/internal/shared/delegation"
	"github.com/pingalert/agent-guard/internal/shared/directory"
	"github.com/pingalert/agent-guard/internal/shared/edition"
	"github.com/pingalert/agent-guard/internal/shared/identity"
	"github.com/pingalert/agent-guard/internal/shared/identity/scim"
	"github.com/pingalert/agent-guard/internal/shared/identity/setup"
	"github.com/pingalert/agent-guard/internal/shared/kernel"
	"github.com/pingalert/agent-guard/internal/shared/rbac/binding"
	"github.com/pingalert/agent-guard/internal/shared/rbac/rolemap"
	"github.com/pingalert/agent-guard/internal/shared/ssf"
)

// Plane groups: one mount_*.go file per group, not per module.
const (
	planeGovernance = "governance"
	planeShared     = "shared"
	planeDataplane  = "dataplane"
)

// chainKind selects the request chain a route is served behind.
type chainKind int

const (
	// chainHuman: authenticate -> bridge -> Pack -> service guard -> CSRF -> module.
	chainHuman chainKind = iota
	// chainPublic: no authentication and no pack (/auth/*, /status, /readyz).
	chainPublic
	// chainOwnAuth: the constructor authenticates itself (SCIM bearer).
	chainOwnAuth
)

// Pack IDs the modules gate on. Where a module exports its constant it is used; where it
// documents its pack only in WithPack, the string is copied here (spec §2 "copied by the
// implementer") and TestMountInventoryPacks pins it.
const (
	packExecTemporal kernel.PackID = "exec.temporal"
	packAgpHybrid    kernel.PackID = "agp.hybrid"
)

// inventoryEntry is one mounted constructor.
type inventoryEntry struct {
	Constructor string // "<import path relative to internal/>.<Func>"
	Plane       string
	Packs       []kernel.PackID // every pack must be enabled for the tenant (404 otherwise)
	Routes      []string        // exact net/http patterns served
	Chain       chainKind
	// Feature is the licence feature every route of the entry needs ("" is open source), and
	// RouteFeatures the feature of single patterns of the entry. editionGate (mount.go) refuses a request
	// without it with the licence 403, after authentication and before the pack gate, on both listeners.
	Feature       edition.Feature
	RouteFeatures map[string]edition.Feature
}

// featureOf is the licence feature pattern needs: its own, else the entry's ("" is open source).
func (e inventoryEntry) featureOf(pattern string) edition.Feature {
	if f, ok := e.RouteFeatures[pattern]; ok {
		return f
	}
	return e.Feature
}

func packs(ids ...kernel.PackID) []kernel.PackID { return ids }

// mountInventory is the human-listener inventory.
var mountInventory = []inventoryEntry{
	// ---- governance -----------------------------------------------------------------------
	{Constructor: "modules/governance/agent.NewHandler", Plane: planeGovernance, Packs: packs(agent.Pack), Routes: []string{
		"GET /v1/agents", "POST /v1/agents", "GET /v1/agents/{id}", "PATCH /v1/agents/{id}", "DELETE /v1/agents/{id}",
		"POST /v1/agents/{id}/versions", "GET /v1/agents/{id}/versions", "GET /v1/agents/{id}/versions/{version}",
		"POST /v1/agents/{id}/runs", "GET /v1/agents/{id}/runs/{run}",
		"POST /v1/agents/{id}/runs/{run}/end", "POST /v1/agents/{id}/runs/{run}/taint-resume", "GET /v1/agent-runs", "GET /v1/agent-runs/{run}/timeline", "GET /v1/agent-runs/{root}/tree",
		"GET /v1/agent-sponsor-policy", "PUT /v1/agent-sponsor-policy"}},
	{Constructor: "modules/governance/tool.NewHandler", Plane: planeGovernance, Packs: packs(tool.Pack), Routes: []string{
		"GET /v1/tools", "POST /v1/tools", "GET /v1/tools/{name}", "PATCH /v1/tools/{name}", "DELETE /v1/tools/{name}",
		"POST /v1/tools/{name}/versions", "GET /v1/tools/{name}/versions", "GET /v1/tools/{name}/versions/{ordinal}",
		"POST /v1/tools/{name}/versions/{ordinal}/validate-args", "GET /v1/mcp-servers", "POST /v1/mcp-servers", "GET /v1/mcp-servers/{name}"}},
	{Constructor: "modules/governance/delegation.NewHandler", Plane: planeGovernance, Packs: packs(shareddelegation.Pack), Routes: []string{
		"POST /v1/delegations", "GET /v1/delegations", "GET /v1/delegations/{id}", "POST /v1/delegations/{id}/revoke"}},
	{Constructor: "modules/governance/graph.NewHandler", Plane: planeGovernance, Packs: packs(graph.Pack), Routes: []string{
		"GET /v1/agents/capability-graph"}},
	{Constructor: "modules/governance/contextfw.NewHandler", Plane: planeGovernance, Packs: packs(contextfw.Pack), Routes: []string{
		"GET /v1/context/sources", "GET /v1/context/sources/{source_id}/acl", "PUT /v1/context/sources/{source_id}/acl", "POST /v1/context/retrievals"}},
	{Constructor: "modules/governance/contextfw.NewIFCHandler", Plane: planeGovernance, Packs: packs(contextfw.Pack), Routes: []string{
		"GET /v1/context/destinations", "PUT /v1/context/destinations", "POST /v1/context/flow-decisions"}},
	{Constructor: "modules/governance/hitl.NewHandler", Plane: planeGovernance, Packs: packs(shareddelegation.Pack, packExecTemporal), Routes: []string{
		"POST /v1/approvals", "GET /v1/approvals", "GET /v1/approvals/{id}", "GET /v1/approvals/{id}/arguments", "GET /v1/approvals/{id}/result",
		"POST /v1/approvals/{id}/approve", "POST /v1/approvals/{id}/deny", "POST /v1/approvals/{id}/co-approve"}},
	// maker-checker ChangeRequests (not HITL).
	{Constructor: "modules/governance/sod.NewHandler", Plane: planeGovernance, Packs: packs(sod.Pack, packExecTemporal), Routes: []string{
		"POST /v1/change-requests", "GET /v1/change-requests", "GET /v1/change-requests/{id}",
		"POST /v1/change-requests/{id}/approve", "POST /v1/change-requests/{id}/reject"}},
	// the Policy Studio (templates, drafts, test runs, proposals, signed versions).
	{Constructor: "modules/governance/sod/policystudio.NewHandler", Plane: planeGovernance, Packs: packs(policystudio.Pack), Routes: policystudio.Routes},
	{Constructor: "modules/governance/sod/policyadvisor.NewHandler", Plane: planeGovernance, Packs: packs(policyadvisor.Pack), Routes: policyadvisor.Routes}, // the Policy Advisor
	{Constructor: "modules/governance/verdicts.NewHandler", Plane: planeGovernance, Packs: packs(verdicts.Pack), Routes: verdicts.Routes},                    // signed verdicts and replay
	{Constructor: "modules/governance/risk/preview.NewHandler", Plane: planeGovernance, Packs: preview.PreviewPacks, Routes: []string{preview.PreviewRoute}},
	// (N3),: one entry.
	{Constructor: "modules/governance/riskcontext.NewHandler", Plane: planeGovernance, Packs: packs(riskcontext.Pack), Routes: []string{
		"POST /v1/risk/context/proposals", "GET /v1/risk/context/proposals", "POST /v1/risk/context/proposals/{id}/approve", "POST /v1/risk/context/proposals/{id}/reject",
		"GET /v1/risk/context/agents/{agent_id}", "GET /v1/risk/context/tools/{name}/versions/{version}"}},
	{Constructor: "modules/governance/autonomy.NewHandler", Plane: planeGovernance, Packs: packs(autonomy.PackID), Routes: []string{"GET " + autonomy.Route}},
	{Constructor: "modules/governance/a2a.NewHandler", Plane: planeGovernance, Packs: packs(a2a.Pack), Routes: []string{
		"POST /v1/a2a/peer-calls", "GET /v1/a2a/peer-calls", "GET /v1/a2a/peer-calls/{id}", "POST /v1/a2a/peer-calls/{id}/revoke", "GET /v1/a2a/coverage"}},
	{Constructor: "modules/governance/bundle.NewHandler", Plane: planeGovernance, Packs: packs(packAgpHybrid), Routes: []string{
		"POST /v1/policy-bundles", "GET /v1/policy-bundles/{bundle_id}/versions/{version}"}, Feature: edition.HybridDataPlanes},
	{Constructor: "modules/governance/hybrid.NewRegistryHandler", Plane: planeGovernance, Packs: packs(packAgpHybrid), Routes: []string{
		"POST /v1/hybrid/dataplanes", "GET /v1/hybrid/dataplanes", "POST /v1/hybrid/dataplanes/{id}/retire"}, Feature: edition.HybridDataPlanes},
	{Constructor: "modules/governance/shadow.NewHandler", Plane: planeGovernance, Packs: packs(shadow.Pack), Routes: []string{
		"GET /v1/shadow/connectors", "POST /v1/shadow/connectors/{id}/sync", "GET /v1/shadow/items", "GET /v1/shadow/items/{id}",
		"POST /v1/shadow/items/{id}/qualify", "POST /v1/shadow/connector-configs", "GET /v1/shadow/connector-configs",
		"GET /v1/shadow/connector-configs/{id}", "PATCH /v1/shadow/connector-configs/{id}", "DELETE /v1/shadow/connector-configs/{id}"}},
	{Constructor: "modules/governance/shadow.NewSaaSInventoryHandler", Plane: planeGovernance, Packs: packs(shadow.Pack, shadow.SaaSInventoryPack), Routes: []string{
		"GET /v1/shadow/saas-inventory/adapters"}},
	{Constructor: "modules/governance/marketplace.NewHandler", Plane: planeGovernance, Packs: packs(marketplace.Pack), Routes: []string{
		"GET /v1/marketplace/listings", "POST /v1/marketplace/listings", "GET /v1/marketplace/listings/{id}",
		"POST /v1/marketplace/listings/{id}/approve", "POST /v1/marketplace/listings/{id}/clone", "POST /v1/marketplace/compositions"}},
	// the agp.sre cost roll-up (api/openapi/fragments/p5-sre.yaml).
	{Constructor: "modules/governance/sre.NewCostRollupHandler", Plane: planeGovernance, Packs: packs(sre.Pack), Routes: []string{sre.CostRollupRoute}},

	// the compliance report export (api: GET /v1/compliance/report and POST /v1/compliance/report/verify, scope audit.read).
	{Constructor: "modules/governance/compliance.NewHandler", Plane: planeGovernance, Packs: packs(compliance.Pack), Routes: []string{compliance.ReportRoute, compliance.VerifyRoute}, Feature: edition.EvidenceSignedPacks},
	// tenant event subscriptions (api/openapi/fragments/cx-event-subscriptions.yaml).
	{Constructor: "modules/governance/eventsub.NewHandler", Plane: planeGovernance, Packs: packs(eventsub.Pack), Routes: eventsub.Routes,
		RouteFeatures: map[string]edition.Feature{"GET /v1/event-subscriptions/{id}/stream": edition.SIEMSinks,
			"POST /v1/event-subscriptions/{id}/stream/resume": edition.SIEMSinks}},
	// per-tenant trusted issuers, read-only (api/openapi/fragments/cx-trusted-issuers.yaml).
	{Constructor: "modules/governance/trustedissuer.NewHandler", Plane: planeGovernance, Packs: packs(trustedissuer.Pack), Routes: trustedissuer.Routes},

	// ---- shared ---------------------------------------------------------------------------
	{Constructor: "shared/tenancy.NewHandler", Plane: planeShared, Routes: []string{"GET /v1/tenants/{id}"}},
	{Constructor: "shared/tenancy.NewLifecycleHandler", Plane: planeShared, Routes: []string{
		"POST /api/v1/tenants", "POST /api/v1/tenants/{id}/suspend", "POST /api/v1/tenants/{id}/resume",
		"POST /api/v1/tenants/{id}/offboard", "POST /api/v1/tenants/{id}/legal-hold", "GET /api/v1/tenants/{id}/lifecycle"},
		// the open-source edition is single-tenant: creating a tenant through the API needs the licence.
		RouteFeatures: map[string]edition.Feature{"POST /api/v1/tenants": edition.TenancyMultiTenant}},
	// the installation's edition, licence and feature states (core, no pack).
	{Constructor: "shared/edition.NewHandler", Plane: planeShared, Routes: []string{edition.Route}},
	{Constructor: "shared/kill.NewHandler", Plane: planeShared, Routes: []string{
		"POST /v1/kill", "GET /v1/kill", "GET /v1/kill/{id}", "POST /v1/kill/{id}/ack", "POST /v1/kill/{id}/reenable"}},
	// the tenant's principal directory (active users), for the UI's people pickers.
	{Constructor: "shared/directory.NewHandler", Plane: planeShared, Routes: []string{directory.Route}},
	// A person, their groups and mapped role for the console's People screen (entitlement.manage), core, no pack.
	{Constructor: "shared/directory.NewPersonHandler", Plane: planeShared, Routes: []string{directory.PersonRoute}},
	// the tenant's role mapping and its history (api/openapi/fragments/cx-role-mapping.yaml), core, no pack.
	{Constructor: "shared/rbac/rolemap.NewHandler", Plane: planeShared, Routes: rolemap.Routes},
	// resource-scoped role bindings (api/openapi/fragments/cx-role-bindings.yaml), core RBAC, no pack.
	{Constructor: "shared/rbac/binding.NewHandler", Plane: planeShared, Routes: binding.Routes},
	{Constructor: "exec/modelgw.Register", Plane: planeShared, Packs: packs(modelgw.PackID), Routes: []string{modelgw.RoutePattern}},
	// the OpenAI-compatible chat completions route, an agent principal's only (chat_completions.go).
	{Constructor: "exec/modelgw/openai.NewHandler", Plane: planeShared, Packs: packs(modelgw.PackID), Routes: []string{openai.RoutePattern}},
	// S3: the classify route tool-gw's injection classifier calls (injection_classify.go).
	{Constructor: "exec/modelgw.NewInjectionHandler", Plane: planeShared, Packs: packs(modelgw.PackID), Routes: []string{modelgw.InjectionRoute}},
	// the policy decision log tool-gw writes with every decision (pack agp.policy).
	{Constructor: "shared/audit/decisionlog.NewHandler", Plane: planeShared, Packs: packs(decisionlog.Pack), Routes: []string{decisionlog.ListRoute, decisionlog.SummaryRoute, decisionlog.DetailRoute}},
	{Constructor: "shared/identity.NewHandler", Plane: planeShared, Chain: chainPublic, Routes: []string{
		"GET /auth/login", "GET /auth/callback", "POST /auth/callback", "POST /auth/logout", "GET /auth/session",
		// Console P0-2: the caller's own sessions; the handler authenticates the cookie and checks CSRF itself.
		"GET /auth/sessions", "DELETE /auth/sessions/{ref}", "POST /auth/sessions/revoke-all"}},
	{Constructor: "shared/identity.NewSetupStatusHandler", Plane: planeShared, Chain: chainPublic, Routes: []string{"GET /auth/setup-status"}},
	// The install's identity provider for the console's Identity provider screen (entitlement.manage), core, no pack.
	{Constructor: "shared/identity.NewProviderHandler", Plane: planeShared, Routes: []string{identity.ProviderRoute}},
	// Console P0-2, P0-3: a person's sessions, listed and ended by session.manage (core identity, no pack).
	{Constructor: "shared/identity.NewPrincipalSessionsHandler", Plane: planeShared, Routes: identity.PrincipalSessionsRoutes},
	{Constructor: "shared/identity/scim.NewHandler", Plane: planeShared, Chain: chainOwnAuth, Routes: []string{
		"POST /scim/v2/Users", "GET /scim/v2/Users/{id}", "PUT /scim/v2/Users/{id}", "PATCH /scim/v2/Users/{id}", "DELETE /scim/v2/Users/{id}",
		"POST /scim/v2/Groups", "GET /scim/v2/Groups/{id}", "DELETE /scim/v2/Groups/{id}"}},
	// SCIM bearer tokens minted, listed and revoked through the API (entitlement.manage), core, no
	// pack; composed only with CONTROL_API_SCIM=enabled (scim_tokens.go), else 503.
	{Constructor: "shared/identity/scim.NewTokenHandler", Plane: planeShared, Routes: scim.TokenRoutes},
	{Constructor: "shared/identity/setup.NewHandler", Plane: planeShared, Routes: setup.Routes},
	{Constructor: "shared/statuspage.Handler", Plane: planeShared, Chain: chainPublic, Routes: []string{"GET /status"}},
	{Constructor: "shared/telemetry.Readiness", Plane: planeShared, Chain: chainPublic, Routes: []string{"GET /readyz"}},
	// the SSF/CAEP receiver (api/openapi/fragments/cx-ssf-receiver.yaml). Public at the HTTP layer:
	// the signed SET is the credential (ssf_receiver.go).
	{Constructor: "shared/ssf.NewHandler", Plane: planeShared, Chain: chainPublic, Routes: []string{ssf.Route}},
	// The audit-trail pack keeps its install-level gate (cx_audit_register.go, unchanged); it is
	// served behind authenticate + bridge so a verified identity reaches it in production.
	{Constructor: "shared/audit.Register", Plane: planeShared, Routes: []string{"GET /api/v1/audit-events", "GET /api/v1/agents/{id}/evidence-trail"}},
	// SIEM export operations (api/openapi/fragments/cx-audit-exports.yaml), behind the
	// install-level CONTROL_API_SIEM_EXPORT (siem_export.go).
	{Constructor: "shared/audit/archive.NewExportsHandler", Plane: planeShared, Routes: archive.ExportRoutes, Feature: edition.SIEMSinks},
}

// inventoryExclusions are exported HTTP constructors deliberately not mounted, with reasons.
var inventoryExclusions = map[string]string{
	"shared/policy.NewHandler":                         "internal OPA debug handler; not a public API",
	"shared/audit.NewHandler":                          "composed by audit.Register through installCXAudit",
	"shared/audit/archive.NewTrailHandler":             "composed by archive.RegisterTrail through audit.Register",
	"shared/audit/archive.RegisterTrail":               "composed by audit.Register through installCXAudit",
	"shared/audit/archive.RegisterPrivilegedReadAlert": "composed by audit.Register through installCXAudit",
	"shared/audit/archive.NewPrivilegedReadAlert":      "composed by archive.RegisterPrivilegedReadAlert",
	"shared/ratelimit.RegisterIngestEval":              "limiter wrapper around existing routes, not a route set",
	"modules/governance/invoke.NewBreakGlassHandler":   "run-start break-glass bypasses the qualification gate control-api no longer composes; kept in invoke for an external issuer",
	"shared/api/middleware.Pack":                       "the chain's per-tenant pack gate (mount.go), not a route",
	"shared/api/middleware.PackResource":               "pack gate wrapper, not a route",
	"shared/api/middleware.SetPack":                    "entitlement mutation handler with no public route contract in platform-v1.yaml; mounting it is new behavior (deviation, see report)",
	"shared/tenancy.RequireActiveTenant":               "lifecycle admission wrapper for agent-run starters (run owners call AdmitTx); not a route",
	"shared/edition.Require":                           "the chain's edition gate (mount.go), not a route",
}
