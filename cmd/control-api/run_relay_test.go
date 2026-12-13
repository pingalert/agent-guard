package main

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	platformv1 "github.com/pingalert/agent-guard/gen/go/platform/v1"
	"github.com/pingalert/agent-guard/internal/shared/svidauth/testsvid"
	"github.com/pingalert/agent-guard/internal/shared/tenancy"
)

// unit tests of the run relay's control-api half (run_relay.go, config.go, identity.go,
// service_listener.go): the allowlist rules, the agent header refusals and the relay chain over a
// real mutual-TLS listener (svcFixture, fake entitlement DB: an admitted call is 503 at the audit step).

const (
	relayStartRoute = "POST /v1/agents/{id}/runs"
	relayEndRoute   = "POST /v1/agents/{id}/runs/{run}/end"
	relayAgent      = "01900000-0000-7000-8000-0000000135a1"
	relayRunID      = "01900000-0000-7000-8000-0000000135d1"
)

// relayAllowlistJSON is a v2 allowlist from groups and callers (caller -> role, groups).
func relayAllowlistJSON(t *testing.T, groups map[string][]string, callers map[string][2]any) string {
	t.Helper()
	c := map[string]any{}
	for id, entry := range callers {
		c[id] = map[string]any{"role": entry[0], "groups": entry[1]}
	}
	raw, err := json.Marshal(map[string]any{"schema": "control-api-service-allowlist.v2", "trust_domain": svcTD, "groups": groups, "callers": c})
	if err != nil {
		t.Fatal(err)
	}
	return string(raw)
}

// relayAllowlist is the relay allowlist of the tests: the worker in review-read, and tool-gw with the
// role agent-run-relay in agent-run-relay.
func relayAllowlist(t *testing.T) string {
	return relayAllowlistJSON(t, map[string][]string{
		"review-read":     {svcRouteList, svcRouteItem},
		"agent-run-relay": {relayStartRoute, relayEndRoute},
	}, map[string][2]any{
		workerID: {"injection-classifier", []string{"review-read"}},
		toolGwID: {"agent-run-relay", []string{"agent-run-relay"}},
	})
}

// relayPacks turns on the packs the relay chain checks, except those named.
func relayPacks(f *svcFixture, tenant string, except ...string) {
	for _, pack := range []string{"agp.core", "agp.tools", "agp.identity"} {
		skip := false
		for _, e := range except {
			skip = skip || e == pack
		}
		if !skip {
			f.ents.set(tenant, pack, "enabled")
		}
	}
}

// relayHeaders are the relay hop's identity headers.
func relayHeaders(tenant, agent string) http.Header {
	h := tenantHeader(tenant)
	if agent != "" {
		h.Add(serviceAgentHeader, agent)
	}
	return h
}

func TestRelayAllowlistRules(t *testing.T) {
	both := []string{relayStartRoute, relayEndRoute}
	cases := map[string]struct {
		groups  map[string][]string
		callers map[string][2]any
		rule    string
	}{
		"relay group with only the start route": {
			groups:  map[string][]string{"agent-run-relay": {relayStartRoute}},
			callers: map[string][2]any{toolGwID: {"agent-run-relay", []string{"agent-run-relay"}}},
			rule:    `group "agent-run-relay" must name exactly`,
		},
		"relay group with a third route": {
			groups:  map[string][]string{"agent-run-relay": {relayStartRoute, relayEndRoute, svcRouteList}},
			callers: map[string][2]any{toolGwID: {"agent-run-relay", []string{"agent-run-relay"}}},
			rule:    `group "agent-run-relay" must name exactly`,
		},
		"another group names the start route": {
			groups:  map[string][]string{"review-read": {svcRouteList, relayStartRoute}},
			callers: map[string][2]any{workerID: {"injection-classifier", []string{"review-read"}}},
			rule:    `the agent run routes are granted only by group "agent-run-relay"`,
		},
		"relay role with another group too": {
			groups:  map[string][]string{"agent-run-relay": both, "review-read": {svcRouteList}},
			callers: map[string][2]any{toolGwID: {"agent-run-relay", []string{"agent-run-relay", "review-read"}}},
			rule:    "role agent-run-relay holds only group agent-run-relay",
		},
		"relay role without the relay group": {
			groups:  map[string][]string{"agent-run-relay": both, "review-read": {svcRouteList}},
			callers: map[string][2]any{toolGwID: {"agent-run-relay", []string{"review-read"}}},
			rule:    "role agent-run-relay holds only group agent-run-relay",
		},
		"two callers hold the relay group": {
			groups: map[string][]string{"agent-run-relay": both},
			callers: map[string][2]any{toolGwID: {"agent-run-relay", []string{"agent-run-relay"}},
				workerID: {"agent-run-relay", []string{"agent-run-relay"}}},
			rule: "at most one caller may hold it",
		},
	}
	for name, c := range cases {
		_, err := parseServiceAllowlist([]byte(relayAllowlistJSON(t, c.groups, c.callers)), "staging")
		if err == nil || !strings.Contains(err.Error(), c.rule) {
			t.Errorf("%s: %v, want an error naming %q", name, err, c.rule)
		}
	}
	if _, err := parseServiceAllowlist([]byte(relayAllowlist(t)), "staging"); err != nil {
		t.Fatalf("the relay allowlist: %v", err)
	}
	// The chart's shape with injection on: one tool-gw entry, role injection-classifier, both groups.
	shared, err := parseServiceAllowlist([]byte(relayAllowlistJSON(t, map[string][]string{
		"injection-classify": {"POST /v1/governance/injection/classify"},
		"agent-run-relay":    both,
	}, map[string][2]any{toolGwID: {"injection-classifier", []string{"injection-classify", "agent-run-relay"}}})), "staging")
	if err != nil {
		t.Fatalf("injection-classifier with the relay group: %v", err)
	}
	grant := shared.callers[toolGwID]
	if len(grant.relay) != 2 || grant.relay[relayStartRoute] != agentRunRelayGroup || grant.relay[relayEndRoute] != agentRunRelayGroup {
		t.Fatalf("grant.relay = %v", grant.relay)
	}
	if _, ok := grant.routes[relayStartRoute]; ok {
		t.Fatalf("the start route is a service route: %v", grant.routes)
	}
	if _, ok := grant.routes[relayEndRoute]; ok {
		t.Fatalf("the end route is a service route: %v", grant.routes)
	}
	if grant.routes["POST /v1/governance/injection/classify"] != "injection-classify" {
		t.Fatalf("grant.routes = %v", grant.routes)
	}
}

func TestRelayAgentHeaderOnlyOnRelayRoutes(t *testing.T) {
	f := newSvcFixture(t, svcOptions{allowlist: relayAllowlist(t)})
	relayPacks(f, tenantA)
	worker := f.client(t, f.leaf(t, f.ca, testsvid.Leaf{ID: workerID}), nil)
	if got, err := f.call(t, worker, http.MethodGet, goldPolicyOf, relayHeaders(tenantA, relayAgent)); err != nil || got.code != http.StatusUnauthorized {
		t.Fatalf("worker with the agent header = %+v %v", got, err)
	}
	// Control: without the header the worker's call reaches the audit step (503).
	if got, err := f.call(t, worker, http.MethodGet, goldPolicyOf, tenantHeader(tenantA)); err != nil || got.code != http.StatusServiceUnavailable {
		t.Fatalf("worker without the header = %+v %v", got, err)
	}

	// The human listener refuses the header whatever the credential.
	k := newAgentKeys(t)
	comp, _ := agentComposition(t, k, func(d *deps) { d.cfg.local = true })
	path := "/v1/approvals/" + agentA
	requests := map[string]func() *http.Request{
		"session": func() *http.Request { return sessionRequest(http.MethodGet, path, "", "") },
		"mock": func() *http.Request {
			r := httptest.NewRequest(http.MethodGet, path, nil)
			r.Header.Set(localTenantHeader, tenantA)
			r.Header.Set(localPrincipalHeader, principalA)
			r.Header.Set(localRoleHeader, "admin")
			return r
		},
		"agent bearer": func() *http.Request {
			return bearerRequest(http.MethodGet, path, "", k.mint(t, "control-api", tenantA, agentA, 5*time.Minute))
		},
	}
	for name, build := range requests {
		if w := do(comp.handler, build()); w.Code != http.StatusServiceUnavailable {
			t.Fatalf("%s without the header = %d %s", name, w.Code, w.Body.String())
		}
		r := build()
		r.Header.Set(serviceAgentHeader, agentA)
		if w := do(comp.handler, r); w.Code != http.StatusUnauthorized {
			t.Fatalf("%s with the agent header = %d %s", name, w.Code, w.Body.String())
		}
	}
}

func TestRelayHeaderRules(t *testing.T) {
	f := newSvcFixture(t, svcOptions{allowlist: relayAllowlist(t)})
	relayPacks(f, tenantA)
	tool := f.client(t, f.leaf(t, f.ca, testsvid.Leaf{ID: toolGwID}), nil)
	runs := "/v1/agents/" + relayAgent + "/runs"
	withAuth := relayHeaders(tenantA, relayAgent)
	withAuth.Set("Authorization", "Bearer x")
	twice := relayHeaders(tenantA, relayAgent)
	twice.Add(serviceAgentHeader, relayAgent)
	for name, h := range map[string]http.Header{
		"missing agent":     relayHeaders(tenantA, ""),
		"duplicated agent":  twice,
		"upper-case agent":  relayHeaders(tenantA, strings.ToUpper(relayAgent)),
		"UUIDv4 agent":      relayHeaders(tenantA, "01900000-0000-4000-8000-0000000135a1"),
		"missing tenant":    {serviceAgentHeader: {relayAgent}},
		"authorization too": withAuth,
		"two tenant headers": func() http.Header {
			h := relayHeaders(tenantA, relayAgent)
			h.Add(serviceTenantHeader, tenantB)
			return h
		}(),
	} {
		if got, err := f.call(t, tool, http.MethodPost, runs, h); err != nil || got.code != http.StatusUnauthorized {
			t.Fatalf("%s = %+v %v", name, got, err)
		}
	}
	if got, err := f.call(t, tool, http.MethodPost, runs, relayHeaders(tenantA, relayAgent)); err != nil || got.code != http.StatusServiceUnavailable {
		t.Fatalf("valid relay headers = %+v %v", got, err)
	}
}

func TestRelayNeedsTheRelayGroup(t *testing.T) {
	runs := "/v1/agents/" + relayAgent + "/runs"
	end := runs + "/" + relayRunID + "/end"
	f := newSvcFixture(t, svcOptions{allowlist: relayAllowlist(t)})
	relayPacks(f, tenantA)
	worker := f.client(t, f.leaf(t, f.ca, testsvid.Leaf{ID: workerID}), nil)
	for _, p := range []string{runs, end} {
		if got, err := f.call(t, worker, http.MethodPost, p, relayHeaders(tenantA, relayAgent)); err != nil || got.code != http.StatusForbidden {
			t.Fatalf("worker on %s = %+v %v", p, got, err)
		}
	}
	tool := f.client(t, f.leaf(t, f.ca, testsvid.Leaf{ID: toolGwID}), nil)
	// The relay role holds no service route: 401 on the service routes.
	if got, err := f.call(t, tool, http.MethodGet, goldPolicyOf, tenantHeader(tenantA)); err != nil || got.code != http.StatusUnauthorized {
		t.Fatalf("tool-gw on GET /v1/agents = %+v %v", got, err)
	}
	before := serviceRequests(t, f.d, agentRunRelayGroup, "5xx")
	for _, p := range []string{runs, end} {
		if got, err := f.call(t, tool, http.MethodPost, p, relayHeaders(tenantA, relayAgent)); err != nil || got.code != http.StatusServiceUnavailable {
			t.Fatalf("tool-gw relay on %s = %+v %v", p, got, err)
		}
	}
	if serviceRequests(t, f.d, agentRunRelayGroup, "5xx") != before+2 {
		t.Fatalf("relay calls not counted under group %s", agentRunRelayGroup)
	}
	// Each of the three packs off (the other two on) is the human listener's 404.
	for _, off := range []string{"agp.core", "agp.tools", "agp.identity"} {
		g := newSvcFixture(t, svcOptions{allowlist: relayAllowlist(t)})
		relayPacks(g, tenantA, off)
		tool := g.client(t, g.leaf(t, g.ca, testsvid.Leaf{ID: toolGwID}), nil)
		if got, err := g.call(t, tool, http.MethodPost, runs, relayHeaders(tenantA, relayAgent)); err != nil || got.code != http.StatusNotFound {
			t.Fatalf("%s off = %+v %v", off, got, err)
		}
	}
}

func TestRelayRunRoutesAreNeverServiceRoutes(t *testing.T) {
	m := newSVIDMinter(t)
	allow := mustAllowlist(t, relayAllowlistJSON(t, map[string][]string{
		"review-read":     {svcRouteList, svcRouteItem},
		"agent-run-relay": {relayStartRoute, relayEndRoute},
	}, map[string][2]any{workerID: {"injection-classifier", []string{"review-read", "agent-run-relay"}}}))
	comp, _, ents := testComposition(t, func(d *deps) {
		d.cfg.environment, d.cfg.plaintextBearer = "ci", true
		d.services = &serviceVerifier{bundles: m.bundle, issuer: testIssuer, allow: allow.callers}
	})
	ents.set(tenantA, "agp.core", "enabled")
	for _, p := range []string{"/v1/agents/" + relayAgent + "/runs", "/v1/agents/" + relayAgent + "/runs/" + relayRunID + "/end"} {
		if w := do(comp.handler, serviceRequest(http.MethodPost, p, m.valid(t), tenantA)); w.Code != http.StatusForbidden {
			t.Fatalf("service bearer on POST %s = %d %s", p, w.Code, w.Body.String())
		}
	}
	// Control: its service route reaches the audit step (fake DB: 503).
	if w := do(comp.handler, serviceRequest(http.MethodGet, goldPolicyOf, m.valid(t), tenantA)); w.Code != http.StatusServiceUnavailable {
		t.Fatalf("service bearer on GET /v1/agents = %d %s", w.Code, w.Body.String())
	}
}

func TestRelayGuardAuditsFirst(t *testing.T) {
	var calls atomic.Int64
	next := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { calls.Add(1); w.WriteHeader(http.StatusCreated) })
	h := relayGuard{db: nil}.wrap(next)
	relay := &serviceCaller{IDDigest: "digest", Role: agentRunRelayRole, routes: map[string]string{relayStartRoute: agentRunRelayGroup, relayEndRoute: agentRunRelayGroup}}
	serve := func(v verified, pattern string) int {
		ctx, err := tenancy.WithTenant(withVerified(context.Background(), v), tenantA)
		if err != nil {
			t.Fatal(err)
		}
		r := httptest.NewRequest(http.MethodPost, "/v1/agents/"+relayAgent+"/runs", nil).WithContext(ctx)
		r.Pattern = pattern
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w.Code
	}
	agent := verified{TenantID: tenantA, PrincipalID: relayAgent, Role: agentRole, PrincipalType: platformv1.PrincipalTypeV1_PRINCIPAL_TYPE_V1_AGENT, Agent: true, Relay: relay}
	if code := serve(agent, relayStartRoute); code != http.StatusServiceUnavailable || calls.Load() != 0 {
		t.Fatalf("relayed agent, audit unavailable = %d, next called %d", code, calls.Load())
	}
	service := verified{TenantID: tenantA, PrincipalID: "digest", Role: "auditor", PrincipalType: platformv1.PrincipalTypeV1_PRINCIPAL_TYPE_V1_SERVICE,
		Service: &serviceCaller{IDDigest: "digest", Role: injectionClassifierRole, routes: map[string]string{relayStartRoute: agentRunRelayGroup}}}
	if code := serve(service, relayStartRoute); code != http.StatusForbidden {
		t.Fatalf("service identity = %d", code)
	}
	if code := serve(agent, "GET /v1/agents"); code != http.StatusForbidden {
		t.Fatalf("relay identity on another pattern = %d", code)
	}
	if calls.Load() != 0 {
		t.Fatalf("next called %d times", calls.Load())
	}
}
