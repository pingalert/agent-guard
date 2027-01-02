package sod

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/pingalert/agent-guard/internal/modules/governance/tool"
	"github.com/pingalert/agent-guard/internal/shared/storage/object"
	"github.com/pingalert/agent-guard/internal/shared/tenancy"
	"github.com/lib/pq"
)

const (
	tenantA   = "01900000-0000-7000-8000-0000000000a1"
	requestID = "01900000-0000-7000-8000-0000000000f1"
	traceID   = "0123456789abcdef0123456789abcdef"
	spanID    = "0123456789abcdef"
)

type fakeWorkflows struct{ started, signaled []string }

func (f *fakeWorkflows) StartChange(_ context.Context, _, id string, _ time.Duration) error {
	f.started = append(f.started, id)
	return nil
}

func (f *fakeWorkflows) SignalChange(_ context.Context, _, id, decision string) error {
	f.signaled = append(f.signaled, id+":"+decision)
	return nil
}

func actorCtx(t *testing.T, role, principal string) context.Context {
	t.Helper()
	ctx, err := tenancy.WithTenant(context.Background(), tenantA)
	if err != nil {
		t.Fatal(err)
	}
	return WithActor(ctx, Actor{PrincipalID: principal, Role: role, RequestID: requestID, TraceID: traceID, SpanID: spanID,
		IdempotencyKey: "unit-key-1", Environment: "local"})
}

func call(t *testing.T, h http.Handler, ctx context.Context, method, path, body string) (int, string) {
	t.Helper()
	req := httptest.NewRequest(method, path, strings.NewReader(body)).WithContext(ctx)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	raw, _ := io.ReadAll(rec.Body)
	return rec.Code, string(raw)
}

// TestPackOffIs404: with the pack off every path, known or not, is the same 404, before any
// identity check or database access.
func TestPackOffIs404(t *testing.T) {
	h := NewHandler(NewService(nil, WithPack(func(context.Context) bool { return false }), WithWorkflows(&fakeWorkflows{})))
	for _, route := range Routes {
		method, path, _ := strings.Cut(route, " ")
		path = strings.ReplaceAll(path, "{id}", principalA)
		code, body := call(t, h, context.Background(), method, path, `{}`)
		if code != http.StatusNotFound || !strings.Contains(body, "ERROR_CODE_V1_NOT_FOUND") {
			t.Fatalf("%s pack off = %d %s", route, code, body)
		}
	}
	if code, _ := call(t, h, context.Background(), http.MethodGet, "/v1/definitely-absent", ""); code != http.StatusNotFound {
		t.Fatalf("unknown path = %d", code)
	}
}

// TestAuthorizationBeforeDatabase: 401 without an actor, 403 for a role outside the matrix
// (reviewer) — both with a nil database, so nothing is touched before the deny.
func TestAuthorizationBeforeDatabase(t *testing.T) {
	h := NewHandler(NewService(nil, WithPack(func(context.Context) bool { return true }), WithWorkflows(&fakeWorkflows{})))
	ctx, _ := tenancy.WithTenant(context.Background(), tenantA)
	if code, _ := call(t, h, ctx, http.MethodGet, "/v1/change-requests", ""); code != http.StatusUnauthorized {
		t.Fatalf("no actor = %d", code)
	}
	for _, role := range []string{"reviewer", "", "superuser"} {
		if code, _ := call(t, h, actorCtx(t, role, principalA), http.MethodGet, "/v1/change-requests", ""); code != http.StatusForbidden && !(role == "" && code == http.StatusUnauthorized) {
			t.Fatalf("role %q = %d", role, code)
		}
	}
	// A readable role with no database is 503, never a pass.
	if code, _ := call(t, h, actorCtx(t, "auditor", principalA), http.MethodGet, "/v1/change-requests", ""); code != http.StatusServiceUnavailable {
		t.Fatalf("auditor without a database = %d", code)
	}
}

// TestHITLTokenNotSoDProof: a HITL approval, approval id or capability token is never SoD
// evidence: the create body is closed (unknown fields are 400) and a payload carrying one is
// invalid for every kind.
func TestHITLTokenNotSoDProof(t *testing.T) {
	h := NewHandler(NewService(nil, WithPack(func(context.Context) bool { return true }), WithWorkflows(&fakeWorkflows{})))
	ctx := actorCtx(t, "operator", principalA)
	for _, body := range []string{
		`{"kind":"policy_change","payload":{},"hitl_approval_id":"` + principalB + `"}`,
		`{"kind":"policy_change","payload":{},"capability_token":"x"}`,
		`{"kind":"policy_change","payload":{},"approval":"approved"}`,
	} {
		if code, out := call(t, h, ctx, http.MethodPost, "/v1/change-requests", body); code != http.StatusBadRequest {
			t.Fatalf("%s = %d %s", body, code, out)
		}
	}
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	for _, kind := range Kinds {
		p := validPayload(kind, now)
		p["hitl_approval_id"] = principalB
		if _, err := validatePayload(kind, p, now); !errors.Is(err, ErrInvalid) {
			t.Fatalf("%s payload with a HITL approval: %v", kind, err)
		}
	}
}

func validPayload(kind Kind, now time.Time) map[string]any {
	expires := now.Add(48 * time.Hour).Format(time.RFC3339Nano)
	switch kind {
	case KindPolicyChange:
		return map[string]any{"target": "tool_high_consequence", "tool_name": "dataset.purge", "tool_version": json.Number("1"), "high_consequence": true}
	case KindBreakGlass:
		return map[string]any{"target_type": "agent", "target_id": principalB, "reason": "incident INC-42 containment", "expires_at": expires}
	case KindEntitlementProd:
		return map[string]any{"pack": "agp.identity", "enabled": true, "environment": "prod-saas"}
	case KindKillRecovery:
		return map[string]any{"kill_id": principalB, "scope": "agent", "scope_id": principalA}
	case KindAuditAdmin:
		return map[string]any{"action": "retention_change", "target": "audit-events"}
	case KindToolClassification:
		return map[string]any{"tool_name": "repo.read_file", "tool_version": json.Number("2"), "base_risk": "low", "reversibility": "reversible"}
	case KindTrustedIssuer:
		return map[string]any{"action": "put", "name": "github-ci", "issuer": "https://token.actions.githubusercontent.com",
			"audience": "https://github.com/acme", "jwks_uri": "https://token.actions.githubusercontent.com/.well-known/jwks",
			"agent_claim": "sub", "max_lifetime_seconds": json.Number("900"), "subjects": map[string]any{"repo:acme/app:ref:refs/heads/main": principalB}}
	case KindToolAttributes:
		return map[string]any{"tool_name": "repo.fetch_url", "tool_version": json.Number("1"), "output_classification": "internal",
			"reads_private_data": false, "ingests_untrusted_content": true, "external_egress": true,
			"output_schema": map[string]any{"type": "object"}, "base_revision": json.Number("0")}
	case KindSoDMatrix:
		return map[string]any{"matrix": map[string]any{"policy_change": map[string]any{"makers": []any{"admin"}, "required_checkers": json.Number("2")}},
			"base_version": json.Number("0")}
	case KindRoleMapping:
		return map[string]any{"document": map[string]any{"groups": map[string]any{"platform-admins": "admin", "platform-approvers": "change-approver"},
			"precedence": []any{"admin", "change-approver"}}, "base_revision": json.Number("0")}
	}
	return nil
}

// TestToolClassificationPayloadClosed: the tool_classification payload is exactly the
// tool, the version and the declared class; its subject is tool-class:<name>@<version>.
func TestToolClassificationPayloadClosed(t *testing.T) {
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	v, err := validatePayload(KindToolClassification, validPayload(KindToolClassification, now), now)
	if err != nil || v.subject != "tool-class:repo.read_file@2" || len(v.digest) != 64 {
		t.Fatalf("valid tool_classification payload: %+v %v", v, err)
	}
	cases := map[string]func(p map[string]any){
		"missing":            func(p map[string]any) { delete(p, "base_risk") },
		"extra":              func(p map[string]any) { p["high_consequence"] = true },
		"null":               func(p map[string]any) { p["reversibility"] = nil },
		"risk_critical":      func(p map[string]any) { p["base_risk"] = "critical" },
		"reversibility_none": func(p map[string]any) { p["reversibility"] = "none" },
		"version_zero":       func(p map[string]any) { p["tool_version"] = json.Number("0") },
		"tool_name_case":     func(p map[string]any) { p["tool_name"] = "Repo.Read" },
	}
	for name, mutate := range cases {
		p := validPayload(KindToolClassification, now)
		mutate(p)
		_, err := validatePayload(KindToolClassification, p, now)
		if !errors.Is(err, ErrInvalid) {
			t.Fatalf("%s: %v, want ErrInvalid", name, err)
		}
		if status, _ := StatusOf(err); status != 400 {
			t.Fatalf("%s: status %d, want 400", name, status)
		}
	}
}

// TestTrustedIssuerPayloadClosed: the put and remove shapes of a trusted_issuer payload
// are closed; every field kind refuses what the gateway or the guard would refuse; the bounds
// themselves validate; and only the filing tenant may use its reserved tool-gw: audience.
func TestTrustedIssuerPayloadClosed(t *testing.T) {
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	v, err := validatePayload(KindTrustedIssuer, validPayload(KindTrustedIssuer, now), now)
	if err != nil || v.subject != "trusted-issuer:github-ci" || len(v.digest) != 64 {
		t.Fatalf("valid trusted_issuer put: %+v %v", v, err)
	}
	if v, err = validatePayload(KindTrustedIssuer, map[string]any{"action": "remove", "name": "github-ci"}, now); err != nil ||
		v.subject != "trusted-issuer:github-ci" {
		t.Fatalf("valid trusted_issuer remove: %+v %v", v, err)
	}
	subjects := func(n int) map[string]any {
		out := map[string]any{}
		for i := range n {
			out[fmt.Sprintf("repo:acme/app-%02d:ref:refs/heads/main", i)] = principalB
		}
		return out
	}
	valid := map[string]func(p map[string]any){
		"lifetime_60":       func(p map[string]any) { p["max_lifetime_seconds"] = json.Number("60") },
		"lifetime_7200":     func(p map[string]any) { p["max_lifetime_seconds"] = json.Number("7200") },
		"32_subjects":       func(p map[string]any) { p["subjects"] = subjects(32) },
		"256_byte_audience": func(p map[string]any) { p["audience"] = strings.Repeat("a", 256) },
		"256_byte_key":      func(p map[string]any) { p["subjects"] = map[string]any{strings.Repeat("k", 256): principalB} },
	}
	for name, mutate := range valid {
		p := validPayload(KindTrustedIssuer, now)
		mutate(p)
		if _, err := validatePayload(KindTrustedIssuer, p, now); err != nil {
			t.Fatalf("%s: %v, want valid", name, err)
		}
	}
	invalid := map[string]func(p map[string]any){
		"extra":             func(p map[string]any) { p["tenant_id"] = tenantA },
		"missing":           func(p map[string]any) { delete(p, "jwks_uri") },
		"http_issuer":       func(p map[string]any) { p["issuer"] = "http://token.actions.githubusercontent.com" },
		"jwks_query":        func(p map[string]any) { p["jwks_uri"] = "https://token.actions.githubusercontent.com/keys?x=1" },
		"jwks_ipv4":         func(p map[string]any) { p["jwks_uri"] = "https://127.0.0.1/keys" },
		"jwks_ipv6":         func(p map[string]any) { p["jwks_uri"] = "https://[::1]/keys" },
		"jwks_localhost":    func(p map[string]any) { p["jwks_uri"] = "https://localhost/keys" },
		"audience_ghp":      func(p map[string]any) { p["audience"] = "ghp_" + strings.Repeat("a", 36) },
		"audience_jwt":      func(p map[string]any) { p["audience"] = "eyJhbGciOiJFUzI1NiJ9.eyJzdWIiOiJ4In0" },
		"audience_space":    func(p map[string]any) { p["audience"] = "https://github.com/a b" },
		"audience_257":      func(p map[string]any) { p["audience"] = strings.Repeat("a", 257) },
		"33_subjects":       func(p map[string]any) { p["subjects"] = subjects(33) },
		"empty_subject_key": func(p map[string]any) { p["subjects"] = map[string]any{"": principalB} },
		"subject_not_v7": func(p map[string]any) {
			p["subjects"] = map[string]any{"repo:a/b": "01900000-0000-4000-8000-0000000000a2"}
		},
		"control_in_key": func(p map[string]any) { p["subjects"] = map[string]any{"repo:a/b\x07": principalB} },
		"lifetime_59":    func(p map[string]any) { p["max_lifetime_seconds"] = json.Number("59") },
		"lifetime_7201":  func(p map[string]any) { p["max_lifetime_seconds"] = json.Number("7201") },
		"claim_oid":      func(p map[string]any) { p["agent_claim"] = "oid" },
		"claim_aud":      func(p map[string]any) { p["agent_claim"] = "aud" },
		"claim_email":    func(p map[string]any) { p["agent_claim"] = "email" },
		"name_case":      func(p map[string]any) { p["name"] = "GitHub" },
	}
	for name, mutate := range invalid {
		p := validPayload(KindTrustedIssuer, now)
		mutate(p)
		_, err := validatePayload(KindTrustedIssuer, p, now)
		if !errors.Is(err, ErrInvalid) {
			t.Fatalf("%s: %v, want ErrInvalid", name, err)
		}
		if status, _ := StatusOf(err); status != 400 {
			t.Fatalf("%s: status %d, want 400", name, status)
		}
	}
	for audience, want := range map[string]bool{
		"tool-gw:" + principalA:   false,
		"tool-gw:":                false,
		"tool-gw:" + tenantA:      true,
		"https://github.com/acme": true,
	} {
		p := validPayload(KindTrustedIssuer, now)
		p["audience"] = audience
		if got := trustedIssuerAudienceOwn(tenantA, p); got != want {
			t.Fatalf("trustedIssuerAudienceOwn(%s) = %t, want %t", audience, got, want)
		}
	}
	if !trustedIssuerAudienceOwn(tenantA, map[string]any{"action": "remove", "name": "github-ci"}) {
		t.Fatal("trustedIssuerAudienceOwn of a remove payload is false")
	}
}

// TestCreateRefusesRemovedKinds: the data-plane kinds benchmark_change,
// qualification_issue and qualification_override left Kinds. Creating one and
// filtering the inbox by one are 400 ERROR_CODE_V1_INVALID_ARGUMENT before the database (nil
// here: a request that reached it would be 503), so nothing is stored, audited or started.
func TestCreateRefusesRemovedKinds(t *testing.T) {
	removed := map[string]string{
		"benchmark_change":       `{"benchmark_id":"` + principalB + `","change":"publish_version","content_sha256":"` + strings.Repeat("ab", 32) + `"}`,
		"qualification_issue":    `{"agent_version_id":"` + principalB + `","evaluation_run_id":"` + principalA + `"}`,
		"qualification_override": `{"qualification_id":"` + principalA + `","agent_version_id":"` + principalB + `","state":"QUALIFIED","expires_at":"` + time.Now().UTC().Add(48*time.Hour).Format(time.RFC3339Nano) + `","override_reason":"vendor outage, documented in INC-42"}`,
	}
	for kind, payload := range removed {
		if slices.Contains(Kinds, Kind(kind)) {
			t.Fatalf("%s is still a maker-checker kind", kind)
		}
		// A stored row of a removed kind has no matrix rule: any decision is conflicting_roles.
		if reason, _ := reasonFrom(CheckPair(Kind(kind), Party{PrincipalID: principalA, Role: "admin"}, Party{PrincipalID: principalB, Role: "change-approver"}, false)); reason != ReasonConflictingRoles {
			t.Fatalf("decision on a stored %s = %q, want %s", kind, reason, ReasonConflictingRoles)
		}
		wf := &fakeWorkflows{}
		h := NewHandler(NewService(nil, WithPack(func(context.Context) bool { return true }), WithWorkflows(wf)))
		for _, role := range []string{"admin", "agent-owner", "operator"} {
			code, body := call(t, h, actorCtx(t, role, principalA), http.MethodPost, "/v1/change-requests", `{"kind":"`+kind+`","payload":`+payload+`}`)
			if code != http.StatusBadRequest || !strings.Contains(body, "ERROR_CODE_V1_INVALID_ARGUMENT") {
				t.Fatalf("create %s as %s = %d %s", kind, role, code, body)
			}
		}
		code, body := call(t, h, actorCtx(t, "auditor", principalA), http.MethodGet, "/v1/change-requests?kind="+kind, "")
		if code != http.StatusBadRequest || !strings.Contains(body, "ERROR_CODE_V1_INVALID_ARGUMENT") {
			t.Fatalf("list ?kind=%s = %d %s", kind, code, body)
		}
		if len(wf.started) != 0 || len(wf.signaled) != 0 {
			t.Fatalf("%s started a change: %v %v", kind, wf.started, wf.signaled)
		}
	}
	// A remaining kind with the same nil database reaches the store (503), so the 400 above is
	// the kind refusal and not an earlier gate.
	code, _ := call(t, NewHandler(NewService(nil, WithPack(func(context.Context) bool { return true }), WithWorkflows(&fakeWorkflows{}))),
		actorCtx(t, "operator", principalA), http.MethodPost, "/v1/change-requests", `{"kind":"kill_recovery","payload":{"kill_id":"`+principalB+`","scope":"agent","scope_id":"`+principalA+`"}}`)
	if code != http.StatusServiceUnavailable {
		t.Fatalf("remaining kind without a database = %d", code)
	}
}

// TestValidatePayloadClosed: every kind accepts exactly its fields; a missing, extra or
// mistyped field, a secret-shaped reason and an out-of-window expiry are 400.
func TestValidatePayloadClosed(t *testing.T) {
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	for _, kind := range Kinds {
		v, err := validatePayload(kind, validPayload(kind, now), now)
		if err != nil {
			t.Fatalf("%s valid payload: %v", kind, err)
		}
		if len(v.digest) != 64 || v.subject == "" {
			t.Fatalf("%s: %+v", kind, v)
		}
		for key := range validPayload(kind, now) {
			p := validPayload(kind, now)
			delete(p, key)
			if _, err := validatePayload(kind, p, now); !errors.Is(err, ErrInvalid) {
				t.Fatalf("%s without %s: %v", kind, key, err)
			}
			p = validPayload(kind, now)
			p[key] = []any{}
			if _, err := validatePayload(kind, p, now); !errors.Is(err, ErrInvalid) {
				t.Fatalf("%s with a mistyped %s: %v", kind, key, err)
			}
		}
	}
	bg := validPayload(KindBreakGlass, now)
	bg["reason"] = "password=hunter2"
	if _, err := validatePayload(KindBreakGlass, bg, now); !errors.Is(err, ErrInvalid) {
		t.Fatalf("secret-shaped reason: %v", err)
	}
	for _, expires := range []time.Time{now, now.Add(-time.Second), now.Add(MaxGrantWindow + time.Second)} {
		bg = validPayload(KindBreakGlass, now)
		bg["expires_at"] = expires.Format(time.RFC3339Nano)
		if _, err := validatePayload(KindBreakGlass, bg, now); !errors.Is(err, ErrInvalid) {
			t.Fatalf("grant expiring %v: %v", expires, err)
		}
	}
	v, _ := validatePayload(KindBreakGlass, validPayload(KindBreakGlass, now), now)
	if v.subject != "agent:"+principalB || v.grantEnds == nil {
		t.Fatalf("break-glass subject %q grant %v", v.subject, v.grantEnds)
	}
	pc, _ := validatePayload(KindPolicyChange, validPayload(KindPolicyChange, now), now)
	if pc.subject != "tool:dataset.purge@1" {
		t.Fatalf("policy subject %q", pc.subject)
	}
}

// TestCreateIgnoresRenewalOf: renewal_of is accepted for compatibility, reduced to its
// presence (audited) and never read; the subject and digest do not depend on it.
func TestCreateIgnoresRenewalOf(t *testing.T) {
	foreign := "01900000-0000-7000-8000-0000000000ff"
	payload := validPayload(KindBreakGlass, time.Now().UTC().Truncate(time.Microsecond))
	kind := KindBreakGlass
	with := normalizeCreate(CreateInput{Kind: &kind, Payload: &payload, RenewalOf: &foreign})
	without := normalizeCreate(CreateInput{Kind: &kind, Payload: &payload})
	if !with.renewalOfPresent || without.renewalOfPresent || with.renewalOf != "" || without.renewalOf != "" {
		t.Fatalf("with %+v without %+v", with, without)
	}
	now := time.Now().UTC().Truncate(time.Microsecond)
	a, errA := validatePayload(with.kind, with.payload, now)
	b, errB := validatePayload(without.kind, without.payload, now)
	if errA != nil || errB != nil || a.subject != b.subject || a.digest != b.digest {
		t.Fatalf("renewal_of changed the request: %+v / %+v", a, b)
	}
}

// TestDecisionsFailClosedWithoutPolicyOrEvidenceStore: approve/reject need the reviewed OPA
// policy and the evidence ObjectStore; without either they are 503 before the database.
func TestDecisionsFailClosedWithoutPolicyOrEvidenceStore(t *testing.T) {
	policy, err := NewPolicy(policySource(t), DefaultCapConfig())
	if err != nil {
		t.Fatal(err)
	}
	for _, svc := range []*Service{
		NewService(nil, WithPack(func(context.Context) bool { return true }), WithWorkflows(&fakeWorkflows{})),
		NewService(nil, WithPack(func(context.Context) bool { return true }), WithWorkflows(&fakeWorkflows{}), WithPolicy(policy)),
	} {
		for _, decide := range []func(context.Context, string) (ChangeRequest, error){svc.Approve, svc.Reject} {
			if _, err := decide(actorCtx(t, "change-approver", principalB), principalA); !errors.Is(err, ErrUnavailable) {
				t.Fatalf("decision without policy/evidence store: %v", err)
			}
		}
	}
}

// TestChangeApproverPassesAuthorization: the sod read roles admit change-approver, so
// its approve and reject reach the decision path (503 here: no policy or evidence store) and its
// list reaches the store; a reviewer is still refused before anything is touched.
func TestChangeApproverPassesAuthorization(t *testing.T) {
	svc := NewService(nil, WithPack(func(context.Context) bool { return true }), WithWorkflows(&fakeWorkflows{}))
	for _, decide := range []func(context.Context, string) (ChangeRequest, error){svc.Approve, svc.Reject} {
		if _, err := decide(actorCtx(t, "change-approver", principalB), principalA); !errors.Is(err, ErrUnavailable) {
			t.Fatalf("change-approver decision = %v, want %v (authorized, no policy or evidence store)", err, ErrUnavailable)
		}
		if _, err := decide(actorCtx(t, "reviewer", principalB), principalA); !errors.Is(err, ErrForbidden) {
			t.Fatalf("reviewer decision = %v, want %v", err, ErrForbidden)
		}
	}
	if _, err := svc.List(actorCtx(t, "change-approver", principalB), "", ""); errors.Is(err, ErrForbidden) {
		t.Fatalf("change-approver list = %v, want past authorization", err)
	}
}

// TestHighConsequenceSourceFailsClosed: without a database, for an invalid tool, version or
// tenant, or a tenant other than the bound one, the flag is true (worst case).
func TestHighConsequenceSourceFailsClosed(t *testing.T) {
	ctx, _ := tenancy.WithTenant(context.Background(), tenantA)
	var nilSource *ConsequenceSource
	for _, c := range []struct {
		src     *ConsequenceSource
		tenant  string
		tool    string
		version int
	}{
		{nilSource, tenantA, "dataset.purge", 1},
		{NewConsequenceSource(nil), tenantA, "dataset.purge", 1},
		{&ConsequenceSource{db: nil}, tenantA, "Dataset Purge", 1},
		{NewConsequenceSource(nil), tenantA, "dataset.purge", 0},
		{NewConsequenceSource(nil), "not-a-tenant", "dataset.purge", 1},
		{NewConsequenceSource(nil), "01900000-0000-7000-8000-0000000000b2", "dataset.purge", 1},
	} {
		if !c.src.HighConsequence(ctx, c.tenant, c.tool, c.version) {
			t.Fatalf("%+v: high_consequence false, want true (worst case)", c)
		}
	}
}

// TestEvidenceKey: the evidence object lives at sod/{tenant_id}/{change_id}.json under the
// P0 tenant prefix and binds maker, checker, kind, digest and decision.
func TestEvidenceKey(t *testing.T) {
	store := &memObjects{}
	svc := NewService(nil, WithObjects(store))
	ev := Evidence{Schema: EvidenceSchema, ChangeID: principalA, TenantID: tenantA, Kind: KindPolicyChange, PayloadDigest: strings.Repeat("a", 64),
		MakerPrincipalID: principalA, CheckerPrincipalID: principalB, Decision: StateApproved,
		CoCheckers:      []CoChecker{{PrincipalID: "01900000-0000-7000-8000-00000000c001", Role: "change-approver"}},
		SoDMatrixDigest: strings.Repeat("d", 64), SoDMatrixVersion: 2}
	key, sum, err := svc.writeEvidence(tenantA, ev)
	if err != nil {
		t.Fatal(err)
	}
	if key != "tenants/"+tenantA+"/sod/"+tenantA+"/"+principalA+".json" || len(sum) != 64 {
		t.Fatalf("key %s sum %s", key, sum)
	}
	var stored Evidence
	if err = json.Unmarshal(store.objects["sod/"+tenantA+"/"+principalA+".json"], &stored); err != nil || !reflect.DeepEqual(stored, ev) {
		t.Fatalf("stored %+v err %v", stored, err)
	}
}

type memObjects struct{ objects map[string][]byte }

func (m *memObjects) Put(ref object.ObjectRef, body []byte) error {
	if m.objects == nil {
		m.objects = map[string][]byte{}
	}
	m.objects[ref.Key] = append([]byte(nil), body...)
	return nil
}

func (m *memObjects) Get(_ string, key string) (object.ObjectRef, []byte, error) {
	body, ok := m.objects[key]
	if !ok {
		return object.ObjectRef{}, nil, errors.New("missing")
	}
	return object.ObjectRef{Key: key}, body, nil
}

func validOverlayPayload() map[string]any {
	return map[string]any{"target": "policy_overlay", "action": "publish", "template_id": "tool-access", "template_digest": strings.Repeat("1a", 32),
		"draft_id": principalB, "content_digest": strings.Repeat("2b", 32), "base_version": json.Number("0"), "source_version": json.Number("0"),
		"summary": "capabilities +3 -0 ~0; deny_capabilities +1 -0"}
}

// TestPolicyOverlayPayloadClosed: policy_change has a second closed target, policy_overlay,
// that references a Policy Studio draft by digest. It accepts exactly its fields; it can never
// carry a field of the tool_high_consequence target (so it can never satisfy that table's
// trigger), and the first target is unchanged.
func TestPolicyOverlayPayloadClosed(t *testing.T) {
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	v, err := validatePayload(KindPolicyChange, validOverlayPayload(), now)
	if err != nil {
		t.Fatalf("valid policy_overlay payload: %v", err)
	}
	if v.subject != "policy-overlay:"+principalB || len(v.digest) != 64 || v.grantEnds != nil {
		t.Fatalf("validated %+v", v)
	}
	if v.payload["base_version"] != 0 || v.payload["source_version"] != 0 || v.payload["target"] != TargetPolicyOverlay {
		t.Fatalf("normalized payload %v", v.payload)
	}
	// The stored row decodes numbers as float64: the same payload validates to the same digest.
	stored := validOverlayPayload()
	stored["base_version"], stored["source_version"] = float64(0), float64(0)
	if again, err := validatePayload(KindPolicyChange, stored, now); err != nil || again.digest != v.digest {
		t.Fatalf("the stored form: %v", err)
	}
	for key := range validOverlayPayload() {
		p := validOverlayPayload()
		delete(p, key)
		if _, err := validatePayload(KindPolicyChange, p, now); !errors.Is(err, ErrInvalid) {
			t.Fatalf("policy_overlay without %s: %v", key, err)
		}
		p = validOverlayPayload()
		p[key] = []any{}
		if _, err := validatePayload(KindPolicyChange, p, now); !errors.Is(err, ErrInvalid) {
			t.Fatalf("policy_overlay with a mistyped %s: %v", key, err)
		}
	}
	for name, mutate := range map[string]func(map[string]any){
		"a high-consequence field added": func(p map[string]any) { p["tool_name"] = "dataset.purge" },
		"every high-consequence field added": func(p map[string]any) {
			p["tool_name"], p["tool_version"], p["high_consequence"] = "dataset.purge", json.Number("1"), true
		},
		"an embedded overlay":               func(p map[string]any) { p["overlay"] = map[string]any{"capabilities": []any{}} },
		"another target":                    func(p map[string]any) { p["target"] = "policy_bundle" },
		"target in another case":            func(p map[string]any) { p["target"] = "Policy_Overlay" },
		"unknown action":                    func(p map[string]any) { p["action"] = "delete" },
		"template id not a token":           func(p map[string]any) { p["template_id"] = "Tool Access" },
		"template digest with a prefix":     func(p map[string]any) { p["template_digest"] = "sha256:" + strings.Repeat("1a", 32) },
		"content digest upper case":         func(p map[string]any) { p["content_digest"] = strings.Repeat("2B", 32) },
		"draft id not a uuid":               func(p map[string]any) { p["draft_id"] = "draft-1" },
		"negative base version":             func(p map[string]any) { p["base_version"] = json.Number("-1") },
		"fractional base version":           func(p map[string]any) { p["base_version"] = json.Number("1.5") },
		"base version as text":              func(p map[string]any) { p["base_version"] = "1" },
		"a publish naming a source version": func(p map[string]any) { p["source_version"] = json.Number("2") },
		"a rollback naming no source":       func(p map[string]any) { p["action"] = "rollback" },
		"summary empty":                     func(p map[string]any) { p["summary"] = "" },
		"summary with free text":            func(p map[string]any) { p["summary"] = "Allow CRM export for Alice!" },
		"summary with a uuid-like upper":    func(p map[string]any) { p["summary"] = "capabilities +1 for 018F6B2A" },
		"summary naming a credential":       func(p map[string]any) { p["summary"] = "token_rules +1 -0" },
		"summary too long":                  func(p map[string]any) { p["summary"] = strings.Repeat("a", 513) },
	} {
		p := validOverlayPayload()
		mutate(p)
		if _, err := validatePayload(KindPolicyChange, p, now); !errors.Is(err, ErrInvalid) {
			t.Errorf("%s: %v, want ErrInvalid", name, err)
		}
	}
	rollback := validOverlayPayload()
	rollback["action"], rollback["source_version"], rollback["base_version"] = "rollback", json.Number("2"), json.Number("5")
	if rb, err := validatePayload(KindPolicyChange, rollback, now); err != nil || rb.payload["source_version"] != 2 || rb.payload["base_version"] != 5 {
		t.Fatalf("a rollback payload: %v", err)
	}
	// The first target still accepts exactly its own fields and nothing of the second.
	high := validPayload(KindPolicyChange, now)
	high["draft_id"] = principalB
	if _, err := validatePayload(KindPolicyChange, high, now); !errors.Is(err, ErrInvalid) {
		t.Fatalf("tool_high_consequence with a policy_overlay field: %v", err)
	}
	// The payload stays far below the 16 KiB cap: it references the draft, it never embeds it.
	raw, _ := json.Marshal(v.payload)
	if len(raw) > 1024 {
		t.Fatalf("policy_overlay payload is %d bytes", len(raw))
	}
}

// TestGrantWindowCapIsInclusive: the maker-checker path of break-glass accepts an
// expires_at of exactly now+7d and refuses 7d plus one second.
func TestGrantWindowCapIsInclusive(t *testing.T) {
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	for _, kind := range []Kind{KindBreakGlass} {
		p := validPayload(kind, now)
		p["expires_at"] = now.Add(MaxGrantWindow).Format(time.RFC3339Nano)
		if _, err := validatePayload(kind, p, now); err != nil {
			t.Fatalf("%s: exactly 7d refused: %v", kind, err)
		}
		p["expires_at"] = now.Add(MaxGrantWindow + time.Second).Format(time.RFC3339Nano)
		if _, err := validatePayload(kind, p, now); !errors.Is(err, ErrInvalid) {
			t.Fatalf("%s: 7d+1s accepted: %v", kind, err)
		}
	}
}

// decodeNumbers decodes a JSON value as the sod HTTP decoder does (UseNumber).
func decodeNumbers(t *testing.T, raw string) any {
	t.Helper()
	dec := json.NewDecoder(strings.NewReader(raw))
	dec.UseNumber()
	var v any
	if err := dec.Decode(&v); err != nil {
		t.Fatalf("decode %.80s: %v", raw, err)
	}
	return v
}

// schemaOfSize is {"description":"x…","type":"object"} whose json.Marshal encoding is exactly n bytes.
func schemaOfSize(t *testing.T, n int) map[string]any {
	t.Helper()
	const overhead = len(`{"description":"","type":"object"}`)
	schema := map[string]any{"description": strings.Repeat("x", n-overhead), "type": "object"}
	encoded, err := json.Marshal(schema)
	if err != nil || len(encoded) != n {
		t.Fatalf("schema of %d bytes encodes to %d (%v)", n, len(encoded), err)
	}
	return schema
}

// TestToolAttributesPayloadClosed: the tool_attributes payload is exactly the tool, the version,
// the four attributes, an output schema (null or a self-contained object schema of at most 8192 compact
// bytes that jsonb stores) and the base revision; its subject is tool-attrs:<name>@<version>.
func TestToolAttributesPayloadClosed(t *testing.T) {
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	if !validKind(KindToolAttributes) {
		t.Fatal("tool_attributes is not a valid kind")
	}
	v, err := validatePayload(KindToolAttributes, validPayload(KindToolAttributes, now), now)
	if err != nil || v.subject != "tool-attrs:repo.fetch_url@1" || len(v.digest) != 64 || strings.Trim(v.digest, "0123456789abcdef") != "" {
		t.Fatalf("valid tool_attributes payload: %+v %v", v, err)
	}
	valid := map[string]func(p map[string]any){
		"schema_null":         func(p map[string]any) { p["output_schema"] = nil },
		"schema_8192_bytes":   func(p map[string]any) { p["output_schema"] = schemaOfSize(t, tool.MaxOutputSchemaBytes) },
		"schema_number_1e300": func(p map[string]any) { p["output_schema"] = decodeNumbers(t, `{"type":"object","examples":[1e300]}`) },
		"secret_raises_risk":  func(p map[string]any) { p["output_classification"] = "secret" },
		"base_revision_7":     func(p map[string]any) { p["base_revision"] = json.Number("7") },
	}
	for name, mutate := range valid {
		p := validPayload(KindToolAttributes, now)
		mutate(p)
		if _, err := validatePayload(KindToolAttributes, p, now); err != nil {
			t.Fatalf("%s: %v, want valid", name, err)
		}
	}
	invalid := map[string]func(p map[string]any){
		"missing":                   func(p map[string]any) { delete(p, "external_egress") },
		"extra":                     func(p map[string]any) { p["output_labels"] = []any{} },
		"reads_private_data_text":   func(p map[string]any) { p["reads_private_data"] = "false" },
		"reads_private_data_null":   func(p map[string]any) { p["reads_private_data"] = nil },
		"classification_restricted": func(p map[string]any) { p["output_classification"] = "restricted" },
		"classification_case":       func(p map[string]any) { p["output_classification"] = "Secret" },
		"base_revision_negative":    func(p map[string]any) { p["base_revision"] = json.Number("-1") },
		"base_revision_fraction":    func(p map[string]any) { p["base_revision"] = json.Number("1.5") },
		"tool_version_zero":         func(p map[string]any) { p["tool_version"] = json.Number("0") },
		"schema_array":              func(p map[string]any) { p["output_schema"] = []any{map[string]any{"type": "object"}} },
		"schema_not_object_type":    func(p map[string]any) { p["output_schema"] = map[string]any{"type": "string"} },
		"schema_remote_ref": func(p map[string]any) {
			p["output_schema"] = map[string]any{"type": "object", "$ref": "https://schemas.example.com/output.json"}
		},
		"schema_9000_bytes": func(p map[string]any) { p["output_schema"] = schemaOfSize(t, 9000) },
		"schema_8193_bytes": func(p map[string]any) { p["output_schema"] = schemaOfSize(t, tool.MaxOutputSchemaBytes+1) },
		"schema_nul_in_value": func(p map[string]any) {
			p["output_schema"] = decodeNumbers(t, `{"type":"object","description":"a\u0000b"}`)
		},
		"schema_nul_in_key": func(p map[string]any) {
			p["output_schema"] = decodeNumbers(t, `{"type":"object","properties":{"a\u0000b":{"type":"string"}}}`)
		},
		"schema_number_overflow": func(p map[string]any) {
			p["output_schema"] = decodeNumbers(t, `{"type":"object","examples":[1e200000]}`)
		},
		"schema_number_underflow": func(p map[string]any) {
			p["output_schema"] = decodeNumbers(t, `{"type":"object","examples":[1e-20000]}`)
		},
	}
	for name, mutate := range invalid {
		p := validPayload(KindToolAttributes, now)
		mutate(p)
		_, err := validatePayload(KindToolAttributes, p, now)
		if !errors.Is(err, ErrInvalid) {
			t.Fatalf("%s: %v, want ErrInvalid", name, err)
		}
		if status, _ := StatusOf(err); status != 400 {
			t.Fatalf("%s: status %d, want 400", name, status)
		}
	}
}

// TestOutputClassificationEnumMatchesTool: the payload's output_classification enum is the
// registry's output vocabulary, which is the taint levels.
func TestOutputClassificationEnumMatchesTool(t *testing.T) {
	want := "enum:" + strings.Join(tool.OutputClassifications(), "|")
	if got := toolAttributesSpec["output_classification"]; got != want {
		t.Fatalf("output_classification spec = %q, want %q", got, want)
	}
}

// TestToolAttributesApplyCause: a refused tool_attributes write is logged with its cause class.
func TestToolAttributesApplyCause(t *testing.T) {
	for _, c := range []struct {
		err  error
		want string
	}{
		{ErrPrecondition, "not_applicable"},
		{fmt.Errorf("apply: %w", ErrPrecondition), "not_applicable"},
		{&pq.Error{Code: "23505"}, "duplicate"},
		{&pq.Error{Code: "42501"}, "guard"},
		{fmt.Errorf("apply: %w", &pq.Error{Code: "42501"}), "guard"},
		{&pq.Error{Code: "40001"}, "revision"},
		{&pq.Error{Code: "23514"}, "constraint"},
		{&pq.Error{Code: "23503"}, "constraint"},
		{&pq.Error{Code: "57P01"}, "unavailable"},
		{errors.New("connection reset"), "unavailable"},
	} {
		if got := toolAttributesApplyCause(c.err); got != c.want {
			t.Errorf("toolAttributesApplyCause(%v) = %q, want %q", c.err, got, c.want)
		}
	}
}
