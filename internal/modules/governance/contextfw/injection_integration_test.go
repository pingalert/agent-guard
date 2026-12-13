//go:build integration

package contextfw

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
)

// the source's injection terms through the ACL API and onto retrievals.

// termsBody is the fixture ACL body plus the given terms; a nil value is sent as JSON null,
// the string "absent" leaves the key out.
func termsBody(t *testing.T, threshold, action any) map[string]any {
	t.Helper()
	body := fixtureACLBody(t)
	if threshold != "absent" {
		body["injection_threshold"] = threshold
	}
	if action != "absent" {
		body["on_injection"] = action
	}
	return body
}

func putTerms(t *testing.T, e *env, tenant, role, key string, body any) *httptest.ResponseRecorder {
	t.Helper()
	return e.call(t, actorCtx(t, tenant, admin, role, key), http.MethodPut, aclPath(sourceD1), body)
}

func decodeACL(t *testing.T, rec *httptest.ResponseRecorder) SourceACL {
	t.Helper()
	if rec.Code != http.StatusOK {
		t.Fatalf("acl: %d %s", rec.Code, rec.Body.String())
	}
	var acl SourceACL
	if err := json.Unmarshal(rec.Body.Bytes(), &acl); err != nil {
		t.Fatal(err)
	}
	return acl
}

func wantTerms(t *testing.T, what string, acl SourceACL, version, threshold int, action string) {
	t.Helper()
	if acl.Version != version || acl.InjectionThreshold != threshold || acl.OnInjection != action {
		t.Fatalf("%s: version %d terms (%d, %q), want %d (%d, %q)", what, acl.Version, acl.InjectionThreshold, acl.OnInjection, version, threshold, action)
	}
}

func getACL(t *testing.T, e *env, tenant string) SourceACL {
	t.Helper()
	return decodeACL(t, e.call(t, actorCtx(t, tenant, admin, "admin", "get"), http.MethodGet, aclPath(sourceD1), nil))
}

func currentVersion(t *testing.T, tenant string) int {
	t.Helper()
	return count(t, "SELECT version FROM context_source_acls WHERE tenant_id = $1 AND source_id = $2", tenant, sourceD1)
}

// TestACLInjectionTermsRoundTrip (F13, F16): the terms are stored, returned, replayed, validated,
// guarded by agent.manage, audited and kept per tenant.
func TestACLInjectionTermsRoundTrip(t *testing.T) {
	db := freshDB(t)
	e := newEnv(t, db, true)

	first := decodeACL(t, putTerms(t, e, tenantA, "admin", "acl-inj-1", fixtureACLBody(t)))
	wantTerms(t, "step 1", first, 1, 70, OnInjectionDeny)
	wantTerms(t, "step 1 GET", getACL(t, e, tenantA), 1, 70, OnInjectionDeny)

	second := decodeACL(t, putTerms(t, e, tenantA, "admin", "acl-inj-2", termsBody(t, 40, "label")))
	wantTerms(t, "step 2", second, 2, 40, OnInjectionLabel)
	wantTerms(t, "step 2 GET", getACL(t, e, tenantA), 2, 40, OnInjectionLabel)
	if second.PolicyDigest == first.PolicyDigest {
		t.Fatal("step 2: policy digest did not change with the terms")
	}

	wantTerms(t, "step 3", decodeACL(t, putTerms(t, e, tenantA, "admin", "acl-inj-3", termsBody(t, nil, "quarantine"))), 3, 70, OnInjectionQuarantine)
	wantTerms(t, "step 3b", decodeACL(t, putTerms(t, e, tenantA, "admin", "acl-inj-3b", termsBody(t, 40, nil))), 4, 40, OnInjectionDeny)

	wantTerms(t, "step 4 replay", decodeACL(t, putTerms(t, e, tenantA, "admin", "acl-inj-2", termsBody(t, 40, "label"))), 2, 40, OnInjectionLabel)

	invalid := map[string]map[string]any{
		"threshold 0":      termsBody(t, 0, "deny"),
		"threshold 101":    termsBody(t, 101, "deny"),
		"threshold 70.5":   termsBody(t, 70.5, "deny"),
		"threshold \"70\"": termsBody(t, "70", "deny"),
		"action allow":     termsBody(t, 70, "allow"),
		"action DENY":      termsBody(t, 70, "DENY"),
		"action 5":         termsBody(t, 70, 5),
	}
	for name, body := range invalid {
		if rec := putTerms(t, e, tenantA, "admin", "acl-inj-inv-"+strings.NewReplacer(" ", "-", `"`, "", ".", "-").Replace(name), body); rec.Code != http.StatusBadRequest {
			t.Fatalf("step 5 %s: %d %s", name, rec.Code, rec.Body.String())
		}
	}
	if v := currentVersion(t, tenantA); v != 4 {
		t.Fatalf("step 5: version %d after invalid PUTs, want 4", v)
	}

	if rec := putTerms(t, e, tenantA, "reviewer", "acl-inj-reviewer", termsBody(t, 100, "label")); rec.Code != http.StatusForbidden {
		t.Fatalf("step 6 reviewer: %d", rec.Code)
	}
	if v := currentVersion(t, tenantA); v != 4 {
		t.Fatalf("step 6: version %d after the reviewer's PUT, want 4", v)
	}

	var audit, event string
	if err := mustFixture(t).admin.QueryRow(`SELECT a.payload_redacted::text, o.payload->'data'::text FROM audit_events a
		JOIN outbox_events o ON o.tenant_id = a.tenant_id AND o.idempotency_key = $1 AND a.xmin = o.xmin
		WHERE a.action = 'agp.context.acl.put'`, "acl-inj-2").Scan(&audit, &event); err != nil {
		t.Fatalf("step 7: %v", err)
	}
	var auditData, eventData map[string]any
	if err := json.Unmarshal([]byte(audit), &auditData); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal([]byte(event), &eventData); err != nil {
		t.Fatal(err)
	}
	for name, data := range map[string]map[string]any{"audit": auditData, "event": eventData} {
		if data["injection_threshold"] != "40" || data["on_injection"] != "label" {
			t.Fatalf("step 7 %s data lacks the terms: %v", name, data)
		}
	}

	ctxB := actorCtx(t, tenantB, admin, "admin", "get-b")
	foreign := e.call(t, ctxB, http.MethodGet, aclPath(sourceD1), nil)
	missing := e.call(t, ctxB, http.MethodGet, aclPath(missingSr), nil)
	if foreign.Code != http.StatusNotFound || foreign.Body.String() != missing.Body.String() {
		t.Fatalf("step 8: B's GET of A's source %d %s, missing %s", foreign.Code, foreign.Body.String(), missing.Body.String())
	}
	wantTerms(t, "step 8 B PUT", decodeACL(t, putTerms(t, e, tenantB, "admin", "acl-inj-b1", termsBody(t, 90, "label"))), 1, 90, OnInjectionLabel)
	wantTerms(t, "step 8 A GET", getACL(t, e, tenantA), 4, 40, OnInjectionDeny)
	wantTerms(t, "step 8 B GET", getACL(t, e, tenantB), 1, 90, OnInjectionLabel)
}

func postRetrieval(t *testing.T, e *env, tenant, key string, body map[string]any, principal string) *httptest.ResponseRecorder {
	t.Helper()
	return e.call(t, actorCtx(t, tenant, principal, "admin", key), http.MethodPost, "/v1/context/retrievals", body)
}

func decodeRetrieval(t *testing.T, rec *httptest.ResponseRecorder) Retrieval {
	t.Helper()
	if rec.Code != http.StatusCreated {
		t.Fatalf("retrieval: %d %s", rec.Code, rec.Body.String())
	}
	var r Retrieval
	if err := json.Unmarshal(rec.Body.Bytes(), &r); err != nil {
		t.Fatal(err)
	}
	return r
}

// rowTerms reads the terms recorded on a tenant's retrieval row by idempotency key.
func rowTerms(t *testing.T, tenant, key string) (int, string) {
	t.Helper()
	var threshold int
	var action string
	if err := mustFixture(t).admin.QueryRow(`SELECT injection_threshold, on_injection FROM context_retrievals WHERE tenant_id = $1 AND idempotency_key = $2`,
		tenant, key).Scan(&threshold, &action); err != nil {
		t.Fatalf("row %s: %v", key, err)
	}
	return threshold, action
}

func wantRow(t *testing.T, tenant, key string, threshold int, action string) {
	t.Helper()
	if gotT, gotA := rowTerms(t, tenant, key); gotT != threshold || gotA != action {
		t.Fatalf("row %s holds (%d, %q), want (%d, %q)", key, gotT, gotA, threshold, action)
	}
}

// TestRetrievalCarriesInjectionTerms (F13, F16): a retrieval records and returns the terms of
// its own tenant's ACL at authorization; a replay returns the recorded ones.
func TestRetrievalCarriesInjectionTerms(t *testing.T) {
	db := freshDB(t)
	e := newEnv(t, db, true)
	body, principal := requestBody(t, "allowed")

	decodeACL(t, putTerms(t, e, tenantA, "admin", "ret-acl-1", termsBody(t, 40, "quarantine")))
	firstRec := postRetrieval(t, e, tenantA, "ret-inj-1", body, principal)
	first := decodeRetrieval(t, firstRec)
	if first.InjectionThreshold != 40 || first.OnInjection != OnInjectionQuarantine {
		t.Fatalf("step 1: %+v", first)
	}
	wantRow(t, tenantA, "ret-inj-1", 40, OnInjectionQuarantine)

	decodeACL(t, putTerms(t, e, tenantA, "admin", "ret-acl-2", termsBody(t, 90, "label")))
	replay := postRetrieval(t, e, tenantA, "ret-inj-1", body, principal)
	if replay.Code != http.StatusCreated || replay.Body.String() != firstRec.Body.String() {
		t.Fatalf("step 2 replay: %d\n%s\n%s", replay.Code, replay.Body.String(), firstRec.Body.String())
	}

	third := decodeRetrieval(t, postRetrieval(t, e, tenantA, "ret-inj-2", body, principal))
	if third.InjectionThreshold != 90 || third.OnInjection != OnInjectionLabel {
		t.Fatalf("step 3: %+v", third)
	}
	var threshold, action string
	if err := mustFixture(t).admin.QueryRow(`SELECT payload->'data'->>'injection_threshold', payload->'data'->>'on_injection' FROM outbox_events
		WHERE tenant_id = $1 AND idempotency_key = $2`, tenantA, "ret-inj-2").Scan(&threshold, &action); err != nil {
		t.Fatalf("step 3 event: %v", err)
	}
	if threshold != "90" || action != "label" {
		t.Fatalf("step 3 event data: (%q, %q)", threshold, action)
	}

	denyBody, _ := requestBody(t, "purpose_mismatch")
	rec := postRetrieval(t, e, tenantA, "ret-inj-3", denyBody, principal)
	code, details := errorDetails(t, rec)
	if rec.Code != http.StatusForbidden || code != "ERROR_CODE_V1_PERMISSION_DENIED" || !slices.Equal(details, []string{ReasonPurpose}) {
		t.Fatalf("step 4: %d %s", rec.Code, rec.Body.String())
	}
	wantRow(t, tenantA, "ret-inj-3", 90, OnInjectionLabel)

	decodeACL(t, putTerms(t, e, tenantB, "admin", "ret-acl-b1", termsBody(t, 60, "quarantine")))
	bodyB, _ := requestBody(t, "allowed")
	bodyB["query_ref"] = "tenants/" + tenantB + "/context/queries/q1.json"
	b := decodeRetrieval(t, postRetrieval(t, e, tenantB, "ret-inj-b1", bodyB, principal))
	if b.InjectionThreshold != 60 || b.OnInjection != OnInjectionQuarantine {
		t.Fatalf("step 5 B: %+v", b)
	}
	wantRow(t, tenantB, "ret-inj-b1", 60, OnInjectionQuarantine)
	wantRow(t, tenantA, "ret-inj-1", 40, OnInjectionQuarantine)
	wantRow(t, tenantA, "ret-inj-2", 90, OnInjectionLabel)
}
