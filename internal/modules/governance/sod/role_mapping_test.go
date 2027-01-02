package sod

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/pingalert/agent-guard/internal/shared/rbac/rolemap"
)

// the role_mapping change kind, without a database. The approve transaction is in
// role_mapping_integration_test.go.

const rmBootstrap = "platform-bootstrap"

func rmBody(t *testing.T, document any, base any) string {
	t.Helper()
	raw, err := json.Marshal(map[string]any{"kind": "role_mapping", "payload": map[string]any{"document": document, "base_revision": base}})
	if err != nil {
		t.Fatal(err)
	}
	return string(raw)
}

// TestFileRoleMappingRefusesInvalidDocument: a structurally invalid document or base_revision is 400 at file,
// before the database (the service has none), and the error never repeats the input. A valid document reaches the
// database (503 here).
func TestFileRoleMappingRefusesInvalidDocument(t *testing.T) {
	h := NewHandler(NewService(nil, WithPack(func(context.Context) bool { return true }), WithWorkflows(&fakeWorkflows{}),
		WithRoleMappings(nil, rmBootstrap)))
	ctx := actorCtx(t, "admin", principalA)
	many := map[string]any{}
	for i := range rolemap.MaxGroups + 1 {
		many[fmt.Sprintf("group-%03d", i)] = "operator"
	}
	valid := map[string]any{"groups": map[string]any{"platform-admins": "admin"}}
	for name, body := range map[string]string{
		"unknown role":           rmBody(t, map[string]any{"groups": map[string]any{"platform-admins": "superadmin"}}, 0),
		"precedence not a role":  rmBody(t, map[string]any{"groups": valid["groups"], "precedence": []any{"superadmin"}}, 0),
		"precedence repeated":    rmBody(t, map[string]any{"groups": valid["groups"], "precedence": []any{"admin", "admin"}}, 0),
		"precedence null":        rmBody(t, map[string]any{"groups": valid["groups"], "precedence": nil}, 0),
		"precedence not strings": rmBody(t, map[string]any{"groups": valid["groups"], "precedence": []any{1}}, 0),
		"blank group":            rmBody(t, map[string]any{"groups": map[string]any{" ": "admin"}}, 0),
		"group over 256 bytes":   rmBody(t, map[string]any{"groups": map[string]any{strings.Repeat("g", rolemap.MaxGroupNameBytes+1): "admin"}}, 0),
		"control character":      rmBody(t, map[string]any{"groups": map[string]any{"platform\nadmins": "admin"}}, 0),
		"201 groups":             rmBody(t, map[string]any{"groups": many}, 0),
		"groups not an object":   rmBody(t, map[string]any{"groups": []any{"platform-admins"}}, 0),
		"role not a string":      rmBody(t, map[string]any{"groups": map[string]any{"platform-admins": true}}, 0),
		"no groups":              rmBody(t, map[string]any{"precedence": []any{"admin"}}, 0),
		"extra document key":     rmBody(t, map[string]any{"groups": valid["groups"], "superadmin": "x"}, 0),
		"document not an object": rmBody(t, "superadmin", 0),
		"negative base":          rmBody(t, valid, -1),
		"fractional base":        rmBody(t, valid, 1.5),
		"base a string":          rmBody(t, valid, "1"),
		"no base":                `{"kind":"role_mapping","payload":{"document":{"groups":{"platform-admins":"admin"}}}}`,
		"extra payload key":      `{"kind":"role_mapping","payload":{"document":{"groups":{"platform-admins":"admin"}},"base_revision":0,"superadmin":1}}`,
	} {
		code, out := call(t, h, ctx, http.MethodPost, "/v1/change-requests", body)
		if code != http.StatusBadRequest || !strings.Contains(out, "ERROR_CODE_V1_INVALID_ARGUMENT") {
			t.Fatalf("%s: %d %s, want 400", name, code, out)
		}
		if strings.Contains(out, "superadmin") || strings.Contains(out, "platform") || strings.Contains(out, "group-") {
			t.Fatalf("%s: the error repeats the input: %s", name, out)
		}
	}
	if code, out := call(t, h, ctx, http.MethodPost, "/v1/change-requests", rmBody(t, valid, 0)); code != http.StatusServiceUnavailable {
		t.Fatalf("valid document without a database: %d %s, want 503", code, out)
	}
}

// TestRoleMappingOpenRefuses: the lockout guard with the install's bootstrap group (412 role_mapping_bootstrap_group,
// 412 role_mapping_no_admin), then the checker guard (412 role_mapping_no_checker, with or without a bootstrap group),
// both checked before the base revision (412 role_mapping_not_applicable).
func TestRoleMappingOpenRefuses(t *testing.T) {
	payload := func(groups map[string]any, base int) map[string]any {
		return map[string]any{"document": map[string]any{"groups": groups, "precedence": []any{}}, "base_revision": base}
	}
	admins := map[string]any{"platform-admins": "admin", "platform-ops": "operator", "platform-approvers": "change-approver"}
	opsOnly := map[string]any{"platform-ops": "operator", "platform-approvers": "change-approver"}
	mapsBootstrap := map[string]any{rmBootstrap: "operator", "platform-admins": "admin", "platform-approvers": "change-approver"}
	noChecker := map[string]any{"platform-admins": "admin", "platform-ops": "operator"}
	nobody := map[string]any{"platform-ops": "operator"}
	for _, c := range []struct {
		name      string
		payload   map[string]any
		latest    int64
		bootstrap string
		want      error
		reason    string
	}{
		{"valid, no bootstrap group", payload(admins, 2), 2, "", nil, ""},
		{"no admin, bootstrap group set", payload(opsOnly, 0), 0, rmBootstrap, nil, ""},
		{"no admin, no bootstrap group", payload(opsOnly, 2), 2, "", ErrRoleMappingNoAdmin, ReasonRoleMappingNoAdmin},
		{"maps the bootstrap group", payload(mapsBootstrap, 2), 2, rmBootstrap, ErrRoleMappingBootstrapGroup, ReasonRoleMappingBootstrapGroup},
		{"base behind the latest", payload(admins, 1), 2, "", ErrRoleMappingNotApplicable, ReasonRoleMappingNotApplicable},
		{"base ahead of the latest", payload(admins, 3), 2, "", ErrRoleMappingNotApplicable, ReasonRoleMappingNotApplicable},
		{"base 0 on a tenant with a row", payload(admins, 0), 1, "", ErrRoleMappingNotApplicable, ReasonRoleMappingNotApplicable},
		{"lockout before staleness", payload(opsOnly, 1), 2, "", ErrRoleMappingNoAdmin, ReasonRoleMappingNoAdmin},
		{"no change-approver, no bootstrap group", payload(noChecker, 2), 2, "", ErrRoleMappingNoChecker, ReasonRoleMappingNoChecker},
		{"no change-approver, bootstrap group set", payload(noChecker, 2), 2, rmBootstrap, ErrRoleMappingNoChecker, ReasonRoleMappingNoChecker},
		{"no admin before no change-approver", payload(nobody, 2), 2, "", ErrRoleMappingNoAdmin, ReasonRoleMappingNoAdmin},
		{"no change-approver before staleness", payload(noChecker, 1), 2, rmBootstrap, ErrRoleMappingNoChecker, ReasonRoleMappingNoChecker},
	} {
		err := roleMappingOpen(c.payload, c.latest, c.bootstrap)
		if !errors.Is(err, c.want) {
			t.Fatalf("%s: %v, want %v", c.name, err, c.want)
		}
		if c.want == nil {
			continue
		}
		reason, _ := reasonFrom(err)
		if status, code := StatusOf(err); status != http.StatusPreconditionFailed || code != "ERROR_CODE_V1_FAILED_PRECONDITION" || reason != c.reason {
			t.Fatalf("%s: %d %s %q, want 412 %s", c.name, status, code, reason, c.reason)
		}
	}
}

// TestRoleMappingPayloadMatchesStoredDocument: the filed payload's document is the canonical form rolemap stores
// (precedence always present), so governance 0054's guard compares it with role_mappings.document as equal; the
// stored payload reads back to the same document and base revision; the subject is one per tenant.
func TestRoleMappingPayloadMatchesStoredDocument(t *testing.T) {
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	for _, document := range []map[string]any{
		{"groups": map[string]any{"platform-ops": "operator", "platform-admins": "admin"}},
		{"groups": map[string]any{"platform-ops": "operator", "platform-admins": "admin"}, "precedence": []any{"admin", "operator"}},
		{"groups": map[string]any{}},
	} {
		v, err := validatePayload(KindRoleMapping, map[string]any{"document": document, "base_revision": json.Number("3")}, now)
		if err != nil || v.subject != RoleMappingSubject || len(v.digest) != 64 {
			t.Fatalf("%v: %+v %v", document, v, err)
		}
		stored, err := json.Marshal(v.payload)
		if err != nil {
			t.Fatal(err)
		}
		var back map[string]any
		if err = json.Unmarshal(stored, &back); err != nil {
			t.Fatal(err)
		}
		doc, base, ok := roleMappingPayload(back)
		if !ok || base != 3 {
			t.Fatalf("%v: stored payload reads back %+v %d %v", document, doc, base, ok)
		}
		rawDocument, _ := json.Marshal(v.payload["document"])
		sum := sha256.Sum256(rawDocument)
		if want, _ := doc.Digest(); hex.EncodeToString(sum[:]) != want {
			t.Fatalf("%v: payload document %s is not the canonical stored document (digest %s)", document, rawDocument, want)
		}
	}
	if RoleMappingSubject != "role_mapping" {
		t.Fatalf("subject %q", RoleMappingSubject)
	}
}

// TestMakerCannotApproveOwnRoleMapping: the maker-checker rule for this kind, in Go and in Rego: an admin makes, a
// change-approver checks, the two are different principals; no other role makes or checks.
func TestMakerCannotApproveOwnRoleMapping(t *testing.T) {
	policy, err := NewPolicy(policySource(t), DefaultCapConfig())
	if err != nil {
		t.Fatal(err)
	}
	maker := Party{PrincipalID: principalA, Role: "admin"}
	self := Party{PrincipalID: principalA, Role: "change-approver"}
	if err = CheckPair(KindRoleMapping, maker, self, false); !errors.Is(err, ErrSelfApproval) {
		t.Fatalf("self approval: %v", err)
	}
	if reason := regoReason(t, policy, KindRoleMapping, maker, self, false, false); reason != ReasonSelfApproval {
		t.Fatalf("rego self approval: %q", reason)
	}
	checker := Party{PrincipalID: principalB, Role: "change-approver"}
	if err = CheckPair(KindRoleMapping, maker, checker, false); err != nil {
		t.Fatalf("admin then change-approver: %v", err)
	}
	if reason := regoReason(t, policy, KindRoleMapping, maker, checker, false, false); reason != "" {
		t.Fatalf("rego admin then change-approver: %q", reason)
	}
	for _, role := range []string{"operator", "reviewer", "adjudicator", "agent-owner", "auditor", "security-lead", "change-approver", "superadmin"} {
		if err = CheckPair(KindRoleMapping, Party{PrincipalID: principalA, Role: role}, checker, false); !errors.Is(err, ErrConflictingRoles) {
			t.Fatalf("maker %s: %v", role, err)
		}
	}
	for _, role := range []string{"admin", "operator", "reviewer", "adjudicator", "agent-owner", "auditor", "security-lead", "superadmin"} {
		if err = CheckPair(KindRoleMapping, maker, Party{PrincipalID: principalB, Role: role}, false); !errors.Is(err, ErrConflictingRoles) {
			t.Fatalf("checker %s: %v", role, err)
		}
	}
}

// TestRoleMappingUnconfiguredIs503: a service without role mappings (the worker's, or a composition that forgot
// WithRoleMappings) refuses a role_mapping change with 503 before reading anything, and logs its cause.
func TestRoleMappingUnconfiguredIs503(t *testing.T) {
	var logs bytes.Buffer
	s := NewService(nil, WithLogger(slog.New(slog.NewJSONHandler(&logs, nil))))
	payload := map[string]any{"document": map[string]any{"groups": map[string]any{"platform-admins": "admin"}, "precedence": []any{}}, "base_revision": 0}
	if err := s.checkRoleMapping(context.Background(), nil, tenantA, payload); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("unconfigured: %v", err)
	}
	if !strings.Contains(logs.String(), `"msg":"sod.role_mapping_unavailable"`) || !strings.Contains(logs.String(), `"cause":"unconfigured"`) {
		t.Fatalf("log: %s", logs.String())
	}
	// A stored payload that does not read back is 503 cause payload, before the database is read (no transaction).
	logs.Reset()
	configured := NewService(nil, WithLogger(slog.New(slog.NewJSONHandler(&logs, nil))), WithRoleMappings(rolemap.NewCache(nil, "", rolemap.CacheTTL, nil), ""))
	malformed := map[string]any{"document": "superadmin", "base_revision": 0}
	if err := configured.checkRoleMapping(context.Background(), nil, tenantA, malformed); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("malformed stored payload: %v", err)
	}
	if !strings.Contains(logs.String(), `"cause":"payload"`) || strings.Contains(logs.String(), "superadmin") {
		t.Fatalf("log: %s", logs.String())
	}
}
