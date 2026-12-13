package tenancy

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"

	platformv1 "github.com/pingalert/agent-guard/gen/go/platform/v1"
	"github.com/pingalert/agent-guard/internal/shared/contracts"
)

const (
	unitTenant    = "01999999-0000-7000-8000-000000000001"
	unitPrincipal = "01999999-0000-7000-8000-0000000000aa"
	unitRequest   = "01999999-0000-7000-8000-0000000000bb"
	unitTrace     = "0123456789abcdef0123456789abcdef"
	unitSpan      = "0123456789abcdef"
)

func TestStateMachineTransitions(t *testing.T) {
	states := []TenantLifecycleState{LifecycleActive, LifecycleSuspended, LifecycleOffboarding, LifecycleOffboarded}
	transitions := []LifecycleTransition{TransitionSuspend, TransitionResume, TransitionOffboardBegin, TransitionOffboardComplete}
	legal := map[TenantLifecycleState]map[LifecycleTransition]TenantLifecycleState{
		LifecycleActive:      {TransitionSuspend: LifecycleSuspended, TransitionOffboardBegin: LifecycleOffboarding},
		LifecycleSuspended:   {TransitionResume: LifecycleActive, TransitionOffboardBegin: LifecycleOffboarding},
		LifecycleOffboarding: {TransitionOffboardComplete: LifecycleOffboarded},
		LifecycleOffboarded:  {},
	}
	for _, from := range states {
		for _, transition := range transitions {
			got, err := NextState(from, transition, LegalHold{})
			want, ok := legal[from][transition]
			if ok {
				if err != nil || got != want {
					t.Fatalf("%s --%s--> %q, %v; want %s", from, transition, got, err, want)
				}
				continue
			}
			if !errors.Is(err, ErrIllegalTransition) || !errors.Is(err, ErrFailedPrecondition) || got != from {
				t.Fatalf("illegal %s --%s--> accepted: %q, %v", from, transition, got, err)
			}
			if status, code := lifecycleStatus(err); status != http.StatusPreconditionFailed || code != "ERROR_CODE_V1_FAILED_PRECONDITION" {
				t.Fatalf("illegal transition maps to %d %s", status, code)
			}
		}
	}
	for _, bad := range []struct {
		from       TenantLifecycleState
		transition LifecycleTransition
	}{{"", TransitionSuspend}, {"deleted", TransitionResume}, {"ACTIVE", TransitionSuspend}, {LifecycleActive, "delete"}, {LifecycleSuspended, ""}} {
		if _, err := NextState(bad.from, bad.transition, LegalHold{}); !errors.Is(err, ErrIllegalTransition) {
			t.Fatalf("unknown %q/%q accepted: %v", bad.from, bad.transition, err)
		}
	}
	// Offboarded is terminal: no transition, including a hold release, leaves it.
	for _, transition := range transitions {
		if got, err := NextState(LifecycleOffboarded, transition, LegalHold{}); err == nil || got != LifecycleOffboarded {
			t.Fatalf("offboarded left terminal state via %s: %s", transition, got)
		}
	}
	for _, state := range states {
		for _, kind := range []WorkKind{WorkAgentRun, WorkEvaluationRun, WorkIngest} {
			err := admitsNewWork(state, kind)
			if state == LifecycleActive && err != nil {
				t.Fatalf("active tenant refused %s: %v", kind, err)
			}
			if state != LifecycleActive && (!errors.Is(err, ErrTenantNotActive) || !errors.Is(err, ErrFailedPrecondition)) {
				t.Fatalf("%s tenant admitted %s: %v", state, kind, err)
			}
		}
	}
	if err := admitsNewWork(LifecycleActive, "billing"); !errors.Is(err, ErrInvalid) {
		t.Fatalf("unknown work kind admitted: %v", err)
	}
	for _, raw := range []string{"active", "suspended", "offboarding", "offboarded"} {
		if state, err := ParseLifecycleState(raw); err != nil || string(state) != raw {
			t.Fatalf("parse %s = %s, %v", raw, state, err)
		}
	}
	if _, err := ParseLifecycleState("changed"); err == nil {
		t.Fatal("unknown persisted state accepted")
	}
}

func TestLegalHoldBlocksOffboard(t *testing.T) {
	raw, err := os.ReadFile("testdata/legal-hold-blocks-offboard.json")
	if err != nil {
		t.Fatal(err)
	}
	var fixture struct {
		Schema string `json:"schema"`
		Cases  []struct {
			Name       string `json:"name"`
			From       string `json:"from"`
			Held       bool   `json:"held"`
			Transition string `json:"transition"`
			WantError  string `json:"want_error"`
			WantStatus int    `json:"want_status"`
			WantState  string `json:"want_state"`
		} `json:"cases"`
	}
	if err = json.Unmarshal(raw, &fixture); err != nil || fixture.Schema != "tenant-lifecycle-legal-hold-fixture/v1" || len(fixture.Cases) == 0 {
		t.Fatalf("fixture: %v", err)
	}
	blocked := 0
	for _, tc := range fixture.Cases {
		t.Run(tc.Name, func(t *testing.T) {
			hold := LegalHold{Held: tc.Held}
			got, err := NextState(TenantLifecycleState(tc.From), LifecycleTransition(tc.Transition), hold)
			switch tc.WantError {
			case "legal_hold":
				blocked++
				if !errors.Is(err, ErrLegalHold) || !errors.Is(err, ErrFailedPrecondition) || got != TenantLifecycleState(tc.From) {
					t.Fatalf("held offboard not blocked: %s, %v", got, err)
				}
			case "illegal_transition":
				if !errors.Is(err, ErrIllegalTransition) {
					t.Fatalf("want illegal transition, got %s, %v", got, err)
				}
			case "":
				if err != nil || string(got) != tc.WantState {
					t.Fatalf("got %s, %v; want %s", got, err, tc.WantState)
				}
				return
			default:
				t.Fatalf("unknown fixture error %q", tc.WantError)
			}
			status, code := lifecycleStatus(err)
			if status != tc.WantStatus || code != "ERROR_CODE_V1_FAILED_PRECONDITION" {
				t.Fatalf("status = %d %s, want %d", status, code, tc.WantStatus)
			}
			if publicLifecycleMessage(err) == "" || strings.Contains(publicLifecycleMessage(err), "reason") {
				t.Fatalf("public message %q", publicLifecycleMessage(err))
			}
		})
	}
	if blocked < 3 {
		t.Fatalf("fixture covers %d held offboard cases, want every offboard transition", blocked)
	}
	// A held legal hold must carry a bounded, credential-free reason; release carries none.
	held := true
	released := false
	for _, bad := range []LegalHoldInput{
		{Held: nil, Reason: "matter"},
		{Held: &held, Reason: ""},
		{Held: &held, Reason: "   "},
		{Held: &held, Reason: strings.Repeat("x", 513)},
		{Held: &held, Reason: "password=hunter2"},
		{Held: &held, Reason: "line\nbreak"},
		{Held: &released, Reason: "not allowed on release"},
	} {
		if err := validateLegalHold(bad); !errors.Is(err, ErrInvalid) {
			t.Fatalf("invalid legal hold %+v accepted: %v", bad, err)
		}
	}
	if err := validateLegalHold(LegalHoldInput{Held: &held, Reason: "Litigation matter 2026-17"}); err != nil {
		t.Fatal(err)
	}
	if err := validateLegalHold(LegalHoldInput{Held: &released}); err != nil {
		t.Fatal(err)
	}
}

func TestLifecycleHandlerFailsClosedWithoutDatabase(t *testing.T) {
	handler := NewLifecycleHandler(NewLifecycle(nil, nil, nil))
	call := func(ctx context.Context, method, path, body string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, path, strings.NewReader(body)).WithContext(ctx)
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		return rec
	}
	tenantCtx, err := WithTenant(context.Background(), unitTenant)
	if err != nil {
		t.Fatal(err)
	}
	actor := LifecycleActor{PrincipalID: unitPrincipal, Role: "admin", RequestID: unitRequest, TraceID: unitTrace, SpanID: unitSpan, IdempotencyKey: "key-1"}
	cases := []struct {
		name   string
		ctx    context.Context
		method string
		path   string
		body   string
		status int
		code   string
	}{
		{"no tenant", context.Background(), http.MethodPost, "/api/v1/tenants/" + unitTenant + "/suspend", "", 401, "ERROR_CODE_V1_UNAUTHENTICATED"},
		{"no actor", tenantCtx, http.MethodPost, "/api/v1/tenants/" + unitTenant + "/suspend", "", 401, "ERROR_CODE_V1_UNAUTHENTICATED"},
		{"non admin", WithLifecycleActor(tenantCtx, LifecycleActor{PrincipalID: unitPrincipal, Role: "operator", RequestID: unitRequest, TraceID: unitTrace, SpanID: unitSpan, IdempotencyKey: "key-1"}), http.MethodPost, "/api/v1/tenants/" + unitTenant + "/suspend", "", 403, "ERROR_CODE_V1_PERMISSION_DENIED"},
		{"bad key", WithLifecycleActor(tenantCtx, LifecycleActor{PrincipalID: unitPrincipal, Role: "admin", RequestID: unitRequest, TraceID: unitTrace, SpanID: unitSpan, IdempotencyKey: "token-abc"}), http.MethodPost, "/api/v1/tenants/" + unitTenant + "/suspend", "", 400, "ERROR_CODE_V1_INVALID_ARGUMENT"},
		{"unknown field", WithLifecycleActor(tenantCtx, actor), http.MethodPost, "/api/v1/tenants", `{"slug":"acme","organization_name":"Acme","tenant_id":"` + unitTenant + `"}`, 400, "ERROR_CODE_V1_INVALID_ARGUMENT"},
		{"bad slug", WithLifecycleActor(tenantCtx, actor), http.MethodPost, "/api/v1/tenants", `{"slug":"Not A Slug","organization_name":"Acme"}`, 400, "ERROR_CODE_V1_INVALID_ARGUMENT"},
		{"bad stage", WithLifecycleActor(tenantCtx, actor), http.MethodPost, "/api/v1/tenants/" + unitTenant + "/offboard", `{"stage":"delete"}`, 400, "ERROR_CODE_V1_INVALID_ARGUMENT"},
		{"hold without reason", WithLifecycleActor(tenantCtx, actor), http.MethodPost, "/api/v1/tenants/" + unitTenant + "/legal-hold", `{"held":true}`, 400, "ERROR_CODE_V1_INVALID_ARGUMENT"},
		{"no database", WithLifecycleActor(tenantCtx, actor), http.MethodPost, "/api/v1/tenants/" + unitTenant + "/suspend", "", 503, "ERROR_CODE_V1_UNAVAILABLE"},
		{"unknown route", WithLifecycleActor(tenantCtx, actor), http.MethodDelete, "/api/v1/tenants/" + unitTenant, "", 404, "ERROR_CODE_V1_NOT_FOUND"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			rec := call(tc.ctx, tc.method, tc.path, tc.body)
			if rec.Code != tc.status {
				t.Fatalf("status = %d body = %s, want %d", rec.Code, rec.Body.String(), tc.status)
			}
			parsed, err := contracts.ParseErrorJSON(rec.Body.Bytes())
			if err != nil {
				t.Fatalf("ErrorV1: %v body=%s", err, rec.Body.String())
			}
			if parsed.GetCode().String() != tc.code || rec.Header().Get("Cache-Control") != "no-store" {
				t.Fatalf("code = %s cache=%q", parsed.GetCode(), rec.Header().Get("Cache-Control"))
			}
			if strings.Contains(rec.Body.String(), unitTenant) {
				t.Fatal("error leaked tenant identity")
			}
		})
	}
}

func TestLifecycleEnvelopeIsValidActionEnvelope(t *testing.T) {
	tenantCtx, err := WithTenant(context.Background(), unitTenant)
	if err != nil {
		t.Fatal(err)
	}
	actor := LifecycleActor{PrincipalID: unitPrincipal, Role: "admin", RequestID: unitRequest, TraceID: unitTrace, SpanID: unitSpan, IdempotencyKey: "key-1"}
	scope, _ := FromContext(tenantCtx)
	l := NewLifecycle(nil, nil, nil)
	envelope, err := l.envelope(scope, actor, "tenant.offboard", unitTenant)
	if err != nil {
		t.Fatal(err)
	}
	if envelope.TenantId != unitTenant || envelope.Capability != "tenant.offboard" || envelope.Resource.GetId() != unitTenant || envelope.Environment != "prod-saas" || envelope.GetRisk().GetLevel().String() != "RISK_LEVEL_V1_HIGH" {
		t.Fatalf("envelope = %+v", envelope)
	}
	denied := NewLifecycle(nil, nil, nil, WithLifecyclePolicy(func(context.Context, *platformv1.ActionEnvelopeV1) error { return errors.New("deny") }))
	_, err = denied.Suspend(WithLifecycleActor(tenantCtx, actor), unitTenant)
	if !errors.Is(err, ErrForbidden) {
		t.Fatalf("policy deny before side effect = %v, want ErrForbidden", err)
	}
}
