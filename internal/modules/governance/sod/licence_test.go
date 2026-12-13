package sod

import (
	"context"
	"encoding/json"
	"net/http"
	"slices"
	"testing"

	"github.com/pingalert/agent-guard/internal/shared/contracts"
	"github.com/pingalert/agent-guard/internal/shared/edition"
)

// TestKindLicence (F9): with the licence seam refusing them, break_glass and sod_matrix are refused with
// oversight.maker_checker after authorization and the kind check and before payload validation and the database;
// every other kind passes the seam; without the option every kind passes; the HTTP refusal is the licence 403.
func TestKindLicence(t *testing.T) {
	enterprise := func(k Kind) bool { return k != KindBreakGlass && k != KindSoDMatrix }
	locked := NewService(nil, WithPack(func(context.Context) bool { return true }), WithWorkflows(&fakeWorkflows{}), WithKindAllowed(enterprise))
	open := NewService(nil, WithPack(func(context.Context) bool { return true }), WithWorkflows(&fakeWorkflows{}))
	ctx := actorCtx(t, "admin", principalA)
	create := func(svc *Service, k Kind) error {
		kind, payload := k, map[string]any{}
		_, err := svc.Create(ctx, CreateInput{Kind: &kind, Payload: &payload})
		return err
	}
	for _, k := range Kinds {
		err := create(locked, k)
		f, ok := edition.RequiredFeature(err)
		if wantLocked := k == KindBreakGlass || k == KindSoDMatrix; wantLocked != ok || (ok && f != edition.OversightMakerChecker) {
			t.Errorf("%s with the seam: %v (licence refusal %v %q)", k, err, ok, f)
		}
		if _, ok := edition.RequiredFeature(create(open, k)); ok {
			t.Errorf("%s without the option: a licence refusal", k)
		}
	}
	// The seam is not reached before authorization: a pack-off service is still 404.
	off := NewService(nil, WithPack(func(context.Context) bool { return false }), WithWorkflows(&fakeWorkflows{}), WithKindAllowed(enterprise))
	if err := create(off, KindBreakGlass); err != ErrNotFound {
		t.Fatalf("pack off: %v", err)
	}

	for _, kind := range []string{"break_glass", "sod_matrix"} {
		code, body := call(t, NewHandler(locked), ctx, http.MethodPost, "/v1/change-requests", `{"kind":"`+kind+`","payload":{}}`)
		if code != http.StatusForbidden {
			t.Fatalf("%s: %d %s", kind, code, body)
		}
		parsed, err := contracts.ParseErrorJSON([]byte(body))
		if err != nil {
			t.Fatalf("%s: ParseErrorJSON(%s): %v", kind, body, err)
		}
		var e struct {
			ReasonCode string `json:"reason_code"`
		}
		if err := json.Unmarshal([]byte(body), &e); err != nil {
			t.Fatal(err)
		}
		if parsed.GetCode().String() != "ERROR_CODE_V1_PERMISSION_DENIED" || parsed.GetRequestId() != requestID ||
			!slices.Equal(parsed.GetDetails(), []string{"feature:oversight.maker_checker"}) || e.ReasonCode != "enterprise_licence_required" {
			t.Fatalf("%s: refusal %s", kind, body)
		}
	}
	// policy_change passes the seam and meets its payload check (400), as before.
	if code, body := call(t, NewHandler(locked), ctx, http.MethodPost, "/v1/change-requests", `{"kind":"policy_change","payload":{}}`); code != http.StatusBadRequest {
		t.Fatalf("policy_change: %d %s", code, body)
	}
}
