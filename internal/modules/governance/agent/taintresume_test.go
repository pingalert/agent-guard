package agent

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"testing"

	platformv1 "github.com/pingalert/agent-guard/gen/go/platform/v1"
	"github.com/pingalert/agent-guard/internal/shared/taint"
)

// TestTaintResumeInput (F24, F38): the declared taint has one to four known levels and at most 16 labels
// in the run-taint grammar, none of a shape the audit trail refuses; it is canonical.
func TestTaintResumeInput(t *testing.T) {
	labels := func(n int) []string {
		out := make([]string, n)
		for i := range out {
			out[i] = fmt.Sprintf("label-%02d", i)
		}
		return out
	}
	for name, c := range map[string]struct {
		in   TaintResumeInput
		want error
	}{
		"no level":      {TaintResumeInput{Labels: []string{"pii"}}, ErrInvalid},
		"unknown level": {TaintResumeInput{Classification: []string{"restricted"}}, ErrInvalid},
		"five levels":   {TaintResumeInput{Classification: []string{"public", "internal", "confidential", "secret", "public"}}, ErrInvalid},
		"17 labels":     {TaintResumeInput{Classification: []string{"internal"}, Labels: labels(17)}, ErrInvalid},
		"bad label":     {TaintResumeInput{Classification: []string{"internal"}, Labels: []string{"Bad_Label"}}, ErrInvalid},
		"sk- label":     {TaintResumeInput{Classification: []string{"internal"}, Labels: []string{"sk-abcdefghijklm"}}, ErrTaintNotRestorable},
		"akia label":    {TaintResumeInput{Classification: []string{"internal"}, Labels: []string{"xakiaabcdefghijkl"}}, ErrTaintNotRestorable},
	} {
		if _, err := c.in.declared(); !errors.Is(err, c.want) {
			t.Fatalf("%s: %v, want %v", name, err, c.want)
		}
	}
	got, err := TaintResumeInput{Classification: []string{"Confidential"}, Labels: []string{"pii", "finance", "pii"}}.declared()
	if err != nil || !slices.Equal(got.Classes, []taint.Classification{taint.Confidential}) || !slices.Equal(got.Labels, []taint.Label{"finance", "pii"}) {
		t.Fatalf("declared = %+v %v", got, err)
	}
	full, err := TaintResumeInput{Classification: []string{"public", "internal", "confidential", "secret"}, Labels: labels(16)}.declared()
	if err != nil || len(full.Classes) != 4 || len(full.Labels) != 16 {
		t.Fatalf("4 levels and 16 labels = %+v %v, want accepted", full, err)
	}
}

// resumeCall posts a resume through NewHandler with ctx.
func resumeCall(t *testing.T, svc *Service, ctx context.Context, body string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(http.MethodPost, "/v1/agents/"+unitAgent+"/runs/"+unitRun+"/taint-resume", bytes.NewBufferString(body)).WithContext(ctx)
	rec := httptest.NewRecorder()
	NewHandler(svc).ServeHTTP(rec, req)
	return rec
}

func errorCode(t *testing.T, rec *httptest.ResponseRecorder) string {
	t.Helper()
	var body struct {
		Code string `json:"code"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatalf("error body %q: %v", rec.Body.String(), err)
	}
	return body.Code
}

// TestTaintResumeAuthorization (F23): only kill.engage (admin, operator) passes, never an agent principal;
// pack, identity, RBAC and the key are checked before the database (a service with no database and no
// stager: an authorized resume stops at the stager check, 503).
func TestTaintResumeAuthorization(t *testing.T) {
	on, off := selfService(true), selfService(false)
	body := `{"classification":["confidential"],"labels":["finance"]}`
	person := func(role, key string) context.Context {
		return selfContext(t, selfActor(unitPrincipal, role, platformv1.PrincipalTypeV1_PRINCIPAL_TYPE_V1_USER, key))
	}
	for _, role := range []string{"admin", "operator"} {
		if rec := resumeCall(t, on, person(role, "resume-1"), body); rec.Code != http.StatusServiceUnavailable {
			t.Fatalf("%s: %d %s, want 503 (authorized, no stager)", role, rec.Code, rec.Body.String())
		}
	}
	for _, role := range []string{"agent-owner", "auditor", "reviewer", "adjudicator", "security-lead", "change-approver"} {
		rec := resumeCall(t, on, person(role, "resume-1"), body)
		if rec.Code != http.StatusForbidden || errorCode(t, rec) != "ERROR_CODE_V1_PERMISSION_DENIED" {
			t.Fatalf("%s: %d %s, want 403 PERMISSION_DENIED", role, rec.Code, rec.Body.String())
		}
	}
	agentCtx := selfContext(t, selfActor(selfAgentX, "operator", platformv1.PrincipalTypeV1_PRINCIPAL_TYPE_V1_AGENT, "resume-1"))
	if rec := resumeCall(t, on, agentCtx, body); rec.Code != http.StatusForbidden || errorCode(t, rec) != "ERROR_CODE_V1_PERMISSION_DENIED" {
		t.Fatalf("agent principal: %d %s, want 403 PERMISSION_DENIED", rec.Code, rec.Body.String())
	}
	for _, key := range []string{"bad key", "resume-token-1"} {
		if rec := resumeCall(t, on, person("admin", key), body); rec.Code != http.StatusBadRequest {
			t.Fatalf("key %q: %d %s, want 400", key, rec.Code, rec.Body.String())
		}
	}
	if rec := resumeCall(t, off, person("admin", "resume-1"), body); rec.Code != http.StatusNotFound {
		t.Fatalf("pack off: %d, want 404", rec.Code)
	}
	if rec := resumeCall(t, on, context.Background(), body); rec.Code != http.StatusUnauthorized {
		t.Fatalf("no tenant: %d, want 401", rec.Code)
	}
}

// TestTaintResumeMessages (F31): the two refusals of the resume have their own 412 messages.
func TestTaintResumeMessages(t *testing.T) {
	for err, message := range map[error]string{ErrRunTaintNotLost: "run taint is not lost", ErrTaintNotRestorable: "run taint cannot be restored"} {
		rec := httptest.NewRecorder()
		writeError(rec, httptest.NewRequest(http.MethodPost, "/", nil), err)
		var body struct{ Code, Message string }
		if jerr := json.Unmarshal(rec.Body.Bytes(), &body); jerr != nil {
			t.Fatal(jerr)
		}
		if rec.Code != http.StatusPreconditionFailed || body.Code != "ERROR_CODE_V1_FAILED_PRECONDITION" || body.Message != message {
			t.Fatalf("%v: %d %+v, want 412 FAILED_PRECONDITION %q", err, rec.Code, body, message)
		}
	}
}
