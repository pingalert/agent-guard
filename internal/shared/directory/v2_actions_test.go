package directory

import (
	"net/http"
	"testing"

	"github.com/pingalert/agent-guard/internal/shared/contracts"
	"github.com/pingalert/agent-guard/internal/shared/rbac"
)

// TestDirectoryV2Actions (Decided 13): GET /v1/principals is 403 exactly for a role that
// lacks directory.read (reviewer, adjudicator, security-lead, change-approver and every non-role),
// with a permission-denied ErrorV1 body; user names go exactly to admin, operator and agent-owner.
func TestDirectoryV2Actions(t *testing.T) {
	h := NewHandler(NewService(nil))
	for _, role := range []string{"admin", "operator", "reviewer", "adjudicator", "agent-owner", "auditor", "security-lead", "change-approver",
		"agent", "system", "ADMIN"} {
		w := get(h, ctxFor(t, role), http.MethodGet, "/v1/principals")
		forbidden := w.Code == http.StatusForbidden
		if forbidden != !rbac.Allowed(role, rbac.DirectoryRead) {
			t.Errorf("role %q: GET /v1/principals = %d (directory.read %v)", role, w.Code, rbac.Allowed(role, rbac.DirectoryRead))
		}
		if forbidden {
			e, err := contracts.ParseErrorJSON(w.Body.Bytes())
			if err != nil || e.GetCode().String() != "ERROR_CODE_V1_PERMISSION_DENIED" {
				t.Errorf("role %q: 403 body %s is not a permission-denied ErrorV1 (%v)", role, w.Body.String(), err)
			}
		} else if w.Code != http.StatusServiceUnavailable {
			t.Errorf("role %q: %d, want 503 (authorized, no database)", role, w.Code)
		}
		want := role == "admin" || role == "operator" || role == "agent-owner"
		if mayNameIdentities(role) != want {
			t.Errorf("mayNameIdentities(%q) = %v, want %v", role, mayNameIdentities(role), want)
		}
	}
	for _, role := range []string{"reviewer", "adjudicator", "security-lead", "change-approver"} {
		if w := get(h, ctxFor(t, role), http.MethodGet, "/v1/principals"); w.Code != http.StatusForbidden {
			t.Errorf("role %s: %d, want 403", role, w.Code)
		}
	}
}
