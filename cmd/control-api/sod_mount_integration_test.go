//go:build integration

// mount: sod.NewHandler is mounted in the governance plane behind the
// full human chain, pinned to agp.identity and exec.temporal, with its actor bridged. The
// maker and the checker are different principals; the checker's role comes from the session.

package main

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"testing"
	"time"

	"github.com/pingalert/agent-guard/internal/shared/identity"
)

const (
	sessSoDOperator = "session-sod-operator"
	sessSoDAuditor  = "session-sod-auditor"
	csrfSoDOp       = "csrf-sod-operator-0123456789abcdef"
	csrfSoDAud      = "csrf-sod-auditor-0123456789abcdef"
	itSoDOperator   = "01900000-0000-7000-8000-0000000000f3"
	itSoDAuditor    = "01900000-0000-7000-8000-0000000000f4"
	sessSoDApprover = "session-sod-approver"
	csrfSoDAppr     = "csrf-sod-approver-0123456789abcdef"
	itSoDApprover   = "01900000-0000-7000-8000-0000000000f5"
)

func TestCompositionMakerCheckerMount(t *testing.T) {
	fx := newCompFx(t, true)
	fx.d.roles.(fixedRoles).doc.Groups["sod-ops"] = "operator"
	fx.d.roles.(fixedRoles).doc.Groups["sod-auditors"] = "auditor"
	fx.d.roles.(fixedRoles).doc.Groups["sod-approvers"] = "change-approver"
	store := fx.d.sessions.(interface {
		PutSession(context.Context, identity.Session, time.Duration) error
	})
	for _, s := range []identity.Session{liveSession(sessSoDOperator, tenantA, itSoDOperator, csrfSoDOp, "sod-ops"),
		liveSession(sessSoDAuditor, tenantA, itSoDAuditor, csrfSoDAud, "sod-auditors"),
		liveSession(sessSoDApprover, tenantA, itSoDApprover, csrfSoDAppr, "sod-approvers")} {
		if err := store.PutSession(context.Background(), s, time.Hour); err != nil {
			t.Fatal(err)
		}
	}
	const routes = "/v1/change-requests"
	body := `{"kind":"policy_change","payload":{"target":"tool_high_consequence","tool_name":"dataset.purge","tool_version":1,"high_consequence":true}}`

	t.Run("unauthenticated 401", func(t *testing.T) {
		if got := fx.call(t, http.MethodPost, routes, body, "", "", "mc-anon"); got.code != http.StatusUnauthorized {
			t.Fatalf("POST without a session = %d %s", got.code, got.body)
		}
		if got := fx.call(t, http.MethodGet, routes, "", "forged-session", "", ""); got.code != http.StatusUnauthorized {
			t.Fatalf("GET with a forged session = %d %s", got.code, got.body)
		}
	})

	t.Run("reviewer outside the matrix 403", func(t *testing.T) {
		if got := fx.call(t, http.MethodGet, routes, "", sessReviewer, "", ""); got.code != http.StatusForbidden {
			t.Fatalf("reviewer GET = %d %s", got.code, got.body)
		}
	})

	t.Run("happy path: operator makes, change-approver checks, auditor reads", func(t *testing.T) {
		created := fx.call(t, http.MethodPost, routes, body, sessSoDOperator, csrfSoDOp, "mc-mount-1")
		var cr struct{ ID string }
		var view map[string]any
		if err := json.Unmarshal([]byte(created.body), &view); err != nil || created.code != http.StatusCreated || view["state"] != "pending" {
			t.Fatalf("create = %d %s", created.code, created.body)
		}
		cr.ID = view["id"].(string)
		if view["maker_principal_id"] != itSoDOperator {
			t.Fatalf("maker is not the session principal: %v", view["maker_principal_id"])
		}
		if got := fx.call(t, http.MethodPost, routes+"/"+cr.ID+"/approve", "", sessSoDOperator, csrfSoDOp, "mc-mount-self"); got.code != http.StatusForbidden {
			t.Fatalf("maker self-approval through the chain = %d %s", got.code, got.body)
		}
		if got := fx.call(t, http.MethodPost, routes+"/"+cr.ID+"/approve", "", sessSoDApprover, "", "mc-mount-nocsrf"); got.code != http.StatusForbidden {
			t.Fatalf("approve without the CSRF token = %d %s", got.code, got.body)
		}
		// an auditor reads and never checks.
		denied := fx.call(t, http.MethodPost, routes+"/"+cr.ID+"/approve", "", sessSoDAuditor, csrfSoDAud, "mc-mount-auditor")
		var refusal map[string]any
		if err := json.Unmarshal([]byte(denied.body), &refusal); err != nil || denied.code != http.StatusForbidden || fmt.Sprint(refusal["details"]) != "[conflicting_roles]" {
			t.Fatalf("auditor approve = %d %s, want 403 conflicting_roles", denied.code, denied.body)
		}
		approved := fx.call(t, http.MethodPost, routes+"/"+cr.ID+"/approve", "", sessSoDApprover, csrfSoDAppr, "mc-mount-approve")
		if err := json.Unmarshal([]byte(approved.body), &view); err != nil || approved.code != http.StatusOK || view["state"] != "approved" ||
			view["checker_principal_id"] != itSoDApprover || view["checker_role"] != "change-approver" || view["evidence_ref"] == nil {
			t.Fatalf("change-approver approve = %d %s", approved.code, approved.body)
		}
		if got := fx.call(t, http.MethodGet, routes+"/"+cr.ID, "", sessSoDAuditor, "", ""); got.code != http.StatusOK {
			t.Fatalf("auditor get = %d", got.code)
		}
	})

	t.Run("pack off 404 byte-identical", func(t *testing.T) {
		absent := fx.call(t, http.MethodGet, "/v1/definitely-absent", "", sessB, "", "")
		for _, route := range [][2]string{{http.MethodPost, routes}, {http.MethodGet, routes}} {
			for _, csrf := range []string{"", csrfB} {
				got := fx.call(t, route[0], route[1], body, sessB, csrf, "mc-packoff")
				if got.code != http.StatusNotFound || stripID(got.body) != stripID(absent.body) {
					t.Fatalf("%s %s pack off = %d %q, absent %q", route[0], route[1], got.code, got.body, absent.body)
				}
			}
		}
	})
}
