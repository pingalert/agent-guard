//go:build integration

// mount: policystudio.NewHandler is mounted in the governance plane behind the full
// human chain, pinned to agp.policy, with its actor (and the maker-checker module's) bridged
// from one session. A draft goes from the studio's routes to a change request on the
// maker-checker routes; the execute step is run here the way worker-temporal composes it
// (sod.WorkflowActivities over a sod service holding policystudio.Publisher and the signing
// key), and control-api, holding only the public key, reads the version as verified.

package main

import (
	"context"
	"crypto/elliptic"
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/pingalert/agent-guard/internal/modules/governance/sod"
	"github.com/pingalert/agent-guard/internal/modules/governance/sod/policystudio"
	"github.com/pingalert/agent-guard/internal/shared/contracts/policyversion"
	"github.com/pingalert/agent-guard/internal/shared/identity"
)

const (
	sessStudioOperator = "session-studio-operator"
	sessStudioAuditor  = "session-studio-auditor"
	csrfStudioOp       = "csrf-studio-operator-0123456789abcdef"
	csrfStudioAud      = "csrf-studio-auditor-0123456789abcdef"
	itStudioOperator   = "01900000-0000-7000-8000-0000000000e3"
	itStudioAuditor    = "01900000-0000-7000-8000-0000000000e4"
	sessStudioApprover = "session-studio-approver"
	csrfStudioAppr     = "csrf-studio-approver-0123456789abcdef"
	itStudioApprover   = "01900000-0000-7000-8000-0000000000e5"
)

func TestCompositionPolicyStudioMount(t *testing.T) {
	_, _, key := policyKeyPEM(t, elliptic.P256())
	signer, err := policyversion.NewSigner(key)
	if err != nil {
		t.Fatal(err)
	}
	verifier, err := policyversion.NewVerifier(signer.Public())
	if err != nil {
		t.Fatal(err)
	}
	fx := newCompFx(t, true, func(d *deps) { d.cfg.policyVerifier = verifier })
	fx.d.roles.(fixedRoles).doc.Groups["studio-ops"] = "operator"
	fx.d.roles.(fixedRoles).doc.Groups["studio-auditors"] = "auditor"
	fx.d.roles.(fixedRoles).doc.Groups["studio-approvers"] = "change-approver"
	store := fx.d.sessions.(interface {
		PutSession(context.Context, identity.Session, time.Duration) error
	})
	for _, s := range []identity.Session{liveSession(sessStudioOperator, tenantA, itStudioOperator, csrfStudioOp, "studio-ops"),
		liveSession(sessStudioAuditor, tenantA, itStudioAuditor, csrfStudioAud, "studio-auditors"),
		liveSession(sessStudioApprover, tenantA, itStudioApprover, csrfStudioAppr, "studio-approvers")} {
		if err := store.PutSession(context.Background(), s, time.Hour); err != nil {
			t.Fatal(err)
		}
	}
	decode := func(t *testing.T, got itResp, want int) map[string]any {
		t.Helper()
		var out map[string]any
		if err := json.Unmarshal([]byte(got.body), &out); err != nil || got.code != want {
			t.Fatalf("= %d %s, want %d", got.code, got.body, want)
		}
		return out
	}
	const drafts = "/v1/policy/drafts"
	create := `{"source":"template","template_id":"tool-access"}`

	t.Run("unauthenticated 401, outside the capabilities 403, no CSRF 403", func(t *testing.T) {
		if got := fx.call(t, http.MethodGet, "/v1/policy/templates", "", "", "", ""); got.code != http.StatusUnauthorized {
			t.Fatalf("GET without a session = %d %s", got.code, got.body)
		}
		if got := fx.call(t, http.MethodPost, drafts, create, "forged-session", "", "studio-anon"); got.code != http.StatusUnauthorized {
			t.Fatalf("POST with a forged session = %d %s", got.code, got.body)
		}
		if got := fx.call(t, http.MethodGet, "/v1/policy/versions/current", "", sessReviewer, "", ""); got.code != http.StatusForbidden {
			t.Fatalf("reviewer GET = %d %s", got.code, got.body)
		}
		if got := fx.call(t, http.MethodPost, drafts, create, sessStudioOperator, "", "studio-nocsrf"); got.code != http.StatusForbidden {
			t.Fatalf("POST without the CSRF token = %d %s", got.code, got.body)
		}
		if got := fx.call(t, http.MethodPost, drafts, create, sessStudioOperator, csrfStudioOp, ""); got.code != http.StatusBadRequest {
			t.Fatalf("POST without an Idempotency-Key = %d %s", got.code, got.body)
		}
		if got := fx.call(t, http.MethodPost, drafts, create, sessStudioAuditor, csrfStudioAud, "studio-auditor-write"); got.code != http.StatusForbidden {
			t.Fatalf("auditor POST = %d %s", got.code, got.body)
		}
	})

	t.Run("draft, test, propose, approve, publish, read back verified", func(t *testing.T) {
		current := decode(t, fx.call(t, http.MethodGet, "/v1/policy/versions/current", "", sessStudioOperator, "", ""), http.StatusOK)
		if current["source"] != policystudio.SourcePlatformDefault {
			t.Fatalf("current before any publish: %v", current)
		}
		draft := decode(t, fx.call(t, http.MethodPost, drafts, create, sessStudioOperator, csrfStudioOp, "studio-create"), http.StatusCreated)
		id := draft["id"].(string)
		if draft["created_by"] != itStudioOperator {
			t.Fatalf("the draft's author is not the session principal: %v", draft["created_by"])
		}
		update := `{"revision":1,"overlay":{"capabilities":[{"capability":"kb.search","principal_types":["agent","user"],"max_risk":"medium"}],"deny_capabilities":["crm.export"]},
			"test_cases":[{"name":"kb.search is allowed","input":{"principal":{"id":"` + itStudioOperator + `","type":"PRINCIPAL_TYPE_V1_USER"},"purpose":"support",
			"capability":"kb.search","resource":{"type":"tool"},"environment":"local","classification":["internal"],"risk":{"level":"RISK_LEVEL_V1_LOW","score":0}},
			"expected_outcome":"allow","expected_reason":"capability_allowed"}]}`
		decode(t, fx.call(t, http.MethodPut, drafts+"/"+id, update, sessStudioOperator, csrfStudioOp, "studio-update"), http.StatusOK)
		tested := decode(t, fx.call(t, http.MethodPost, drafts+"/"+id+"/test", "", sessStudioOperator, csrfStudioOp, "studio-test"), http.StatusOK)
		if tested["can_propose"] != true || tested["test_run"].(map[string]any)["passed"] != true {
			t.Fatalf("test run %v", tested["test_run"])
		}
		proposed := decode(t, fx.call(t, http.MethodPost, drafts+"/"+id+"/propose", "", sessStudioOperator, csrfStudioOp, "studio-propose"), http.StatusOK)
		changeID, _ := proposed["change_request_id"].(string)
		if proposed["state"] != policystudio.StateProposed || changeID == "" {
			t.Fatalf("proposed %v", proposed)
		}
		// The change request is on the maker-checker routes, made by the same session principal.
		change := decode(t, fx.call(t, http.MethodGet, "/v1/change-requests/"+changeID, "", sessStudioAuditor, "", ""), http.StatusOK)
		payload := change["payload"].(map[string]any)
		if change["kind"] != "policy_change" || change["maker_principal_id"] != itStudioOperator || payload["target"] != "policy_overlay" || payload["draft_id"] != id ||
			payload["summary"] != "capabilities +1 -0 ~0; deny_capabilities +1 -0" {
			t.Fatalf("change request %v", change)
		}
		// The auditor reads what is to be approved; the maker cannot approve it.
		diff := decode(t, fx.call(t, http.MethodGet, drafts+"/"+id+"/diff", "", sessStudioAuditor, "", ""), http.StatusOK)
		if diff["summary"] != payload["summary"] {
			t.Fatalf("diff %v", diff["summary"])
		}
		if got := fx.call(t, http.MethodPost, "/v1/change-requests/"+changeID+"/approve", "", sessStudioOperator, csrfStudioOp, "studio-self"); got.code != http.StatusForbidden {
			t.Fatalf("maker approving its own proposal = %d %s", got.code, got.body)
		}
		approved := decode(t, fx.call(t, http.MethodPost, "/v1/change-requests/"+changeID+"/approve", "", sessStudioApprover, csrfStudioAppr, "studio-approve"), http.StatusOK)
		if approved["state"] != "approved" || approved["checker_principal_id"] != itStudioApprover {
			t.Fatalf("approved %v", approved)
		}
		// The execute step, composed as worker-temporal composes it.
		on := func(context.Context) bool { return true }
		worker := sod.NewService(fx.app, sod.WithPack(on),
			sod.WithOverlayPublisher(policystudio.NewPublisher(policystudio.WithSigner(signer), policystudio.WithPublisherPack(on))))
		if outcome, err := (sod.WorkflowActivities{Service: worker}).ExecuteChange(context.Background(), tenantA, changeID); err != nil || outcome != sod.ExecExecuted {
			t.Fatalf("execute = %q %v", outcome, err)
		}
		current = decode(t, fx.call(t, http.MethodGet, "/v1/policy/versions/current", "", sessStudioAuditor, "", ""), http.StatusOK)
		version := current["version"].(map[string]any)
		if current["source"] != policystudio.SourceTenant || version["version"] != float64(1) || version["signature_status"] != policystudio.SignatureVerified ||
			version["signing_key_id"] != signer.KeyID() || version["published_by"] != itStudioOperator || version["approved_by"] != itStudioApprover {
			t.Fatalf("current version %v", version)
		}
		after := decode(t, fx.call(t, http.MethodGet, drafts+"/"+id, "", sessStudioOperator, "", ""), http.StatusOK)
		if after["state"] != policystudio.StatePublished || after["published_version"] != float64(1) {
			t.Fatalf("draft after publish %v", after)
		}
	})

	t.Run("approving a request that names no draft is 412 draft_missing", func(t *testing.T) {
		// through the real makerChecker service: the request is filed around the studio
		// for a draft id that does not exist.
		body, _ := json.Marshal(map[string]any{"kind": "policy_change", "payload": map[string]any{
			"target": "policy_overlay", "action": "publish", "template_id": "tool-access", "template_digest": strings.Repeat("a", 64),
			"draft_id": "01900000-0000-7000-8000-0000000000ee", "content_digest": strings.Repeat("b", 64), "base_version": 0, "source_version": 0,
			"summary": "no draft"}})
		made := fx.call(t, http.MethodPost, "/v1/change-requests", string(body), sessStudioOperator, csrfStudioOp, "studio-nodraft")
		var cr struct {
			ID string `json:"id"`
		}
		if made.code != http.StatusCreated || json.Unmarshal([]byte(made.body), &cr) != nil {
			t.Fatalf("file request = %d %s", made.code, made.body)
		}
		got := fx.call(t, http.MethodPost, "/v1/change-requests/"+cr.ID+"/approve", "", sessStudioApprover, csrfStudioAppr, "studio-nodraft-approve")
		if got.code != http.StatusPreconditionFailed || !strings.Contains(got.body, "draft_missing") {
			t.Fatalf("approve of a request naming no draft = %d %s", got.code, got.body)
		}
		if rej := fx.call(t, http.MethodPost, "/v1/change-requests/"+cr.ID+"/reject", "", sessStudioApprover, csrfStudioAppr, "studio-nodraft-reject"); rej.code != http.StatusOK {
			t.Fatalf("reject = %d %s", rej.code, rej.body)
		}
	})

	t.Run("pack off 404 byte-identical", func(t *testing.T) {
		absent := fx.call(t, http.MethodGet, "/v1/definitely-absent", "", sessB, "", "")
		for _, route := range [][2]string{{http.MethodGet, "/v1/policy/templates"}, {http.MethodPost, drafts}, {http.MethodGet, "/v1/policy/versions/current"},
			{http.MethodPost, "/v1/policy/versions/1/rollback"}} {
			for _, csrf := range []string{"", csrfB} {
				got := fx.call(t, route[0], route[1], create, sessB, csrf, "studio-packoff")
				if got.code != http.StatusNotFound || stripID(got.body) != stripID(absent.body) {
					t.Fatalf("%s %s pack off = %d %q, absent %q", route[0], route[1], got.code, got.body, absent.body)
				}
			}
		}
	})
}
