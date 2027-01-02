//go:build integration

// the approval inbox's server contract is mounted behind
// the full human chain (authenticate -> bridge -> pack -> service guard -> CSRF -> module):
// GET /v1/approvals/{id}/arguments, served by hitl.NewHandler (agp.identity AND exec.temporal;
// agent.manage). (The gold-case routes left with the data plane,.)

package main

import (
	"context"
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/pingalert/agent-guard/internal/shared/identity"
	"github.com/pingalert/agent-guard/internal/shared/storage/object"
)

const (
	sessOperator = "session-operator"
	sessGuest    = "session-guest"
	csrfO        = "csrf-token-o"
	csrfG        = "csrf-token-g"
	itOperator   = "01900000-0000-7000-8000-0000000000a3"
	itGuest      = "01900000-0000-7000-8000-0000000000a4"
)

// approvalReviewSessions adds an operator (agent.manage, no review.submit) and a guest (a role
// outside the RBAC matrix, so it holds no capability) to the fixture's session store and role map.
// The role map is shared by reference with the composed authenticator.
func approvalReviewSessions(t *testing.T, fx *compFx) {
	t.Helper()
	fx.d.roles.(fixedRoles).doc.Groups["ops"] = "operator"
	fx.d.roles.(fixedRoles).doc.Groups["guests"] = "guest"
	store, ok := fx.d.sessions.(interface {
		PutSession(context.Context, identity.Session, time.Duration) error
	})
	if !ok {
		t.Fatal("fixture session store cannot add sessions")
	}
	for _, s := range []identity.Session{liveSession(sessOperator, tenantA, itOperator, csrfO, "ops"), liveSession(sessGuest, tenantA, itGuest, csrfG, "guests")} {
		if err := store.PutSession(context.Background(), s, time.Hour); err != nil {
			t.Fatal(err)
		}
	}
}

// placeObject stores body under the tenant-relative key; the itObjects double prefixes it with
// tenants/<tenant>/ exactly as the S3 store does, which is where every reader looks.
func placeObject(t *testing.T, fx *compFx, tenant, relative string, body []byte) {
	t.Helper()
	if err := fx.objects.Put(object.ObjectRef{TenantID: tenant, Key: relative}, body); err != nil {
		t.Fatal(err)
	}
}

func absentBody(t *testing.T, fx *compFx) string {
	t.Helper()
	return stripID(fx.call(t, http.MethodGet, "/v1/definitely-absent", "", sessB, "", "").body)
}

func TestCompositionApprovalArgumentsMount(t *testing.T) {
	fx := newCompFx(t, true)
	approvalReviewSessions(t, fx)

	// File an approval as admin (the envelope principal is the caller).
	raw, err := os.ReadFile(filepath.Join("..", "..", "ui", "e2e", "fixtures", "hitl-refund-approve.json"))
	if err != nil {
		t.Fatal(err)
	}
	var fixture struct {
		Create map[string]any `json:"create"`
	}
	if err = json.Unmarshal(raw, &fixture); err != nil {
		t.Fatal(err)
	}
	inv := fixture.Create["invocation"].(map[string]any)
	env := inv["envelope"].(map[string]any)
	env["tenant_id"] = tenantA
	// the filing names a run that has a row (the fixture's own run id).
	const (
		mountAgent   = "01999999-0000-7000-8000-0000000ad0c1"
		mountVersion = "01999999-0000-7000-8000-0000000ad0c2"
	)
	run, _ := env["labels"].(map[string]any)["agent_run_id"].(string)
	for _, stmt := range []struct {
		query string
		args  []any
	}{
		{`INSERT INTO agents (id, tenant_id, name, origin, attachment_mode, control_mode, observation_traces, sponsor_principal_id, qualify_eligible, created_at, updated_at, idempotency_key)
			VALUES ($1,$2,'mount_agent','hosted','hosted','enforce','required',$3,true,now(),now(),'f0424-mount-agent')`, []any{mountAgent, tenantA, principalA}},
		{`INSERT INTO agent_versions (id, tenant_id, agent_id, ordinal, artifact_digest, config_digest, created_at, idempotency_key)
			VALUES ($1,$2,$3,1,$4,$4,now(),'f0424-mount-version')`, []any{mountVersion, tenantA, mountAgent, "sha256:" + strings.Repeat("d", 64)}},
		{`INSERT INTO agent_runs (id, tenant_id, agent_version_id, purpose, environment, state, started_at, idempotency_key)
			VALUES ($1,$2,$3,'refund','staging','running',now(),'f0424-mount-run')`, []any{run, tenantA, mountVersion}},
	} {
		if _, err = fx.admin.Exec(stmt.query, stmt.args...); err != nil {
			t.Fatal(err)
		}
	}
	// The admin's own call: their id, typed USER. The fixture's envelope is an agent's, and an
	// AGENT-typed envelope is accepted only from an authenticated agent (review F1).
	env["principal"] = map[string]any{"id": principalA, "type": "PRINCIPAL_TYPE_V1_USER"}
	inv["arguments"] = map[string]any{"refund_id": "rf_mount_1", "amount_minor": 4200, "api_key": "MOUNTPLAINKEY"}
	body, _ := json.Marshal(fixture.Create)
	created := fx.call(t, http.MethodPost, "/v1/approvals", string(body), sessionA, csrfA, "arg-mount-create-"+cxToken(t, 4))
	var approval struct {
		ID      string `json:"id"`
		ArgsRef string `json:"args_ref"`
	}
	if created.code != http.StatusCreated || json.Unmarshal([]byte(created.body), &approval) != nil || approval.ID == "" {
		t.Fatalf("create approval = %d %s", created.code, created.body)
	}
	// hitl stored the invocation under the full tenant key, where Get(args_ref) reads.
	if _, ok := fx.objects.m["tenants/"+tenantA+"/hitl/approvals/"+approval.ID+"/invocation.json"]; !ok {
		t.Fatal("invocation object not stored")
	}
	path := "/v1/approvals/" + approval.ID + "/arguments"

	t.Run("unauthenticated 401", func(t *testing.T) {
		for _, sess := range []string{"", "forged-session"} {
			if got := fx.call(t, http.MethodGet, path, "", sess, "", ""); got.code != http.StatusUnauthorized {
				t.Fatalf("session %q = %d %s", sess, got.code, got.body)
			}
		}
	})
	t.Run("reviewer without agent.manage 403", func(t *testing.T) {
		got := fx.call(t, http.MethodGet, path, "", sessReviewer, "", "")
		if got.code != http.StatusForbidden || strings.Contains(got.body, "rf_mount_1") {
			t.Fatalf("reviewer = %d %s", got.code, got.body)
		}
	})
	t.Run("happy path: operator reads server-redacted arguments", func(t *testing.T) {
		got := fx.call(t, http.MethodGet, path, "", sessOperator, "", "")
		var view struct {
			State     string         `json:"state"`
			Arguments map[string]any `json:"arguments"`
			Redaction struct {
				RedactedCount int `json:"redacted_count"`
			} `json:"redaction"`
		}
		if got.code != http.StatusOK || json.Unmarshal([]byte(got.body), &view) != nil || view.State != "redacted" ||
			view.Arguments["refund_id"] != "rf_mount_1" || view.Arguments["api_key"] != "[REDACTED]" || view.Redaction.RedactedCount != 1 ||
			strings.Contains(got.body, "MOUNTPLAINKEY") {
			t.Fatalf("operator = %d %s", got.code, got.body)
		}
		// mount_governance registered the arguments collectors on the control-api registry (m2):
		// the served view is counted there, so a dropped registration leaves this at zero.
		if v := metricValue(t, fx.d.metrics, "hitl_arguments_views_total", "state", "redacted"); v < 1 {
			t.Fatalf("hitl_arguments_views_total{state=redacted} = %v, want >= 1", v)
		}
	})
	t.Run("pack off 404 byte-identical", func(t *testing.T) {
		got := fx.call(t, http.MethodGet, path, "", sessB, "", "")
		if got.code != http.StatusNotFound || stripID(got.body) != absentBody(t, fx) {
			t.Fatalf("tenant B = %d %s", got.code, got.body)
		}
	})
}
