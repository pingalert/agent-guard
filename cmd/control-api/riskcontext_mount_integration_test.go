//go:build integration

// (N3) mount, pattern: riskcontext.NewHandler is mounted in the
// governance plane behind the full human chain, pinned to agp.identity, with its actor
// (including the principal type) bridged. Capability agent.manage; two humans per change.

package main

import (
	"context"
	"database/sql"
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/pingalert/agent-guard/internal/shared/migrate"
	"github.com/pingalert/agent-guard/internal/shared/tenancy"
)

const (
	sessAdmin2 = "session-rc-admin2"
	csrfAdmin2 = "csrf-rc-admin2-0123456789abcdef"
	rcAdmin2   = "01900000-0000-7000-8000-0000000000e9"
)

// requireGovernance0013 asserts the embedded runner applied governance 0013_risk_context
// (registered after 0012); there is no direct-apply path any more.
func requireGovernance0013(t *testing.T, admin *sql.DB) {
	t.Helper()
	versions, err := (migrate.Runner{DB: admin, LockTimeout: 30 * time.Second}).Versions(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	for _, v := range versions {
		if v.Module == "governance" && v.Version >= 13 {
			return
		}
	}
	t.Fatal("governance below 13: 0013_risk_context was not applied by the runner")
}

func seedRCAgent(t *testing.T, app *sql.DB, tenant string) string {
	t.Helper()
	const id = "01900000-0000-7000-8000-0000000000e8"
	ctx, err := tenancy.WithTenant(context.Background(), tenant)
	if err != nil {
		t.Fatal(err)
	}
	tx, err := app.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback() }()
	if err = tenancy.BindTx(ctx, tx); err != nil {
		t.Fatal(err)
	}
	if _, err = tx.ExecContext(ctx, `INSERT INTO agents (id, tenant_id, name, origin, attachment_mode, control_mode, observation_traces,
		sponsor_principal_id, qualify_eligible, created_at, updated_at, idempotency_key)
		VALUES ($1,$2,'rc-mount-agent','hosted','hosted','enforce','optional',$3,true,now(),now(),'rc-mount-agent')`, id, tenant, principalA); err != nil {
		t.Fatal(err)
	}
	if err = tx.Commit(); err != nil {
		t.Fatal(err)
	}
	return id
}

func TestCompositionRiskContextMount(t *testing.T) {
	fx := newCompFx(t, false)
	requireGovernance0013(t, fx.admin)
	if err := fx.d.sessions.PutSession(context.Background(), liveSession(sessAdmin2, tenantA, rcAdmin2, csrfAdmin2, "admins"), time.Hour); err != nil {
		t.Fatal(err)
	}
	agent := seedRCAgent(t, fx.app, tenantA)
	body := `{"kind":"trust","subject":"` + agent + `","value":80,"base_revision":0}`
	const proposals = "/v1/risk/context/proposals"

	t.Run("unauthenticated 401", func(t *testing.T) {
		if got := fx.call(t, http.MethodPost, proposals, body, "", "", "rc-anon"); got.code != http.StatusUnauthorized {
			t.Fatalf("POST without a session = %d %s", got.code, got.body)
		}
		if got := fx.call(t, http.MethodGet, "/v1/risk/context/agents/"+agent, "", "forged-session", "", ""); got.code != http.StatusUnauthorized {
			t.Fatalf("GET with a forged session = %d %s", got.code, got.body)
		}
	})

	t.Run("reviewer without agent.manage 403", func(t *testing.T) {
		if got := fx.call(t, http.MethodPost, proposals, body, sessReviewer, csrfR, "rc-reviewer"); got.code != http.StatusForbidden {
			t.Fatalf("reviewer POST = %d %s", got.code, got.body)
		}
	})

	t.Run("happy path: two admins", func(t *testing.T) {
		created := fx.call(t, http.MethodPost, proposals, body, sessionA, csrfA, "rc-mount-1")
		var p struct {
			ID, State string
		}
		if err := json.Unmarshal([]byte(created.body), &p); err != nil || created.code != http.StatusCreated || p.State != "pending" {
			t.Fatalf("propose = %d %s", created.code, created.body)
		}
		if got := fx.call(t, http.MethodPost, proposals+"/"+p.ID+"/approve", "", sessionA, csrfA, ""); got.code != http.StatusForbidden {
			t.Fatalf("self-approval through the chain = %d %s", got.code, got.body)
		}
		if got := fx.call(t, http.MethodPost, proposals+"/"+p.ID+"/approve", "", sessAdmin2, "", ""); got.code != http.StatusForbidden {
			t.Fatalf("approve without the CSRF token = %d %s, want 403", got.code, got.body)
		}
		if got := fx.call(t, http.MethodPost, proposals+"/"+p.ID+"/approve", "", sessAdmin2, csrfAdmin2, ""); got.code != http.StatusOK {
			t.Fatalf("second admin approve = %d %s", got.code, got.body)
		}
		read := fx.call(t, http.MethodGet, "/v1/risk/context/agents/"+agent, "", sessionA, "", "")
		var v struct {
			TrustScore int    `json:"trust_score"`
			ApprovedBy string `json:"approved_by"`
		}
		if err := json.Unmarshal([]byte(read.body), &v); err != nil || read.code != http.StatusOK || v.TrustScore != 80 || v.ApprovedBy != rcAdmin2 {
			t.Fatalf("read = %d %s", read.code, read.body)
		}
		// the list serves the decided proposal through the composed chain; a reviewer may not list.
		if got := fx.call(t, http.MethodGet, proposals+"?state=approved&limit=10", "", sessionA, "", ""); got.code != http.StatusOK || !strings.Contains(got.body, `"id":"`+p.ID+`"`) {
			t.Fatalf("list = %d %s", got.code, got.body)
		}
		if got := fx.call(t, http.MethodGet, proposals+"?limit=0", "", sessionA, "", ""); got.code != http.StatusBadRequest {
			t.Fatalf("list limit=0 = %d %s", got.code, got.body)
		}
		if got := fx.call(t, http.MethodGet, proposals, "", sessReviewer, "", ""); got.code != http.StatusForbidden {
			t.Fatalf("reviewer list = %d %s", got.code, got.body)
		}
	})

	t.Run("pack off 404 byte-identical", func(t *testing.T) {
		absent := fx.call(t, http.MethodGet, "/v1/definitely-absent", "", sessB, "", "")
		for _, route := range [][2]string{{http.MethodPost, proposals}, {http.MethodGet, proposals}, {http.MethodGet, "/v1/risk/context/agents/" + agent}} {
			for _, csrf := range []string{"", csrfB} {
				got := fx.call(t, route[0], route[1], body, sessB, csrf, "rc-packoff")
				if got.code != http.StatusNotFound || stripID(got.body) != stripID(absent.body) {
					t.Fatalf("%s %s pack off = %d %q, absent %q", route[0], route[1], got.code, got.body, absent.body)
				}
			}
		}
	})
}
