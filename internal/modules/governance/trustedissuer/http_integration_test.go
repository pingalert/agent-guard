//go:build integration

package trustedissuer

// the read routes as tenancy_app against Postgres 18.6 (migrate.Runner.Up): a
// tenant's admin reads exactly its own registrations, another tenant's admin reads none.

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"net"
	"net/http"
	"net/url"
	"testing"
	"time"

	"github.com/pingalert/agent-guard/internal/shared/migrate"
	"github.com/pingalert/agent-guard/internal/shared/tenancy"
	"github.com/lib/pq"
	"github.com/testcontainers/testcontainers-go"
	"github.com/testcontainers/testcontainers-go/wait"
)

const (
	itPostgresImage = "docker.io/library/postgres:18.6@sha256:4ef4dbc939d61acea57712655ddb4b4ab27419c913f94cca0cd57cb3ea3c2280"
	itTenantT       = "01980000-0000-7000-8000-0000000001a1"
	itTenantU       = "01980000-0000-7000-8000-0000000001a2"
	itAgent         = "01980000-0000-7000-8000-0000000001b1"
	itChange        = "01980000-0000-7000-8000-0000000001d1"
	itRegistration  = "01980000-0000-7000-8000-0000000001e1"
	itMaker         = "01980000-0000-7000-8000-0000000001c1"
	itChecker       = "01980000-0000-7000-8000-0000000001c2"
	itSubject       = "repo:acme/app:ref:refs/heads/main"
)

func itHex(t *testing.T, n int) string {
	t.Helper()
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		t.Fatal(err)
	}
	return hex.EncodeToString(b)
}

func itDSN(host, port, user, password string) string {
	u := &url.URL{Scheme: "postgres", User: url.UserPassword(user, password), Host: net.JoinHostPort(host, port), Path: "/issuers"}
	u.RawQuery = "sslmode=disable"
	return u.String()
}

// itPostgres starts a randomly named Postgres 18.6, migrates it and returns the owner and tenancy_app pools.
func itPostgres(t *testing.T) (*sql.DB, *sql.DB) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	password, appPassword := itHex(t, 18), itHex(t, 18)
	container, err := testcontainers.GenericContainer(ctx, testcontainers.GenericContainerRequest{ContainerRequest: testcontainers.ContainerRequest{
		Name: "ah0132-trustedissuer-pg-" + itHex(t, 4), Image: itPostgresImage, ExposedPorts: []string{"5432/tcp"},
		Env:        map[string]string{"POSTGRES_USER": "postgres", "POSTGRES_PASSWORD": password, "POSTGRES_DB": "issuers"},
		WaitingFor: wait.ForLog("database system is ready to accept connections").WithOccurrence(2).WithStartupTimeout(90 * time.Second),
	}, Started: true})
	if container != nil {
		t.Cleanup(func() { _ = container.Terminate(context.Background()) })
	}
	if err != nil {
		t.Fatalf("postgres fixture failed (detail withheld): %T", err)
	}
	host, err := container.Host(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if host == "localhost" {
		host = "127.0.0.1"
	}
	port, err := container.MappedPort(ctx, "5432/tcp")
	if err != nil {
		t.Fatal(err)
	}
	owner, err := sql.Open("postgres", itDSN(host, port.Port(), "postgres", password))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = owner.Close() })
	deadline := time.Now().Add(20 * time.Second)
	for err = owner.PingContext(ctx); err != nil && time.Now().Before(deadline); err = owner.PingContext(ctx) {
		time.Sleep(200 * time.Millisecond)
	}
	if err != nil {
		t.Fatal(err)
	}
	if err = (migrate.Runner{DB: owner, LockTimeout: 30 * time.Second}).Up(ctx); err != nil {
		t.Fatal(err)
	}
	for _, stmt := range []string{"ALTER ROLE tenancy_app WITH LOGIN PASSWORD " + pq.QuoteLiteral(appPassword), "GRANT CONNECT ON DATABASE issuers TO tenancy_app"} {
		if _, err = owner.Exec(stmt); err != nil {
			t.Fatal(err)
		}
	}
	app, err := sql.Open("postgres", itDSN(host, port.Port(), "tenancy_app", appPassword))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = app.Close() })
	return owner, app
}

func itExec(t *testing.T, db *sql.DB, query string, args ...any) {
	t.Helper()
	if _, err := db.Exec(query, args...); err != nil {
		t.Fatalf("%s: %v", query, err)
	}
}

func adminCtx(t *testing.T, tenant string) context.Context {
	t.Helper()
	ctx, err := tenancy.WithTenant(context.Background(), tenant)
	if err != nil {
		t.Fatal(err)
	}
	return WithActor(ctx, Actor{PrincipalID: itMaker, Role: "admin", RequestID: testRequest})
}

// TestTrustedIssuerRoutesReadTenant: T's admin lists and gets T's registration; U's admin sees none.
func TestTrustedIssuerRoutesReadTenant(t *testing.T) {
	owner, app := itPostgres(t)
	itExec(t, owner, `INSERT INTO agents (id, tenant_id, name, origin, attachment_mode, control_mode, observation_traces, sponsor_principal_id,
		qualify_eligible, created_at, updated_at, idempotency_key) VALUES ($1, $2, 'it-agent', 'hosted', 'hosted', 'enforce', 'optional', $3, true,
		now(), now(), 'it-agent')`, itAgent, itTenantT, itMaker)
	subjects := map[string]string{itSubject: itAgent}
	payload, _ := json.Marshal(map[string]any{"action": "put", "name": "github-ci", "issuer": "https://token.actions.githubusercontent.com",
		"audience": "tool-gw:" + itTenantT, "jwks_uri": "https://token.actions.githubusercontent.com/.well-known/jwks", "agent_claim": "sub",
		"max_lifetime_seconds": 900, "subjects": subjects})
	itExec(t, owner, `INSERT INTO sod_change_requests (id, tenant_id, kind, subject, payload, payload_digest, maker_principal_id, maker_role,
		checker_principal_id, checker_role, state, execution_state, created_at, expires_at, decided_at, evidence_ref, evidence_sha256,
		idempotency_key, request_sha256)
		VALUES ($1, $2, 'trusted_issuer', 'trusted-issuer:github-ci', $3::jsonb, repeat('a', 64), $4, 'admin', $5, 'change-approver', 'approved',
		'waiting', now(), now() + interval '1 hour', now(), $6, repeat('b', 64), 'it-change', repeat('c', 64))`,
		itChange, itTenantT, string(payload), itMaker, itChecker, "tenants/"+itTenantT+"/sod/"+itTenantT+"/"+itChange+".json")
	raw, _ := json.Marshal(subjects)
	itExec(t, owner, `INSERT INTO trusted_issuers (id, tenant_id, name, issuer, audience, jwks_uri, agent_claim, max_lifetime_seconds, subjects,
		revision, change_request_id, created_at, updated_at) VALUES ($1, $2, 'github-ci', 'https://token.actions.githubusercontent.com', $3,
		'https://token.actions.githubusercontent.com/.well-known/jwks', 'sub', 900, $4::jsonb, 1, $5, now(), now())`,
		itRegistration, itTenantT, "tool-gw:"+itTenantT, string(raw), itChange)

	h := NewHandler(NewService(app, on))
	code, body := serve(h, adminCtx(t, itTenantT), "/v1/trusted-issuers")
	var list struct {
		Items []Issuer `json:"items"`
	}
	if err := json.Unmarshal([]byte(body), &list); code != http.StatusOK || err != nil || len(list.Items) != 1 ||
		list.Items[0].ID != itRegistration || list.Items[0].Subjects[itSubject] != itAgent || list.Items[0].Revision != 1 {
		t.Fatalf("T's list = %d %s", code, body)
	}
	code, body = serve(h, adminCtx(t, itTenantT), "/v1/trusted-issuers/github-ci")
	var one Issuer
	if err := json.Unmarshal([]byte(body), &one); code != http.StatusOK || err != nil || one.ID != itRegistration || one.ChangeRequestID != itChange ||
		one.Audience != "tool-gw:"+itTenantT {
		t.Fatalf("T's get = %d %s", code, body)
	}
	code, body = serve(h, adminCtx(t, itTenantU), "/v1/trusted-issuers")
	if err := json.Unmarshal([]byte(body), &list); code != http.StatusOK || err != nil || len(list.Items) != 0 {
		t.Fatalf("U's list = %d %s, want none", code, body)
	}
	for _, c := range []struct{ tenant, path string }{{itTenantU, "/v1/trusted-issuers/github-ci"}, {itTenantT, "/v1/trusted-issuers/unknown"}} {
		if code, body = serve(h, adminCtx(t, c.tenant), c.path); code != http.StatusNotFound {
			t.Fatalf("%s %s = %d %s, want 404", c.tenant, c.path, code, body)
		}
	}
}
