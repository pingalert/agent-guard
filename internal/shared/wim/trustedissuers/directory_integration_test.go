//go:build integration

package trustedissuers

// the directory reads governance 0041's registrations through
// agp_trusted_issuer_directory() on the tenancy_app pool (Postgres 18.6, migrate.Runner.Up): both
// tenants' rows, a deleted agent's mapping narrowed away, a removal and a suspended tenant dropped by
// the refresh loop, and a failing read keeping the old snapshot until MaxDirectoryAge.

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/url"
	"testing"
	"time"

	"github.com/pingalert/agent-guard/internal/shared/migrate"
	"github.com/pingalert/agent-guard/internal/shared/wim"
	"github.com/lib/pq"
	"github.com/testcontainers/testcontainers-go"
	"github.com/testcontainers/testcontainers-go/wait"
)

const (
	itPostgresImage = "docker.io/library/postgres:18.6@sha256:4ef4dbc939d61acea57712655ddb4b4ab27419c913f94cca0cd57cb3ea3c2280"
	itTenantT       = "01970000-0000-7000-8000-0000000000a1"
	itTenantU       = "01970000-0000-7000-8000-0000000000a2"
	itMaker         = "01970000-0000-7000-8000-0000000000d1"
	itChecker       = "01970000-0000-7000-8000-0000000000d2"
	itIssuer        = "https://idp.example.com/tenant-ci"
	itJWKS          = "https://example.com/keys"
)

func itHex(t *testing.T, n int) string {
	t.Helper()
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		t.Fatal(err)
	}
	return hex.EncodeToString(b)
}

var itSeq int

func itID() string {
	itSeq++
	return fmt.Sprintf("01970000-0000-7000-8000-%012x", 0x200000+itSeq)
}

func itDSN(host, port, user, password string) string {
	u := &url.URL{Scheme: "postgres", User: url.UserPassword(user, password), Host: net.JoinHostPort(host, port), Path: "/directory"}
	u.RawQuery = "sslmode=disable"
	return u.String()
}

// itPostgres starts Postgres 18.6 (a randomly named container), applies every migration as the owner
// and gives tenancy_app a login: it returns the owner pool and the tenancy_app DSN.
func itPostgres(t *testing.T) (*sql.DB, string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	password, appPassword := itHex(t, 18), itHex(t, 18)
	container, err := testcontainers.GenericContainer(ctx, testcontainers.GenericContainerRequest{ContainerRequest: testcontainers.ContainerRequest{
		Name: "ah0132-directory-pg-" + itHex(t, 4), Image: itPostgresImage, ExposedPorts: []string{"5432/tcp"},
		Env:        map[string]string{"POSTGRES_USER": "postgres", "POSTGRES_PASSWORD": password, "POSTGRES_DB": "directory"},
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
	for _, stmt := range []string{"ALTER ROLE tenancy_app WITH LOGIN PASSWORD " + pq.QuoteLiteral(appPassword), "GRANT CONNECT ON DATABASE directory TO tenancy_app"} {
		if _, err = owner.Exec(stmt); err != nil {
			t.Fatal(err)
		}
	}
	return owner, itDSN(host, port.Port(), "tenancy_app", appPassword)
}

func itExec(t *testing.T, db *sql.DB, query string, args ...any) {
	t.Helper()
	if _, err := db.Exec(query, args...); err != nil {
		t.Fatalf("%s: %v", query, err)
	}
}

// itRequest writes an approved, waiting trusted_issuer change request (admin maker, change-approver checker).
func itRequest(t *testing.T, owner *sql.DB, tenant string, payload map[string]any) string {
	t.Helper()
	id := itID()
	raw, _ := json.Marshal(payload)
	now := time.Now().UTC()
	itExec(t, owner, `INSERT INTO sod_change_requests (id, tenant_id, kind, subject, payload, payload_digest, maker_principal_id, maker_role,
		checker_principal_id, checker_role, state, execution_state, created_at, expires_at, decided_at, evidence_ref, evidence_sha256,
		idempotency_key, request_sha256)
		VALUES ($1, $2, 'trusted_issuer', $3, $4::jsonb, repeat('a', 64), $5, 'admin', $6, 'change-approver', 'approved', 'waiting', $7, $8, $7,
		$9, repeat('b', 64), $10, repeat('c', 64))`,
		id, tenant, "trusted-issuer:"+payload["name"].(string), string(raw), itMaker, itChecker, now, now.Add(time.Hour),
		"tenants/"+tenant+"/sod/"+tenant+"/"+id+".json", "it-"+id)
	return id
}

// itRegister writes the registration under its request, as the sod execute step would.
func itRegister(t *testing.T, owner *sql.DB, tenant, name, audience string, subjects map[string]string) {
	t.Helper()
	change := itRequest(t, owner, tenant, map[string]any{"action": "put", "name": name, "issuer": itIssuer, "audience": audience,
		"jwks_uri": itJWKS, "agent_claim": "sub", "max_lifetime_seconds": 900, "subjects": subjects})
	raw, _ := json.Marshal(subjects)
	itExec(t, owner, `INSERT INTO trusted_issuers (id, tenant_id, name, issuer, audience, jwks_uri, agent_claim, max_lifetime_seconds, subjects,
		revision, change_request_id, created_at, updated_at) VALUES ($1, $2, $3, $4, $5, $6, 'sub', 900, $7::jsonb, 1, $8, now(), now())`,
		itID(), tenant, name, itIssuer, audience, itJWKS, string(raw), change)
	itExec(t, owner, `UPDATE sod_change_requests SET execution_state = 'executed', executed_at = now() WHERE id = $1`, change)
}

// itRemove deletes a registration under an approved remove request.
func itRemove(t *testing.T, owner *sql.DB, tenant, name string) {
	t.Helper()
	change := itRequest(t, owner, tenant, map[string]any{"action": "remove", "name": name})
	tx, err := owner.Begin()
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback() }()
	if _, err = tx.Exec(`SELECT set_config('agp.trusted_issuer_change', $1, true)`, change); err != nil {
		t.Fatal(err)
	}
	if _, err = tx.Exec(`DELETE FROM trusted_issuers WHERE tenant_id = $1 AND name = $2`, tenant, name); err != nil {
		t.Fatal(err)
	}
	if err = tx.Commit(); err != nil {
		t.Fatal(err)
	}
}

// itPoll waits up to d for cond.
func itPoll(t *testing.T, d time.Duration, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(d)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("%s: not within %s", what, d)
		}
		time.Sleep(50 * time.Millisecond)
	}
}

func TestDirectoryRefreshFromPostgres(t *testing.T) {
	owner, dsn := itPostgres(t)
	ctx := context.Background()
	for _, tenant := range []string{itTenantT, itTenantU} {
		itExec(t, owner, `INSERT INTO organizations (id, name, tenant_id) VALUES ($1, $2, $1)`, tenant, "it-"+tenant)
		itExec(t, owner, `INSERT INTO tenants (id, organization_id, slug, state, tenant_id) VALUES ($1, $1, $2, 'active', $1)`, tenant, "it-"+tenant)
	}
	agent := func(tenant string) string {
		id := itID()
		itExec(t, owner, `INSERT INTO agents (id, tenant_id, name, origin, attachment_mode, control_mode, observation_traces, sponsor_principal_id,
			qualify_eligible, created_at, updated_at, idempotency_key) VALUES ($1, $2, $3, 'hosted', 'hosted', 'enforce', 'optional', $4, true,
			now(), now(), $3)`, id, tenant, "it-"+id, itMaker)
		return id
	}
	t1, t2, u1 := agent(itTenantT), agent(itTenantT), agent(itTenantU)
	audT, audT2, audU := "tool-gw:"+itTenantT, "https://github.com/acme-t2", "tool-gw:"+itTenantU
	itRegister(t, owner, itTenantT, "ci", audT, map[string]string{"repo:t/a": t1, "repo:t/b": t2})
	itRegister(t, owner, itTenantT, "ci2", audT2, map[string]string{"repo:t/a": t1})
	itRegister(t, owner, itTenantU, "ci", audU, map[string]string{"repo:u/a": u1})

	app, err := sql.Open("postgres", dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = app.Close() })
	clk := newClock()
	d, err := New(Config{DB: app, Now: clk.Now, RefreshEvery: 100 * time.Millisecond})
	if err != nil {
		t.Fatal(err)
	}
	if err = d.Refresh(ctx); err != nil {
		t.Fatalf("Refresh on the tenancy_app pool: %v", err)
	}
	regT, err := d.Lookup(itIssuer, audT)
	if err != nil || regT.TenantID != itTenantT || len(regT.Subjects) != 2 {
		t.Fatalf("Lookup T = %+v %v", regT, err)
	}
	regU, err := d.Lookup(itIssuer, audU)
	if err != nil || regU.TenantID != itTenantU || regU.Subjects["repo:u/a"] != u1 {
		t.Fatalf("Lookup U = %+v %v", regU, err)
	}

	// A soft-deleted agent's mapping is gone after the next Refresh.
	itExec(t, owner, `UPDATE agents SET deleted_at = now() WHERE id = $1`, t2)
	if err = d.Refresh(ctx); err != nil {
		t.Fatal(err)
	}
	if d.Active(regT.ID, t2) || !d.Active(regT.ID, t1) {
		t.Fatalf("after deleting t2: Active(t2) %t, Active(t1) %t; want false, true", d.Active(regT.ID, t2), d.Active(regT.ID, t1))
	}

	// The refresh loop drops a removed registration within 5 s.
	d.Start(ctx)
	itRemove(t, owner, itTenantT, "ci2")
	itPoll(t, 5*time.Second, "the removed registration leaves the directory", func() bool {
		_, err := d.Lookup(itIssuer, audT2)
		return errors.Is(err, wim.ErrWrongIssuer)
	})

	// A suspended tenant's registrations drop out; the other tenant's stay.
	itExec(t, owner, `UPDATE tenants SET state = 'suspended' WHERE id = $1`, itTenantT)
	if err = d.Refresh(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err = d.Lookup(itIssuer, audT); !errors.Is(err, wim.ErrWrongIssuer) {
		t.Fatalf("Lookup T with T suspended = %v, want wrong_issuer", err)
	}
	if _, err = d.Lookup(itIssuer, audU); err != nil {
		t.Fatalf("Lookup U with T suspended = %v", err)
	}

	closed := make(chan struct{})
	go func() { d.Close(); close(closed) }()
	select {
	case <-closed:
	case <-time.After(5 * time.Second):
		t.Fatal("Close did not return")
	}

	// A failing read keeps the old snapshot until the Now seam passes MaxDirectoryAge.
	pool, err := sql.Open("postgres", dsn)
	if err != nil {
		t.Fatal(err)
	}
	clk2 := newClock()
	d2, err := New(Config{DB: pool, Now: clk2.Now})
	if err != nil {
		t.Fatal(err)
	}
	if err = d2.Refresh(ctx); err != nil {
		t.Fatal(err)
	}
	_ = pool.Close()
	if err = d2.Refresh(ctx); err == nil {
		t.Fatal("Refresh on a closed pool succeeded")
	}
	clk2.Add(MaxDirectoryAge - time.Second)
	if _, err = d2.Lookup(itIssuer, audU); err != nil {
		t.Fatalf("Lookup on the old snapshot = %v", err)
	}
	clk2.Add(time.Second)
	if _, err = d2.Lookup(itIssuer, audU); !errors.Is(err, wim.ErrIssuerUnavailable) {
		t.Fatalf("Lookup past MaxDirectoryAge = %v, want issuer_unavailable", err)
	}
}
