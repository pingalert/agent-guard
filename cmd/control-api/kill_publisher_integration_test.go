//go:build integration

package main

// integration test (plan command 2): control-api booted through newBoot with the
// real kill configuration over PostgreSQL 18.6 (the RLS-bound tenancy_app role) and Valkey
// 9.1.2. The heartbeat publishes every tenant's signed snapshot to Valkey and the file
// fallback; engage, view, acknowledge and re-enable through the mounted kill API change the
// published snapshot; the rows (401, 403, cross-tenant 404, 400, unmount 503) hold; and
// close stops the heartbeat. Keys are generated at run time.

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"database/sql"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/pingalert/agent-guard/internal/shared/identity"
	"github.com/pingalert/agent-guard/internal/shared/kill"
)

const killITKeyID = "kill-it-1"

// seedKillTenants inserts an organization and an active tenant row per tenant, so
// kill.tenant_ids() (and the heartbeat) covers them.
func seedKillTenants(t *testing.T, admin *sql.DB, tenants ...string) {
	t.Helper()
	for i, tenant := range tenants {
		org := fmt.Sprintf("01999999-0000-7000-8000-0000000e0e%02d", i)
		if _, err := admin.Exec("INSERT INTO organizations (id, name, tenant_id) VALUES ($1, 'org', $2)", org, tenant); err != nil {
			t.Fatal(err)
		}
		if _, err := admin.Exec("INSERT INTO tenants (id, organization_id, slug, state, tenant_id) VALUES ($1, $2, $3, 'active', $1)",
			tenant, org, fmt.Sprintf("kill-t%d", i)); err != nil {
			t.Fatal(err)
		}
	}
}

// killITKey is a fresh P-256 key and its PKCS#8 PEM.
func killITKey(t *testing.T) (*ecdsa.PrivateKey, []byte) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	return key, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE " + "KEY", Bytes: der})
}

// killHTTP sends one request to the human listener.
func killHTTP(t *testing.T, base, method, path, body, session, csrf, key string) (int, string) {
	t.Helper()
	r, err := http.NewRequest(method, base+path, strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	if session != "" {
		r.AddCookie(&http.Cookie{Name: sessionCookie, Value: session})
	}
	if csrf != "" {
		r.Header.Set(csrfHeader, csrf)
	}
	if key != "" {
		r.Header.Set("Idempotency-Key", key)
	}
	if body != "" {
		r.Header.Set("Content-Type", "application/json")
	}
	resp, err := http.DefaultClient.Do(r)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(raw)
}

// awaitSnapshot polls src for tenant's snapshot until ok accepts it (or the deadline passes).
func awaitSnapshot(t *testing.T, src kill.Source, verifier *kill.Verifier, tenant string, within time.Duration, ok func(kill.KillSnapshotV1) bool) kill.KillSnapshotV1 {
	t.Helper()
	deadline := time.Now().Add(within)
	var last error
	for {
		raw, err := src.Fetch(context.Background(), tenant)
		if err == nil {
			snap, verr := verifier.Verify(raw, tenant)
			if verr == nil && ok(snap) {
				return snap
			}
			last = verr
		} else {
			last = err
		}
		if time.Now().After(deadline) {
			t.Fatalf("no accepted snapshot for %s within %v (last error %v)", tenant, within, last)
		}
		time.Sleep(100 * time.Millisecond)
	}
}

func entryByID(snap kill.KillSnapshotV1, id string) (kill.KillRecord, bool) {
	for _, e := range snap.Entries {
		if e.ID == id {
			return e, true
		}
	}
	return kill.KillRecord{}, false
}

// TestKillPublisherBoot (F12-F16): the composed publisher, kill API and heartbeat over real
// PostgreSQL and Valkey, booted exactly as the binary boots.
func TestKillPublisherBoot(t *testing.T) {
	admin, appDSN, _ := cxPostgres(t)
	seedKillTenants(t, admin, tenantA, tenantB)
	addr, password := startValkey(t)
	dir := t.TempDir()
	key, keyPEM := killITKey(t)
	fallback := filepath.Join(dir, "kill-fallback")
	if err := os.MkdirAll(fallback, 0o700); err != nil {
		t.Fatal(err)
	}
	env := map[string]string{
		"CONTROL_API_ENVIRONMENT":           "ci",
		"CONTROL_API_DATABASE_URL_FILE":     writeFile(t, dir, "database-url", appDSN),
		"CONTROL_API_VALKEY_ADDR":           addr,
		"CONTROL_API_VALKEY_PASSWORD_FILE":  writeFile(t, dir, "valkey-password", password),
		"PLATFORM_ENTITLEMENTS_FILE":        writeFile(t, dir, "entitlements.json", `{"agp.tools":"enabled"}`),
		"CONTROL_API_ROLE_MAP_FILE":         writeFile(t, dir, "role-map.json", `{"groups":{"admins":"admin","readers":"reviewer"}}`),
		"CONTROL_API_KILL_SIGNING_KEY_FILE": writeFile(t, dir, "private-key.pem", string(keyPEM)),
		"CONTROL_API_KILL_KEY_ID":           killITKeyID,
		"CONTROL_API_KILL_FALLBACK_DIR":     fallback,
		"CONTROL_API_KILL_TTL_SECONDS":      "3",
	}
	sessions, err := identity.NewValkeyStore(addr, password, "session:")
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range []identity.Session{
		liveSession(sessionA, tenantA, principalA, csrfA, "admins"),
		liveSession(sessReviewer, tenantA, itReviewer, csrfR, "readers"),
		liveSession(sessB, tenantB, itAdminB, csrfB, "admins"),
	} {
		if err := sessions.PutSession(context.Background(), s, time.Hour); err != nil {
			t.Fatal(err)
		}
	}
	b, err := newBoot(context.Background(), envMap(env))
	if err != nil {
		t.Fatalf("boot with the kill configuration refused: %v", err)
	}
	closeBoot := sync.OnceFunc(b.close)
	t.Cleanup(closeBoot)
	if b.deps.kill == nil {
		t.Fatal("kill publisher not composed with agp.tools enabled at install")
	}
	srv := httptest.NewServer(b.comp.handler)
	t.Cleanup(srv.Close)
	verifier, err := kill.NewVerifier(map[string]*ecdsa.PublicKey{killITKeyID: &key.PublicKey})
	if err != nil {
		t.Fatal(err)
	}
	valkey, err := kill.NewValkeyStore(addr, password)
	if err != nil {
		t.Fatal(err)
	}
	files, err := kill.NewFileStore(fallback)
	if err != nil {
		t.Fatal(err)
	}
	anySnap := func(kill.KillSnapshotV1) bool { return true }

	t.Run("heartbeat", func(t *testing.T) {
		for _, tenant := range []string{tenantA, tenantB} {
			snap := awaitSnapshot(t, valkey, verifier, tenant, 5*time.Second, anySnap)
			if snap.KeyID != killITKeyID || snap.TTLSeconds != 3 || snap.TenantID != tenant {
				t.Fatalf("%s: key_id=%q ttl_seconds=%d tenant=%s", tenant, snap.KeyID, snap.TTLSeconds, snap.TenantID)
			}
			if _, err := os.Stat(filepath.Join(fallback, tenant+".json")); err != nil {
				t.Fatalf("%s: fallback file not written in CONTROL_API_KILL_FALLBACK_DIR: %v", tenant, err)
			}
			awaitSnapshot(t, files, verifier, tenant, 5*time.Second, anySnap)
		}
		// Each snapshot verifies only for its own tenant.
		raw, err := valkey.Fetch(context.Background(), tenantA)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := verifier.Verify(raw, tenantB); err == nil {
			t.Fatal("tenant A's snapshot verified for tenant B")
		}
	})

	var killID string
	const (
		engageBody   = `{"scope":"tool","scope_id":"github.pr.merge","reason":"kill publisher drill"}`
		reenableBody = `{"scope":"tool","scope_id":"github.pr.merge"}`
	)
	t.Run("round_trip", func(t *testing.T) {
		code, body := killHTTP(t, srv.URL, http.MethodPost, "/v1/kill", engageBody, sessionA, csrfA, "kill-it-engage-1")
		if code != http.StatusCreated {
			t.Fatalf("engage = %d %s", code, body)
		}
		var rec kill.KillRecord
		if err := json.Unmarshal([]byte(body), &rec); err != nil || rec.ID == "" {
			t.Fatalf("engage body %s: %v", body, err)
		}
		killID = rec.ID
		awaitSnapshot(t, valkey, verifier, tenantA, 5*time.Second, func(s kill.KillSnapshotV1) bool {
			e, ok := entryByID(s, killID)
			return ok && e.ReenabledAt == nil
		})
		if code, body = killHTTP(t, srv.URL, http.MethodGet, "/v1/kill/"+killID, "", sessionA, "", "kill-it-view-1"); code != http.StatusOK {
			t.Fatalf("view = %d %s", code, body)
		}
		if code, body = killHTTP(t, srv.URL, http.MethodPost, "/v1/kill/"+killID+"/ack", "{}", sessionA, csrfA, "kill-it-ack-1"); code != http.StatusOK {
			t.Fatalf("ack = %d %s", code, body)
		}
		if code, body = killHTTP(t, srv.URL, http.MethodPost, "/v1/kill/"+killID+"/reenable", reenableBody, sessionA, csrfA, "kill-it-reenable-1"); code != http.StatusOK {
			t.Fatalf("reenable = %d %s", code, body)
		}
		awaitSnapshot(t, valkey, verifier, tenantA, 5*time.Second, func(s kill.KillSnapshotV1) bool {
			e, ok := entryByID(s, killID)
			return ok && e.ReenabledAt != nil && e.AckAt != nil
		})
		// the list serves the same kill through the composed chain, to its own tenant only.
		if code, body = killHTTP(t, srv.URL, http.MethodGet, "/v1/kill?status=reenabled&limit=10", "", sessionA, "", "kill-it-list-1"); code != http.StatusOK || !strings.Contains(body, `"id":"`+killID+`"`) {
			t.Fatalf("list = %d %s", code, body)
		}
		if code, body = killHTTP(t, srv.URL, http.MethodGet, "/v1/kill", "", sessB, "", "kill-it-list-foreign"); code != http.StatusOK || strings.Contains(body, killID) {
			t.Fatalf("foreign tenant list = %d %s", code, body)
		}
		// Tenant B's snapshot never carries tenant A's kill.
		snapB := awaitSnapshot(t, valkey, verifier, tenantB, 5*time.Second, anySnap)
		if _, ok := entryByID(snapB, killID); ok {
			t.Fatal("tenant A's kill published in tenant B's snapshot")
		}
	})

	t.Run("guards", func(t *testing.T) {
		if killID == "" {
			t.Fatal("round_trip did not engage a kill")
		}
		if code, body := killHTTP(t, srv.URL, http.MethodPost, "/v1/kill", engageBody, "", "", "kill-it-anon"); code != http.StatusUnauthorized {
			t.Fatalf("no session = %d %s", code, body)
		}
		if code, body := killHTTP(t, srv.URL, http.MethodPost, "/v1/kill", engageBody, sessReviewer, csrfR, "kill-it-reviewer"); code != http.StatusForbidden {
			t.Fatalf("reviewer = %d %s", code, body)
		}
		if code, body := killHTTP(t, srv.URL, http.MethodGet, "/v1/kill", "", sessReviewer, "", "kill-it-list-reviewer"); code != http.StatusForbidden {
			t.Fatalf("reviewer list = %d %s", code, body)
		}
		if code, body := killHTTP(t, srv.URL, http.MethodGet, "/v1/kill?limit=0", "", sessionA, "", "kill-it-list-bad"); code != http.StatusBadRequest {
			t.Fatalf("list limit=0 = %d %s", code, body)
		}
		if code, body := killHTTP(t, srv.URL, http.MethodGet, "/v1/kill/"+killID, "", sessB, "", "kill-it-foreign"); code != http.StatusNotFound {
			t.Fatalf("foreign tenant view = %d %s", code, body)
		}
		if code, body := killHTTP(t, srv.URL, http.MethodPost, "/v1/kill", engageBody, sessionA, csrfA, ""); code != http.StatusBadRequest {
			t.Fatalf("no Idempotency-Key = %d %s", code, body)
		}
		// The reads need no Idempotency-Key (the console sends none); the writes still do.
		if code, body := killHTTP(t, srv.URL, http.MethodGet, "/v1/kill", "", sessionA, "", ""); code != http.StatusOK || !strings.Contains(body, `"id":"`+killID+`"`) {
			t.Fatalf("list without Idempotency-Key = %d %s", code, body)
		}
		if code, body := killHTTP(t, srv.URL, http.MethodGet, "/v1/kill/"+killID, "", sessionA, "", ""); code != http.StatusOK {
			t.Fatalf("view without Idempotency-Key = %d %s", code, body)
		}
		if code, body := killHTTP(t, srv.URL, http.MethodGet, "/v1/kill/"+killID, "", sessB, "", ""); code != http.StatusNotFound {
			t.Fatalf("foreign tenant view without Idempotency-Key = %d %s", code, body)
		}
		if code, body := killHTTP(t, srv.URL, http.MethodGet, "/v1/kill", "", sessReviewer, "", ""); code != http.StatusForbidden {
			t.Fatalf("reviewer list without Idempotency-Key = %d %s", code, body)
		}
		if code, body := killHTTP(t, srv.URL, http.MethodPost, "/v1/kill/"+killID+"/ack", "{}", sessionA, csrfA, ""); code != http.StatusBadRequest {
			t.Fatalf("ack without Idempotency-Key = %d %s", code, body)
		}
		if code, body := killHTTP(t, srv.URL, http.MethodPost, "/v1/kill/"+killID+"/reenable", reenableBody, sessionA, csrfA, ""); code != http.StatusBadRequest {
			t.Fatalf("reenable without Idempotency-Key = %d %s", code, body)
		}
	})

	t.Run("unmounted", func(t *testing.T) {
		unmounted := *b.deps
		unmounted.kill = nil
		unmounted.metrics = nil // a fresh registry: compose registers its collectors once per registry
		comp, err := compose(&unmounted)
		if err != nil {
			t.Fatal(err)
		}
		if comp.handlers["shared/kill.NewHandler"] != nil {
			t.Fatal("kill handler built without a composed publisher")
		}
		off := httptest.NewServer(comp.handler)
		defer off.Close()
		if code, body := killHTTP(t, off.URL, http.MethodPost, "/v1/kill", engageBody, sessionA, csrfA, "kill-it-unmounted"); code != http.StatusServiceUnavailable {
			t.Fatalf("unmounted engage = %d %s", code, body)
		}
	})

	t.Run("heartbeat_stops", func(t *testing.T) {
		closeBoot()
		before, err := valkey.Fetch(context.Background(), tenantB)
		if err != nil {
			t.Fatal(err)
		}
		v1, err := verifier.Verify(before, tenantB)
		if err != nil {
			t.Fatal(err)
		}
		time.Sleep(2500 * time.Millisecond)
		after, err := valkey.Fetch(context.Background(), tenantB)
		if err != nil {
			t.Fatal(err)
		}
		v2, err := verifier.Verify(after, tenantB)
		if err != nil {
			t.Fatal(err)
		}
		if v2.Version != v1.Version {
			t.Fatalf("snapshot republished after close: version %d -> %d", v1.Version, v2.Version)
		}
	})
}
