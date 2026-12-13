//go:build integration

package scim_test

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"net"
	"net/http"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/pingalert/agent-guard/internal/adapters/secrets"
	"github.com/pingalert/agent-guard/internal/shared/contracts"
	"github.com/pingalert/agent-guard/internal/shared/identity"
	"github.com/pingalert/agent-guard/internal/shared/identity/scim"
	"github.com/testcontainers/testcontainers-go"
	"github.com/testcontainers/testcontainers-go/wait"
)

const valkeyImage = "docker.io/valkey/valkey:9.1.2@sha256:c123e3715db63d06d4ad6964884037aa0d5d4d703939b9929954112889708e1d"

func TestSCIMDeleteRevokesSessionAndAudits(t *testing.T) {
	raw, err := os.ReadFile("testdata/okta-user-delete.json")
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(raw), "okta.com") || strings.Contains(string(raw), "login.microsoftonline.com") {
		t.Fatal("recorded fixture must not target a live IdP")
	}
	user, err := scim.ParseUser(raw)
	if err != nil {
		t.Fatal(err)
	}
	if user.Active || user.ExternalID == "" {
		t.Fatalf("delete fixture = %+v", user)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	password, err := randomPassword()
	if err != nil {
		t.Fatal(err)
	}
	container, err := testcontainers.GenericContainer(ctx, testcontainers.GenericContainerRequest{
		ContainerRequest: testcontainers.ContainerRequest{
			Image:        valkeyImage,
			ExposedPorts: []string{"6379/tcp"},
			Cmd:          []string{"valkey-server", "--requirepass", password, "--bind", "0.0.0.0", "--protected-mode", "no"},
			WaitingFor:   wait.ForLog("Ready to accept connections").WithStartupTimeout(45 * time.Second),
		},
		Started: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = container.Terminate(context.Background()) })
	host, err := container.Host(ctx)
	if err != nil {
		t.Fatal(err)
	}
	port, err := container.MappedPort(ctx, "6379/tcp")
	if err != nil {
		t.Fatal(err)
	}
	addr, err := reachableValkey(host, port.Port())
	if err != nil {
		t.Fatal(err)
	}
	sessions, err := identity.NewValkeyStore(addr, password, "scim:")
	if err != nil {
		t.Fatal(err)
	}
	revoker, err := scim.NewValkeyRevoker(addr, password, "scim:")
	if err != nil {
		t.Fatal(err)
	}
	store := scim.NewMemoryStore()
	audit := &auditLog{}
	handler := scim.NewHandler(scim.Config{Enabled: true, Environment: "staging", IssuerName: "staging"}, scim.Deps{
		Secrets: secrets.NewLocalStub(map[string][]byte{scim.BearerSecretName(tokenA): []byte(tenantA)}),
		Store:   store, Sessions: revoker, Audit: audit,
	})
	h := &harness{handler: handler, store: store, audit: audit, revoker: &fakeRevoker{live: map[string]int{}}, logs: &spyLog{}, metrics: &spyMetrics{}}
	id := createUser(t, h, tokenA, user.ExternalID, true)
	now := time.Now().UTC()
	for _, sessionID := range []string{"sess-recorded-1", "sess-recorded-2"} {
		if err := sessions.PutSession(ctx, identity.Session{
			ID: sessionID, TenantID: tenantA, PrincipalID: id, CSRF: "csrf",
			CreatedAt: now, AbsoluteExpiry: now.Add(time.Hour), IdleExpiry: now.Add(time.Hour),
		}, time.Hour); err != nil {
			t.Fatal(err)
		}
	}
	resp := h.do(t, http.MethodDelete, "/scim/v2/Users/"+id, tokenA, nil, "delete-recorded")
	if resp.StatusCode != http.StatusNoContent {
		body := readBody(t, resp)
		t.Fatalf("delete status = %d %s", resp.StatusCode, body)
	}
	resp.Body.Close()
	for _, sessionID := range []string{"sess-recorded-1", "sess-recorded-2"} {
		if _, err := sessions.GetSession(ctx, sessionID); err == nil {
			t.Fatalf("session %s still live", sessionID)
		}
	}
	if !audit.has("identity.principal.deprovisioned") {
		t.Fatal("audit row missing")
	}
	rec := audit.recs[0]
	if _, err := contracts.ParseActionEnvelopeJSON(rec.Envelope); err != nil {
		t.Fatal(err)
	}
	event, err := contracts.ParseCloudEventJSON(rec.Event)
	if err != nil {
		t.Fatal(err)
	}
	if event.Type != "identity.principal.deprovisioned" || event.Tenantid != tenantA {
		t.Fatalf("event = %+v", event)
	}
	if rec.Revoked != 2 {
		t.Fatalf("revoked = %d", rec.Revoked)
	}
	joined := string(rec.Envelope) + string(rec.Event)
	if strings.Contains(joined, emailA) || strings.Contains(joined, tokenA) {
		t.Fatal("audit recorded a SCIM payload or token")
	}
}

func reachableValkey(reportedHost, port string) (string, error) {
	candidates := []string{"127.0.0.1", reportedHost}
	ifaces, err := net.Interfaces()
	if err != nil {
		return "", err
	}
	for _, iface := range ifaces {
		addrs, err := iface.Addrs()
		if err != nil {
			continue
		}
		for _, addr := range addrs {
			ipnet, ok := addr.(*net.IPNet)
			if !ok || ipnet.IP.To4() == nil {
				continue
			}
			ones, bits := ipnet.Mask.Size()
			if ones != 24 || bits != 32 {
				continue
			}
			ip := ipnet.IP.To4()
			candidates = append(candidates, net.IPv4(ip[0], ip[1], ip[2], 2).String())
		}
	}
	deadline := time.Now().Add(8 * time.Second)
	var last error
	for time.Now().Before(deadline) {
		for _, candidate := range candidates {
			if candidate == "" || candidate == "localhost" {
				candidate = "127.0.0.1"
			}
			addr := net.JoinHostPort(candidate, port)
			conn, err := net.DialTimeout("tcp", addr, 300*time.Millisecond)
			if err != nil {
				last = err
				continue
			}
			conn.Close()
			return addr, nil
		}
		time.Sleep(200 * time.Millisecond)
	}
	if last == nil {
		last = errors.New("valkey port not reachable")
	}
	return "", last
}

func randomPassword() (string, error) {
	buf := make([]byte, 16)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	return hex.EncodeToString(buf), nil
}
