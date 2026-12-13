//go:build integration

package toolgw

import (
	"context"
	"net"
	"net/http"
	"strconv"
	"testing"
	"time"

	platformv1 "github.com/pingalert/agent-guard/gen/go/platform/v1"
	"github.com/pingalert/agent-guard/internal/shared/ratelimit"
	"github.com/testcontainers/testcontainers-go"
	"github.com/testcontainers/testcontainers-go/wait"
)

const valkeyImage = "docker.io/valkey/valkey:9.1.2@sha256:c123e3715db63d06d4ad6964884037aa0d5d4d703939b9929954112889708e1d"

// startValkey runs Valkey 9.1.2 under a unique name, terminated by exact reference.
func startValkey(t *testing.T) (string, string) {
	t.Helper()
	ctx := context.Background()
	password, suffix := randomHex(t, 12), randomHex(t, 4)
	c, err := testcontainers.GenericContainer(ctx, testcontainers.GenericContainerRequest{ContainerRequest: testcontainers.ContainerRequest{
		Name: "p3-toolgw-valkey-" + suffix, Image: valkeyImage, ExposedPorts: []string{"6379/tcp"},
		Cmd:        []string{"valkey-server", "--requirepass", password, "--bind", "0.0.0.0", "--protected-mode", "no"},
		WaitingFor: wait.ForLog("Ready to accept connections").WithStartupTimeout(45 * time.Second),
	}, Started: true})
	if c != nil {
		t.Cleanup(func() { _ = c.Terminate(context.Background()) })
	}
	if err != nil {
		t.Fatal(err)
	}
	host, err := c.Host(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if host == "localhost" {
		host = "127.0.0.1"
	}
	port, err := c.MappedPort(ctx, "6379/tcp")
	if err != nil {
		t.Fatal(err)
	}
	addr := net.JoinHostPort(host, port.Port())
	deadline := time.Now().Add(15 * time.Second)
	for {
		conn, dialErr := net.DialTimeout("tcp", addr, time.Second)
		if dialErr == nil {
			_ = conn.Close()
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("valkey port never became connectable: %v", dialErr)
		}
		time.Sleep(200 * time.Millisecond)
	}
	return addr, password
}

// TestGatewayBurstReturns429AndAudit (plan command 4, carried by):
// real Valkey counters and RLS Postgres behind the gateway. With a gateway quota of 2,
// the third call in the window is 429 RESOURCE_EXHAUSTED with Retry-After, is recorded
// as audit platform.ratelimit.denied plus its outbox event in the caller's tenant, and
// never reaches OPA's allow audit or the executor; another tenant's quota is untouched.
func TestGatewayBurstReturns429AndAudit(t *testing.T) {
	fixture := loadDryRunFixture(t)
	fx := startPostgres(t)
	seedTools(t, fx.app, tenantA, fixture.Tools)
	seedTools(t, fx.app, tenantB, fixture.Tools)
	addr, password := startValkey(t)
	counter, err := ratelimit.NewValkeyCounter(addr, password)
	if err != nil {
		t.Fatal(err)
	}
	limiter := ratelimit.NewLimiter(counter, ratelimit.FixedEditionLimits(nil, ratelimit.EditionLimits{Gateway: 2}), ratelimit.Fairness{},
		ratelimit.WithNamespace("it:"+t.Name()+":"), ratelimit.WithWindow(time.Minute))
	resetHooks()
	t.Cleanup(resetHooks)
	if err = InstallSharedLimiter(limiter, ratelimit.AuditDenyRecorder{DB: fx.app}); err != nil {
		t.Fatal(err)
	}
	listener := newSideEffectListener(t)
	executor := &listenerExecutor{url: listener.server.URL}
	if err = RegisterExecutor(executor); err != nil {
		t.Fatal(err)
	}
	ig := newIntegrationGateway(t, fx, trustedUser(tenantA, principalA, platformv1.RiskLevelV1_RISK_LEVEL_V1_LOW), nil)

	for i := 1; i <= 2; i++ {
		rec := post(t, ig.gw, invocation(envelopeFor(tenantA, "dataset.read", "staging", "RISK_LEVEL_V1_LOW", "burst-"+strconv.Itoa(i)), 1, readArgs, false))
		if rec.Code != http.StatusOK {
			t.Fatalf("call %d status = %d: %s", i, rec.Code, rec.Body.String())
		}
	}
	rec := post(t, ig.gw, invocation(envelopeFor(tenantA, "dataset.read", "staging", "RISK_LEVEL_V1_LOW", "burst-3"), 1, readArgs, false))
	assertErrorV1(t, rec, http.StatusTooManyRequests, "ERROR_CODE_V1_RESOURCE_EXHAUSTED")
	if retry, err := strconv.Atoi(rec.Header().Get("Retry-After")); err != nil || retry < 1 || retry > 60 {
		t.Fatalf("Retry-After = %q", rec.Header().Get("Retry-After"))
	}
	if executor.calls.Load() != 2 || listener.hits.Load() != 2 {
		t.Fatalf("limited call executed: calls=%d hits=%d", executor.calls.Load(), listener.hits.Load())
	}
	var denied, events, allowed int
	if err = fx.admin.QueryRow(`SELECT count(*) FROM audit_events WHERE tenant_id = $1 AND action = 'platform.ratelimit.denied' AND outcome = 'denied'`, tenantA).Scan(&denied); err != nil {
		t.Fatal(err)
	}
	if err = fx.admin.QueryRow(`SELECT count(*) FROM outbox_events WHERE tenant_id = $1 AND event_type = 'platform.ratelimit.denied'`, tenantA).Scan(&events); err != nil {
		t.Fatal(err)
	}
	if err = fx.admin.QueryRow(`SELECT count(*) FROM audit_events WHERE tenant_id = $1 AND action = 'agp.tool.invoke' AND outcome = 'allowed'`, tenantA).Scan(&allowed); err != nil {
		t.Fatal(err)
	}
	if denied != 1 || events != 1 || allowed != 2 {
		t.Fatalf("ratelimit audit=%d events=%d allowed=%d, want 1/1/2", denied, events, allowed)
	}

	// Tenant B has its own counter.
	igB := newIntegrationGateway(t, fx, trustedUser(tenantB, principalA, platformv1.RiskLevelV1_RISK_LEVEL_V1_LOW), nil)
	if recB := post(t, igB.gw, invocation(envelopeFor(tenantB, "dataset.read", "staging", "RISK_LEVEL_V1_LOW", "burst-b"), 1, readArgs, false)); recB.Code != http.StatusOK {
		t.Fatalf("tenant B throttled by tenant A: %d %s", recB.Code, recB.Body.String())
	}
}
