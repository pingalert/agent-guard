//go:build integration

package modelgw

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"net"
	"net/http"
	"strconv"
	"sync"
	"testing"
	"time"

	"github.com/testcontainers/testcontainers-go"
	"github.com/testcontainers/testcontainers-go/wait"
)

// Same immutable Valkey reference as internal/shared/ratelimit and
// deploy/toolchain.toml (Valkey 9.1.2).
const valkeyImageModelgw = "docker.io/valkey/valkey:9.1.2@sha256:c123e3715db63d06d4ad6964884037aa0d5d4d703939b9929954112889708e1d"

func uniqueSuffix(t *testing.T) string {
	t.Helper()
	buf := make([]byte, 6)
	if _, err := rand.Read(buf); err != nil {
		t.Fatal(err)
	}
	return hex.EncodeToString(buf)
}

// modelgwValkey starts a private Valkey with AUTH and a unique container name
// (the Docker daemon is shared with other agents) and returns a ValkeyBudget
// namespaced to this test run.
func modelgwValkey(t *testing.T) *ValkeyBudget {
	t.Helper()
	ctx := context.Background()
	suffix := uniqueSuffix(t)
	password := "modelgw-valkey-fixture-" + suffix
	c, err := testcontainers.GenericContainer(ctx, testcontainers.GenericContainerRequest{ContainerRequest: testcontainers.ContainerRequest{
		Name:         "modelgw-it-valkey-" + suffix,
		Image:        valkeyImageModelgw,
		ExposedPorts: []string{"6379/tcp"},
		Cmd:          []string{"valkey-server", "--requirepass", password, "--bind", "0.0.0.0", "--protected-mode", "no"},
		WaitingFor:   wait.ForLog("Ready to accept connections").WithStartupTimeout(45 * time.Second),
	}, Started: true})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Terminate(context.Background()) })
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
	// The container can log readiness before the host port-forward accepts
	// connections (observed with Rancher Desktop); wait for the socket.
	deadline := time.Now().Add(20 * time.Second)
	for {
		conn, dialErr := net.DialTimeout("tcp", addr, time.Second)
		if dialErr == nil {
			_ = conn.Close()
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("valkey port never accepted connections: %v", dialErr)
		}
		time.Sleep(100 * time.Millisecond)
	}
	budget, err := NewValkeyBudget(addr, password, "it:"+suffix+":")
	if err != nil {
		t.Fatal(err)
	}
	return budget
}

// guardNoPaidProvider fails the test if anything in the process issues an
// HTTP request to a non-loopback host while the test runs: default CI must
// never reach a paid model API.
func guardNoPaidProvider(t *testing.T) {
	t.Helper()
	original := http.DefaultTransport
	http.DefaultTransport = roundTripFunc(func(r *http.Request) (*http.Response, error) {
		host := r.URL.Hostname()
		if ip := net.ParseIP(host); host != "localhost" && (ip == nil || !ip.IsLoopback()) {
			t.Errorf("outbound request to %s during modelgw integration test (paid provider guard)", host)
			return nil, fmt.Errorf("blocked outbound request to %s", host)
		}
		return original.RoundTrip(r)
	})
	t.Cleanup(func() { http.DefaultTransport = original })
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestFakeProvider(t *testing.T) {
	guardNoPaidProvider(t)
	budget := modelgwValkey(t)
	h := newHarness(t, harnessOptions{budget: budget})
	ctx := context.Background()
	public := h.fixture.Prompts["public"]

	got := h.post(t, tenantA, completion(public, "idem-it-fake-1"))
	if got.status != http.StatusOK {
		t.Fatalf("status %d body %v", got.status, got.body)
	}
	if got.body["output"] != "score=1.0 rationale=correct" || got.body["model"] != "fake-judge-small" {
		t.Fatalf("response does not match recorded fixture: %v", got.body)
	}
	usage, _ := got.body["usage"].(map[string]any)
	if usage["input_tokens"] != float64(20) || usage["output_tokens"] != float64(12) || got.body["cost_micros"] != float64(560) {
		t.Fatalf("usage/cost mismatch: %v", got.body)
	}
	if h.provider.callCount() != 1 || h.provider.keys[0] != fakeProviderKey {
		t.Fatal("fake provider was not called exactly once with the SecretProvider key")
	}
	// The debit landed in Valkey under the spec key, settled to actual cost.
	spent, err := budget.Spent(ctx, tenantA)
	if err != nil || spent != 560 {
		t.Fatalf("valkey spend = %d err=%v, want 560", spent, err)
	}
	raw, err := budget.get(ctx, BudgetKey(budget.namespace, tenantA))
	if err != nil || raw != "560" {
		t.Fatalf("raw key %s = %q err=%v", BudgetKey(budget.namespace, tenantA), raw, err)
	}

	// Provider error path against real Valkey: reservation fully released.
	echo := h.fixture.Prompts["pii_echo_failure"]
	assertErrorV1(t, h.post(t, tenantA, completion(echo, "idem-it-fake-2")), http.StatusServiceUnavailable, "ERROR_CODE_V1_UNAVAILABLE")
	if spent, _ := budget.Spent(ctx, tenantA); spent != 560 {
		t.Fatalf("provider failure left reservation in valkey: %d", spent)
	}

	// Missing provider key: 503 before any debit or provider call.
	noKey := newHarness(t, harnessOptions{budget: budget, secrets: map[string][]byte{"unrelated": []byte("x")}})
	assertErrorV1(t, noKey.post(t, tenantB, completion(public, "idem-it-fake-3")), http.StatusServiceUnavailable, "ERROR_CODE_V1_UNAVAILABLE")
	if noKey.provider.callCount() != 0 {
		t.Fatal("provider called without key")
	}
	if spent, _ := budget.Spent(ctx, tenantB); spent != 0 {
		t.Fatalf("missing secret debited tenant B: %d", spent)
	}

	// Valkey unreachable: fail closed with 503, provider never called.
	down, err := NewValkeyBudget("127.0.0.1:1", "x", "it:down:")
	if err != nil {
		t.Fatal(err)
	}
	unreachable := newHarness(t, harnessOptions{budget: down})
	assertErrorV1(t, unreachable.post(t, tenantA, completion(public, "idem-it-fake-4")), http.StatusServiceUnavailable, "ERROR_CODE_V1_UNAVAILABLE")
	if unreachable.provider.callCount() != 0 {
		t.Fatal("unmeasured request reached provider")
	}
}

func TestTenantBudgetIsolation(t *testing.T) {
	guardNoPaidProvider(t)
	budget := modelgwValkey(t)
	ctx := context.Background()
	// A: 6000 micros (two calls fit, see TestBudgetExceededReturns429); B: ample.
	h := newHarness(t, harnessOptions{budget: budget, limits: map[string]int64{tenantA: 6000, tenantB: 1_000_000}})
	public := h.fixture.Prompts["public"]

	// Pre-seed B so any cross-tenant debit or reset is visible.
	if got := h.post(t, tenantB, completion(public, "idem-iso-b-0")); got.status != http.StatusOK {
		t.Fatalf("tenant B seed status %d %v", got.status, got.body)
	}
	bBefore, _ := budget.Spent(ctx, tenantB)
	if bBefore != 560 {
		t.Fatalf("tenant B seed spend %d", bBefore)
	}

	// Exhaust A concurrently: the counter must never admit more than the
	// limit allows, whatever the interleaving.
	var wg sync.WaitGroup
	statuses := make([]int, 8)
	for i := range statuses {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			statuses[i] = h.post(t, tenantA, completion(public, "idem-iso-a-"+strconv.Itoa(i))).status
		}(i)
	}
	wg.Wait()
	ok, denied := 0, 0
	for _, s := range statuses {
		switch s {
		case http.StatusOK:
			ok++
		case http.StatusTooManyRequests:
			denied++
		default:
			t.Fatalf("unexpected status %d in %v", s, statuses)
		}
	}
	if ok < 1 || ok > 2 || denied != len(statuses)-ok {
		t.Fatalf("tenant A admitted %d / denied %d; limit admits at most 2", ok, denied)
	}
	aSpent, _ := budget.Spent(ctx, tenantA)
	if aSpent != int64(ok)*560 || aSpent > 6000 {
		t.Fatalf("tenant A spend %d for %d admitted calls", aSpent, ok)
	}
	// Sequential probe confirms A is over budget now.
	for aSpent+5000 <= 6000 {
		if got := h.post(t, tenantA, completion(public, "idem-iso-a-fill-"+strconv.FormatInt(aSpent, 10))); got.status != http.StatusOK {
			t.Fatalf("fill status %d", got.status)
		}
		aSpent, _ = budget.Spent(ctx, tenantA)
	}
	assertErrorV1(t, h.post(t, tenantA, completion(public, "idem-iso-a-final")), http.StatusTooManyRequests, "ERROR_CODE_V1_RESOURCE_EXHAUSTED")

	// B is unaffected: its counter never moved during A's run, and B still
	// completes while A is refused.
	if bNow, _ := budget.Spent(ctx, tenantB); bNow != bBefore {
		t.Fatalf("tenant A activity changed tenant B spend %d -> %d", bBefore, bNow)
	}
	if got := h.post(t, tenantB, completion(public, "idem-iso-b-1")); got.status != http.StatusOK {
		t.Fatalf("tenant B refused while A is exhausted: %d %v", got.status, got.body)
	}
	if bNow, _ := budget.Spent(ctx, tenantB); bNow != bBefore+560 {
		t.Fatalf("tenant B spend %d, want %d", bNow, bBefore+560)
	}
	if aNow, _ := budget.Spent(ctx, tenantA); aNow != aSpent {
		t.Fatalf("tenant B call debited tenant A: %d -> %d", aSpent, aNow)
	}

	// Distinct keys per tenant, exactly as the spec names them.
	for tenant, want := range map[string]int64{tenantA: aSpent, tenantB: bBefore + 560} {
		raw, err := budget.get(ctx, BudgetKey(budget.namespace, tenant))
		if err != nil || raw != strconv.FormatInt(want, 10) {
			t.Fatalf("key %s = %q err=%v want %d", BudgetKey(budget.namespace, tenant), raw, err, want)
		}
	}
}
