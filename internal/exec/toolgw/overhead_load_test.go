//go:build loadbench

package toolgw

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"strconv"
	"sync"
	"testing"
	"time"

	platformv1 "github.com/pingalert/agent-guard/gen/go/platform/v1"
	"github.com/pingalert/agent-guard/internal/exec/toolgw/loadreport"
)

// The gateway overhead load scenario. Build tag loadbench, so a plain `go test` never
// runs it. It drives the real Gateway.ServeHTTP in process on the shared test fixtures (fake authenticator,
// capability store, recorder and limiter, the platform OPA bundle) with the executor stubbed to a no-op, so
// the time is the gateway's own. Report-only: it fails only when TOOLGW_LOAD_ENFORCE=1 and the p99 is over
// the budget. Fake backends mean the I/O stages (limiter, capability, kill, run_taint, audit) are far
// cheaper than in production; the number is a regression signal, never a production claim.
//
//	TOOLGW_LOAD_CALLS    calls to make (default 2000)
//	TOOLGW_LOAD_WORKERS  concurrent callers (default 4)
//	TOOLGW_LOAD_ENFORCE  1 fails the test when the p99 is over the budget (default report only)

type noopExecutor struct{}

func (noopExecutor) Execute(context.Context, Call) (Result, error) {
	return Result{Output: []byte(`{"ok":true}`)}, nil
}

func envInt(name string, def int) int {
	if n, err := strconv.Atoi(os.Getenv(name)); err == nil && n > 0 {
		return n
	}
	return def
}

func loadHarness(t testing.TB) (*harness, []byte) {
	h := newHarness(t, trustedUser(tenantA, principalA, platformv1.RiskLevelV1_RISK_LEVEL_V1_LOW), platformPolicy(t))
	if err := RegisterExecutor(noopExecutor{}); err != nil {
		t.Fatal(err)
	}
	body, err := json.Marshal(invocation(envelopeDoc("dataset.read", "staging", "RISK_LEVEL_V1_LOW"), 1, readArgs, false))
	if err != nil {
		t.Fatal(err)
	}
	return h, body
}

func call(t testing.TB, h http.Handler, body []byte) time.Duration {
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/v1/tool-gateway/invoke", bytes.NewReader(body))
	start := time.Now()
	h.ServeHTTP(rec, req)
	elapsed := time.Since(start)
	if rec.Code != 200 {
		t.Errorf("status = %d: %s", rec.Code, rec.Body.String())
	}
	return elapsed
}

func TestGatewayOverheadLoad(t *testing.T) {
	calls, workers := envInt("TOOLGW_LOAD_CALLS", 2000), envInt("TOOLGW_LOAD_WORKERS", 4)
	h, body := loadHarness(t)
	for range 50 { // warm the policy and schema caches; not measured
		call(t, h.gw, body)
	}
	samples := make([]time.Duration, calls)
	var wg sync.WaitGroup
	for w := range workers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := w; i < calls; i += workers {
				samples[i] = call(t, h.gw, body)
			}
		}()
	}
	wg.Wait()
	counts, sums := stageSamples(t, h.registry)
	mean := map[string]time.Duration{}
	for stage, n := range counts {
		mean[stage] = time.Duration(sums[stage] / float64(n) * float64(time.Second))
	}
	t.Log("\n" + loadreport.Report(latencyStages, calls, workers, mean, samples))
	if p99 := loadreport.Percentile(samples, 99); os.Getenv("TOOLGW_LOAD_ENFORCE") == "1" && p99 > loadreport.BudgetP99 {
		t.Fatalf("p99 %v is over the %v budget", p99, loadreport.BudgetP99)
	}
}

func BenchmarkGatewayOverhead(b *testing.B) {
	h, body := loadHarness(b)
	for range 50 {
		call(b, h.gw, body)
	}
	b.ResetTimer()
	for b.Loop() {
		call(b, h.gw, body)
	}
}
