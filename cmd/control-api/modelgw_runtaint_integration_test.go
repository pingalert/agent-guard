//go:build integration

// the model gateway decides a completion that names a run on the run's taint in
// Valkey, through the composed control API against PostgreSQL and Valkey (Testcontainers).

package main

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/pingalert/agent-guard/internal/exec/modelgw"
	"github.com/pingalert/agent-guard/internal/shared/storage/object"
	"github.com/pingalert/agent-guard/internal/shared/taint"
)

// TestModelGatewayRunTaintOnValkey (F5, F1, F3, F10): a completion naming a started run with an
// empty taint completes; once the run's taint holds secret, a public model is refused before
// anything is spent and the refusal is audited and linked, while the private mock-echo still
// completes; an unattributed pii completion on the public model is refused and audited unlinked;
// a run whose key is gone is 403 run_taint_lost.
func TestModelGatewayRunTaintOnValkey(t *testing.T) {
	var upstreamCalls atomic.Int64
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		upstreamCalls.Add(1)
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"choices":[{"message":{"content":"hello"}}],"usage":{"prompt_tokens":7,"completion_tokens":3}}`)
	}))
	t.Cleanup(upstream.Close)
	keyFile := filepath.Join(t.TempDir(), "key")
	if err := os.WriteFile(keyFile, []byte("upstream-test-key"), 0o600); err != nil {
		t.Fatal(err)
	}
	// ext-public sets no visibility: the gateway file's default makes it public.
	gateway, err := parseGatewayFile([]byte(`{"schema":"control-api-model-gateway.v1","tenant_budget_micros":1000000,"models":{"ext-public":`+
		`{"upstream":"`+upstream.URL+`/v1/chat/completions","upstream_model":"m","key_file":"`+keyFile+`","reserve_micros":5000,`+
		`"input_micros_per_token":10,"output_micros_per_token":30}}}`), true)
	if err != nil {
		t.Fatal(err)
	}
	fx := newRunTaintFx(t, true, withCompletion(t, func(c *completionConfig) { c.gatewayMock, c.gateway = true, gateway }))
	if err := fx.objects.Put(object.ObjectRef{TenantID: tenantA, Key: "prompts/demo.txt"}, []byte("hello gateway")); err != nil {
		t.Fatal(err)
	}
	store, err := taint.NewValkeyRunStore(fx.valkeyAddr, fx.valkeyPassword)
	if err != nil {
		t.Fatal(err)
	}
	v := fx.version(t, "model-run-taint", nil)
	run := fx.startAttached(t, v.id, "model-run-taint-start")
	const path = "/api/v1/model-gateway/completions"
	idem := 0
	body := func(model, classification, extra string) string {
		idem++
		return fmt.Sprintf(`{"purpose":"evaluate","classification":[%s],"model":"%s","prompt_ref":"prompts/demo.txt","idempotency_key":"rt-%d"%s}`,
			classification, model, idem, extra)
	}
	attributedTo := func(runID, trace string) string {
		return `,"agent_id":"` + fx.agentID + `","agent_run_id":"` + runID + `","trace_id":"` + trace + `"`
	}
	budgetKey := modelgw.BudgetKey("", tenantA)
	spent := func() string { return fmt.Sprint(valkeyCmd(t, fx.valkeyAddr, fx.valkeyPassword, "GET", budgetKey)) }
	auditRow := func(trace string) (outcome, reason string, linked int) {
		t.Helper()
		if err := fx.admin.QueryRow(`SELECT outcome, payload_redacted->>'reason' FROM audit_events WHERE tenant_id = $1 AND action = 'agp.model.complete'
			AND trace_id = $2`, tenantA, trace).Scan(&outcome, &reason); err != nil {
			t.Fatalf("audit row of %s: %v", trace, err)
		}
		linked = fx.count(t, `SELECT count(*) FROM agent_trail_events l JOIN audit_events e ON e.id = l.audit_event_id WHERE e.trace_id = $1
			AND l.agent_run_id = $2`, trace, run)
		return outcome, reason, linked
	}

	t.Run("1 clean run on a public model", func(t *testing.T) {
		got := fx.call(t, http.MethodPost, path, body("ext-public", `"internal"`, attributedTo(run, "11111111111111111111111111111111")), sessionA, csrfA, "")
		if got.code != http.StatusOK || upstreamCalls.Load() != 1 {
			t.Fatalf("clean run = %d %s, upstream requests %d", got.code, got.body, upstreamCalls.Load())
		}
	})
	t.Run("2 secret run on a public model", func(t *testing.T) {
		if _, err := store.Merge(context.Background(), tenantA, taint.Run{ID: run, LeaseUntil: time.Now().Add(time.Hour)},
			taint.Taint{Classes: []taint.Classification{taint.Secret}}); err != nil {
			t.Fatal(err)
		}
		calls, budget := upstreamCalls.Load(), spent()
		const trace = "22222222222222222222222222222222"
		got := fx.call(t, http.MethodPost, path, body("ext-public", `"internal"`, attributedTo(run, trace)), sessionA, csrfA, "")
		if got.code != http.StatusForbidden {
			t.Fatalf("secret run on a public model = %d %s", got.code, got.body)
		}
		if upstreamCalls.Load() != calls || spent() != budget {
			t.Fatalf("the refusal spent: upstream %d -> %d, budget %s -> %s", calls, upstreamCalls.Load(), budget, spent())
		}
		if outcome, reason, linked := auditRow(trace); outcome != "failed" || reason != "secret_to_public" || linked != 1 {
			t.Fatalf("audit row outcome=%s reason=%s linked=%d", outcome, reason, linked)
		}
		if got := fx.call(t, http.MethodPost, path, body(mockModelName, `"internal"`, attributedTo(run, "33333333333333333333333333333333")), sessionA, csrfA, ""); got.code != http.StatusOK {
			t.Fatalf("secret run on the private mock-echo = %d %s", got.code, got.body)
		}
	})
	t.Run("3 unattributed pii on a public model", func(t *testing.T) {
		const trace = "44444444444444444444444444444444"
		got := fx.call(t, http.MethodPost, path, body("ext-public", `"pii"`, `,"trace_id":"`+trace+`"`), sessionA, csrfA, "")
		if got.code != http.StatusForbidden {
			t.Fatalf("pii on a public model = %d %s", got.code, got.body)
		}
		if outcome, reason, _ := auditRow(trace); outcome != "failed" || reason != "pii_to_public" {
			t.Fatalf("audit row outcome=%s reason=%s", outcome, reason)
		}
		if n := fx.count(t, `SELECT count(*) FROM agent_trail_events l JOIN audit_events e ON e.id = l.audit_event_id WHERE e.trace_id = $1`, trace); n != 0 {
			t.Fatalf("unattributed refusal linked %d times", n)
		}
	})
	t.Run("4 lost run key", func(t *testing.T) {
		run2 := fx.startAttached(t, v.id, "model-run-taint-start-2")
		valkeyCmd(t, fx.valkeyAddr, fx.valkeyPassword, "DEL", taint.RunKey(run2))
		const trace = "55555555555555555555555555555555"
		got := fx.call(t, http.MethodPost, path, body(mockModelName, `"internal"`, `,"agent_run_id":"`+run2+`","trace_id":"`+trace+`"`), sessionA, csrfA, "")
		if got.code != http.StatusForbidden {
			t.Fatalf("lost run = %d %s", got.code, got.body)
		}
		if outcome, reason, _ := auditRow(trace); outcome != "failed" || reason != "run_taint_lost" {
			t.Fatalf("audit row outcome=%s reason=%s", outcome, reason)
		}
		if n := metricValue(t, fx.d.metrics, "modelgw_run_taint_total", "result", "lost"); n != 1 {
			t.Fatalf("modelgw_run_taint_total{result=lost} = %v", n)
		}
	})
}
