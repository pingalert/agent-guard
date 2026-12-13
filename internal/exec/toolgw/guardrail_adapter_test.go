package toolgw

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/pingalert/agent-guard/internal/adapters/guardrail/httpguard"
)

// a guardrail adapter plugged into the Tool Gateway as Options.Guardrail. The generic contract adapter (over
// plain http to a local fake, as in local and ci) scores the call's untrusted text and its classifier and score land
// on the decision row; when it fails, the default fail mode (closed) denies the call.

// contractFake answers the generic contract with the given injection score for every segment, or with status.
func contractFake(t *testing.T, status, score int) *httptest.Server {
	t.Helper()
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Contract string   `json:"contract"`
			Kind     string   `json:"kind"`
			Segments []string `json:"segments"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil || req.Contract != httpguard.ContractVersion || r.URL.Path != "/v1/guardrail/inspect" {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		if status != http.StatusOK {
			w.WriteHeader(status)
			return
		}
		findings := make([]map[string]any, len(req.Segments))
		for i := range findings {
			findings[i] = map[string]any{"scores": map[string]int{"injection": score}}
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"contract": httpguard.ContractVersion,
			"classifier": map[string]string{"id": "prompt-guard-2-86m", "version": "2.0.0"}, "findings": findings})
	}))
	t.Cleanup(s.Close)
	return s
}

func contractAdapter(t *testing.T, s *httptest.Server) *httpguard.Contract {
	t.Helper()
	g, err := httpguard.NewContract(httpguard.Endpoint{URL: s.URL + "/v1/guardrail/inspect", PlainHTTP: true})
	if err != nil {
		t.Fatal(err)
	}
	return g
}

// TestGuardrailAdapterOnTheDecisionRow (F11): the contract adapter as the gateway's guardrail: an allowed call's row
// names contract:prompt-guard-2-86m@2.0.0 and the adapter's score; an adapter that answers 500 denies the call under
// the default fail mode (403, stage guardrail, reason guardrail_unavailable, the tool not run).
func TestGuardrailAdapterOnTheDecisionRow(t *testing.T) {
	h, _ := guardrailHarness(t, tenantA, allowAllPolicy(), contractAdapter(t, contractFake(t, http.StatusOK, 23)))
	if rec := post(t, h.gw, guardCall(tenantA, seg("web", guardWeb), seg("tool_output", guardTool))); rec.Code != http.StatusOK {
		t.Fatalf("allowed = %d: %s", rec.Code, rec.Body.String())
	}
	got := lastRecord(t, h).Decision
	if got.Classifier != "contract:prompt-guard-2-86m@2.0.0" || got.ClassifierScore == nil || *got.ClassifierScore != 23 {
		t.Fatalf("decision row classifier %q score %v", got.Classifier, got.ClassifierScore)
	}
	if strings.Contains(got.Classifier, "127.0.0.1") {
		t.Fatalf("classifier %q names the endpoint", got.Classifier)
	}

	h, _ = guardrailHarness(t, tenantA, allowAllPolicy(), contractAdapter(t, contractFake(t, http.StatusInternalServerError, 0)))
	assertGuardrailDeny(t, h, post(t, h.gw, guardCall(tenantA, seg("web", guardWeb), seg("tool_output", guardTool))), 0)
}
