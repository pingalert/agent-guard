//go:build integration

package contextfw

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"testing"

	"github.com/pingalert/agent-guard/internal/shared/taint"
)

// piiFixture is testdata/pii-disallowed-region.json: recorded governance responses for
// POST /v1/context/retrievals, the source's chunks and the expected outcome per case.
type piiFixture struct {
	Chunks []struct {
		ID             string   `json:"id"`
		Content        string   `json:"content"`
		Classification string   `json:"classification"`
		Purpose        []string `json:"purpose"`
		Taint          []string `json:"taint"`
	} `json:"chunks"`
	Cases []piiCase `json:"cases"`
}

type piiCase struct {
	Name    string `json:"name"`
	Request struct {
		Principal      string      `json:"principal"`
		Purpose        string      `json:"purpose"`
		SourceID       string      `json:"source_id"`
		QueryRef       string      `json:"query_ref"`
		Classification []string    `json:"classification"`
		Destination    Destination `json:"destination"`
	} `json:"request"`
	Authorize struct {
		Status int             `json:"status"`
		Body   json.RawMessage `json:"body"`
	} `json:"authorize"`
	Expect struct {
		Retrieve string `json:"retrieve"`
		Deliver  string `json:"deliver"`
		Reason   string `json:"reason"`
		Sent     int    `json:"sent"`
	} `json:"expect"`
}

func loadPIIFixture(t *testing.T) piiFixture {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("testdata", "pii-disallowed-region.json"))
	if err != nil {
		t.Fatal(err)
	}
	var fx piiFixture
	if err = json.Unmarshal(raw, &fx); err != nil {
		t.Fatal(err)
	}
	return fx
}

type recorded struct {
	status int
	body   []byte
}

// replayControlPlane serves the recorded governance response for each request, keyed by
// query_ref, and records what the mediator sent (method, path, key, body).
type replayControlPlane struct {
	mu       sync.Mutex
	byQuery  map[string]recorded
	requests []map[string]any
	keys     []string
}

func (p *replayControlPlane) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	raw, _ := io.ReadAll(r.Body)
	var body map[string]any
	if err := json.Unmarshal(raw, &body); err != nil || r.Method != http.MethodPost || r.URL.Path != "/v1/context/retrievals" {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	p.mu.Lock()
	p.requests = append(p.requests, body)
	p.keys = append(p.keys, r.Header.Get("Idempotency-Key"))
	rec, ok := p.byQuery[body["query_ref"].(string)]
	p.mu.Unlock()
	if !ok {
		w.WriteHeader(http.StatusNotFound)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(rec.status)
	_, _ = w.Write(rec.body)
}

// harness wires the real mediator, the real HTTPAuthorizer against the recorded control
// plane, the fixture source and a recording model sink. The hooks are installed and a
// permissive destination guard is registered, so the labeled-PII region rule alone must
// stop the disallowed flow.
type harness struct {
	fx       piiFixture
	plane    *replayControlPlane
	source   *fakeSource
	guard    *countingGuard
	mediator *Mediator
}

func newHarness(t *testing.T) *harness {
	t.Helper()
	fx := loadPIIFixture(t)
	h := &harness{fx: fx, plane: &replayControlPlane{byQuery: map[string]recorded{}}, guard: &countingGuard{}}
	for _, c := range fx.Cases {
		h.plane.byQuery[c.Request.QueryRef] = recorded{c.Authorize.Status, c.Authorize.Body}
	}
	srv := httptest.NewServer(h.plane)
	t.Cleanup(srv.Close)
	authz, err := NewHTTPAuthorizer(srv.URL, srv.Client(), nil)
	if err != nil {
		t.Fatal(err)
	}
	var chunks []RawChunk
	for _, c := range fx.Chunks {
		chunks = append(chunks, RawChunk{ID: c.ID, Content: c.Content, Classification: c.Classification, Purpose: c.Purpose, Taint: c.Taint})
	}
	h.source = &fakeSource{chunks: chunks}
	withHooks(t, h.guard)
	h.mediator = newTestMediator(authz, h.source, true)
	return h
}

func (h *harness) request(i int) RetrievalRequest {
	c := h.fx.Cases[i].Request
	return RetrievalRequest{TenantID: tenantA, Principal: c.Principal, Purpose: c.Purpose, SourceID: c.SourceID, QueryRef: c.QueryRef,
		Classification: c.Classification, Destination: c.Destination, IdempotencyKey: "ctx-" + h.fx.Cases[i].Name}
}

// TestLabeledPIIChunkNotSentToDisallowedModelRegion is the integration requirement: a
// chunk labeled pii, retrieved under an ACL whose region allowlist is eu-west-1, is never
// sent to a model in us-east-1 (Deliver denies region_not_allowed before the guard and the
// sink); a confidential request for us-east-1 is denied by the control plane before the
// source is read; the same PII chunk to an eu-west-1 model is delivered.
func TestLabeledPIIChunkNotSentToDisallowedModelRegion(t *testing.T) {
	h := newHarness(t)
	for i, c := range h.fx.Cases {
		t.Run(c.Name, func(t *testing.T) {
			sink := &recordingSink{}
			fetchesBefore, guardBefore := h.source.calls, h.guard.calls
			env := testEnvelope(tenantA)
			got, err := h.mediator.Retrieve(tenantCtx(t, tenantA), h.request(i), env)
			var deny *DenyError
			switch c.Expect.Retrieve {
			case "denied":
				if !errors.As(err, &deny) || deny.Reason != c.Expect.Reason || len(got.Chunks) != 0 || h.source.calls != fetchesBefore {
					t.Fatalf("retrieve: err=%v chunks=%d fetched=%t", err, len(got.Chunks), h.source.calls != fetchesBefore)
				}
				if env.Labels != nil {
					t.Fatal("denied retrieval stamped the envelope")
				}
			case "ok":
				if err != nil {
					t.Fatal(err)
				}
				if !slices.Contains(got.Chunks[0].Taint, "pii") || !taint.LabeledPII(env) {
					t.Fatalf("PII taint missing: chunk=%v envelope=%v", got.Chunks[0].Taint, env.Labels)
				}
				err = h.mediator.Deliver(tenantCtx(t, tenantA), env, got, c.Request.Destination, sink)
				switch c.Expect.Deliver {
				case "denied":
					if !errors.Is(err, ErrDestinationDenied) || !errors.As(err, &deny) || deny.Reason != c.Expect.Reason {
						t.Fatalf("deliver: %v", err)
					}
					if h.guard.calls != guardBefore {
						t.Fatal("region deny must precede the destination guard")
					}
				case "sent":
					if err != nil {
						t.Fatal(err)
					}
					if sink.dests[0].Region != "eu-west-1" || sink.envelopes[0].Labels[taint.LabelKey] != "pii,retrieved" {
						t.Fatalf("delivered %+v %v", sink.dests[0], sink.envelopes[0].Labels)
					}
				}
			}
			if sink.calls != c.Expect.Sent {
				t.Fatalf("model received %d sends, want %d", sink.calls, c.Expect.Sent)
			}
		})
	}
	// Every case reached the control plane once with the trusted idempotency key and no
	// tenant id in the body (tenant comes from the authenticated context).
	if len(h.plane.requests) != len(h.fx.Cases) {
		t.Fatalf("control plane saw %d requests", len(h.plane.requests))
	}
	for i, body := range h.plane.requests {
		if _, ok := body["tenant_id"]; ok || h.plane.keys[i] == "" {
			t.Fatalf("request %d leaked tenant or missed key: %v", i, body)
		}
	}
}

// TestTaintPresentOnEnvelopeAfterRetrieval is the DoD: after a successful retrieval over
// the recorded control plane the envelope carries labels["taint"] and the chunk
// classification, remains a valid ActionEnvelopeV1, and the model receives exactly that
// tainted envelope; retrieving again never clears it.
func TestTaintPresentOnEnvelopeAfterRetrieval(t *testing.T) {
	h := newHarness(t)
	allowed := slices.IndexFunc(h.fx.Cases, func(c piiCase) bool {
		return c.Expect.Deliver == "sent"
	})
	if allowed < 0 {
		t.Fatal("fixture has no deliverable case")
	}
	env := testEnvelope(tenantA)
	if _, ok := env.Labels[taint.LabelKey]; ok {
		t.Fatal("envelope tainted before retrieval")
	}
	got, err := h.mediator.Retrieve(tenantCtx(t, tenantA), h.request(allowed), env)
	if err != nil {
		t.Fatal(err)
	}
	if env.Labels[taint.LabelKey] != "pii,retrieved" || !slices.Contains(env.Classification, got.Chunks[0].Classification) {
		t.Fatalf("taint not on envelope after retrieval: labels=%v classification=%v", env.Labels, env.Classification)
	}
	if got.Chunks[0].Provenance.RetrievalID != "01999999-0000-7000-8000-0000000000e3" || got.Chunks[0].Provenance.PolicyDigest == "" {
		t.Fatalf("provenance = %+v", got.Chunks[0].Provenance)
	}
	assertEnvelopeValid(t, env)
	sink := &recordingSink{}
	if err = h.mediator.Deliver(tenantCtx(t, tenantA), env, got, h.fx.Cases[allowed].Request.Destination, sink); err != nil {
		t.Fatal(err)
	}
	if sink.calls != 1 || sink.envelopes[0].Labels[taint.LabelKey] != "pii,retrieved" {
		t.Fatalf("model saw untainted envelope: %v", sink.envelopes)
	}
	// A second retrieval of non-PII content never clears the PII taint.
	h.source.chunks = []RawChunk{{ID: "kb-2", Content: "Opening hours 9-5.", Classification: "public", Purpose: []string{"support.answer"}}}
	req := h.request(allowed)
	req.IdempotencyKey = "ctx-second"
	if _, err = h.mediator.Retrieve(tenantCtx(t, tenantA), req, env); err != nil {
		t.Fatal(err)
	}
	if env.Labels[taint.LabelKey] != "pii,retrieved" || !slices.Contains(env.Classification, "public") {
		t.Fatalf("second retrieval cleared taint: %v %v", env.Labels, env.Classification)
	}
}
