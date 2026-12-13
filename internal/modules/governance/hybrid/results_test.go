package hybrid

// (NT7) result route unit tests over an in-memory store. The only result kinds
// (dep.eval.run, dep.eval.grade) left with the data plane: the route decodes and
// shape-checks a body as before, answers a replay of a stored result, and refuses every other
// item with one byte-identical 404 before any write or audit (F13). The Postgres store is in
// results_integration_test.go; the real data-plane listener is in cmd/control-api.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"testing"

	"github.com/pingalert/agent-guard/internal/shared/tenancy"
)

// ---- in-memory result store (read-only: the port has no write) ----

type memResults struct {
	mu      sync.Mutex
	results map[string]storedResult // tenant/item
	begins  int
	commits int
}

func newMemResults() *memResults { return &memResults{results: map[string]storedResult{}} }

type memResultTx struct {
	m      *memResults
	tenant string
}

func (m *memResults) begin(_ context.Context, tenant string) (resultTx, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.begins++
	return &memResultTx{m: m, tenant: tenant}, nil
}

func (t *memResultTx) lockItem(string) error { return nil }

func (t *memResultTx) result(id string) (storedResult, bool, error) {
	t.m.mu.Lock()
	defer t.m.mu.Unlock()
	r, ok := t.m.results[t.tenant+"/"+id]
	return r, ok, nil
}

func (t *memResultTx) commit() error {
	t.m.mu.Lock()
	defer t.m.mu.Unlock()
	t.m.commits++
	return nil
}

func (t *memResultTx) rollback() {}

// refusingPort is a RunCompleter that fails the test if any method is called.
type refusingPort struct{ t *testing.T }

func (p refusingPort) PlacedRunPins(context.Context, string, string) (string, error) {
	p.t.Error("PlacedRunPins called")
	return "", ErrNotFound
}

func (p refusingPort) WritePlacedScores(context.Context, string, string, []PlacedScore) (int, error) {
	p.t.Error("WritePlacedScores called")
	return 0, ErrNotFound
}

func (p refusingPort) FinishPlaced(context.Context, string, string, string) (string, error) {
	p.t.Error("FinishPlaced called")
	return "", ErrNotFound
}

// ---- fixture ----

type resultUnit struct {
	mem  *memResults
	res  *Results
	h    http.Handler
	pack *bool
}

func newResultUnit(t *testing.T) *resultUnit {
	t.Helper()
	on := true
	u := &resultUnit{mem: newMemResults(), pack: &on}
	u.res = newResultsWithStore(u.mem, refusingPort{t}, WithResultPack(func(context.Context) bool { return *u.pack }))
	u.h = NewResultHandler(u.res)
	return u
}

func (u *resultUnit) post(t *testing.T, tenant, dp, body, key string) resp {
	t.Helper()
	return call(u.h, dpCtx(t, tenant, dp), http.MethodPost, "/v1/hybrid/work-results", body, key)
}

// store seeds a result stored before the split: body under item, answered with stored.
func (u *resultUnit) store(t *testing.T, tenant, dp, body string, stored ResultResponse) {
	t.Helper()
	in, err := DecodeResult([]byte(body))
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := json.Marshal(stored)
	u.mem.results[tenant+"/"+in.ItemID] = storedResult{DataplaneID: dp, RequestHash: resultHash(tenant, in), Response: raw}
}

type scoreJSON struct {
	RecordID   string                     `json:"record_id"`
	Grader     string                     `json:"grader"`
	Score      string                     `json:"score"`
	Passed     bool                       `json:"passed"`
	Dimensions map[string]json.RawMessage `json:"dimensions"`
}

func resultBody(t *testing.T, dp, item, outcome, reason, sandboxDigest string, scores []scoreJSON) string {
	t.Helper()
	m := map[string]any{"dataplane_id": dp, "item_id": item, "outcome": outcome, "scores": scores}
	if scores == nil {
		m["scores"] = []scoreJSON{}
	}
	if reason != "" {
		m["failure_reason"] = reason
	}
	if sandboxDigest != "" {
		m["sandbox_audit_digest"] = sandboxDigest
	}
	raw, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	return string(raw)
}

// gradeScores is a well-formed score set as a grade item reported it.
func gradeScores() []scoreJSON {
	return []scoreJSON{{RecordID: "01900000-0000-7000-8000-0000000e0000", Grader: "exact_match", Score: "0.875", Passed: true,
		Dimensions: map[string]json.RawMessage{"exact_match": json.RawMessage(`0.5`)}}}
}

const (
	itemA = "01920000-0000-7000-8000-0000000000a1"
	itemB = "01920000-0000-7000-8000-0000000000b2"
)

// ---- tests ----

// TestResultsRefuseEveryItem: a result for any item (an eval grade result with
// scores and a sandbox digest, an eval run result, a failed invalid_item result as the executor
// reports it, a UUIDv8 producer id) is one byte-identical 404, with no commit and no call into
// the result port: nothing is stored or audited (the port has no write). A result stored before
// the split still replays its stored response.
func TestResultsRefuseEveryItem(t *testing.T) {
	u := newResultUnit(t)
	var bodies []string
	for name, c := range map[string]struct{ item, body string }{
		"dep.eval.grade": {itemA, resultBody(t, planeA, itemA, OutcomeCompleted, "", digestB, gradeScores())},
		"dep.eval.run":   {itemA, resultBody(t, planeA, itemA, OutcomeCompleted, "", "", nil)},
		"invalid_item":   {itemB, resultBody(t, planeA, itemB, OutcomeFailed, "invalid_item", "", nil)},
		"uuidv8 item":    {itemV8, resultBody(t, planeA, itemV8, OutcomeFailed, "grader_error", digestA, nil)},
	} {
		r := u.post(t, tenantA, planeA, c.body, c.item)
		if r.code != http.StatusNotFound || !strings.Contains(r.body, "ERROR_CODE_V1_NOT_FOUND") {
			t.Fatalf("%s = %+v, want 404", name, r)
		}
		bodies = append(bodies, stripID(r.body))
	}
	for i := range bodies {
		if bodies[i] != bodies[0] {
			t.Fatalf("404 bodies differ: %q vs %q", bodies[i], bodies[0])
		}
	}
	if u.mem.commits != 0 || len(u.mem.results) != 0 {
		t.Fatalf("refused results committed %d, stored %d", u.mem.commits, len(u.mem.results))
	}
	stored := ResultResponse{ItemID: itemA, AcceptedAt: "2026-10-03T12:00:00Z", RunState: "queued_data_plane"}
	body := resultBody(t, planeA, itemA, OutcomeCompleted, "", digestB, gradeScores())
	u.store(t, tenantA, planeA, body, stored)
	r := u.post(t, tenantA, planeA, body, itemA)
	var got ResultResponse
	if r.code != http.StatusOK || json.Unmarshal([]byte(r.body), &got) != nil || got != stored {
		t.Fatalf("stored result replay = %+v", r)
	}
	if len(u.mem.results) != 1 {
		t.Fatal("a replay stored something")
	}
}

// TestResultValidation: malformed, unknown-field, null, missing, wrongly typed, case-variant and
// duplicate keys, trailing data, query parameters, an over-size body, failure_reason missing
// with failed, present with completed or outside the enum, and an Idempotency-Key other than
// item_id are 400 before any store access.
func TestResultValidation(t *testing.T) {
	u := newResultUnit(t)
	good := resultBody(t, planeA, itemA, OutcomeCompleted, "", "", nil)
	cases := map[string]struct{ body, key string }{
		"malformed":                          {`{"dataplane_id":`, itemA},
		"not an object":                      {`[]`, itemA},
		"unknown field":                      {strings.Replace(good, `"outcome"`, `"extra":"x","outcome"`, 1), itemA},
		"null field":                         {strings.Replace(good, `"outcome":"completed"`, `"outcome":null`, 1), itemA},
		"missing scores":                     {`{"dataplane_id":"` + planeA + `","item_id":"` + itemA + `","outcome":"completed"}`, itemA},
		"missing outcome":                    {`{"dataplane_id":"` + planeA + `","item_id":"` + itemA + `","scores":[]}`, itemA},
		"wrong type":                         {strings.Replace(good, `"outcome":"completed"`, `"outcome":1`, 1), itemA},
		"scores not array":                   {strings.Replace(good, `"scores":[]`, `"scores":{}`, 1), itemA},
		"wrong case key":                     {strings.Replace(good, `"outcome"`, `"Outcome"`, 1), itemA},
		"duplicate key":                      {strings.Replace(good, `"outcome":"completed"`, `"outcome":"completed","outcome":"completed"`, 1), itemA},
		"trailing data":                      {good + `{}`, itemA},
		"unknown outcome":                    {strings.Replace(good, `"outcome":"completed"`, `"outcome":"succeeded"`, 1), itemA},
		"bad item id":                        {strings.Replace(good, itemA, "item-1", 1), "item-1"},
		"bad dataplane id":                   {strings.Replace(good, `"`+planeA+`"`, `"edge eu 1"`, 1), itemA},
		"oversize":                           {strings.Replace(good, `"scores":[]`, `"scores":[]`+strings.Repeat(" ", 256<<10), 1), itemA},
		"malformed digest":                   {strings.Replace(good, `"scores"`, `"sandbox_audit_digest":"sha256:xyz","scores"`, 1), itemA},
		"free-text score row":                {strings.Replace(good, `"scores":[]`, `"scores":[{"record_id":"x","grader":"g","score":"0.5","passed":true,"dimensions":{}}]`, 1), itemA},
		"failure_reason/missing with failed": {resultBody(t, planeA, itemA, OutcomeFailed, "", "", nil), itemA},
		"failure_reason/present with completed": {strings.Replace(good, `"scores"`, `"failure_reason":"grader_error","scores"`, 1),
			itemA},
		"failure_reason/outside enum": {resultBody(t, planeA, itemA, OutcomeFailed, "it broke", "", nil), itemA},
		"failure_reason/null":         {strings.Replace(good, `"scores"`, `"failure_reason":null,"scores"`, 1), itemA},
		"key/missing":                 {good, ""},
		"key/other item":              {good, itemB},
		"key/prefixed":                {good, planeA + ":" + itemA},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			if r := u.post(t, tenantA, planeA, c.body, c.key); r.code != http.StatusBadRequest ||
				!strings.Contains(r.body, `"ERROR_CODE_V1_INVALID_ARGUMENT"`) {
				t.Fatalf("%s = %+v", name, r)
			}
		})
	}
	r := call(u.h, dpCtx(t, tenantA, planeA), http.MethodPost, "/v1/hybrid/work-results?x=1", good, itemA)
	if r.code != http.StatusBadRequest {
		t.Fatalf("query parameter = %+v", r)
	}
	if u.mem.begins != 0 {
		t.Fatalf("invalid results opened %d transactions", u.mem.begins)
	}
	// The same body with the right key reaches the store (and is refused there: no kind).
	if r := u.post(t, tenantA, planeA, good, itemA); r.code != http.StatusNotFound || u.mem.begins != 1 {
		t.Fatalf("valid body = %+v (begins %d)", r, u.mem.begins)
	}
}

// TestResultIdentityUnit: without the certificate identity, with agp.hybrid off, for a body
// dataplane_id other than the certificate's, a stored result of another tenant or data plane
// and an unknown path, the answer is one byte-identical 404.
func TestResultIdentityUnit(t *testing.T) {
	u := newResultUnit(t)
	body := resultBody(t, planeA, itemA, OutcomeCompleted, "", "", nil)
	u.store(t, tenantA, planeA, body, ResultResponse{ItemID: itemA, AcceptedAt: "2026-10-03T12:00:00Z", RunState: "succeeded"})
	var bodies []string
	add := func(name string, r resp) {
		if r.code != http.StatusNotFound {
			t.Fatalf("%s = %+v", name, r)
		}
		bodies = append(bodies, stripID(r.body))
	}
	add("no identity", call(u.h, resultTenantCtx(t, tenantA), http.MethodPost, "/v1/hybrid/work-results", body, itemA))
	add("other data plane cert", u.post(t, tenantA, planeB, resultBody(t, planeB, itemA, OutcomeCompleted, "", "", nil), itemA))
	add("body data plane differs", u.post(t, tenantA, planeB, body, itemA))
	add("other tenant", u.post(t, tenantB, planeA, body, itemA))
	add("unknown item", u.post(t, tenantA, planeA, resultBody(t, planeA, runB, OutcomeCompleted, "", "", nil), runB))
	add("unknown path", call(u.h, dpCtx(t, tenantA, planeA), http.MethodPost, "/v1/hybrid/work-result", body, itemA))
	*u.pack = false
	add("pack off", u.post(t, tenantA, planeA, body, itemA))
	for i := range bodies {
		if bodies[i] != bodies[0] {
			t.Fatalf("404 bodies differ: %q vs %q", bodies[i], bodies[0])
		}
	}
}

// TestResultReplayUnit: the same key and body returns the stored response; another body under
// the same key is 409; neither commits a write.
func TestResultReplayUnit(t *testing.T) {
	u := newResultUnit(t)
	first := ResultResponse{ItemID: itemA, AcceptedAt: "2026-10-03T12:00:00Z", RunState: "queued_data_plane"}
	body := resultBody(t, planeA, itemA, OutcomeCompleted, "", digestB, gradeScores())
	u.store(t, tenantA, planeA, body, first)
	for i := 0; i < 2; i++ {
		r := u.post(t, tenantA, planeA, body, itemA)
		var got ResultResponse
		if r.code != http.StatusOK || json.Unmarshal([]byte(r.body), &got) != nil || got != first {
			t.Fatalf("replay %d = %+v", i, r)
		}
	}
	other := resultBody(t, planeA, itemA, OutcomeFailed, "grader_error", digestB, nil)
	if r := u.post(t, tenantA, planeA, other, itemA); r.code != http.StatusConflict {
		t.Fatalf("different body = %+v", r)
	}
	if len(u.mem.results) != 1 {
		t.Fatalf("results %d", len(u.mem.results))
	}
}

func TestDecodeResultErrorsAreInvalid(t *testing.T) {
	for _, raw := range []string{"", "{}", `{"scores":[]}`, fmt.Sprintf(`{"dataplane_id":"%s"}`, planeA)} {
		if _, err := DecodeResult([]byte(raw)); !errors.Is(err, ErrInvalid) {
			t.Fatalf("%q: %v", raw, err)
		}
	}
}

func resultTenantCtx(t *testing.T, tenant string) context.Context {
	t.Helper()
	ctx, err := tenancy.WithTenant(context.Background(), tenant)
	if err != nil {
		t.Fatal(err)
	}
	return ctx
}
