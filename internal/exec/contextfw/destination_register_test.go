package contextfw

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"go/scanner"
	"go/token"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	platformv1 "github.com/pingalert/agent-guard/gen/go/platform/v1"
	"github.com/pingalert/agent-guard/internal/shared/taint"
)

const (
	runA     = "01999999-0000-7000-8000-0000000000e9"
	runOther = "01999999-0000-7000-8000-0000000000ea"
	runEcho  = "01999999-0000-7000-8000-0000000000eb"
	runNever = "01999999-0000-7000-8000-0000000000ec"
)

// frozenS01 are the SPI files this change must not edit (registrar
// contract): the SHA-256 of each file's Go token stream, comments left out and the module path of each
// quoted import replaced by "{module}" (see frozenDigest). The public export rewrites the module path and
// strips internal IDs from comments, so the pin holds only over what neither changes: the code.
var frozenS01 = map[string]string{
	"p5hooks.go":    "a3feff6460c9b0212bb4628f384fdf30ad97c379e328e20fed5a1c31fbefd02b",
	"p5register.go": "6431a0e686f8ad6028fdf70f325b69eaf1d075c9b64a59cf11d0b363dd70e6e6",
	"p5noop.go":     "7860a43ce7230e400d7fc77ad54058e72b9bce7cc94b1ae59befb43b484d0a91",
}

// moduleFromGoMod reads the module path from the repository's go.mod.
func moduleFromGoMod(t *testing.T) string {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("..", "..", "..", "go.mod"))
	if err != nil {
		t.Fatal(err)
	}
	for _, line := range strings.Split(string(raw), "\n") {
		fields := strings.Fields(strings.SplitN(line, "//", 2)[0])
		if len(fields) == 2 && fields[0] == "module" {
			return strings.Trim(fields[1], "\"`")
		}
	}
	t.Fatal("go.mod has no module line")
	return ""
}

// frozenDigest is the SHA-256 of the Go tokens of raw (position, comments and layout left out), with the
// module path in each quoted import string replaced by "{module}".
func frozenDigest(raw []byte, module string) string {
	fset := token.NewFileSet()
	file := fset.AddFile("frozen.go", fset.Base(), len(raw))
	var sc scanner.Scanner
	sc.Init(file, raw, nil, 0) // mode 0: comments are skipped
	h := sha256.New()
	for {
		_, tok, lit := sc.Scan()
		if tok == token.EOF {
			break
		}
		if tok == token.STRING {
			lit = strings.ReplaceAll(lit, `"`+module+"/", `"{module}/`)
		}
		h.Write([]byte(tok.String() + "\x00" + lit + "\x00"))
	}
	return hex.EncodeToString(h.Sum(nil))
}

func TestFrozenDigestIgnoresTheModulePath(t *testing.T) {
	private := []byte("import (\n\tx \"ent-" + "harness/gen/go/platform/v1\"\n)\n")
	public := []byte("import (\n\tx \"github.com/pingalert/agent-guard/gen/go/platform/v1\"\n)\n")
	a, b := frozenDigest(private, "ent-"+"harness"), frozenDigest(public, "github.com/pingalert/agent-guard")
	if a != b {
		t.Fatalf("the digest depends on the module path: %s != %s", a, b)
	}
	if edited := frozenDigest(append(public, "var X = 1\n"...), "github.com/pingalert/agent-guard"); edited == b {
		t.Fatal("an edit to the code must change the digest")
	}
	if commented := frozenDigest(append(public, "// a note\n"...), "github.com/pingalert/agent-guard"); commented != b {
		t.Fatal("a comment must not change the digest")
	}
}

// memRunStore is a RunStore with the Valkey store's semantics: only Start creates a run,
// Merge on a missing run is ErrRunTaintLost, the set only grows.
type memRunStore struct {
	mu    sync.Mutex
	owner map[string]string
	runs  map[string]taint.Taint
	err   error
	calls int
}

func newMemRunStore() *memRunStore {
	return &memRunStore{owner: map[string]string{}, runs: map[string]taint.Taint{}}
}

func (m *memRunStore) Start(_ context.Context, tenantID string, run taint.Run) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if o, ok := m.owner[run.ID]; ok && o != tenantID {
		return taint.ErrRunTenantMismatch
	}
	m.owner[run.ID] = tenantID
	return nil
}

func (m *memRunStore) drop(runID string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	delete(m.owner, runID)
	delete(m.runs, runID)
}

// startedRuns returns a store in which tenantA has started the given runs.
func startedRuns(t *testing.T, ids ...string) *memRunStore {
	t.Helper()
	m := newMemRunStore()
	for _, id := range ids {
		if err := m.Start(context.Background(), tenantA, taint.Run{ID: id, LeaseUntil: time.Now().Add(time.Minute)}); err != nil {
			t.Fatal(err)
		}
	}
	return m
}

func (m *memRunStore) Renew(_ context.Context, tenantID string, run taint.Run) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	o, ok := m.owner[run.ID]
	if !ok {
		return taint.ErrRunTaintLost
	}
	if o != tenantID {
		return taint.ErrRunTenantMismatch
	}
	return nil
}

func (m *memRunStore) Merge(_ context.Context, tenantID string, run taint.Run, add taint.Taint) (taint.Taint, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.calls++
	if m.err != nil {
		return taint.Taint{}, m.err
	}
	o, ok := m.owner[run.ID]
	if !ok {
		return taint.Taint{}, taint.ErrRunTaintLost
	}
	if o != tenantID {
		return taint.Taint{}, taint.ErrRunTenantMismatch
	}
	m.runs[run.ID] = m.runs[run.ID].Join(add)
	return m.runs[run.ID], nil
}

// fakeDecider is the control-plane flow decision: a registry of visibilities evaluated
// with the shared policy, or a forced error/decision.
type fakeDecider struct {
	mu       sync.Mutex
	registry map[string]string
	err      error
	force    *FlowDecision
	calls    int
	last     FlowRequest
}

func (f *fakeDecider) Decide(_ context.Context, req FlowRequest) (FlowDecision, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls++
	f.last = req
	if f.err != nil {
		return FlowDecision{}, f.err
	}
	if f.force != nil {
		return *f.force, nil
	}
	vis := f.registry[req.Destination.Kind+"/"+req.Destination.ID]
	t, err := taint.NewTaint(req.Classification, req.Taint)
	if err != nil {
		return FlowDecision{}, &FlowDeniedError{Reason: taint.ReasonTaintInvalid}
	}
	if reason := taint.CheckFlow(t, taint.Visibility(vis)); reason != "" {
		return FlowDecision{}, &FlowDeniedError{Reason: reason}
	}
	return FlowDecision{ID: "01999999-0000-7000-8000-0000000000d7", Decision: "allow", Destination: req.Destination, Visibility: vis,
		Level: string(t.Level()), Classification: req.Classification, Taint: req.Taint, DestinationVersion: 1, CreatedAt: fixedClock}, nil
}

func runCtx(t *testing.T) context.Context {
	return taint.WithRun(tenantCtx(t, tenantA), taint.Run{ID: runA, LeaseUntil: time.Now().Add(time.Minute)})
}

func secretEnvelope() *platformv1.ActionEnvelopeV1 {
	env := testEnvelope(tenantA)
	env.Classification = []string{"secret"}
	env.Labels = map[string]string{taint.LabelKey: "pii,retrieved"}
	return env
}

var (
	publicModel  = Destination{Kind: "model", ID: "public-llm/gpt-x", Region: "us-east-1", Visibility: "public"}
	privateModel = Destination{Kind: "model", ID: "tenant-llm/local", Region: "eu-west-1", Visibility: "private"}
)

func reasonOf(err error) string {
	var denied *FlowDeniedError
	if errors.As(err, &denied) {
		return denied.Reason
	}
	return ""
}

// TestDestinationRegisterUsesP5Hooks: InstallDestinationGuard registers the IFC guard
// through the frozen RegisterDestinationGuard hook (replacing the deny-closed
// default), refuses nil dependencies, and the frozen SPI files are byte-identical to main
// (editing p5hooks.go fails the registrar contract). Through the mediator, the IFC guard
// denies a SECRET envelope bound for a public model before the sink runs.
func TestDestinationRegisterUsesP5Hooks(t *testing.T) {
	module := moduleFromGoMod(t)
	for name, want := range frozenS01 {
		raw, err := os.ReadFile(name)
		if err != nil {
			t.Fatal(err)
		}
		if got := frozenDigest(raw, module); got != want {
			t.Fatalf("%s was edited (sha256 %s): the registrar contract is frozen", name, got)
		}
	}
	resetP5Hooks()
	t.Cleanup(resetP5Hooks)
	if _, ok := currentP5().guard.(denyClosedGuard); !ok {
		t.Fatal("default guard is not deny-closed")
	}
	runs, decider := startedRuns(t, runA), &fakeDecider{registry: map[string]string{"model/chat-eu": "private"}}
	if err := InstallDestinationGuard(nil, decider); err == nil {
		t.Fatal("nil run store accepted")
	}
	if err := InstallDestinationGuard(runs, nil); err == nil {
		t.Fatal("nil decider accepted")
	}
	if _, ok := currentP5().guard.(denyClosedGuard); !ok {
		t.Fatal("a failed install replaced the deny-closed default")
	}
	if err := InstallDestinationGuard(runs, decider); err != nil {
		t.Fatal(err)
	}
	if _, ok := currentP5().guard.(*IFCGuard); !ok {
		t.Fatalf("registered guard is %T, want *IFCGuard", currentP5().guard)
	}

	// Mediator path: the installed hooks plus the registered IFC guard.
	if err := Install(); err != nil {
		t.Fatal(err)
	}
	authz := &fakeAuthz{auth: allowAuth()}
	secret := RawChunk{ID: "kb-s", Content: "Payroll export", Classification: "confidential", Purpose: []string{"support.answer"}, Taint: []string{"pii"}}
	req := baseRequest()
	req.Classification = []string{"confidential"}
	m := newTestMediator(authz, &fakeSource{chunks: []RawChunk{secret}}, true)
	ctx := runCtx(t)
	env := testEnvelope(tenantA)
	got, err := m.Retrieve(ctx, req, env)
	if err != nil {
		t.Fatal(err)
	}
	sink := &recordingSink{}
	if err = m.Deliver(ctx, env, got, allowAuth().Destination, sink); err != nil || sink.calls != 1 || decider.calls != 1 {
		t.Fatalf("private destination: %v sink=%d decider=%d", err, sink.calls, decider.calls)
	}
	// The same destination registered public: pii taint is denied, nothing is sent.
	decider.registry["model/chat-eu"] = "public"
	if err = m.Deliver(ctx, env, got, allowAuth().Destination, sink); !errors.Is(err, ErrDestinationDenied) || reasonOf(err) != taint.ReasonPIIToPublic || sink.calls != 1 {
		t.Fatalf("public destination: %v sink=%d", err, sink.calls)
	}
}

// TestIFCGuardFailsClosed: every input the guard cannot bind, parse or confirm is a
// deny, decided before any side effect; SECRET to a declared-public destination is
// denied locally without a control-plane call; the run taint propagates to later steps.
func TestIFCGuardFailsClosed(t *testing.T) {
	runs := startedRuns(t, runA, runOther, runEcho)
	decider := &fakeDecider{registry: map[string]string{"model/public-llm/gpt-x": "public", "model/tenant-llm/local": "private"}}
	g, err := NewIFCGuard(runs, decider)
	if err != nil {
		t.Fatal(err)
	}
	ctx := runCtx(t)

	// SECRET to a public model: denied locally from the declared visibility, no decider call.
	if err = g.Allow(ctx, secretEnvelope(), publicModel); reasonOf(err) != taint.ReasonSecretToPublic || !errors.Is(err, ErrFlowDenied) || decider.calls != 0 {
		t.Fatalf("secret->public: %v calls=%d", err, decider.calls)
	}
	// Without the hint the registry decides: still denied.
	undeclared := publicModel
	undeclared.Visibility = ""
	if err = g.Allow(ctx, secretEnvelope(), undeclared); reasonOf(err) != taint.ReasonSecretToPublic || decider.calls != 1 {
		t.Fatalf("secret->registered public: %v calls=%d", err, decider.calls)
	}
	// SECRET to a private model is allowed and the decision request carries the run taint.
	if err = g.Allow(ctx, secretEnvelope(), privateModel); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(decider.last.Classification, []string{"secret"}) || !slices.Equal(decider.last.Taint, []string{"pii", "retrieved"}) ||
		!strings.HasPrefix(decider.last.IdempotencyKey, "ifc-") {
		t.Fatalf("decision request %+v", decider.last)
	}
	// Propagation: a later public-only step in the same run inherits secret/pii.
	later := testEnvelope(tenantA)
	later.Classification = []string{"public"}
	if err = g.Allow(ctx, later, undeclared); reasonOf(err) != taint.ReasonSecretToPublic {
		t.Fatalf("later step lost run taint: %v", err)
	}
	if got, _ := taint.FromEnvelope(later); got.Level() != taint.Secret {
		t.Fatalf("later envelope not stamped with run taint: %+v", got)
	}
	// A different run starts clean: public to public is allowed.
	other := taint.WithRun(tenantCtx(t, tenantA), taint.Run{ID: runOther, LeaseUntil: time.Now().Add(time.Minute)})
	clean := testEnvelope(tenantA)
	clean.Classification = []string{"public"}
	if err = g.Allow(other, clean, publicModel); err != nil {
		t.Fatalf("clean run public->public: %v", err)
	}

	before := decider.calls
	for name, c := range map[string]struct {
		ctx    context.Context
		env    *platformv1.ActionEnvelopeV1
		dest   Destination
		reason string
	}{
		"no run bound":        {tenantCtx(t, tenantA), secretEnvelope(), privateModel, reasonRunUnbound},
		"no tenant":           {taint.WithRun(context.Background(), taint.Run{ID: runA, LeaseUntil: time.Now().Add(time.Minute)}), secretEnvelope(), privateModel, reasonEnvelopeInvalid},
		"foreign envelope":    {ctx, func() *platformv1.ActionEnvelopeV1 { e := secretEnvelope(); e.TenantId = tenantB; return e }(), privateModel, reasonEnvelopeInvalid},
		"nil envelope":        {ctx, nil, privateModel, reasonEnvelopeInvalid},
		"unknown visibility":  {ctx, secretEnvelope(), Destination{Kind: "model", ID: "x", Region: "us-east-1", Visibility: "partner"}, taint.ReasonVisibilityUnknown},
		"invalid destination": {ctx, secretEnvelope(), Destination{Kind: "agent", ID: "x", Region: "us-east-1"}, taint.ReasonDestinationInvalid},
		"unclassified":        {ctx, func() *platformv1.ActionEnvelopeV1 { e := secretEnvelope(); e.Classification = nil; return e }(), privateModel, taint.ReasonTaintInvalid},
		"unknown level": {ctx, func() *platformv1.ActionEnvelopeV1 {
			e := secretEnvelope()
			e.Classification = []string{"restricted"}
			return e
		}(), privateModel, taint.ReasonTaintInvalid},
		"unparseable taint": {ctx, func() *platformv1.ActionEnvelopeV1 {
			e := secretEnvelope()
			e.Labels[taint.LabelKey] = "Bad Label"
			return e
		}(), privateModel, taint.ReasonTaintInvalid},
		"expired lease":    {taint.WithRun(tenantCtx(t, tenantA), taint.Run{ID: runA, LeaseUntil: time.Now().Add(-time.Second)}), secretEnvelope(), privateModel, reasonRunUnbound},
		"cross-tenant run": {taint.WithRun(tenantCtx(t, tenantB), taint.Run{ID: runA, LeaseUntil: time.Now().Add(time.Minute)}), func() *platformv1.ActionEnvelopeV1 { e := secretEnvelope(); e.TenantId = tenantB; return e }(), privateModel, reasonRunTenantMismatch},
		"unregistered":     {ctx, secretEnvelope(), Destination{Kind: "tool", ID: "unknown", Region: "us-east-1"}, taint.ReasonDestinationUnknown},
	} {
		err := g.Allow(c.ctx, c.env, c.dest)
		if !errors.Is(err, ErrFlowDenied) || reasonOf(err) != c.reason {
			t.Fatalf("%s: %v (reason %q, want %q)", name, err, reasonOf(err), c.reason)
		}
	}
	if decider.calls != before+1 { // only "unregistered" reaches the control plane
		t.Fatalf("control plane reached %d times for pre-decision denies", decider.calls-before-1)
	}

	// Run store unavailable: deny, no decision.
	runs.err = errors.New("valkey down")
	if err = g.Allow(ctx, secretEnvelope(), privateModel); reasonOf(err) != reasonRunTaintUnavailable {
		t.Fatalf("run store down: %v", err)
	}
	runs.err = nil
	// Control plane unavailable or answering badly: deny.
	decider.err = errors.New("503")
	if err = g.Allow(ctx, secretEnvelope(), privateModel); reasonOf(err) != reasonDecisionUnavailable {
		t.Fatalf("decider down: %v", err)
	}
	decider.err = nil
	// The control plane's answer: each case differs from the exact echo in ONE field and
	// is denied with its own reason; no-hint cases exercise the guard's final CheckFlow.
	echoCtx := taint.WithRun(tenantCtx(t, tenantA), taint.Run{ID: runEcho, LeaseUntil: time.Now().Add(time.Minute)})
	echo := func() FlowDecision {
		return FlowDecision{ID: "01999999-0000-7000-8000-0000000000d7", Decision: "allow", Destination: privateModelNoHint(), Visibility: "private",
			Level: "secret", Classification: []string{"secret"}, Taint: []string{"pii", "retrieved"}, DestinationVersion: 1, CreatedAt: fixedClock}
	}
	for _, c := range []struct {
		name   string
		dest   Destination
		edit   func(*FlowDecision)
		reason string
	}{
		{"exact echo, no hint (positive control)", privateModelNoHint(), func(*FlowDecision) {}, ""},
		{"exact echo, hint (positive control)", privateModel, func(*FlowDecision) {}, ""},
		{"decision is not allow", privateModelNoHint(), func(d *FlowDecision) { d.Decision = "deny" }, reasonDecisionNotAllow},
		{"other destination id", privateModelNoHint(), func(d *FlowDecision) { d.Destination.ID = "other" }, reasonDecisionDestination},
		{"other destination region", privateModelNoHint(), func(d *FlowDecision) { d.Destination.Region = "us-east-1" }, reasonDecisionDestination},
		{"classification not echoed", privateModelNoHint(), func(d *FlowDecision) { d.Classification = []string{"public"} }, reasonDecisionClassification},
		{"taint not echoed", privateModelNoHint(), func(d *FlowDecision) { d.Taint = []string{"retrieved"} }, reasonDecisionTaint},
		{"registry public, no hint (final CheckFlow)", privateModelNoHint(), func(d *FlowDecision) { d.Visibility = "public" }, taint.ReasonSecretToPublic},
		{"registry unknown visibility, no hint", privateModelNoHint(), func(d *FlowDecision) { d.Visibility = "partner" }, taint.ReasonVisibilityUnknown},
		{"registry public, private hint", privateModel, func(d *FlowDecision) { d.Visibility = "public" }, taint.ReasonVisibilityMismatch},
	} {
		f := echo()
		c.edit(&f)
		decider.force = &f
		err = g.Allow(echoCtx, secretEnvelope(), c.dest)
		if c.reason == "" {
			if err != nil {
				t.Fatalf("%s: %v", c.name, err)
			}
			continue
		}
		if !errors.Is(err, ErrFlowDenied) || reasonOf(err) != c.reason {
			t.Fatalf("%s: %v (reason %q, want %q)", c.name, err, reasonOf(err), c.reason)
		}
	}
	decider.force = nil

	// Lost run taint: a run never started, and a started run whose key disappears
	// (eviction, failover, expiry then renewal) are denied, never treated as clean.
	never := taint.WithRun(tenantCtx(t, tenantA), taint.Run{ID: runNever, LeaseUntil: time.Now().Add(time.Minute)})
	if err = g.Allow(never, clean, publicModel); reasonOf(err) != reasonRunTaintLost {
		t.Fatalf("never started: %v", err)
	}
	runs.drop(runA)
	lost := testEnvelope(tenantA)
	lost.Classification = []string{"public"}
	if err = g.Allow(ctx, lost, publicModel); reasonOf(err) != reasonRunTaintLost {
		t.Fatalf("lost run taint: %v", err)
	}
	renewed := taint.WithRun(tenantCtx(t, tenantA), taint.Run{ID: runA, LeaseUntil: time.Now().Add(time.Hour)})
	if err = g.Allow(renewed, lost, undeclared); reasonOf(err) != reasonRunTaintLost {
		t.Fatalf("renewed lease after loss: %v", err)
	}
	if _, err = NewIFCGuard(nil, decider); err == nil {
		t.Fatal("nil run store")
	}
	if _, err = NewIFCGuard(runs, nil); err == nil {
		t.Fatal("nil decider")
	}
}

func privateModelNoHint() Destination {
	d := privateModel
	d.Visibility = ""
	return d
}

// TestHTTPFlowDeciderStrict: the decider posts the joined taint to
// POST /v1/context/flow-decisions with the derived Idempotency-Key, decodes 201 strictly,
// maps 403 to its fixed reason (unknown reasons collapse to "denied"), and every other
// status, an oversized or malformed body is an error.
func TestHTTPFlowDeciderStrict(t *testing.T) {
	var gotBody map[string]any
	var gotKey, gotPath string
	status, body := http.StatusCreated, `{"id":"01999999-0000-7000-8000-0000000000d7","decision":"allow","destination":{"kind":"model","id":"tenant-llm/local","region":"eu-west-1"},"visibility":"private","level":"secret","classification":["secret"],"taint":["pii"],"destination_version":1,"created_at":"2026-09-30T12:00:00Z"}`
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		_ = json.Unmarshal(raw, &gotBody)
		gotKey, gotPath = r.Header.Get("Idempotency-Key"), r.Method+" "+r.URL.Path
		w.WriteHeader(status)
		_, _ = io.WriteString(w, body)
	}))
	defer srv.Close()
	if _, err := NewHTTPFlowDecider("ftp://x", nil, nil); err == nil {
		t.Fatal("bad base accepted")
	}
	d, err := NewHTTPFlowDecider(srv.URL, srv.Client(), nil)
	if err != nil {
		t.Fatal(err)
	}
	req := FlowRequest{Destination: privateModel, Classification: []string{"secret"}, Taint: []string{"pii"}, IdempotencyKey: "ifc-abc"}
	got, err := d.Decide(context.Background(), req)
	if err != nil || got.Decision != "allow" || got.Visibility != "private" {
		t.Fatalf("201: %+v %v", got, err)
	}
	dest, _ := gotBody["destination"].(map[string]any)
	if gotPath != "POST /v1/context/flow-decisions" || gotKey != "ifc-abc" || dest["visibility"] != "private" || dest["id"] != "tenant-llm/local" {
		t.Fatalf("request %s key=%s body=%v", gotPath, gotKey, gotBody)
	}
	status, body = http.StatusForbidden, `{"code":"ERROR_CODE_V1_PERMISSION_DENIED","message":"permission denied","request_id":"x","details":["secret_to_public"]}`
	if _, err = d.Decide(context.Background(), req); reasonOf(err) != taint.ReasonSecretToPublic {
		t.Fatalf("403: %v", err)
	}
	body = `{"details":["something_else"]}`
	if _, err = d.Decide(context.Background(), req); reasonOf(err) != "denied" {
		t.Fatalf("403 unknown reason: %v", err)
	}
	for name, c := range map[string]struct {
		status int
		body   string
	}{
		"404":           {http.StatusNotFound, `{}`},
		"400":           {http.StatusBadRequest, `{}`},
		"409":           {http.StatusConflict, `{}`},
		"503":           {http.StatusServiceUnavailable, `{}`},
		"200":           {http.StatusOK, body},
		"unknown field": {http.StatusCreated, `{"id":"x","decision":"allow","extra":1}`},
		"trailing":      {http.StatusCreated, `{"id":"x","decision":"allow"}{}`},
		"oversized":     {http.StatusCreated, `{"id":"` + strings.Repeat("a", maxResponseBody) + `"}`},
	} {
		status, body = c.status, c.body
		if _, err = d.Decide(context.Background(), req); err == nil || reasonOf(err) != "" {
			t.Fatalf("%s: %v", name, err)
		}
	}
}
