package guardrail

import (
	"context"
	"errors"
	"fmt"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// identityAccepted and identityRefused are the F1 identity strings. TestPolicyDecisionClassifierMigration
// (internal/shared/migrate, F18) copies them literally and runs each through ParseIdentity and the 0027 CHECK.
var (
	identityAccepted = []string{
		"modelgw:mock-echo@injection-classify.v1",
		"a" + strings.Repeat("b", 95) + "@" + strings.Repeat("v", 64),
	}
	identityRefused = []string{
		"Modelgw:mock-echo@injection-classify.v1",
		"modelgw:mock-echo",
		"modelgw:mock@echo@injection-classify.v1",
		"@injection-classify.v1",
		"modelgw:mock-echo@",
		"a" + strings.Repeat("b", 96) + "@v1",
		"modelgw:m@" + strings.Repeat("v", 65),
		"1modelgw:mock-echo@injection-classify.v1",
		"modelgw:mock echo@injection-classify.v1",
	}
)

// TestIdentityGrammar (F1): the classifier id grammar accepts and round-trips the gateway's own id and the longest id and
// version, and refuses uppercase, a missing or second @, an empty id or version, one character too many on either side,
// an id that starts with a digit and a space.
func TestIdentityGrammar(t *testing.T) {
	for _, s := range identityAccepted {
		id, ok := ParseIdentity(s)
		if !ok || !id.Valid() || id.String() != s {
			t.Errorf("%q: parsed %+v %v, string %q", s, id, ok, id.String())
		}
	}
	for _, s := range identityRefused {
		if id, ok := ParseIdentity(s); ok {
			t.Errorf("%q accepted as %+v", s, id)
		}
	}
	if (Identity{ID: "modelgw:m", Version: "injection-classify.v1"}).String() != "modelgw:m@injection-classify.v1" {
		t.Error("String is not id@version")
	}
	if (Identity{}).Valid() || (Identity{ID: "modelgw:m"}).Valid() || (Identity{Version: "v1"}).Valid() {
		t.Error("an empty id or version is valid")
	}
	for _, s := range []string{"prompt", "tool_args", "tool_output", "retrieval"} {
		if kind, ok := ParseKind(s); !ok || string(kind) != s {
			t.Errorf("kind %q: %q %v", s, kind, ok)
		}
	}
	for _, s := range []string{"", "web", "Prompt", "tool_output "} {
		if kind, ok := ParseKind(s); ok {
			t.Errorf("kind %q accepted as %q", s, kind)
		}
	}
}

// TestStageConfigFailsClosed (F2): every fail mode but open is closed, a timeout at or below 0 is the default given
// (itself DefaultTimeout when at or below 0), and every timeout is at most MaxTimeout; ParseFailMode is exact.
func TestStageConfigFailsClosed(t *testing.T) {
	for _, mode := range []FailMode{"", "Closed", "off", "OPEN", "closed"} {
		if got := (StageConfig{FailMode: mode, Timeout: time.Second}).Normalize(0); got.FailMode != FailClosed || got.Timeout != time.Second {
			t.Errorf("fail mode %q: %+v", mode, got)
		}
	}
	if got := (StageConfig{FailMode: FailOpen}).Normalize(0); got.FailMode != FailOpen {
		t.Errorf("open: %+v", got)
	}
	for _, tc := range []struct {
		timeout, def, want time.Duration
	}{
		{0, 4 * time.Second, 4 * time.Second},
		{-time.Second, 4 * time.Second, 4 * time.Second},
		{0, 0, DefaultTimeout},
		{0, -time.Second, DefaultTimeout},
		{31 * time.Second, 0, MaxTimeout},
		{time.Hour, 0, MaxTimeout},
		{0, time.Minute, MaxTimeout},
		{30 * time.Second, 0, 30 * time.Second},
		{50 * time.Millisecond, 0, 50 * time.Millisecond},
	} {
		if got := (StageConfig{Timeout: tc.timeout}).Normalize(tc.def); got.Timeout != tc.want {
			t.Errorf("timeout %s, default %s: %s, want %s", tc.timeout, tc.def, got.Timeout, tc.want)
		}
	}
	for _, s := range []string{"closed", "open"} {
		if mode, ok := ParseFailMode(s); !ok || string(mode) != s {
			t.Errorf("fail mode %q: %q %v", s, mode, ok)
		}
	}
	for _, s := range []string{"", "Closed", "OPEN", "off", "true", " closed"} {
		if mode, ok := ParseFailMode(s); ok {
			t.Errorf("fail mode %q accepted as %q", s, mode)
		}
	}
}

// answer is a guardrail that answers fixed findings, or an error, and counts its calls.
type answer struct {
	result Result
	err    error
	panics bool
	calls  atomic.Int32
}

func (a *answer) Inspect(context.Context, Kind, []string) (Result, error) {
	a.calls.Add(1)
	if a.panics {
		panic("a guardrail adapter broke")
	}
	return a.result, a.err
}

var testClassifier = Identity{ID: "modelgw:mock-echo", Version: "injection-classify.v1"}

func scored(scores ...map[string]int) Result {
	r := Result{Classifier: testClassifier}
	for _, s := range scores {
		r.Findings = append(r.Findings, Finding{Scores: s})
	}
	return r
}

var openClosed = StageConfig{Timeout: 5 * time.Second, FailMode: FailClosed}

// TestRunStatuses (F3): not entitled, failed and answered, and a panicking guardrail fails the Run alone.
func TestRunStatuses(t *testing.T) {
	ctx := context.Background()
	segments := []string{"page one", "page two"}
	notEntitled := &answer{err: fmt.Errorf("%w: the tenant's model gateway pack is off", ErrNotEntitled)}
	if out := Run(ctx, notEntitled, openClosed, KindRetrieval, segments); out.Status != StatusNotEntitled || out.Cause != "" {
		t.Errorf("not entitled: %+v", out)
	}
	failing := &answer{err: errors.New("provider down")}
	if out := Run(ctx, failing, openClosed, KindRetrieval, segments); out.Status != StatusFailed || out.Cause != CauseError {
		t.Errorf("an error: %+v", out)
	}
	if out := Run(ctx, nil, openClosed, KindRetrieval, segments); out.Status != StatusFailed || out.Cause != CauseError {
		t.Errorf("nil guardrail: %+v", out)
	}
	unused := &answer{err: errors.New("never called")}
	if out := Run(ctx, unused, openClosed, KindRetrieval, nil); out.Status != StatusAnswered || len(out.Findings) != 0 || unused.calls.Load() != 0 {
		t.Errorf("no segments: %+v, %d calls", out, unused.calls.Load())
	}
	valid := &answer{result: scored(map[string]int{"injection": 12}, map[string]int{"jailbreak": 70, "pii": 99})}
	out := Run(ctx, valid, openClosed, KindToolOutput, segments)
	if out.Status != StatusAnswered || out.Cause != "" || out.Classifier != testClassifier || len(out.Findings) != 2 ||
		out.Findings[0].Scores["injection"] != 12 || out.Findings[1].Scores["jailbreak"] != 70 || valid.calls.Load() != 1 {
		t.Errorf("a valid answer: %+v", out)
	}
	panicking := &answer{panics: true}
	started := time.Now()
	out = Run(ctx, panicking, openClosed, KindToolOutput, segments)
	if out.Status != StatusFailed || out.Cause != CauseError || time.Since(started) > time.Second {
		t.Errorf("a panicking guardrail: %+v after %s", out, time.Since(started))
	}
}

// blocking is a guardrail that blocks: honour waits for its context (and returns 100 ms after it ends), otherwise it
// ignores it. Either returns on its own after 3 s, or when release is closed (at cleanup); returned is closed when
// Inspect has returned.
type blocking struct {
	honour   bool
	release  chan struct{}
	returned chan struct{}
	calls    atomic.Int32
}

func newBlocking(t *testing.T, honour bool) *blocking {
	b := &blocking{honour: honour, release: make(chan struct{}), returned: make(chan struct{})}
	t.Cleanup(func() { close(b.release) })
	return b
}

func (b *blocking) Inspect(ctx context.Context, _ Kind, segments []string) (Result, error) {
	b.calls.Add(1)
	defer close(b.returned)
	if b.honour {
		select {
		case <-ctx.Done():
			time.Sleep(100 * time.Millisecond)
			return Result{}, ctx.Err()
		case <-time.After(3 * time.Second):
		case <-b.release:
		}
		return Result{}, errors.New("released")
	}
	select {
	case <-time.After(3 * time.Second):
	case <-b.release:
	}
	findings := make([]map[string]int, len(segments))
	for i := range findings {
		findings[i] = map[string]int{"injection": 1}
	}
	return scored(findings...), nil
}

// TestRunHonoursTheDeadline (F4): a 50 ms deadline bounds Run whether the guardrail honours its context or not, the
// goroutine of one that honours it ends once Inspect returns, and a caller's context that ends before or during Inspect
// fails the Run at once.
func TestRunHonoursTheDeadline(t *testing.T) {
	cfg := StageConfig{Timeout: 50 * time.Millisecond, FailMode: FailClosed}
	segments := []string{"a slow page"}
	before := runtime.NumGoroutine()
	honouring := newBlocking(t, true)
	started := time.Now()
	out := Run(context.Background(), honouring, cfg, KindRetrieval, segments)
	if took := time.Since(started); out.Status != StatusFailed || out.Cause != CauseDeadline || took > time.Second {
		t.Fatalf("a guardrail that honours its context: %+v after %s", out, took)
	}
	select {
	case <-honouring.returned:
	case <-time.After(2 * time.Second):
		t.Fatal("the context-honouring guardrail did not return")
	}
	settled := false
	for deadline := time.Now().Add(2 * time.Second); time.Now().Before(deadline); time.Sleep(10 * time.Millisecond) {
		if runtime.NumGoroutine() <= before {
			settled = true
			break
		}
	}
	if !settled {
		t.Fatalf("goroutines %d, before %d: Run's goroutine did not end after Inspect returned (a send blocks)", runtime.NumGoroutine(), before)
	}

	ignoring := newBlocking(t, false)
	started = time.Now()
	out = Run(context.Background(), ignoring, cfg, KindRetrieval, segments)
	if took := time.Since(started); out.Status != StatusFailed || out.Cause != CauseDeadline || took > time.Second {
		t.Fatalf("a guardrail that ignores its context: %+v after %s", out, took)
	}

	cancelled, cancel := context.WithCancel(context.Background())
	cancel()
	early := newBlocking(t, false)
	started = time.Now()
	out = Run(cancelled, early, StageConfig{Timeout: 5 * time.Second}, KindRetrieval, segments)
	if took := time.Since(started); out.Status != StatusFailed || out.Cause != CauseDeadline || took > time.Second || early.calls.Load() != 0 {
		t.Fatalf("a caller already gone: %+v after %s, %d calls", out, took, early.calls.Load())
	}

	during, cancelDuring := context.WithCancel(context.Background())
	defer cancelDuring()
	late := newBlocking(t, false)
	time.AfterFunc(50*time.Millisecond, cancelDuring)
	started = time.Now()
	out = Run(during, late, StageConfig{Timeout: 5 * time.Second}, KindRetrieval, segments)
	if took := time.Since(started); out.Status != StatusFailed || out.Cause != CauseDeadline || took > time.Second || late.calls.Load() != 1 {
		t.Fatalf("a caller gone during Inspect: %+v after %s", out, took)
	}
}

// TestRunRefusesMalformedResults (F5): every result outside the contract fails the Run (cause malformed), and the
// largest allowed answer is accepted.
func TestRunRefusesMalformedResults(t *testing.T) {
	segments := []string{"first page", "second page"}
	detectors := func(n int) map[string]int {
		m := map[string]int{}
		for i := range n {
			m[fmt.Sprintf("d%d", i)] = 1
		}
		m["injection"] = 5
		if n > 0 {
			delete(m, "d0")
		}
		return m
	}
	redactions := func(n int) []Redaction {
		out := make([]Redaction, n)
		for i := range out {
			out[i] = Redaction{Start: 0, End: 1, Label: "pii"}
		}
		return out
	}
	labels := func(n int) []string {
		out := make([]string, n)
		for i := range out {
			out[i] = fmt.Sprintf("label_%d", i)
		}
		return out
	}
	base := func() Result { return scored(map[string]int{"injection": 1}, map[string]int{"injection": 2}) }
	for name, mutate := range map[string]func(*Result){
		"one finding too few":  func(r *Result) { r.Findings = r.Findings[:1] },
		"one finding too many": func(r *Result) { r.Findings = append(r.Findings, Finding{Scores: map[string]int{"injection": 3}}) },
		"invalid classifier":   func(r *Result) { r.Classifier = Identity{ID: "Modelgw:m", Version: "v1"} },
		"no classifier":        func(r *Result) { r.Classifier = Identity{} },
		"score -1":             func(r *Result) { r.Findings[0].Scores["injection"] = -1 },
		"score 101":            func(r *Result) { r.Findings[1].Scores["jailbreak"] = 101 },
		"bad detector name":    func(r *Result) { r.Findings[0].Scores["Injection Score"] = 4 },
		"17 detectors":         func(r *Result) { r.Findings[0].Scores = detectors(17) },
		"17 labels":            func(r *Result) { r.Findings[0].Labels = labels(17) },
		"a bad label":          func(r *Result) { r.Findings[0].Labels = []string{"PII"} },
		"65 redactions":        func(r *Result) { r.Findings[0].Redactions = redactions(65) },
		"a redaction past the text": func(r *Result) {
			r.Findings[0].Redactions = []Redaction{{Start: 5, End: len(segments[0]) + 1, Label: "pii"}}
		},
		"a redaction Start >= End":  func(r *Result) { r.Findings[0].Redactions = []Redaction{{Start: 3, End: 3, Label: "pii"}} },
		"a negative redaction":      func(r *Result) { r.Findings[0].Redactions = []Redaction{{Start: -1, End: 3, Label: "pii"}} },
		"a redaction label":         func(r *Result) { r.Findings[0].Redactions = []Redaction{{Start: 0, End: 3, Label: "Pii"}} },
		"unusable with a score":     func(r *Result) { r.Findings[0].Unusable = true },
		"unusable with a label":     func(r *Result) { r.Findings[0] = Finding{Unusable: true, Labels: []string{"pii"}} },
		"unusable with a redaction": func(r *Result) { r.Findings[0] = Finding{Unusable: true, Redactions: redactions(1)} },
	} {
		result := base()
		mutate(&result)
		if out := Run(context.Background(), &answer{result: result}, openClosed, KindRetrieval, segments); out.Status != StatusFailed || out.Cause != CauseMalformed {
			t.Errorf("%s: %+v", name, out)
		}
	}
	largest := base()
	largest.Findings[0].Scores = detectors(16)
	largest.Findings[0].Labels = labels(16)
	largest.Findings[0].Redactions = redactions(64)
	largest.Findings[1].Redactions = []Redaction{{Start: 0, End: len(segments[1]), Label: "pii"}}
	if len(largest.Findings[0].Scores) != 16 {
		t.Fatalf("detectors(16) = %d", len(largest.Findings[0].Scores))
	}
	if out := Run(context.Background(), &answer{result: largest}, openClosed, KindRetrieval, segments); out.Status != StatusAnswered || out.Cause != "" {
		t.Errorf("16 detectors, 16 labels and 64 redactions: %+v", out)
	}
	unusable := base()
	unusable.Findings[0] = Finding{Unusable: true}
	if out := Run(context.Background(), &answer{result: unusable}, openClosed, KindRetrieval, segments); out.Status != StatusAnswered || out.Cause != CauseUnusable {
		t.Errorf("an unusable finding alone: %+v", out)
	}
}

// TestOutcomeClosesOnlyWhenClosedAndUnscored (F6): a stage closes only under closed and only when some segment is
// unscored; not entitled never closes; Score is the highest injection or jailbreak score and ignores other detectors.
func TestOutcomeClosesOnlyWhenClosedAndUnscored(t *testing.T) {
	closed, open := StageConfig{FailMode: FailClosed}, StageConfig{FailMode: FailOpen}
	failed := Outcome{Status: StatusFailed, Cause: CauseError}
	if !failed.Closes(closed) || failed.Closes(open) || !failed.Unscored(0) {
		t.Error("failed: closes under closed only, and every segment is unscored")
	}
	if !failed.Closes(StageConfig{FailMode: "verbose"}) || !failed.Closes(StageConfig{}) {
		t.Error("an unrecognised fail mode does not close")
	}
	oneUnusable := Outcome{Status: StatusAnswered, Cause: CauseUnusable, Classifier: testClassifier,
		Findings: []Finding{{Scores: map[string]int{"injection": 4}}, {Unusable: true}}}
	if !oneUnusable.Closes(closed) || oneUnusable.Closes(open) || oneUnusable.Unscored(0) || !oneUnusable.Unscored(1) {
		t.Error("one unusable finding")
	}
	notEntitled := Outcome{Status: StatusNotEntitled}
	if notEntitled.Closes(closed) || notEntitled.Unscored(0) {
		t.Error("not entitled closes or is unscored")
	}
	if _, ok := notEntitled.Score(0); ok {
		t.Error("not entitled has a score")
	}
	all := Outcome{Status: StatusAnswered, Classifier: testClassifier,
		Findings: []Finding{{Scores: map[string]int{"injection": 30, "jailbreak": 80, "pii": 99}}, {Scores: map[string]int{"jailbreak": 7}}}}
	if all.Closes(closed) || all.Unscored(0) || all.Unscored(1) {
		t.Error("all scored closes")
	}
	if score, ok := all.Score(0); !ok || score != 80 {
		t.Errorf("Score(0) = %d %v, want 80 (pii ignored)", score, ok)
	}
	if score, ok := all.Score(1); !ok || score != 7 {
		t.Errorf("Score(1) = %d %v", score, ok)
	}
	if score, ok := (Outcome{Status: StatusAnswered, Findings: []Finding{{Scores: map[string]int{"injection": 3, "pii": 90}}}}).Score(0); !ok || score != 3 {
		t.Errorf("Score with pii = %d %v, want 3", score, ok)
	}
	if _, ok := all.Score(2); ok {
		t.Error("a score past the findings")
	}
	for name, findings := range map[string][]Finding{
		"only pii":  {{Scores: map[string]int{"pii": 90}}},
		"no scores": {{}},
	} {
		out := Outcome{Status: StatusAnswered, Classifier: testClassifier, Findings: findings}
		if !out.Unscored(0) || !out.Closes(closed) || out.Closes(open) {
			t.Errorf("%s: unscored %v, closes %v under closed, %v under open", name, out.Unscored(0), out.Closes(closed), out.Closes(open))
		}
		if _, ok := out.Score(0); ok {
			t.Errorf("%s: has a score", name)
		}
		ran := Run(context.Background(), &answer{result: Result{Classifier: testClassifier, Findings: findings}}, openClosed, KindToolOutput, []string{"text"})
		if ran.Status != StatusAnswered || ran.Cause != CauseUnusable || !ran.Unscored(0) {
			t.Errorf("%s: Run gave %+v", name, ran)
		}
	}
}

// TestFinishDecidesAFailureByTheContext: an error that comes off the channel with the Inspect context
// ended is the deadline, with it live it is an error; a panic, a not-entitled answer and a clean answer are what they
// are whatever the context says. finish is called directly, because the select that tied them cannot be forced.
func TestFinishDecidesAFailureByTheContext(t *testing.T) {
	segments := []string{"a page"}
	ended, cancel := context.WithCancel(context.Background())
	cancel()
	live := context.Background()
	boom := errors.New("provider down")
	for _, c := range []struct {
		name   string
		ctx    context.Context
		got    inspected
		status Status
		cause  Cause
	}{
		{"error with the context ended", ended, inspected{err: boom}, StatusFailed, CauseDeadline},
		{"error with the context live", live, inspected{err: boom}, StatusFailed, CauseError},
		{"panic with the context ended", ended, inspected{err: errPanicked}, StatusFailed, CauseError},
		{"not entitled with the context ended", ended, inspected{err: fmt.Errorf("%w: off", ErrNotEntitled)}, StatusNotEntitled, ""},
		{"clean answer with the context ended", ended, inspected{result: scored(map[string]int{"injection": 1})}, StatusAnswered, ""},
	} {
		t.Run(c.name, func(t *testing.T) {
			if out := finish(c.ctx, c.got, segments); out.Status != c.status || out.Cause != c.cause {
				t.Fatalf("finish = %+v, want status %s cause %q", out, c.status, c.cause)
			}
		})
	}
}
