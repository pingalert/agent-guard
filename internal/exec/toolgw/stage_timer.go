package toolgw

import (
	"context"
	"time"
)

// The stages of one tool call, in the order the gateway runs them. This is the closed label set
// of toolgw_stage_duration_seconds{stage}: no tenant, tool or capability ever becomes a label. A call that
// is denied or fails at a stage observes the stages it entered, that one included, and no later stage.
const (
	latAuthn      = "authn"      // authenticate, tenant binding
	latPack       = "pack"       // agp.tools pack check
	latEnvelope   = "envelope"   // parse the invocation and the audit record
	latLimiter    = "limiter"    // rate limit guard (Valkey)
	latIdentity   = "identity"   // bind the principal to the envelope
	latCapability = "capability" // capability lookup (Postgres)
	latArguments  = "arguments"  // argument schema validation
	latKill       = "kill"       // kill switch (the shared kill guard, before every gate)
	latRunToken   = "run_token"  // holder-bound run token (ES256 verify, no I/O)
	latRunTaint   = "run_taint"  // server-side run taint (Valkey)
	latPolicy     = "policy"     // instruction facts and the first gate (OPA, tenant policy version)
	latP4         = "p4"         // agp.identity guards
	latP6         = "p6"         // agp.a2a peer-call guard
	latHybrid     = "hybrid"     // agp.hybrid bundle guard
	latObserve    = "observe"    // observe gate
	latAudit      = "audit"      // pre-execute decision and audit row
	latExecute    = "execute"    // the executor: the upstream call
	latSanitize   = "sanitize"   // sanitizer and secret scanner
	latCompletion = "completion" // completion audit row and outbox event
)

var latencyStages = []string{
	latAuthn, latPack, latEnvelope, latLimiter, latIdentity, latCapability, latArguments, latKill,
	latRunToken, latRunTaint, latPolicy, latP4, latP6, latHybrid, latObserve, latAudit, latExecute, latSanitize, latCompletion,
}

// stageTimer times one call. enter closes the stage that is open and opens the next; finish closes the
// last one. Each stage entered is observed exactly once. A nil timer (no registry) does nothing.
type stageTimer struct {
	m     *metrics
	now   func() time.Time
	cur   string
	since time.Time
}

func newStageTimer(m *metrics, now func() time.Time) *stageTimer {
	if m == nil {
		return nil
	}
	return &stageTimer{m: m, now: now}
}

func (t *stageTimer) enter(stage string) {
	if t == nil {
		return
	}
	at := t.now()
	t.close(at)
	t.cur, t.since = stage, at
}

func (t *stageTimer) finish() {
	if t == nil {
		return
	}
	t.close(t.now())
	t.cur = ""
}

func (t *stageTimer) close(at time.Time) {
	if t.cur != "" {
		t.m.stage(t.cur, at.Sub(t.since))
	}
}

type stageTimerKey struct{}

func withStageTimer(ctx context.Context, t *stageTimer) context.Context {
	return context.WithValue(ctx, stageTimerKey{}, t)
}

// stageTimerFrom returns the call's timer; a context without one gives nil, which does nothing.
func stageTimerFrom(ctx context.Context) *stageTimer {
	t, _ := ctx.Value(stageTimerKey{}).(*stageTimer)
	return t
}
