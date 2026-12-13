package invoke

// Registration of invoke-time attestation enforcement on the
// seam, and run-taint start at run creation.

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"

	"github.com/pingalert/agent-guard/internal/modules/governance/agent"
	"github.com/pingalert/agent-guard/internal/shared/taint"
	"github.com/pingalert/agent-guard/internal/shared/types"
)

// AttestationConfig is what the composition root supplies to enforce attestation at run start.
type AttestationConfig struct {
	// Verifier is the public qualification client (*qualification.Client).
	Verifier EvidenceVerifier
	// CacheTTL is the evidence cache lifetime (0 means DefaultCacheTTL, at most MaxCacheTTL).
	CacheTTL time.Duration
	// Subjects resolves the subject each run start is about to run.
	Subjects SubjectResolver
	// DB holds the audit log that denials are appended to (AuditDenials).
	DB *sql.DB
	// Timeout bounds the evidence fetches of one start (0 means DefaultCheckTimeout).
	Timeout time.Duration
	// Now defaults to time.Now.
	Now func() time.Time
}

// NewAttestationChecker builds the production checker: the public client behind the evidence
// cache, the subject resolver and audited denials.
func NewAttestationChecker(cfg AttestationConfig) (*Checker, error) {
	if cfg.Verifier == nil || cfg.Subjects == nil || cfg.DB == nil {
		return nil, errors.New("attestation: verifier, subject resolver and audit database are required")
	}
	cache, err := NewCachedVerifier(cfg.Verifier, cfg.CacheTTL, cfg.Now)
	if err != nil {
		return nil, err
	}
	return NewChecker(CheckerConfig{Verifier: cache, Subjects: cfg.Subjects, Denials: AuditDenials{DB: cfg.DB}, Timeout: cfg.Timeout, Now: cfg.Now})
}

// InstallAttestation registers the attestation checker on the run-start gate
// (RegisterAttestationChecker). An invalid configuration is returned as an error and leaves a
// checker registered that refuses every entitled start with 503, so a wiring mistake can never
// silently drop enforcement; the composition root treats the error as a boot failure.
func InstallAttestation(cfg AttestationConfig) error {
	checker, err := NewAttestationChecker(cfg)
	if err != nil {
		RegisterAttestationChecker(AttestationCheckerFunc(func(context.Context, StartRequest) error {
			observe(OutcomeUnavailable, ReasonUnavailable, 0)
			return fmt.Errorf("attestation checker not configured: %w", ErrAttestationUnavailable)
		}))
		return err
	}
	RegisterAttestationChecker(checker)
	return nil
}

// MaxRunLease bounds the run lease the run taint is started with.
const MaxRunLease = 24 * time.Hour

// ErrRunTaintUnavailable: the run's taint could not be started; the run is not created.
var ErrRunTaintUnavailable = fmt.Errorf("run taint unavailable: %w", agent.ErrUnavailable)

// RunTaint starts each AgentRun's taint (taint.RunStore.Start) exactly once, when StartRun
// creates the run, and binds the run for the runtime that executes it (Lease and KeepAlive:
// the runtime manager's run binder, Bind for a fixed lease). The run's first lease is
// its start time plus Lease; KeepAlive renews it through the store (taint.RunStore.Renew),
// which never recreates a lost key.
type RunTaint struct {
	store taint.RunStore
	lease time.Duration
}

// NewRunTaint requires a store and a lease in (0, MaxRunLease].
func NewRunTaint(store taint.RunStore, lease time.Duration) (*RunTaint, error) {
	if store == nil || lease <= 0 || lease > MaxRunLease {
		return nil, errors.New("run taint: store and a lease in (0, 24h] are required")
	}
	return &RunTaint{store: store, lease: lease}, nil
}

// Run is the taint run of an AgentRun.
func (r *RunTaint) Run(run agent.AgentRun) taint.Run {
	return taint.Run{ID: string(run.ID), LeaseUntil: run.StartedAt.Add(r.lease)}
}

// StartHook is the governance/agent option that starts the run taint inside StartRun's
// transaction, after the run is written and before it commits: a run whose taint cannot be
// started is not created (503). An idempotent replay creates nothing and starts nothing.
func (r *RunTaint) StartHook() agent.Option {
	return agent.WithRunStartHook(func(ctx context.Context, run agent.AgentRun) error {
		if err := r.store.Start(ctx, string(run.TenantID), r.Run(run)); err != nil {
			return ErrRunTaintUnavailable
		}
		return nil
	})
}

// Bind binds the run to ctx for the runtime that executes it (taint.WithRun), with the same
// lease its taint was started with.
func (r *RunTaint) Bind(ctx context.Context, run agent.AgentRun) context.Context {
	return taint.WithRun(ctx, r.Run(run))
}

// Lease is the renewable binding of run (taint.WithLease), starting from the lease its taint
// was started with. A run whose first lease has already ended has no binding (error): its
// taint key may be gone, and a renewal would not bring it back.
func (r *RunTaint) Lease(run agent.AgentRun) (*taint.Lease, error) {
	return taint.NewLease(string(run.TenantID), r.Run(run))
}

// maxRenewInterval caps RenewInterval, so a lost key shows as run state taint_lost within about this long
// whatever the lease.
const maxRenewInterval = 30 * time.Second

// RenewInterval is how often KeepAlive renews: a third of the lease, so two renewals can fail before the
// taint key's TTL (lease plus taint.RunTaintGrace) runs out, and at most maxRenewInterval.
func (r *RunTaint) RenewInterval() time.Duration {
	return min(max(r.lease/3, time.Millisecond), maxRenewInterval)
}

// Stage stages restored as the taint of the lost run runID of tenantID, with a lease from now (
// agent.TaintStager), through the store's taint.RunRestorer.
func (r *RunTaint) Stage(ctx context.Context, tenantID types.TenantID, runID types.AgentRunID, restored taint.Taint) error {
	restorer, ok := r.store.(taint.RunRestorer)
	if !ok {
		return ErrRunTaintUnavailable // the store cannot stage
	}
	return restorer.Stage(ctx, string(tenantID), taint.Run{ID: string(runID), LeaseUntil: time.Now().Add(r.lease)}, restored)
}

// Revive arms the resumed run's staged key and moves lease to now plus the run lease in one Valkey step
// (taint.Lease.Arm): armScript sets the key's TTL to the new end, so no separate renewal follows and
// the key is never armed without it. An error leaves the lease end as it was.
func (r *RunTaint) Revive(ctx context.Context, lease *taint.Lease) error {
	restorer, ok := r.store.(taint.RunRestorer)
	if !ok {
		return ErrRunTaintUnavailable // the store cannot arm
	}
	return lease.Arm(ctx, restorer, time.Now().Add(r.lease))
}

// KeepAlive renews lease to now plus the run lease every RenewInterval until ctx is done (the
// runtime cancels it when the run ends). It returns the store's error when the run's taint is
// lost or owned by another tenant; the lease then runs out and every later step is denied.
func (r *RunTaint) KeepAlive(ctx context.Context, lease *taint.Lease) error {
	return taint.KeepAlive(ctx, r.store, lease, r.lease, r.RenewInterval())
}
