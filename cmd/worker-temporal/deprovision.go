package main

// deprovision cascade. control-api starts agp.identity.DeprovisionCascadeWorkflow
// after a SCIM deprovision of a user, and each tenant's schedule starts
// agp.identity.DeprovisionSweepWorkflow; this worker registers both, when both are requested by
// name in TEMPORAL_WORKFLOWS (one without the other is a start error), with
// internal/modules/governance/deprovision WorkflowActivities over the delegation and HITL
// services composed without WithPack (: the cascade is fail-safe and runs whatever the
// tenant's agp.identity state).
//
//	WORKER_DEPROVISION_EVIDENCE_KEY_FILE      the dedicated deprovision evidence key: an
//	                                          Ed25519 seed, 64 lowercase hex digits or 32 raw bytes
//	WORKER_DEPROVISION_EVIDENCE_KEYRING_FILE  the evidence public keyring (the verdict keyring's
//	                                          JSON format); the key must be an active,
//	                                          platform-wide key of it
//
// Both are required outside local, both or neither in local (neither: the evidence is unsigned),
// and refused as stray when the workflows are not requested. They are parsed with
// decisionlog.ParseVerdictSeed and ParseVerdictKeyring, which are only the formats: the key is a
// key of its own, never the platform verdict seed, so a compromise of the worker can forge
// deprovision evidence only. No error carries file bytes.
//
// worker_deprovision_cascades_total{outcome} counts completions (completed, superseded) and
// worker_deprovision_cascade_errors_total{activity} failed activity attempts (begin, step,
// complete, pending, claim, kill; a signer error or an oversized evidence document counts as
// complete).
//
// the cascade's agents step suspends the live agents the departed user
// sponsors (agent.NewService(db), no pack), and the sweep engages an agent-scope kill for each
// suspended agent whose grace has ended, through a kill.Service on the worker's own kill publisher
// (killPublisher): the same WORKER_KILL_* and WORKER_VALKEY_* settings as the maker-checker
// kill-recovery executor, now accepted with the deprovision workflows too. Without them the WARN
// worker.deprovision_sponsor_kills_off says so at start, nothing is claimed, and the sponsorless
// agents stay suspended. worker_deprovision_sponsor_kills_total counts kills engaged and recorded;
// a failed kill logs worker.deprovision_sponsor_kill_failed with an error class only.

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"time"

	deprovisionwf "github.com/pingalert/agent-guard/internal/exec/temporal/deprovision"
	"github.com/pingalert/agent-guard/internal/modules/governance/agent"
	"github.com/pingalert/agent-guard/internal/modules/governance/delegation"
	"github.com/pingalert/agent-guard/internal/modules/governance/deprovision"
	"github.com/pingalert/agent-guard/internal/modules/governance/hitl"
	"github.com/pingalert/agent-guard/internal/shared/audit/decisionlog"
	"github.com/pingalert/agent-guard/internal/shared/kill"

	"github.com/prometheus/client_golang/prometheus"
)

const (
	deprovisionKeyVariable     = "WORKER_DEPROVISION_EVIDENCE_KEY_FILE"
	deprovisionKeyringVariable = "WORKER_DEPROVISION_EVIDENCE_KEYRING_FILE"
)

// deprovisionVariables are read only when the deprovision workflows are requested.
var deprovisionVariables = []string{deprovisionKeyVariable, deprovisionKeyringVariable}

// deprovisionConfig is the validated evidence key configuration (paths only; the files are read
// again when the activities are built). Both empty: unsigned evidence (local only).
type deprovisionConfig struct {
	keyFile, keyringFile string
}

// deprovisionPrecheck refuses one deprovision workflow without the other, and either evidence
// variable while the workflows are not requested.
func deprovisionPrecheck(p pluginConfig) error {
	if p.deprovisionCascade != p.deprovisionSweep {
		return fmt.Errorf("%s and %s must be requested together in TEMPORAL_WORKFLOWS", deprovisionwf.CascadeWorkflowName, deprovisionwf.SweeperWorkflowName)
	}
	if p.deprovisionCascade {
		return nil
	}
	for _, name := range deprovisionVariables {
		if os.Getenv(name) != "" {
			return fmt.Errorf("%s is set but %s is not requested in TEMPORAL_WORKFLOWS", name, deprovisionwf.CascadeWorkflowName)
		}
	}
	return nil
}

// loadDeprovisionConfig validates the evidence key settings of the requested workflows.
func loadDeprovisionConfig(c config, p pluginConfig) (deprovisionConfig, error) {
	var d deprovisionConfig
	if !p.deprovisionCascade {
		return d, nil
	}
	path, ring := os.Getenv(deprovisionKeyVariable), os.Getenv(deprovisionKeyringVariable)
	if path == "" && c.environment != "local" {
		return d, fmt.Errorf("%s required outside local by %s: the cascade evidence is signed with the dedicated deprovision evidence key", deprovisionKeyVariable, deprovisionwf.CascadeWorkflowName)
	}
	switch {
	case path == "" && ring != "":
		return d, fmt.Errorf("%s is set without %s", deprovisionKeyringVariable, deprovisionKeyVariable)
	case path != "" && ring == "":
		return d, fmt.Errorf("%s required with %s", deprovisionKeyringVariable, deprovisionKeyVariable)
	case path == "":
		return d, nil
	}
	d.keyFile, d.keyringFile = path, ring
	if _, err := deprovisionSigner(d); err != nil {
		return deprovisionConfig{}, err
	}
	return d, nil
}

// deprovisionSigner reads the evidence key and keyring and returns the signer, bound to the
// key's keyring entry (active, platform-wide, not_after enforced). nil for unsigned (local).
func deprovisionSigner(d deprovisionConfig) (*decisionlog.VerdictSigner, error) {
	if d.keyFile == "" {
		return nil, nil
	}
	raw, err := readBoundedFile(d.keyFile)
	if err != nil {
		return nil, fmt.Errorf("%s unreadable (at most 64 KiB)", deprovisionKeyVariable)
	}
	signer, err := decisionlog.ParseVerdictSeed(raw)
	if err != nil {
		return nil, fmt.Errorf("%s must hold an Ed25519 seed: 64 lowercase hex digits or 32 raw bytes", deprovisionKeyVariable)
	}
	rawRing, err := readBoundedFile(d.keyringFile)
	if err != nil {
		return nil, fmt.Errorf("%s unreadable (at most 64 KiB)", deprovisionKeyringVariable)
	}
	ring, err := decisionlog.ParseVerdictKeyring(rawRing)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", deprovisionKeyringVariable, decisionlog.ErrVerdictKeyring)
	}
	if err := ring.RequireActive(signer, time.Now()); err != nil {
		return nil, fmt.Errorf("%s is not an active key of %s", deprovisionKeyVariable, deprovisionKeyringVariable)
	}
	if err := ring.RequireScope(signer, ""); err != nil {
		return nil, fmt.Errorf("%s is a tenant-scoped key in %s: the evidence key must be platform-wide", deprovisionKeyVariable, deprovisionKeyringVariable)
	}
	return signer, nil
}

// deprovisionMetrics are the cascade's counters.
type deprovisionMetrics struct {
	cascades *prometheus.CounterVec
	errors   *prometheus.CounterVec
	kills    prometheus.Counter
}

func newDeprovisionMetrics(reg prometheus.Registerer) (*deprovisionMetrics, error) {
	m := &deprovisionMetrics{
		cascades: prometheus.NewCounterVec(prometheus.CounterOpts{Name: "worker_deprovision_cascades_total",
			Help: "Deprovision cascade completions by outcome (completed, superseded)."}, []string{"outcome"}),
		errors: prometheus.NewCounterVec(prometheus.CounterOpts{Name: "worker_deprovision_cascade_errors_total",
			Help: "Failed deprovision cascade activity attempts (begin, step, complete, pending, claim, kill)."}, []string{"activity"}),
		kills: prometheus.NewCounter(prometheus.CounterOpts{Name: "worker_deprovision_sponsor_kills_total",
			Help: "Agent-scope kills of sponsorless agents engaged and recorded by the deprovision sweep."}),
	}
	for _, o := range []string{deprovisionwf.StateCompleted, deprovisionwf.StateSuperseded} {
		m.cascades.WithLabelValues(o)
	}
	for _, a := range []string{"begin", "step", "complete", "pending", "claim", "kill"} {
		m.errors.WithLabelValues(a)
	}
	for _, c := range []prometheus.Collector{m.cascades, m.errors, m.kills} {
		if err := reg.Register(c); err != nil {
			return nil, err
		}
	}
	return m, nil
}

// countingDeprovision counts outcomes and failed attempts of the cascade activities.
type countingDeprovision struct {
	deprovisionwf.Activities
	m *deprovisionMetrics
}

func (a countingDeprovision) BeginCascade(ctx context.Context, tenantID, cascadeID string) (deprovisionwf.Begin, error) {
	b, err := a.Activities.BeginCascade(ctx, tenantID, cascadeID)
	if err != nil {
		a.m.errors.WithLabelValues("begin").Inc()
	}
	return b, err
}

func (a countingDeprovision) RunStepPage(ctx context.Context, tenantID, cascadeID, step, after string) (deprovisionwf.Page, error) {
	p, err := a.Activities.RunStepPage(ctx, tenantID, cascadeID, step, after)
	if err != nil {
		a.m.errors.WithLabelValues("step").Inc()
	}
	return p, err
}

func (a countingDeprovision) CompleteCascade(ctx context.Context, tenantID, cascadeID, outcome string) (string, error) {
	state, err := a.Activities.CompleteCascade(ctx, tenantID, cascadeID, outcome)
	m := a.m
	switch {
	case err != nil:
		m.errors.WithLabelValues("complete").Inc()
	case state == deprovisionwf.StateCompleted || state == deprovisionwf.StateSuperseded:
		m.cascades.WithLabelValues(state).Inc()
	}
	return state, err
}

func (a countingDeprovision) PendingCascades(ctx context.Context, tenantID string) ([]string, error) {
	ids, err := a.Activities.PendingCascades(ctx, tenantID)
	if err != nil {
		a.m.errors.WithLabelValues("pending").Inc()
	}
	return ids, err
}

func (a countingDeprovision) ClaimSponsorKills(ctx context.Context, tenantID string) ([]deprovisionwf.SponsorKill, error) {
	kills, err := a.Activities.ClaimSponsorKills(ctx, tenantID)
	if err != nil {
		a.m.errors.WithLabelValues("claim").Inc()
	}
	return kills, err
}

func (a countingDeprovision) EngageSponsorKill(ctx context.Context, tenantID, agentID, cascadeID string) error {
	if err := a.Activities.EngageSponsorKill(ctx, tenantID, agentID, cascadeID); err != nil {
		a.m.errors.WithLabelValues("kill").Inc()
		slog.Default().Warn("worker.deprovision_sponsor_kill_failed", "class", killErrorClass(err))
		return err
	}
	a.m.kills.Inc()
	return nil
}

// killErrorClass is the class a failed sponsor kill logs: never an id or a message.
func killErrorClass(err error) string {
	switch {
	case errors.Is(err, kill.ErrConflict):
		return "conflict"
	case errors.Is(err, kill.ErrInvalid), errors.Is(err, deprovision.ErrInvalidRequest):
		return "invalid"
	case errors.Is(err, kill.ErrForbidden):
		return "forbidden"
	case errors.Is(err, kill.ErrUnavailable):
		return "unavailable"
	default:
		return "other"
	}
}

// deprovisionKills is the kill service the sponsor kills engage through, built from the same
// WORKER_KILL_* and WORKER_VALKEY_* settings as the kill-recovery executor; nil without them (the sponsorless
// agents then stay suspended and are never killed, with a WARN).
func deprovisionKills(db *sql.DB, g governanceConfig) (deprovision.KillEngager, error) {
	if !g.kill {
		slog.Default().Warn("worker.deprovision_sponsor_kills_off", "effect", "sponsorless agents stay suspended; no agent-scope kill is engaged")
		return nil, nil
	}
	password, err := readGovernanceFile("WORKER_VALKEY_PASSWORD_FILE")
	if err != nil {
		return nil, err
	}
	pub, err := killPublisher(db, g, string(password))
	if err != nil {
		return nil, err
	}
	return kill.NewService(db, pub), nil
}

// buildDeprovisionDeps composes the cascade activities over the worker's pool: the delegation,
// HITL and agent services without WithPack, the kill service of the sponsor kills (nil
// without the kill settings:), the evidence signer (nil: unsigned, local only) and the
// environment the step envelopes carry.
func buildDeprovisionDeps(c config, db *sql.DB, metrics prometheus.Registerer) (deprovisionwf.Activities, bool, error) {
	if !c.plugins.deprovisionCascade {
		return nil, false, nil
	}
	if db == nil {
		return nil, false, errors.New("WORKER_DATABASE_URL_FILE required by " + deprovisionwf.CascadeWorkflowName)
	}
	signer, err := deprovisionSigner(c.plugins.deprovision)
	if err != nil {
		return nil, false, err
	}
	if signer == nil && c.environment != "local" {
		return nil, false, fmt.Errorf("%s required outside local by %s", deprovisionKeyVariable, deprovisionwf.CascadeWorkflowName)
	}
	m, err := newDeprovisionMetrics(metrics)
	if err != nil {
		return nil, false, err
	}
	kills, err := deprovisionKills(db, c.plugins.governance)
	if err != nil {
		return nil, false, err
	}
	opts := []deprovision.Option{deprovision.WithDelegations(delegation.NewService(db)), deprovision.WithApprovals(hitl.NewService(db)),
		deprovision.WithAgents(agent.NewService(db)), deprovision.WithEnvironment(c.environment)}
	if kills != nil {
		opts = append(opts, deprovision.WithKills(kills))
	}
	if signer != nil {
		opts = append(opts, deprovision.WithSigner(signer))
	}
	return countingDeprovision{Activities: deprovision.NewWorkflowActivities(db, opts...), m: m}, signer != nil, nil
}
