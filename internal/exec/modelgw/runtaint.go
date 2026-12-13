package modelgw

import (
	"context"
	"errors"
	"slices"

	"github.com/pingalert/agent-guard/internal/shared/taint"
)

// the model gateway's side of the server-side run taint (gave the
// Tool Gateway its side). The classification a completion is decided and logged by is the request's
// joined with the taint of the run it names (taint:run:{run}, which control-api starts when it creates
// the run), so the caller can raise it and never lower it. A model the gateway file does not mark
// private is public, and a public model receives nothing classified secret and nothing labelled pii
// (CheckFlow's secret and pii deny rule, on the lattice tokens).

// ReasonRunTaintLost is the deny reason of a completion that names a run whose taint key is missing
// or not started (never started, expired, evicted), or a run of another tenant (: recorded the
// same, so the tenant's rows carry no fact about another tenant).
const ReasonRunTaintLost = "run_taint_lost"

var (
	// ErrDenied matches every completion the run-taint stage or the visibility rule refuses: 403 with
	// one body for every reason. The reason is on the audit row and the result label only.
	ErrDenied = errors.New("modelgw: denied")
	// ErrRunTaintUnavailable: the completion names a run and there is no run-taint store, or it cannot
	// be read: 503, never decided on the request's classification alone.
	ErrRunTaintUnavailable = errors.New("modelgw: run taint unavailable")
)

// deniedError is ErrDenied with its fixed, content-free reason.
type deniedError struct{ reason string }

func (e *deniedError) Error() string { return "modelgw: denied: " + e.reason }
func (e *deniedError) Unwrap() error { return ErrDenied }

// RunTaint installs the run-taint stage (Options.RunTaint).
type RunTaint struct {
	// Reader reads a started run's taint (taint.ValkeyRunStore). nil: no run-taint store is
	// configured, and a completion that names a run answers 503.
	Reader taint.RunReader
}

// Results of modelgw_run_taint_total.
const (
	runTaintMerged         = "merged"
	runTaintNoRun          = "no_run"
	runTaintLost           = "lost"
	runTaintTenantMismatch = "tenant_mismatch"
	runTaintUnavailable    = "unavailable"
)

var runTaintResults = []string{runTaintMerged, runTaintNoRun, runTaintLost, runTaintTenantMismatch, runTaintUnavailable}

// runTaintStage returns the classification the completion is decided by. Complete calls it once the
// attribution is resolved and before the provider key, the prompt or the budget is touched:
//
//   - not installed: the request's classification, as before;
//   - no run named: the request's classification;
//   - a run named: the request's classification joined with the run's taint, read in the
//     authenticated tenant. A missing or unstarted key, and another tenant's run, deny run_taint_lost
//     (only the metric and an operator log tell them apart); no store, or one that cannot be read, is
//     ErrRunTaintUnavailable.
func (g *Gateway) runTaintStage(ctx context.Context, tenantID, runID string, requested []string) ([]string, error) {
	if g.runTaint == nil {
		return requested, nil // not installed
	}
	if runID == "" {
		g.metrics.countRunTaint(runTaintNoRun)
		return requested, nil
	}
	if g.runTaint.Reader == nil {
		g.metrics.countRunTaint(runTaintUnavailable)
		g.logger.WarnContext(ctx, "modelgw.run_taint_unavailable", "cause", "no_store")
		return nil, ErrRunTaintUnavailable // no run-taint store configured: the run's taint cannot be read
	}
	run, err := g.runTaint.Reader.Get(ctx, tenantID, runID)
	switch {
	case errors.Is(err, taint.ErrRunTaintLost):
		g.metrics.countRunTaint(runTaintLost)
		return nil, &deniedError{reason: ReasonRunTaintLost} // missing or unstarted key
	case errors.Is(err, taint.ErrRunTenantMismatch):
		g.metrics.countRunTaint(runTaintTenantMismatch)
		g.logger.WarnContext(ctx, "modelgw.run_tenant_mismatch")
		return nil, &deniedError{reason: ReasonRunTaintLost} // another tenant's run, recorded as lost
	case err != nil:
		g.metrics.countRunTaint(runTaintUnavailable)
		cause := "store"
		switch {
		case ctx.Err() != nil:
			cause = "cancelled" // the caller's context ended during the read: not a store outage
		case errors.Is(err, taint.ErrInvalidTaint):
			cause = "invalid"
		}
		g.logger.WarnContext(ctx, "modelgw.run_taint_unavailable", "cause", cause)
		return nil, ErrRunTaintUnavailable
	}
	g.metrics.countRunTaint(runTaintMerged)
	return effectiveClassification(requested, run), nil
}

// effectiveClassification is the request's classification joined with the run's levels and labels,
// sorted and deduplicated: nothing the caller sent is removed.
func effectiveClassification(requested []string, run taint.Taint) []string {
	out := slices.Clone(requested)
	for _, level := range run.Classes {
		out = append(out, string(level))
	}
	for _, label := range run.Labels {
		out = append(out, string(label))
	}
	slices.Sort(out)
	return slices.Compact(out)
}

// flowReason is CheckFlow's secret and pii deny rule on the effective classification: every
// model that is not private is public, and a public model receives nothing classified secret and
// nothing labelled pii. Only the lattice tokens count, exactly: request tokens are lower case
// (validate, proxy.go:387-391) and run members are canonical (decodeMembers). pii_redacted, the class
// dataeval's judge declares for a redacted prompt, and pii.email are not the pii label. "" allows.
func flowReason(visibility taint.Visibility, classification []string) string {
	if visibility == taint.VisibilityPrivate {
		return ""
	}
	if slices.Contains(classification, string(taint.Secret)) {
		return taint.ReasonSecretToPublic
	}
	if slices.Contains(classification, string(taint.PII)) {
		return taint.ReasonPIIToPublic
	}
	return ""
}
