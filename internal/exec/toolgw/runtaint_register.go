package toolgw

import (
	"context"
	"errors"
	"log/slog"
	"slices"
	"strings"
	"sync"

	platformv1 "github.com/pingalert/agent-guard/gen/go/platform/v1"
	"github.com/pingalert/agent-guard/internal/shared/taint"

	"github.com/prometheus/client_golang/prometheus"
)

// the server-side run taint. The context firewall joins every step's taint
// into the run's Valkey key (taint:run:{run}, internal/shared/taint), which control-api starts when it
// creates the run. The envelope's own taint is the caller's word; the run's is the server's. This stage
// reads the run the call names and joins it into the envelope before the first gate, so the effective
// taint is the run's joined with the envelope's: the caller can raise it, never lower it.
//
// cmd/tool-gw installs the stage whenever agp.tools is on (gates.go). Until InstallRunTaint is called
// the gateway decides on the envelope's taint alone, as before.

// StageRunTaint is the decision-row stage of this stage's denies.
const StageRunTaint = "run_taint"

const (
	// ReasonRunTaintLost: the call names a run whose taint key is missing or not started (never
	// started, expired, evicted): its earlier taint is unknown, so nothing may flow. A run another
	// tenant owns is recorded the same: to the calling tenant it is a run it never started.
	ReasonRunTaintLost = "run_taint_lost"
	// ReasonRunBindingRequired: an agent call that names no run, in a tenant that requires one
	// (require_run_binding).
	ReasonRunBindingRequired = "run_binding_required"
)

// RunTaintHook configures the stage.
type RunTaintHook struct {
	// Reader reads the run's taint (taint.ValkeyRunStore). nil: no run-taint store is configured,
	// and an agent call that names a run answers 503.
	Reader taint.RunReader
	// Required reports whether an agent call of the tenant must name a run (require_run_binding).
	// nil: never.
	Required func(tenantID string) bool
	// Merger joins a live call's output taint into its run (output_taint.go): the same store as
	// Reader. nil: an enforcing tenant's live agent call that names a run has its output withheld (503).
	Merger taint.RunMerger
	// Enforce reports whether the tenant enforces the output taint and the taint flow rule:
	// the output's taint is joined into the run and a flow CheckFlow refuses is denied taint_flow_denied.
	// nil, or false: observed only (counted and logged, nothing denied or joined).
	Enforce func(tenantID string) bool
}

var runTaintRegistry = struct {
	sync.RWMutex
	hook *RunTaintHook
}{}

// InstallRunTaint installs the stage (cmd/tool-gw, at boot, before serving).
func InstallRunTaint(hook RunTaintHook) error {
	runTaintRegistry.Lock()
	defer runTaintRegistry.Unlock()
	runTaintRegistry.hook = &hook
	return nil
}

func currentRunTaint() *RunTaintHook {
	runTaintRegistry.RLock()
	defer runTaintRegistry.RUnlock()
	return runTaintRegistry.hook
}

// Results of toolgw_run_taint_total.
const (
	runTaintMerged          = "merged"
	runTaintNoRun           = "no_run"
	runTaintBindingRequired = "binding_required"
	runTaintLost            = "lost"
	runTaintTenantMismatch  = "tenant_mismatch"
	runTaintUnavailable     = "unavailable"
)

var runTaintResults = []string{runTaintMerged, runTaintNoRun, runTaintBindingRequired, runTaintLost, runTaintTenantMismatch, runTaintUnavailable}

var runTaintTotal = prometheus.NewCounterVec(prometheus.CounterOpts{Name: "toolgw_run_taint_total",
	Help: "Agent calls through the run-taint stage, by result."}, []string{"result"})

// RegisterRunTaintMetrics registers toolgw_run_taint_total on reg, every result from zero, and the
// output metrics (output_taint.go).
func RegisterRunTaintMetrics(reg prometheus.Registerer) error {
	if reg == nil {
		return errors.New("toolgw: registry required")
	}
	for _, result := range runTaintResults {
		runTaintTotal.WithLabelValues(result)
	}
	if err := reg.Register(runTaintTotal); err != nil {
		return err
	}
	return registerOutputTaintMetrics(reg) // (output_taint.go)
}

// runTaintStage runs once the identity, the capability and the arguments are checked, before the
// first gate:
//
//   - not installed, or not an agent call (the authenticated principal type): nothing; an agent
//     principal whose id auditLink could not read (rec.AgentID empty) is ErrDependency, never a skip;
//   - an agent call that names no run (no agent_run_id label, or one that is not a UUIDv7): denied
//     run_binding_required when the tenant requires a run, otherwise decided on the envelope's taint
//     alone;
//   - an agent call that names a run: the run's taint is read in the authenticated tenant and joined
//     into the envelope (applyRunTaint), and the call's rows record it. A missing or unstarted key, and
//     another tenant's run, are run_taint_lost (only the metric and an operator log tell them apart);
//     no store, or one that cannot be read, is ErrDependency (503, no row), never the envelope's taint
//     alone.
func runTaintStage(ctx context.Context, tenantID string, agent bool, envelope *platformv1.ActionEnvelopeV1, rec *AuditRecord) error {
	hook := currentRunTaint()
	if hook == nil || !agent {
		return nil // not installed, or not an agent call
	}
	if rec.AgentID == "" {
		runTaintTotal.WithLabelValues(runTaintUnavailable).Inc()
		return ErrDependency // an agent principal whose id auditLink could not read: never skip the stage
	}
	if rec.AgentRunID == "" {
		if hook.Required != nil && hook.Required(tenantID) {
			runTaintTotal.WithLabelValues(runTaintBindingRequired).Inc()
			return deny(ReasonRunBindingRequired)
		}
		runTaintTotal.WithLabelValues(runTaintNoRun).Inc()
		return nil
	}
	if hook.Reader == nil {
		runTaintTotal.WithLabelValues(runTaintUnavailable).Inc()
		slog.Default().WarnContext(ctx, "toolgw.run_taint_unavailable", "cause", "no_store")
		return ErrDependency // no run-taint store configured: the run's taint cannot be read
	}
	run, err := hook.Reader.Get(ctx, tenantID, rec.AgentRunID)
	switch {
	case errors.Is(err, taint.ErrRunTaintLost):
		runTaintTotal.WithLabelValues(runTaintLost).Inc()
		return deny(ReasonRunTaintLost) // missing or unstarted key
	case errors.Is(err, taint.ErrRunTenantMismatch):
		// the calling tenant's row says run_taint_lost, as for a run it never started, so its
		// decision log carries no fact about another tenant. Only the metric and this operator log
		// (capability only, no tenant or run id) tell the two apart.
		runTaintTotal.WithLabelValues(runTaintTenantMismatch).Inc()
		slog.Default().WarnContext(ctx, "toolgw.run_tenant_mismatch", "capability", rec.Capability)
		return deny(ReasonRunTaintLost) // another tenant's run, recorded as lost
	case err != nil:
		runTaintTotal.WithLabelValues(runTaintUnavailable).Inc()
		cause := "store"
		if errors.Is(err, taint.ErrInvalidTaint) {
			cause = "invalid"
		}
		slog.Default().WarnContext(ctx, "toolgw.run_taint_unavailable", "cause", cause)
		return ErrDependency
	}
	applyRunTaint(envelope, run)
	rec.TaintLabels = recordedTaint(envelope)
	runTaintTotal.WithLabelValues(runTaintMerged).Inc()
	return nil
}

// applyRunTaint makes the envelope carry the effective taint: labels["taint"] becomes the canonical
// union (sorted, deduplicated) of the run's labels and the envelope's own, with taint-invalid in place
// of envelope labels that do not parse, and every run level that no classification[] entry names
// (case-insensitively) is appended, in rank order. Nothing the caller sent is removed from
// classification[]. The label value may be longer than an envelope admits: it is never parsed as an
// envelope again, only read by the gates and recordedTaint.
func applyRunTaint(envelope *platformv1.ActionEnvelopeV1, run taint.Taint) {
	labels := slices.Clone(run.Labels)
	if own, err := taint.Labels(envelope); err != nil {
		labels = append(labels, taint.Label(taintInvalid))
	} else {
		labels = append(labels, own...)
	}
	slices.Sort(labels)
	labels = slices.Compact(labels)
	if len(labels) > 0 {
		parts := make([]string, len(labels))
		for i, l := range labels {
			parts[i] = string(l)
		}
		if envelope.Labels == nil {
			envelope.Labels = map[string]string{}
		}
		envelope.Labels[taint.LabelKey] = strings.Join(parts, ",")
	}
	for _, level := range run.Classes {
		named := slices.ContainsFunc(envelope.GetClassification(), func(raw string) bool {
			parsed, err := taint.ParseClassification(raw)
			return err == nil && parsed == level
		})
		if !named {
			envelope.Classification = append(envelope.Classification, string(level))
		}
	}
}
