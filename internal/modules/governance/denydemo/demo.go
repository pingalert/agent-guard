// Package denydemo seeds a dummy privileged capability
// (controlstarter.dummy.privileged.execute) and proves, before any customer
// webhook is connected, that a privileged ActionEnvelopeV1 for it is
// authenticated, denied by default by the real P0 OPA bundle
// (policies/platform/authz.rego, consumed unmodified through
// internal/shared/policy.Evaluator), audited, traced, and reported to the
// operator with a human-readable reason -- with zero side effect. It is the
// Control Starter deny fixture.
//
// This is not a customer integration and mounts no production HTTP handler:
// Run is exercised directly by internal/modules/governance/denydemo/demo_test.go,
// integration_test.go, and scripts/e2e/control_starter_deny_demo.sh. The
// capability-specific deny-by-default reasons (missing delegation, wrong
// environment, absent evidence) live in policies/governance/control_starter.rego
// and are proven at the Rego/Go-unit level only (see demo_test.go); Run
// itself proves the Fabric-level OPA deny-by-default, audit, and trace
// pipeline through the real, unforked authz bundle, exactly as the
// early-deny precedent
// (internal/shared/policy/early_deny_integration_test.go) does.
//
// Entitlement: mounting this behind an HTTP route would require the
// agp.controlStarter pack (deploy/helm/platform/values-fragments/deny-fixture.yaml,
// disabled by default); this change adds no route, so that gate is documented,
// not yet enforced in Go.
package denydemo

import (
	"context"
	"database/sql"
	"encoding/json"

	"go.opentelemetry.io/otel/trace"

	"github.com/pingalert/agent-guard/internal/shared/audit"
	"github.com/pingalert/agent-guard/internal/shared/contracts"
	"github.com/pingalert/agent-guard/internal/shared/policy"
	"github.com/pingalert/agent-guard/internal/shared/tenancy"
)

// Capability is the seeded dummy privileged capability this fixture
// demonstrates. It is dry-run only: no production executor, webhook, or
// Tool Gateway call is ever wired to it by this change.
const Capability = "controlstarter.dummy.privileged.execute"

// EvidenceLabel is the ActionEnvelopeV1 label key this demo reads as the
// capability's required-evidence reference. It is a demo-only convention
// (see policies/governance/control_starter.rego), not a new envelope field:
// ActionEnvelopeV1 has no dedicated "evidence" field, so this change models it
// the same way the early-deny precedent modeled its
// dry_run flag -- as an envelope label.
const EvidenceLabel = "evidence_ref"

// Result is what the demo records per attempted action: never more than a
// deny decision plus its audit/trace correlation. Run never executes
// anything, regardless of outcome.
type Result struct {
	Outcome  string
	Reason   string
	ActionID string
	TraceID  string
	AuditID  string
	Executed bool
}

// Run authenticates envelopeJSON, evaluates it through the real, unforked P0
// policy bundle (eval), and writes exactly one audit row for the decision --
// inside the caller's already-traced, tenant-bound context (see
// tenancy.WithTenant, called by the caller before Run). It never calls a
// gateway, an object store, or any other network destination: nothing in
// this function can execute a side effect, regardless of the decision
// outcome. bundleTag is the caller's already-computed
// "<policy version>@<policy digest>" (see eval.Decide's returned
// Decision.Bundle), so Run never needs a throwaway probe evaluation of its
// own.
func Run(ctx context.Context, db *sql.DB, eval *policy.Evaluator, bundleTag string, envelopeJSON []byte) (Result, error) {
	spanCtx := trace.SpanContextFromContext(ctx)
	result := Result{Outcome: "deny", Reason: "invalid_input", TraceID: spanCtx.TraceID().String()}

	envelope, parseErr := contracts.ParseActionEnvelopeJSON(envelopeJSON)
	if parseErr == nil {
		result.ActionID = envelope.GetActionId()
		decision := eval.Decide(ctx, policy.InputFromEnvelope(envelope))
		result.Outcome = decision.Outcome
		if len(decision.Reasons) > 0 {
			result.Reason = decision.Reasons[0]
		}
	}
	// Dry-run only: no branch above (or below) ever calls a gateway, an
	// object store, or any other network destination -- including the
	// customer webhook this capability will eventually call, once one
	// exists. There is nothing left in this function that can execute.

	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return Result{}, err
	}
	committed := false
	defer func() {
		if !committed {
			_ = tx.Rollback()
		}
	}()
	if err := tenancy.BindTx(ctx, tx); err != nil {
		return Result{}, err
	}
	payload, err := json.Marshal(map[string]string{
		"capability": Capability,
		"outcome":    result.Outcome,
		"reason":     result.Reason,
		"executed":   "false",
		"dry_run":    "true",
		"action_id":  result.ActionID,
	})
	if err != nil {
		return Result{}, err
	}
	recorded, err := (audit.AuditWriter{}).AppendTx(ctx, tx, audit.Event{
		Actor:        "control-starter-deny-demo",
		Action:       "controlstarter.dummy_privileged.dry_run.deny",
		Resource:     "action_envelope",
		Outcome:      result.Outcome,
		RequestID:    result.ActionID,
		TraceID:      result.TraceID,
		PolicyBundle: bundleTag,
		Payload:      payload,
	})
	if err != nil {
		return Result{}, err
	}
	if err := tx.Commit(); err != nil {
		return Result{}, err
	}
	committed = true
	result.AuditID = recorded.ID
	return result, nil
}
