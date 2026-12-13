//go:build integration

package decisionlog

import (
	"context"
	"database/sql"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/lib/pq"
)

const tenantSteer = "01999999-0000-7000-8000-0000000000f7"

// TestSteeredDecisionRow (governance 0021): a steered decision is recorded with its
// alternative tool and read back by the list route, filtered by outcome; the table itself
// refuses a steered row without an alternative and an alternative on any other row.
func TestSteeredDecisionRow(t *testing.T) {
	fx := mustFixture(t)
	at := time.Now().UTC().Truncate(time.Microsecond)
	entry := func(outcome, reason, alternative string) Entry {
		return Entry{Outcome: outcome, Stage: "policy", Reason: reason, Reasons: []string{"steer"}, Capability: "crm.export", ToolVersion: 1,
			Environment: "local", PrincipalType: PrincipalUser, PolicyBundle: bundleV1, AlternativeTool: alternative}
	}
	id := record(t, fx.app, tenantSteer, at.Add(-2*time.Minute), entry(OutcomeSteered, "policy_steer", "crm.export_summary"))
	record(t, fx.app, tenantSteer, at.Add(-time.Minute), Entry{Outcome: OutcomeDenied, Stage: "policy", Reason: "policy_unmatched", Capability: "crm.export",
		ToolVersion: 1, Environment: "local", PrincipalType: PrincipalUser, PolicyBundle: bundleV1})

	handler := NewHandler(NewService(fx.app, WithPack(func(context.Context) bool { return true }), WithClock(func() time.Time { return at })))
	page := getOK[Page](t, handler, itContext(t, tenantSteer, "auditor"), "/v1/policy-decisions?outcome=steered")
	if len(page.Items) != 1 || page.Items[0].ID != id || page.Items[0].Outcome != OutcomeSteered || page.Items[0].AlternativeTool == nil ||
		*page.Items[0].AlternativeTool != "crm.export_summary" || page.Items[0].Reason != "policy_steer" {
		t.Fatalf("steered page %+v", page.Items)
	}
	all := getOK[Page](t, handler, itContext(t, tenantSteer, "auditor"), "/v1/policy-decisions")
	if len(all.Items) != 2 || all.Items[0].AlternativeTool != nil {
		t.Fatalf("all decisions %+v", all.Items)
	}

	// Past normalize, straight at the table: both directions of the rule are refused.
	for name, row := range map[string]struct{ outcome, alternative string }{
		"steered without an alternative": {OutcomeSteered, ""},
		"an alternative on a denied row": {OutcomeDenied, "crm.export_summary"},
		"an alternative that is no tool": {OutcomeSteered, "CRM Export"},
	} {
		err := itTenantTx(t, fx.app, tenantSteer, func(ctx context.Context, tx *sql.Tx) error {
			written, err := appendInvoke(ctx, tx, at, "agp.tool.invoke", row.outcome)
			if err != nil {
				return err
			}
			_, err = tx.ExecContext(ctx, insertDecision, itID(t), written.ID, written.OccurredAt, row.outcome, "policy", "policy_steer", pq.Array([]string{"steer"}),
				"crm.export", 1, "local", false, PrincipalUser, nil, nil, nil, nil, nil, nil, bundleV1, nil, nil, nil,
				written.RequestID, nil, nil, nil, nil, nil, optional(row.alternative), pq.Array([]string{}), nil, nil)
			return err
		})
		var pqErr *pq.Error
		if !errors.As(err, &pqErr) || pqErr.Code != "23514" || pqErr.Constraint != "policy_decisions_alternative_tool" {
			t.Errorf("%s: err = %v", name, err)
		}
	}
}

// TestSteerExtrasConstraint (governance 0027): the steer's arguments and reason belong to
// a row that names an alternative tool, within their bounds; the table refuses the rest past
// normalize.
func TestSteerExtrasConstraint(t *testing.T) {
	fx := mustFixture(t)
	at := time.Now().UTC().Truncate(time.Microsecond)
	for name, row := range map[string]struct {
		outcome, alternative string
		args, reason         any
		ok                   bool
	}{
		"arguments and reason on a steer": {OutcomeSteered, "crm.export_summary", `{"limit":5}`, "Use the summary.", true},
		"neither on a steer":              {OutcomeSteered, "crm.export_summary", nil, nil, true},
		"arguments on a denied row":       {OutcomeDenied, "", `{"limit":5}`, nil, false},
		"reason on a denied row":          {OutcomeDenied, "", nil, "Use the summary.", false},
		"empty reason":                    {OutcomeSteered, "crm.export_summary", nil, "", false},
		"reason too long":                 {OutcomeSteered, "crm.export_summary", nil, strings.Repeat("x", 257), false},
		"arguments too long":              {OutcomeSteered, "crm.export_summary", "{\"a\":\"" + strings.Repeat("x", 16385) + "\"}", nil, false},
		"empty arguments":                 {OutcomeSteered, "crm.export_summary", "", nil, false},
	} {
		err := itTenantTx(t, fx.app, tenantSteer, func(ctx context.Context, tx *sql.Tx) error {
			written, err := appendInvoke(ctx, tx, at, "agp.tool.invoke", row.outcome)
			if err != nil {
				return err
			}
			_, err = tx.ExecContext(ctx, insertDecision, itID(t), written.ID, written.OccurredAt, row.outcome, "policy", "policy_steer", pq.Array([]string{"steer"}),
				"crm.export", 1, "local", false, PrincipalUser, nil, nil, nil, nil, nil, nil, bundleV1, nil, nil, nil,
				written.RequestID, nil, nil, nil, nil, nil, optional(row.alternative), pq.Array([]string{}), row.args, row.reason)
			return err
		})
		var pqErr *pq.Error
		switch {
		case row.ok && err != nil:
			t.Errorf("%s: refused: %v", name, err)
		case !row.ok && (!errors.As(err, &pqErr) || pqErr.Code != "23514" || pqErr.Constraint != "policy_decisions_alternative_extras"):
			t.Errorf("%s: err = %v", name, err)
		}
	}
}
