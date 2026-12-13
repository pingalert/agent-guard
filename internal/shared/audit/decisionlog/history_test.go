package decisionlog

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/pingalert/agent-guard/internal/shared/tenancy"
)

// TestNormalizeTaintLabels: a decision row's taint labels are taint labels, at most
// MaxTaintLabels, stored sorted and deduplicated and never NULL.
func TestNormalizeTaintLabels(t *testing.T) {
	e := validEntry()
	got, err := normalize(e)
	if err != nil || got.TaintLabels == nil || len(got.TaintLabels) != 0 {
		t.Fatalf("no taint: %#v %v", got.TaintLabels, err)
	}
	e.TaintLabels = []string{"retrieved", "pii", "retrieved", "taint-invalid"}
	if got, err = normalize(e); err != nil || !slices.Equal(got.TaintLabels, []string{"pii", "retrieved", "taint-invalid"}) {
		t.Fatalf("labels: %v %v", got.TaintLabels, err)
	}
	thirtyTwo := make([]string, MaxTaintLabels)
	for i := range thirtyTwo {
		thirtyTwo[i] = "l" + strings.Repeat("a", i)
	}
	e.TaintLabels = thirtyTwo
	if _, err = normalize(e); err != nil {
		t.Fatalf("%d labels: %v", MaxTaintLabels, err)
	}
	for name, labels := range map[string][]string{
		"too many": append(slices.Clone(thirtyTwo), "x"), "upper case": {"PII"}, "empty": {""}, "comma": {"pii,retrieved"},
		"too long": {"a" + strings.Repeat("b", 32)}, "leading digit": {"1pii"}, "space": {"p ii"},
	} {
		e.TaintLabels = labels
		if _, err := normalize(e); !errors.Is(err, ErrInvalid) {
			t.Errorf("%s: %v, want ErrInvalid", name, err)
		}
	}
}

// TestAgentHistoryRefusesBeforeTheDatabase: a read needs the tenant in ctx, an agent, a
// start time, a limit from 1 to MaxRunHistory (policy.MaxHistory) and a transaction; each is
// refused before any statement.
func TestAgentHistoryRefusesBeforeTheDatabase(t *testing.T) {
	if MaxRunHistory != 128 {
		t.Fatalf("MaxRunHistory = %d", MaxRunHistory)
	}
	since := time.Now().Add(-time.Hour)
	if _, err := AgentHistory(context.Background(), nil, unitAgent, since, 32); !errors.Is(err, tenancy.ErrTenantContextRequired) {
		t.Fatalf("no tenant: %v", err)
	}
	ctx, err := tenancy.WithTenant(context.Background(), unitTenant)
	if err != nil {
		t.Fatal(err)
	}
	for name, args := range map[string]struct {
		agent string
		since time.Time
		limit int
	}{
		"agent": {"agent-1", since, 32}, "no start": {unitAgent, time.Time{}, 32}, "zero limit": {unitAgent, since, 0},
		"negative limit": {unitAgent, since, -1}, "limit over the cap": {unitAgent, since, MaxRunHistory + 1},
	} {
		if _, err := AgentHistory(ctx, nil, args.agent, args.since, args.limit); !errors.Is(err, ErrInvalid) {
			t.Errorf("%s: %v, want ErrInvalid", name, err)
		}
	}
	for _, limit := range []int{1, MaxRunHistory} {
		if _, err := AgentHistory(ctx, nil, unitAgent, since, limit); !errors.Is(err, ErrUnavailable) {
			t.Errorf("limit %d without a transaction: %v", limit, err)
		}
	}
}
