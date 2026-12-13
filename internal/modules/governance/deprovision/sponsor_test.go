package deprovision

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/pingalert/agent-guard/internal/modules/governance/agent"
	"github.com/pingalert/agent-guard/internal/shared/kill"
)

const (
	unitTenant  = "01999999-0000-7000-8000-0000000000a1"
	unitCascade = "01999999-0000-7000-8000-0000000004c1"
	unitAgent   = "01999999-0000-7000-8000-0000000004a1"
)

// countingEngager counts engages; it must never be reached here.
type countingEngager struct{ calls int }

func (c *countingEngager) Engage(context.Context, kill.EngageInput) (kill.KillRecord, bool, error) {
	c.calls++
	return kill.KillRecord{}, false, errors.New("engaged")
}

// TestSponsorKillsUnconfigured (F26): without the kill service nothing is claimed and no database is
// touched (the agents service has none: a call would be ErrUnavailable); an engage without it, or
// without the agents service, is unavailable; malformed arguments are refused before anything.
func TestSponsorKillsUnconfigured(t *testing.T) {
	ctx := context.Background()
	a := NewWorkflowActivities(nil, WithAgents(agent.NewService(nil)))
	kills, err := a.ClaimSponsorKills(ctx, unitTenant)
	if err != nil || len(kills) != 0 {
		t.Fatalf("ClaimSponsorKills without the kill service = %v %v, want nothing", kills, err)
	}
	if err := a.EngageSponsorKill(ctx, unitTenant, unitAgent, unitCascade); !errors.Is(err, errUnavailable) {
		t.Fatalf("EngageSponsorKill without the kill service = %v", err)
	}
	engager := &countingEngager{}
	noAgents := NewWorkflowActivities(nil, WithKills(engager))
	if _, err := noAgents.ClaimSponsorKills(ctx, unitTenant); !errors.Is(err, errUnavailable) {
		t.Fatalf("ClaimSponsorKills without the agents service = %v", err)
	}
	if err := noAgents.EngageSponsorKill(ctx, unitTenant, unitAgent, unitCascade); !errors.Is(err, errUnavailable) {
		t.Fatalf("EngageSponsorKill without the agents service = %v", err)
	}
	configured := NewWorkflowActivities(nil, WithAgents(agent.NewService(nil)), WithKills(engager))
	if _, err := configured.ClaimSponsorKills(ctx, "nope"); !errors.Is(err, ErrInvalidRequest) {
		t.Fatalf("malformed tenant = %v", err)
	}
	for _, args := range [][3]string{{"nope", unitAgent, unitCascade}, {unitTenant, "nope", unitCascade}, {unitTenant, unitAgent, "nope"}} {
		if err := configured.EngageSponsorKill(ctx, args[0], args[1], args[2]); !errors.Is(err, ErrInvalidRequest) {
			t.Fatalf("malformed %v = %v", args, err)
		}
	}
	// A configured engage reaches the agents service first (its attempt stamp): with no database it
	// fails there, and the kill service is never called.
	if err := configured.EngageSponsorKill(ctx, unitTenant, unitAgent, unitCascade); err == nil {
		t.Fatal("an engage with no database succeeded")
	}
	if engager.calls != 0 {
		t.Fatalf("the kill service was called %d times", engager.calls)
	}
}

// TestSponsorKillReasonIsPublic pins the reason every sponsor kill records and digests: it is audit and event data a
// customer reads, so it carries no internal marker (D-2).
func TestSponsorKillReasonIsPublic(t *testing.T) {
	if SponsorKillReason != "agent sponsor deprovisioned; grace period ended" {
		t.Fatalf("SponsorKillReason = %q", SponsorKillReason)
	}
	if strings.Contains(SponsorKillReason, "(") {
		t.Fatalf("SponsorKillReason holds a parenthesised marker: %q", SponsorKillReason)
	}
}
