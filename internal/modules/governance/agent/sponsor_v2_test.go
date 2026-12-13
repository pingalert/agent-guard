package agent

import (
	"errors"
	"testing"

	"github.com/pingalert/agent-guard/internal/shared/rbac"
)

// TestAgentSponsorV2Action: re-sponsoring and the sponsor grace need
// agent.sponsor, which only admin holds in rbac.matrix.v2; sponsorAdmin is exactly that check, and
// SetSponsorPolicy refuses the operator and the agent-owner (who hold agent.manage) before
// validation or the database.
func TestAgentSponsorV2Action(t *testing.T) {
	for _, role := range []string{"admin", "operator", "reviewer", "adjudicator", "agent-owner", "auditor", "security-lead", "change-approver",
		"agent", "system", "", "ADMIN"} {
		if sponsorAdmin(role) != rbac.Allowed(role, rbac.AgentSponsor) {
			t.Errorf("sponsorAdmin(%q) = %v, rbac agent.sponsor = %v", role, sponsorAdmin(role), rbac.Allowed(role, rbac.AgentSponsor))
		}
	}
	svc := unitService(t, true)
	for role, forbidden := range map[string]bool{"operator": true, "agent-owner": true, "admin": false} {
		before := touchedDB.Load()
		_, err := svc.SetSponsorPolicy(unitContext(t, role), SponsorPolicyInput{GraceHours: intPtr(24)})
		if errors.Is(err, ErrForbidden) != forbidden {
			t.Errorf("SetSponsorPolicy as %s: err = %v, want forbidden=%v", role, err, forbidden)
		}
		if forbidden && touchedDB.Load() != before {
			t.Errorf("SetSponsorPolicy as %s reached the database", role)
		}
	}
}
