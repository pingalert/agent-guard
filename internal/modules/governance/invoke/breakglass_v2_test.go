package invoke

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/pingalert/agent-guard/internal/modules/governance/agent"
	"github.com/pingalert/agent-guard/internal/shared/rbac"
)

// TestBreakGlassV2Action (Decided 13): the break-glass start needs agent.manage and
// approval.decide (v1's holders, admin and operator); the agent-owner, the auditor and the reviewer
// are refused before anything is validated or written. Admin and operator pass the RBAC check and
// then fail on the invalid (empty) reason.
func TestBreakGlassV2Action(t *testing.T) {
	now := time.Date(2026, 11, 29, 12, 0, 0, 0, time.UTC)
	glass := BreakGlass{Reason: "", ExpiresAt: now.Add(time.Hour)}
	for _, role := range []string{"admin", "operator", "reviewer", "adjudicator", "agent-owner", "auditor", "security-lead", "change-approver",
		"agent", "system", "", "ADMIN"} {
		in := agent.StartGuardInput{Actor: agent.Actor{PrincipalID: "01999999-0000-7000-8000-0000000000a1", Role: role}}
		err := (&Gate{}).breakGlass(context.Background(), nil, in, glass, now)
		allowed := rbac.Allowed(role, rbac.AgentManage) && rbac.Allowed(role, rbac.ApprovalDecide)
		if errors.Is(err, agent.ErrForbidden) == allowed {
			t.Errorf("breakGlass as %q: err = %v (allowed %v)", role, err, allowed)
		}
		if allowed && !errors.Is(err, agent.ErrInvalid) {
			t.Errorf("breakGlass as %q: err = %v, want agent.ErrInvalid after the RBAC check", role, err)
		}
	}
	for _, role := range []string{"agent-owner", "auditor", "reviewer"} {
		in := agent.StartGuardInput{Actor: agent.Actor{PrincipalID: "01999999-0000-7000-8000-0000000000a1", Role: role}}
		if err := (&Gate{}).breakGlass(context.Background(), nil, in, glass, now); !errors.Is(err, agent.ErrForbidden) {
			t.Errorf("breakGlass as %s: err = %v, want agent.ErrForbidden", role, err)
		}
	}
}
