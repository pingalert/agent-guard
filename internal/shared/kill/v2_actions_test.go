package kill

import (
	"context"
	"errors"
	"testing"

	"github.com/pingalert/agent-guard/internal/shared/rbac"
)

// TestKillV2Actions (Decided 8): every kill route (engage, list, view, acknowledge,
// re-enable) is ErrForbidden exactly for a role that lacks kill.engage (rbac.matrix.v2: operator
// and admin), and RoleMayEngage, which feeds the session's kill.manage, is the same rule. An
// allowed role reaches validation or the absent database and publisher, never ErrForbidden; the
// empty role is not an actor (ErrUnauthenticated).
func TestKillV2Actions(t *testing.T) {
	scope, scopeID, reason := "tool", "payments.refund.execute", "runaway calls"
	const id = "01999999-0000-7000-8000-0000000000c1"
	operations := []struct {
		name string
		call func(*Service, context.Context) error
	}{
		{"Engage", func(s *Service, ctx context.Context) error {
			_, _, err := s.Engage(ctx, EngageInput{Scope: &scope, ScopeID: &scopeID, Reason: &reason})
			return err
		}},
		{"List", func(s *Service, ctx context.Context) error { _, err := s.List(ctx, ListFilter{}); return err }},
		{"View", func(s *Service, ctx context.Context) error { _, err := s.View(ctx, id); return err }},
		{"Acknowledge", func(s *Service, ctx context.Context) error { _, err := s.Acknowledge(ctx, id); return err }},
		{"Reenable", func(s *Service, ctx context.Context) error {
			_, _, err := s.Reenable(ctx, id, ReenableInput{Scope: &scope, ScopeID: &scopeID, Evidence: &reason})
			return err
		}},
	}
	roles := []string{"admin", "operator", "reviewer", "adjudicator", "agent-owner", "auditor", "security-lead", "change-approver",
		"agent", "system", "", "ADMIN"}
	for _, role := range roles {
		if RoleMayEngage(role) != rbac.Allowed(role, rbac.KillEngage) {
			t.Errorf("RoleMayEngage(%q) = %v, rbac kill.engage = %v", role, RoleMayEngage(role), rbac.Allowed(role, rbac.KillEngage))
		}
		for _, op := range operations {
			err := op.call(NewService(nil, nil), actorCtx(t, tenantA, role))
			if role == "" {
				if !errors.Is(err, ErrUnauthenticated) {
					t.Errorf("%s with no role: err = %v, want ErrUnauthenticated", op.name, err)
				}
				continue
			}
			if forbidden := errors.Is(err, ErrForbidden); forbidden != !rbac.Allowed(role, rbac.KillEngage) {
				t.Errorf("%s as %q: err = %v; forbidden=%v, want forbidden exactly without kill.engage", op.name, role, err, forbidden)
			}
			if err == nil {
				t.Errorf("%s as %q: no error without a database", op.name, role)
			}
		}
	}
	for role, want := range map[string]bool{"admin": true, "operator": true, "agent-owner": false, "auditor": false} {
		if RoleMayEngage(role) != want {
			t.Errorf("RoleMayEngage(%s) = %v, want %v", role, RoleMayEngage(role), want)
		}
	}
}
