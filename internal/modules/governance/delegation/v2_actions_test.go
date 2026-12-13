package delegation

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/pingalert/agent-guard/internal/shared/rbac"
)

// TestDelegationV2Actions: creating a delegation needs
// delegation.grant, so the agent-owner is refused; revoking needs delegation.revoke, which the
// agent-owner holds scoped (: authorize admits it, and Revoke checks binding.Covers once the
// row is read); getting and listing stay on agent.manage. Only RBAC can answer ErrForbidden here (a
// human principal, a valid key, the pack on, the tenant bound): forbidden means exactly that the role
// holds the action neither tenant-wide nor scoped. An admitted role reaches validation or the nil
// database. The empty role is not an actor (ErrUnauthenticated, before RBAC).
func TestDelegationV2Actions(t *testing.T) {
	expires := time.Date(2026, 10, 29, 0, 0, 0, 0, time.UTC)
	agent, sponsor, grantor := unitAgent, unitSponsor, unitActor
	create := CreateInput{GrantorPrincipalID: &grantor, GranteePrincipalID: &agent, Capabilities: &[]string{"github.pr.merge"},
		Environments: &[]string{"staging"}, ExpiresAt: &expires, SponsorPrincipalID: &sponsor}
	operations := []struct {
		name   string
		action string
		call   func(*Service, context.Context) error
	}{
		{"Create", rbac.DelegationGrant, func(s *Service, ctx context.Context) error { _, err := s.Create(ctx, create); return err }},
		{"Revoke", rbac.DelegationRevoke, func(s *Service, ctx context.Context) error { _, err := s.Revoke(ctx, unitAgent); return err }},
		{"Get", rbac.AgentManage, func(s *Service, ctx context.Context) error { _, err := s.Get(ctx, unitAgent); return err }},
		{"List", rbac.AgentManage, func(s *Service, ctx context.Context) error { _, err := s.List(ctx); return err }},
	}
	roles := []string{"admin", "operator", "reviewer", "adjudicator", "agent-owner", "auditor", "security-lead", "change-approver",
		"agent", "system", "", "ADMIN"}
	for _, op := range operations {
		for _, role := range roles {
			svc := NewService(nil, WithPack(func(context.Context) bool { return true }), WithSponsors(fixedSponsors{unitAgent: unitSponsor}),
				WithClock(fixedClock))
			err := op.call(svc, unitCtx(t, role, "delegation-key-1"))
			if role == "" {
				if !errors.Is(err, ErrUnauthenticated) {
					t.Errorf("%s with no role: err = %v, want ErrUnauthenticated", op.name, err)
				}
				continue
			}
			if forbidden := errors.Is(err, ErrForbidden); forbidden != (!rbac.Allowed(role, op.action) && !rbac.AllowedScoped(role, op.action)) {
				t.Errorf("%s as %q: err = %v; forbidden=%v, want forbidden exactly without %s, tenant-wide or scoped", op.name, role, err, forbidden, op.action)
			}
			if err == nil {
				t.Errorf("%s as %q: no error without a database", op.name, role)
			}
		}
	}
	// The ruled reading, by name: the agent-owner cannot grant, and its revoke passes authorize as a scoped
	// holder; coverage is checked once the row is read.
	svc := NewService(nil, WithPack(func(context.Context) bool { return true }), WithSponsors(fixedSponsors{}), WithClock(fixedClock))
	if _, err := svc.Create(unitCtx(t, "agent-owner", "k-owner-1"), create); !errors.Is(err, ErrForbidden) {
		t.Errorf("agent-owner Create: err = %v, want ErrForbidden", err)
	}
	if _, err := svc.Revoke(unitCtx(t, "agent-owner", "k-owner-2"), unitAgent); errors.Is(err, ErrForbidden) {
		t.Errorf("agent-owner Revoke: err = %v, want it admitted past RBAC", err)
	}
	for _, role := range []string{"operator", "admin"} {
		if _, err := svc.Create(unitCtx(t, role, "k-"+role), create); errors.Is(err, ErrForbidden) {
			t.Errorf("%s Create: err = %v, want it admitted past RBAC", role, err)
		}
	}
}
