package riskcontext

import (
	"context"
	"errors"
	"testing"
	"time"

	platformv1 "github.com/pingalert/agent-guard/gen/go/platform/v1"
	"github.com/pingalert/agent-guard/internal/shared/rbac"
)

// TestRiskContextV2Actions: approving a trust-score or blast-radius
// proposal needs riskcontext.approve, so the agent-owner is refused; rejecting needs
// riskcontext.reject, which the agent-owner holds scoped (: authorize admits it, and decide
// checks coverage once the row is read); proposing, listing and the two reads stay on agent.manage.
// Only RBAC can answer ErrForbidden here (a human principal, a valid key, the pack on, the tenant
// bound): forbidden means exactly that the role holds the action neither tenant-wide nor scoped. An
// admitted role reaches the nil database. The empty role is not an actor (ErrUnauthenticated, before
// RBAC).
func TestRiskContextV2Actions(t *testing.T) {
	const proposal = "01999999-0000-7000-8000-0000000000f1"
	operations := []struct {
		name   string
		action string
		call   func(*Service, context.Context) error
	}{
		{"Approve", rbac.RiskContextApprove, func(s *Service, ctx context.Context) error { _, err := s.Approve(ctx, proposal); return err }},
		{"Reject", rbac.RiskContextReject, func(s *Service, ctx context.Context) error { _, err := s.Reject(ctx, proposal); return err }},
		{"Propose", rbac.AgentManage, func(s *Service, ctx context.Context) error {
			_, err := s.Propose(ctx, ProposalInput{Kind: "trust", Subject: Subject{AgentID: agent1}, Value: 40})
			return err
		}},
		{"ListProposals", rbac.AgentManage, func(s *Service, ctx context.Context) error {
			_, err := s.ListProposals(ctx, ProposalFilter{})
			return err
		}},
		{"AgentTrust", rbac.AgentManage, func(s *Service, ctx context.Context) error { _, err := s.AgentTrust(ctx, agent1); return err }},
		{"ToolBlast", rbac.AgentManage, func(s *Service, ctx context.Context) error { _, err := s.ToolBlast(ctx, tool1, 1); return err }},
	}
	roles := []string{"admin", "operator", "reviewer", "adjudicator", "agent-owner", "auditor", "security-lead", "change-approver",
		"agent", "system", "", "ADMIN"}
	call := func(op func(*Service, context.Context) error, role string) error {
		svc := NewService(nil, WithPack(func(context.Context) bool { return true }), WithClock(func() time.Time { return t0 }))
		c := caller{principal: alice, role: role, key: "risk-key-1", kind: platformv1.PrincipalTypeV1_PRINCIPAL_TYPE_V1_USER, tenant: tenantA}
		return op(svc, c.ctx(t))
	}
	for _, op := range operations {
		for _, role := range roles {
			err := call(op.call, role)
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
	// The ruled reading, by name: the agent-owner cannot approve; its reject passes authorize as a scoped holder
	//; it still proposes.
	for _, tc := range []struct {
		role      string
		op        int
		forbidden bool
	}{{"agent-owner", 0, true}, {"agent-owner", 1, false}, {"agent-owner", 2, false}, {"operator", 0, false}, {"admin", 0, false}} {
		if err := call(operations[tc.op].call, tc.role); errors.Is(err, ErrForbidden) != tc.forbidden {
			t.Errorf("%s as %s: err = %v, want forbidden=%v", operations[tc.op].name, tc.role, err, tc.forbidden)
		}
	}
}
