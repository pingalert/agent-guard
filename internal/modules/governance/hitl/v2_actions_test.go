package hitl

import (
	"context"
	"errors"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/pingalert/agent-guard/internal/shared/rbac"
)

// v2Roles is the role table of the behaviour tests: the eight roles of rbac.matrix.v2 plus
// strings that are not a role.
var v2Roles = []string{"admin", "operator", "reviewer", "adjudicator", "agent-owner", "auditor", "security-lead", "change-approver",
	"agent", "system", "", "ADMIN"}

// TestHITLV2Actions: approving and co-approving need approval.decide,
// so the agent-owner is refused there; denying needs approval.deny, which the agent-owner holds scoped
// (authorize admits it, and decideHTTP checks binding.Covers once the row is read); filing as
// a person and every read stay on agent.manage. Each call is built so that only RBAC can answer
// ErrForbidden: a human principal, a valid key, the pack on and the tenant bound. Forbidden means
// exactly that the role holds the action neither tenant-wide nor scoped. An admitted role reaches the
// nil database or validation, never ErrForbidden, and nothing is written. The empty role is not an
// actor at all (ErrUnauthenticated, before RBAC).
func TestHITLV2Actions(t *testing.T) {
	var create CreateInput
	if err := decode(httptest.NewRequest("POST", "/v1/approvals", strings.NewReader(encode(t, validCreate(t)))), &create); err != nil {
		t.Fatal(err)
	}
	operations := []struct {
		name   string
		action string
		call   func(*Service, context.Context) error
	}{
		{"Approve", rbac.ApprovalDecide, func(s *Service, ctx context.Context) error { _, err := s.Approve(ctx, unitApprovalID); return err }},
		{"ApproveWithReason", rbac.ApprovalDecide, func(s *Service, ctx context.Context) error {
			_, err := s.ApproveWithReason(ctx, unitApprovalID, "looks right")
			return err
		}},
		{"CoApprove", rbac.ApprovalDecide, func(s *Service, ctx context.Context) error { _, err := s.CoApprove(ctx, unitApprovalID); return err }},
		{"Deny", rbac.ApprovalDeny, func(s *Service, ctx context.Context) error { _, err := s.Deny(ctx, unitApprovalID); return err }},
		{"DenyWithReason", rbac.ApprovalDeny, func(s *Service, ctx context.Context) error {
			_, err := s.DenyWithReason(ctx, unitApprovalID, "not today")
			return err
		}},
		{"Create", rbac.AgentManage, func(s *Service, ctx context.Context) error { _, err := s.Create(ctx, create); return err }},
		{"Get", rbac.AgentManage, func(s *Service, ctx context.Context) error { _, err := s.Get(ctx, unitApprovalID); return err }},
		{"List", rbac.AgentManage, func(s *Service, ctx context.Context) error { _, err := s.List(ctx, ""); return err }},
		{"Arguments", rbac.AgentManage, func(s *Service, ctx context.Context) error {
			_, err := s.Arguments(ctx, unitApprovalID, "")
			return err
		}},
		{"Result", rbac.AgentManage, func(s *Service, ctx context.Context) error { _, err := s.Result(ctx, unitApprovalID, ""); return err }},
	}
	for _, op := range operations {
		for _, role := range v2Roles {
			workflows, objects := &nopWorkflows{}, &nopObjects{}
			svc := NewService(nil, WithPack(func(context.Context) bool { return true }), WithWorkflows(workflows), WithObjects(objects))
			err := op.call(svc, unitCtx(t, unitTenant, unitRequester, role, "human-key-1"))
			if role == "" {
				if !errors.Is(err, ErrUnauthenticated) {
					t.Errorf("%s with no role: err = %v, want ErrUnauthenticated", op.name, err)
				}
			} else if forbidden := errors.Is(err, ErrForbidden); forbidden != (!rbac.Allowed(role, op.action) && !rbac.AllowedScoped(role, op.action)) {
				t.Errorf("%s as %q: err = %v; forbidden=%v, want forbidden exactly without %s, tenant-wide or scoped", op.name, role, err, forbidden, op.action)
			}
			if err == nil {
				t.Errorf("%s as %q: no error without a database", op.name, role)
			}
			if workflows.starts+workflows.signals+objects.puts != 0 {
				t.Errorf("%s as %q: a refused or database-less call had an effect", op.name, role)
			}
		}
	}
	// The ruled reading, spelled out: the agent-owner's deny passes authorize as a scoped
	// holder and reaches the nil database; coverage is checked once the row is read.
	for _, tc := range []struct {
		role, op  string
		forbidden bool
	}{
		{"agent-owner", "Approve", true}, {"agent-owner", "ApproveWithReason", true}, {"agent-owner", "CoApprove", true},
		{"agent-owner", "Deny", false}, {"agent-owner", "DenyWithReason", false}, {"agent-owner", "Create", false},
		{"operator", "Approve", false}, {"operator", "CoApprove", false}, {"admin", "Approve", false}, {"admin", "CoApprove", false},
	} {
		for _, op := range operations {
			if op.name != tc.op {
				continue
			}
			svc := NewService(nil, WithPack(func(context.Context) bool { return true }), WithWorkflows(&nopWorkflows{}), WithObjects(&nopObjects{}))
			if err := op.call(svc, unitCtx(t, unitTenant, unitRequester, tc.role, "human-key-1")); errors.Is(err, ErrForbidden) != tc.forbidden {
				t.Errorf("%s as %s: err = %v, want forbidden=%v", tc.op, tc.role, err, tc.forbidden)
			}
		}
	}
}
