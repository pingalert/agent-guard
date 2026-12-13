package hitl

import (
	"context"
	"errors"
)

// Activities is the canonical ApprovalRequest state the workflow acts on. The process
// wiring supplies internal/modules/governance/hitl WorkflowActivities (same method set;
// internal/exec may not import internal/modules). Every method is tenant-scoped by the
// tenant the workflow verified against its TenantID search attribute.
type Activities interface {
	// ApprovalState reads the canonical state (StateMissing when the request is not
	// visible in the tenant).
	ApprovalState(ctx context.Context, tenantID, approvalID string) (string, error)
	// ExpireApproval moves pending -> expired (compare-and-set) and returns the resulting
	// canonical state; an already decided request keeps its decision.
	ExpireApproval(ctx context.Context, tenantID, approvalID string) (string, error)
	// ResumeApproval mints the one-shot capability token and resumes the approved call at
	// the Tool Gateway; it returns ResumeResumed or ResumeFailed. It is never retried.
	ResumeApproval(ctx context.Context, tenantID, approvalID string) (string, error)
}

// ErrNoActivities: a plugin without activities cannot be registered.
var ErrNoActivities = errors.New("hitl: workflow activities are required")

// localActivities are the local-activity functions the workflow schedules.
type localActivities struct{ acts Activities }

func (l localActivities) State(ctx context.Context, tenantID, approvalID string) (string, error) {
	return l.acts.ApprovalState(ctx, tenantID, approvalID)
}

func (l localActivities) Expire(ctx context.Context, tenantID, approvalID string) (string, error) {
	return l.acts.ExpireApproval(ctx, tenantID, approvalID)
}

func (l localActivities) Resume(ctx context.Context, tenantID, approvalID string) (string, error) {
	return l.acts.ResumeApproval(ctx, tenantID, approvalID)
}
