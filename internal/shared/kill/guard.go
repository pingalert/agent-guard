package kill

import (
	"context"
	"errors"

	"github.com/pingalert/agent-guard/internal/shared/tenancy"
)

// the shared kill guard. Every enforcement point checks the kill switch first, through one
// Guard, and refuses a killed subject with the same reason and kill id: the Tool Gateway today
// (internal/exec/toolgw, kill_register.go); the model gateway, the context firewall, PeerCall
// creation, run start and resume, and HITL create and resume.

// The reasons a Guard refuses with. A point maps a refusal to 403 with the reason and records the kill
// id where it records decisions.
const (
	// ReasonKillSwitch: a live kill names the subject itself (any scope), or the subject lacks the field
	// a live kill's scope needs.
	ReasonKillSwitch = "kill_switch"
	// ReasonKilledUpstream: a link of the subject's delegation chain is a killed agent.
	ReasonKilledUpstream = "killed_upstream"
	// ReasonVersionUnproven: a live agent_version kill names a version of the calling agent and the
	// subject's version is not proven.
	ReasonVersionUnproven = "version_unproven"
	// ReasonTenantSuspended: the subject's tenant is not active (suspended or offboarding): its lifecycle
	// entry decided (lifecycle.go) and no kill of the tenant applies.
	ReasonTenantSuspended = "tenant_suspended"
)

var (
	// ErrKilled matches every *DeniedError (errors.Is).
	ErrKilled = errors.New("kill: denied by the kill switch")
	// ErrGuardUnavailable: the guard could not decide (no tenant bound to the context, a subject of
	// another tenant, no fresh verified snapshot, no checker). The point must refuse (503) and run
	// nothing.
	ErrGuardUnavailable = errors.New("kill: guard cannot decide")
)

// DeniedError is a Guard refusal: Reason is one of the Reason constants, KillID the live kill that
// decided and Scope its scope. KillID is empty only for the deny of a snapshot of another tenant,
// which no kill decides.
type DeniedError struct {
	Reason string
	KillID string
	Scope  Scope
}

func (e *DeniedError) Error() string        { return "kill: denied: " + e.Reason }
func (e *DeniedError) Is(target error) bool { return target == ErrKilled }

// Checker decides one subject against the live kills of its tenant. *Poller is the gateway's checker
// (the signed snapshot over Valkey and the file fallback); adds control-api's. An error means
// no decision: the Guard refuses. A Checker decides only against the live kills of subject.TenantID
// (it never reads another tenant's records or snapshot) and returns an error, never a no-kill
// Decision, when it cannot read verified, current kills for that tenant.
type Checker interface {
	Check(ctx context.Context, subject Subject) (Decision, error)
}

var _ Checker = (*Poller)(nil)

// Guard is the shared kill check. It is safe for concurrent use.
type Guard struct {
	checker Checker
}

// NewGuard wraps a Checker. A nil checker is refused.
func NewGuard(checker Checker) (*Guard, error) {
	if checker == nil {
		return nil, errors.New("kill: guard needs a checker")
	}
	return &Guard{checker: checker}, nil
}

// Check decides subject for the tenant bound to ctx. It returns nil when no live kill applies, a
// *DeniedError (errors.Is ErrKilled) naming the reason and the kill when one does, and
// ErrGuardUnavailable when it cannot decide: no tenant bound to ctx, a subject of another tenant, a
// nil guard, or any checker error. Both refusals fail closed; only nil lets the point go on.
func (g *Guard) Check(ctx context.Context, subject Subject) error {
	scope, ok := tenancy.FromContext(ctx)
	if g == nil || g.checker == nil || !ok || subject.TenantID == "" || scope.TenantID != subject.TenantID {
		return ErrGuardUnavailable
	}
	decision, err := g.checker.Check(ctx, subject)
	if err != nil {
		return ErrGuardUnavailable
	}
	if !decision.Denied {
		return nil
	}
	return &DeniedError{Reason: reasonOf(decision), KillID: decision.KillID, Scope: decision.Scope}
}

// reasonOf names a deny: a killed link of the chain, an unproven version, or the subject itself.
func reasonOf(d Decision) string {
	switch {
	case d.Upstream:
		return ReasonKilledUpstream
	case d.Unproven:
		return ReasonVersionUnproven
	case d.Suspended:
		return ReasonTenantSuspended
	default:
		return ReasonKillSwitch
	}
}
