package agent

import (
	"context"
	"database/sql"
	"errors"

	"github.com/pingalert/agent-guard/internal/shared/types"
)

// StartGuardInput is what a run-start guard sees. It is built by StartRun after the caller is
// authorized, the input validated, and the agent and version resolved inside the caller's
// tenant, so a guard never reveals whether a foreign or missing version exists.
type StartGuardInput struct {
	TenantID       types.TenantID
	AgentID        types.AgentID
	AgentVersionID types.AgentVersionID
	Purpose        string
	Environment    string
	Actor          Actor
}

// StartGuard runs inside StartRun's tenant-bound transaction, before the run row, its audit
// record or its event is written. A non-nil error aborts the start and nothing is committed;
// tx may be used to append audit records that must commit atomically with the run.
// Errors are mapped onto this package's sentinels; anything else is ErrUnavailable.
type StartGuard func(ctx context.Context, tx *sql.Tx, in StartGuardInput) error

// WithStartGuard adds a guard that every run start passes, whichever route or caller starts
// the run. Guards run in registration order; a nil guard is ignored. An
// idempotent replay of an already started run returns that run without re-running guards,
// because it starts nothing.
func WithStartGuard(guard StartGuard) Option {
	return func(s *Service) {
		if guard != nil {
			s.guards = append(s.guards, guard)
		}
	}
}

// ActorFromContext returns the verified Actor that WithActor placed on ctx, if it is valid.
func ActorFromContext(ctx context.Context) (Actor, bool) {
	return actorFrom(ctx)
}

// RunStartHook runs once for each run StartRun creates, inside its transaction after the run,
// its audit row and its event are written and before commit (never on an idempotent replay,
// which creates nothing). A non-nil error aborts the start and nothing is committed; it is
// mapped like a guard error. uses it to start the run's taint
// (taint.RunStore.Start) exactly once at run creation.
type RunStartHook func(ctx context.Context, run AgentRun) error

// WithRunStartHook adds a hook that runs for every created run, whichever route starts it.
// Hooks run in registration order; a nil hook is ignored.
func WithRunStartHook(hook RunStartHook) Option {
	return func(s *Service) {
		if hook != nil {
			s.hooks = append(s.hooks, hook)
		}
	}
}

func (s *Service) runStarted(ctx context.Context, run AgentRun) error {
	for _, hook := range s.hooks {
		if err := hook(ctx, run); err != nil {
			return guardErr(err)
		}
	}
	return nil
}

func (s *Service) guardStart(ctx context.Context, tx *sql.Tx, in StartGuardInput) error {
	for _, guard := range s.guards {
		if err := guard(ctx, tx, in); err != nil {
			return guardErr(err)
		}
	}
	return nil
}

// guardErr keeps a guard's sentinel (and its wrapped detail) and fails closed on anything else.
func guardErr(err error) error {
	for _, known := range []error{ErrInvalid, ErrUnauthenticated, ErrForbidden, ErrNotFound, ErrConflict, ErrPrecondition, ErrUnavailable} {
		if errors.Is(err, known) {
			return err
		}
	}
	return ErrUnavailable
}
