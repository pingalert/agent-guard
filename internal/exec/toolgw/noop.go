package toolgw

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"

	platformv1 "github.com/pingalert/agent-guard/gen/go/platform/v1"
)

// Defaults installed until a later task registers its hook (see register.go).

// ErrNoLiveExecutor is returned by the in-process stub for a non-dry-run call: v0 ships
// no real tool integration, so live execution needs a registered Executor (503).
var ErrNoLiveExecutor = errors.New("toolgw: no live executor registered")

// InprocStub is the default Executor. It performs no side effect: a dry run returns a
// deterministic description of what would execute, and a live call is refused.
type InprocStub struct{}

// DryRunOutput is the stub's deterministic dry-run result.
type DryRunOutput struct {
	Mode            string `json:"mode"`
	Capability      string `json:"capability"`
	ToolVersion     int    `json:"tool_version"`
	Environment     string `json:"environment"`
	ArgumentsSHA256 string `json:"arguments_sha256"`
	WouldExecute    bool   `json:"would_execute"`
}

func (InprocStub) Execute(_ context.Context, call Call) (Result, error) {
	if !call.DryRun {
		return Result{}, ErrNoLiveExecutor
	}
	sum := sha256.Sum256(call.Arguments)
	raw, err := json.Marshal(DryRunOutput{
		Mode: "dry_run", Capability: call.Capability, ToolVersion: call.ToolVersion,
		Environment: call.Environment, ArgumentsSHA256: hex.EncodeToString(sum[:]), WouldExecute: true,
	})
	if err != nil {
		return Result{}, err
	}
	return Result{Output: raw}, nil
}

type allowObserve struct{}

func (allowObserve) AllowPrivileged(context.Context, Call) (bool, error) { return true, nil }

type notKilled struct{}

func (notKilled) Denied(context.Context, Call) (bool, error) { return false, nil }

// ErrLimiterNotConfigured is the deny-closed limiter default: with
// agp.tools on, no quota guard means no execution (503).
var ErrLimiterNotConfigured = errors.New("toolgw: rate limiter not configured")

type denyClosedLimiter struct{}

func (denyClosedLimiter) Allow(context.Context, *platformv1.ActionEnvelopeV1) error {
	return ErrLimiterNotConfigured
}

// resetHooks restores every default. Tests use it; production never unregisters.
func resetHooks() {
	registry.Lock()
	defer registry.Unlock()
	registry.executor, registry.observe, registry.kill, registry.limiter = nil, nil, nil, nil
}
