package toolgw

import (
	"context"
	"encoding/json"
	"errors"
	"sync"

	platformv1 "github.com/pingalert/agent-guard/gen/go/platform/v1"
	"github.com/pingalert/agent-guard/internal/adapters/secrets"
)

// Extension SPI. Later tasks plug in through register.go only:
//
//   - implements Executor (internal/exec/toolgw/webhook/register.go);
//   - implements ObserveGate (internal/exec/toolgw/observe/register.go);
//   - implements KillPoller (internal/exec/toolgw/kill_register.go);
//   - owns LimiterGuard (internal/exec/toolgw/limit_register.go).
//
// Every hook runs after OPA returned allow and before Executor.Execute, except the
// limiter, which runs before identity binding and capability lookup (: before any decision
// row of the call is written), and the kill poller, which runs right after argument
// validation, before the run taint and OPA, and again after the hybrid guard, before the
// observe gate. A hook error fails closed: the executor is never reached.

// Call is the tool invocation handed to the hooks. The kill poller gets it before OPA and
// before the delegation checker proves the chain; every other hook gets it after OPA
// allow. It is built only after authn, capability lookup and argument validation succeeded.
// Arguments were validated against the pinned ToolVersion JSON schema.
type Call struct {
	TenantID       string
	ActionID       string
	RequestID      string
	Capability     string
	ToolVersion    int
	BaseRisk       string
	Reversibility  string
	Environment    string
	IdempotencyKey string
	Arguments      json.RawMessage
	DryRun         bool

	// Kill-switch subject fields (additive), carried verbatim from the
	// already-validated envelope: AgentID is the principal id of an agent principal
	// (empty otherwise), AgentVersionID the UUIDv7 "agent_version_id" envelope label
	// (empty when absent or malformed), Purpose the envelope purpose.
	AgentID        string
	AgentVersionID string
	Purpose        string
	// DelegationChain (additive) is the id of every delegation_chain link of the
	// validated envelope, root first (UUIDv7 each). The kill hook denies the call when any link
	// is a killed agent.
	DelegationChain []string
	// Upstream (additive) is the upstream MCP definition the version pins; the zero value when no server
	// serves it. An executor that serves it calls the server only while the server lists that definition.
	Upstream UpstreamTool
	// OutputSchema (additive) is the version's approved output_schema (Capability.OutputSchema), nil when
	// none was approved. The webhook executor checks a webhook tool's result against it when its setting is on.
	OutputSchema json.RawMessage

	secrets *secretBinder
}

// Secret resolves a named credential through the P0 SecretProvider for this call only.
// Every resolved value is remembered and scrubbed from the model-visible response, the
// audit record and the logs, so an executor may never leak it by echoing it back.
func (c Call) Secret(ctx context.Context, name string) ([]byte, error) {
	if c.secrets == nil {
		return nil, ErrSecretUnavailable
	}
	return c.secrets.get(ctx, name)
}

// Conceal remembers value, a credential the executor obtained for this call itself (: a token its
// credential broker minted), so the gateway scrubs it from the model-visible response exactly as a value
// Secret resolved. It is false outside a gateway call (no binder) and for an empty value: the executor must
// then not use the value.
func (c Call) Conceal(value []byte) bool {
	if c.secrets == nil || len(value) == 0 {
		return false
	}
	c.secrets.remember(value)
	return true
}

// Result is what an executor returns. Output is untrusted: it is sanitized and scanned
// before anything model-visible is produced from it.
type Result struct {
	Output json.RawMessage
}

// Executor performs a live tool call. It is reached only after OPA allow, the kill check,
// the observe gate and the pre-execute audit row. Dry runs never reach a registered
// executor: they always run on the in-process stub in noop.go, which is also the default.
type Executor interface {
	Execute(ctx context.Context, call Call) (Result, error)
}

// CredentialPlanner is an Executor that brokers the downstream credential of each live call. The
// gateway asks it right before a live call's allowed row is written which credential mode the call will use
// (decisionlog.CredentialModeTokenExchange, CredentialModeDynamicSecret or CredentialModeStatic), and that row
// and every later row of the call record it, with standing for the static mode. An error, or a mode outside
// that set, fails the call closed (503) before its allowed row: nothing is reserved or executed. An executor
// that does not implement it (the in-process stub) brokers nothing, and its rows record no mode.
type CredentialPlanner interface {
	CredentialMode(ctx context.Context, call Call) (string, error)
}

// ObserveGate may veto a privileged call. false denies (403); an error
// fails closed (503). The default allows.
type ObserveGate interface {
	AllowPrivileged(ctx context.Context, call Call) (bool, error)
}

// KillPoller reports whether a kill switch denies the call. true denies
// (403, reason kill_switch); true with a *DeniedError denies with that error's reason (:
// killed_upstream;: version_unproven); any other error, or a *DeniedError with false, fails closed (503). The
// default is not-denied. It runs right after argument validation, before the run taint, OPA and
// every P4, P6 and hybrid guard, so the Call's delegation chain is the envelope's, not
// yet proven by the delegation checker. It runs again after the hybrid guard, before the observe
// gate (the re-check), so a kill seen while the call was in the later gates still stops it.
type KillPoller interface {
	Denied(ctx context.Context, call Call) (bool, error)
}

// LimiterGuard (additive, owned by) enforces the per-tenant gateway quota
// before identity binding and capability lookup (before any decision row of the call),
// and so before execute. A *RateLimitedError denies with 429; any
// other error fails closed (503). With agp.tools on and no limiter registered the
// default refuses every call (deny-closed).
type LimiterGuard interface {
	Allow(ctx context.Context, envelope *platformv1.ActionEnvelopeV1) error
}

// secretBinder resolves secrets for one call and remembers every value it handed out.
type secretBinder struct {
	provider secrets.SecretProvider
	mu       sync.Mutex
	values   [][]byte
}

func (b *secretBinder) get(ctx context.Context, name string) ([]byte, error) {
	if b.provider == nil {
		return nil, ErrSecretUnavailable
	}
	value, err := b.provider.Get(ctx, name)
	if err != nil || len(value) == 0 {
		return nil, ErrSecretUnavailable
	}
	b.mu.Lock()
	b.values = append(b.values, append([]byte(nil), value...))
	b.mu.Unlock()
	return value, nil
}

// remember keeps one more value to scrub (Call.Conceal).
func (b *secretBinder) remember(value []byte) {
	b.mu.Lock()
	b.values = append(b.values, append([]byte(nil), value...))
	b.mu.Unlock()
}

func (b *secretBinder) resolved() [][]byte {
	if b == nil {
		return nil
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	return append([][]byte(nil), b.values...)
}

// ErrSecretUnavailable is returned by Call.Secret when no provider is configured or the
// named secret is missing. Executors should surface it; the gateway maps it to 503.
var ErrSecretUnavailable = errors.New("toolgw: secret unavailable")
