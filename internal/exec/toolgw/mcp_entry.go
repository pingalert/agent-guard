package toolgw

import (
	"context"
	"errors"
	"net/http"
	"reflect"

	platformv1 "github.com/pingalert/agent-guard/gen/go/platform/v1"
	"github.com/pingalert/agent-guard/internal/shared/policy"
	"github.com/pingalert/agent-guard/internal/shared/types"
)

// the MCP endpoint (internal/exec/toolgw/mcp) is a translator in front of this gateway, never
// a second pipeline. It authenticates the request once, here, with the gateway's own authenticator, and hands every
// tools/call to Gateway.ServeHTTP as an invoke body on the same request context. The gateway's authn stage then
// reuses that one verification instead of verifying the credential again: a DPoP proof or a single-use JWT
// is consumed once, and the identity the IdentityGate re-checks is the one verified at the door. Every
// later stage (pack, limiter, identity binding, capability, kill, run token, run taint, guardrail, policy, P4, P6,
// hybrid, observe, execute, sanitize, audit) runs on the call exactly as on POST /v1/tool-gateway/invoke.

// MCPMethodLabel is the envelope label that carries the Mcp-Method header of a call made through the MCP endpoint
//: the first gate reads it as input.labels.mcp_method. Only a request that entered through
// AuthenticateMCP may carry it; an invoke body that sets it is refused 400 (parseInvocation).
const MCPMethodLabel = "mcp_method"

type mcpEntryKey struct{}

// mcpEntry is the one verification of a request that entered through the MCP endpoint.
type mcpEntry struct {
	auth    policy.Authenticator
	trusted policy.TrustedContext
}

// AuthenticateMCP verifies r's credential with auth, exactly as the gateway's authn stage does, and returns r with
// the result kept in its context. Gateway.ServeHTTP on that request, or on a clone of it, reuses the result when
// the gateway's authenticator is auth; any other authenticator verifies again.
func AuthenticateMCP(r *http.Request, auth policy.Authenticator) (*http.Request, *policy.TrustedContext, error) {
	if r == nil {
		return nil, nil, ErrUnauthenticated
	}
	trusted, err := verifyCaller(r, auth)
	if err != nil {
		return nil, nil, err
	}
	entry := &mcpEntry{auth: auth, trusted: *trusted}
	return r.WithContext(context.WithValue(r.Context(), mcpEntryKey{}, entry)), trusted, nil
}

// mcpEntered returns the verification AuthenticateMCP kept in ctx, when it was made with auth.
func mcpEntered(ctx context.Context, auth policy.Authenticator) (*policy.TrustedContext, bool) {
	entry, _ := ctx.Value(mcpEntryKey{}).(*mcpEntry)
	if entry == nil || !sameAuthenticator(entry.auth, auth) {
		return nil, false
	}
	trusted := entry.trusted
	return &trusted, true
}

// viaMCP reports whether the request entered through the MCP endpoint.
func viaMCP(ctx context.Context) bool {
	entry, _ := ctx.Value(mcpEntryKey{}).(*mcpEntry)
	return entry != nil
}

// sameAuthenticator reports whether a and b are the same authenticator: one dynamic type, comparable values and
// equal values. An authenticator whose value cannot be compared (a type holding a slice, or an interface field
// holding one) is never the same, so the gateway verifies again; the comparison never panics.
func sameAuthenticator(a, b policy.Authenticator) bool {
	if a == nil || b == nil {
		return false
	}
	ta := reflect.TypeOf(a)
	return ta == reflect.TypeOf(b) && reflect.ValueOf(a).Comparable() && reflect.ValueOf(b).Comparable() && a == b
}

// ValidIdempotencyKey reports whether key passes the invoke route's own idempotency-key checks: the pattern the
// outbox and audit accept and the credential-leak check (parseInvocation). The MCP endpoint refuses a client key
// that fails them before the gateway runs.
func ValidIdempotencyKey(key string) bool {
	return idempotencyKey.MatchString(key) && !keyLeak.MatchString(key)
}

// LimitMCP debits one call of the gateway quota of the tenant bound to ctx, through the limiter the gateway uses,
// for an MCP request that does not reach the gateway (tools/list). A measured denial is a *RateLimitedError; any
// other failure, the deny-closed default included, is ErrDependency.
func LimitMCP(ctx context.Context) error {
	requestID, err := types.NewUUIDv7()
	if err != nil {
		return ErrDependency
	}
	err = current().limiter.Allow(context.WithValue(ctx, requestIDKey{}, requestID), &platformv1.ActionEnvelopeV1{})
	if err == nil || errors.Is(err, ErrRateLimited) {
		return err
	}
	return ErrDependency
}
