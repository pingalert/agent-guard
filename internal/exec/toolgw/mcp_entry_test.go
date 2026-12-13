package toolgw

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"

	platformv1 "github.com/pingalert/agent-guard/gen/go/platform/v1"
	"github.com/pingalert/agent-guard/internal/shared/policy"
	"github.com/pingalert/agent-guard/internal/shared/tenancy"
)

// sliceAuth is an authenticator whose type cannot be compared (it holds a slice).
type sliceAuth struct{ trusted []*policy.TrustedContext }

func (a sliceAuth) Authenticate(*http.Request) (*policy.TrustedContext, error) {
	if len(a.trusted) == 0 {
		return nil, errors.New("no credential")
	}
	copied := *a.trusted[0]
	return &copied, nil
}

// wrapAuth is comparable by type, but holding sliceAuth its value is not: == on it would panic.
type wrapAuth struct{ inner policy.Authenticator }

func (a wrapAuth) Authenticate(r *http.Request) (*policy.TrustedContext, error) {
	return a.inner.Authenticate(r)
}

// TestSameAuthenticator: only the very authenticator AuthenticateMCP used is the same; a value that cannot
// be compared (its type, or an interface field's value) is never the same and never panics; nil is never the same.
func TestSameAuthenticator(t *testing.T) {
	agent := &policy.TrustedContext{TenantID: tenantA, PrincipalID: principalA, PrincipalType: platformv1.PrincipalTypeV1_PRINCIPAL_TYPE_V1_AGENT,
		RiskLevel: platformv1.RiskLevelV1_RISK_LEVEL_V1_LOW}
	one, other := &fakeCountingAuth{trusted: agent}, &fakeCountingAuth{trusted: agent}
	uncomparable := sliceAuth{trusted: []*policy.TrustedContext{agent}}
	for _, tc := range []struct {
		name string
		a, b policy.Authenticator
		want bool
	}{
		{"same pointer", one, one, true},
		{"another pointer", one, other, false},
		{"another type", one, RejectAll{}, false},
		{"uncomparable", uncomparable, uncomparable, false},
		{"uncomparable inside", wrapAuth{inner: uncomparable}, wrapAuth{inner: uncomparable}, false},
		{"nil", nil, one, false},
		{"nil b", one, nil, false},
		{"both nil", nil, nil, false},
	} {
		got, panicked := func() (got bool, panicked any) {
			defer func() { panicked = recover() }()
			return sameAuthenticator(tc.a, tc.b), nil
		}()
		if panicked != nil || got != tc.want {
			t.Fatalf("%s: sameAuthenticator = %v (panic %v), want %v", tc.name, got, panicked, tc.want)
		}
	}
	req := httptest.NewRequest(http.MethodPost, "/v1/tool-gateway/mcp", nil)
	entered, trusted, err := AuthenticateMCP(req, one)
	if err != nil || trusted.TenantID != tenantA || one.calls != 1 {
		t.Fatalf("AuthenticateMCP = %v %v (calls %d)", trusted, err, one.calls)
	}
	if got, err := authenticate(entered, one); err != nil || got.PrincipalID != principalA || one.calls != 1 {
		t.Fatalf("the gateway's authn on the entered request = %v %v (calls %d), want the kept verification", got, err, one.calls)
	}
	if _, err = authenticate(entered, other); err != nil || other.calls != 1 {
		t.Fatalf("another authenticator did not verify again: %v (calls %d)", err, other.calls)
	}
	if _, _, err = AuthenticateMCP(req, &fakeCountingAuth{}); !errors.Is(err, ErrUnauthenticated) {
		t.Fatalf("a refused credential = %v, want ErrUnauthenticated", err)
	}
	if _, _, err = AuthenticateMCP(nil, one); !errors.Is(err, ErrUnauthenticated) {
		t.Fatalf("a nil request = %v, want ErrUnauthenticated", err)
	}
	if viaMCP(req.Context()) || !viaMCP(entered.Context()) {
		t.Fatal("viaMCP must name only the entered request")
	}
}

type fakeCountingAuth struct {
	trusted *policy.TrustedContext
	calls   int
}

func (a *fakeCountingAuth) Authenticate(*http.Request) (*policy.TrustedContext, error) {
	a.calls++
	if a.trusted == nil {
		return nil, errors.New("no credential")
	}
	copied := *a.trusted
	return &copied, nil
}

// mcpLimiter answers with answer and records the request id and the tenant the gateway's limiter would see.
type mcpLimiter struct {
	answer error
	seen   *string
	tenant *string
}

func (l mcpLimiter) Allow(ctx context.Context, _ *platformv1.ActionEnvelopeV1) error {
	*l.seen = RequestIDFrom(ctx)
	scope, _ := tenancy.FromContext(ctx)
	*l.tenant = scope.TenantID
	return l.answer
}

// TestLimitMCP: tools/list is debited through the registered limiter, in the tenant bound to ctx; the deny-closed
// default and any failure are ErrDependency; a measured denial keeps its Retry-After.
func TestLimitMCP(t *testing.T) {
	t.Cleanup(resetHooks)
	resetHooks()
	ctx, err := tenancy.WithTenant(t.Context(), tenantA)
	if err != nil {
		t.Fatal(err)
	}
	if err = LimitMCP(ctx); !errors.Is(err, ErrDependency) {
		t.Fatalf("deny-closed default = %v, want ErrDependency", err)
	}
	for _, tc := range []struct {
		name   string
		answer error
		want   error
	}{
		{"allowed", nil, nil},
		{"limited", &RateLimitedError{RetryAfter: 2}, ErrRateLimited},
		{"failed", errors.New("valkey down"), ErrDependency},
	} {
		var seen, tenant string
		if err = RegisterLimiter(mcpLimiter{answer: tc.answer, seen: &seen, tenant: &tenant}); err != nil {
			t.Fatal(err)
		}
		err = LimitMCP(ctx)
		if tc.want == nil && err != nil || tc.want != nil && !errors.Is(err, tc.want) || seen == "" || tenant != tenantA {
			t.Fatalf("%s: LimitMCP = %v (request id %q, tenant %q), want %v", tc.name, err, seen, tenant, tc.want)
		}
	}
}
