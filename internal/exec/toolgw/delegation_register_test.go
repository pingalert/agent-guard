package toolgw

import (
	"context"
	"errors"
	"go/ast"
	"go/parser"
	"go/token"
	"slices"
	"testing"
	"time"

	platformv1 "github.com/pingalert/agent-guard/gen/go/platform/v1"
	"github.com/pingalert/agent-guard/internal/shared/delegation"
	"github.com/pingalert/agent-guard/internal/shared/tenancy"
)

type captureSubject struct {
	subjects []delegation.Subject
	err      error
}

func (c *captureSubject) Delegations(context.Context, string, string) ([]delegation.Delegation, error) {
	return nil, c.err
}
func (c *captureSubject) AgentSponsor(context.Context, string) (string, bool, error) {
	return "", false, c.err
}

// TestSharedDelegationCheckerMapsEnvelope: the adapter derives the Subject only from the
// authenticated tenant, the validated envelope principal and delegation_chain and the
// registry capability; privileged is high base risk or irreversible; shared errors map to
// 403 deny / 412 precondition / 503.
func TestSharedDelegationCheckerMapsEnvelope(t *testing.T) {
	now := time.Date(2026, 9, 30, 12, 0, 0, 0, time.UTC)
	store := &memDelegations{sponsors: map[string]string{agentP4: sponsorP}}
	store.grants = []delegation.Delegation{unitGrant("01999999-0000-7000-8000-00000000d001", aliceP, agentP4, 1, "", now.Add(time.Hour))}
	checker := SharedDelegationChecker{Checker: delegation.Checker{Resolver: store, Now: func() time.Time { return now }}}
	envelope := &platformv1.ActionEnvelopeV1{
		TenantId:        tenantA,
		Principal:       &platformv1.PrincipalRefV1{Id: agentP4, Type: platformv1.PrincipalTypeV1_PRINCIPAL_TYPE_V1_AGENT},
		DelegationChain: []*platformv1.PrincipalRefV1{{Id: aliceP, Type: platformv1.PrincipalTypeV1_PRINCIPAL_TYPE_V1_USER}},
	}
	call := Call{TenantID: tenantA, Capability: "github.pr.merge", Environment: "staging", BaseRisk: "high", Reversibility: "irreversible"}
	ctx, err := tenancy.WithTenant(context.Background(), tenantA)
	if err != nil {
		t.Fatal(err)
	}
	decision, err := checker.Check(ctx, call, envelope)
	if err != nil || decision.Depth != 2 {
		t.Fatalf("happy path: %+v %v", decision, err)
	}
	// Tenant from ctx only: a call for another tenant, or no bound tenant, fails closed.
	other, _ := tenancy.WithTenant(context.Background(), tenantB)
	if _, err = checker.Check(other, call, envelope); !errors.Is(err, ErrDependency) {
		t.Fatalf("tenant mismatch = %v", err)
	}
	if _, err = checker.Check(context.Background(), call, envelope); !errors.Is(err, ErrDependency) {
		t.Fatalf("unbound tenant = %v", err)
	}
	if _, err = (SharedDelegationChecker{}).Check(ctx, call, envelope); !errors.Is(err, ErrDependency) {
		t.Fatalf("unconfigured checker = %v", err)
	}

	for _, tc := range []struct {
		name        string
		base, rev   string
		privileged  bool
		principal   platformv1.PrincipalTypeV1
		wantKind    string
		chainLength int
	}{
		{"high risk", "high", "reversible", true, platformv1.PrincipalTypeV1_PRINCIPAL_TYPE_V1_AGENT, delegation.KindAgent, 1},
		{"irreversible", "low", "irreversible", true, platformv1.PrincipalTypeV1_PRINCIPAL_TYPE_V1_SERVICE, delegation.KindService, 1},
		{"low reversible", "low", "compensable", false, platformv1.PrincipalTypeV1_PRINCIPAL_TYPE_V1_USER, delegation.KindUser, 1},
		{"unspecified type", "low", "reversible", false, platformv1.PrincipalTypeV1_PRINCIPAL_TYPE_V1_UNSPECIFIED, "", 1},
	} {
		spy := &captureSubject{}
		recorder := recordingResolver{inner: spy}
		c := SharedDelegationChecker{Checker: delegation.Checker{Resolver: recorder, Now: func() time.Time { return now }}}
		env := &platformv1.ActionEnvelopeV1{TenantId: tenantA, Principal: &platformv1.PrincipalRefV1{Id: agentP4, Type: tc.principal},
			DelegationChain: []*platformv1.PrincipalRefV1{{Id: aliceP, Type: platformv1.PrincipalTypeV1_PRINCIPAL_TYPE_V1_USER}}}
		subject := subjectFor(Call{TenantID: tenantA, Capability: "dataset.read", Environment: "staging", BaseRisk: tc.base, Reversibility: tc.rev}, env)
		if subject.Privileged != tc.privileged || subject.Principal.Kind != tc.wantKind || subject.Principal.ID != agentP4 || len(subject.Chain) != tc.chainLength || subject.Chain[0].Kind != delegation.KindUser {
			t.Fatalf("%s: subject = %+v", tc.name, subject)
		}
		_, err = c.Check(ctx, Call{TenantID: tenantA, Capability: "dataset.read", Environment: "staging", BaseRisk: tc.base, Reversibility: tc.rev}, env)
		if tc.wantKind == "" {
			var denied *DeniedError
			if !errors.As(err, &denied) || denied.Reason != "delegation_chain_invalid" {
				t.Fatalf("unspecified principal type must deny: %v", err)
			}
		}
	}

	for _, tc := range []struct {
		in   error
		want func(error) bool
	}{
		{delegation.ErrExpired, func(err error) bool {
			var d *DeniedError
			return errors.As(err, &d) && d.Reason == "delegation_expired" && errors.Is(err, ErrForbidden)
		}},
		{delegation.ErrDepthExceeded, func(err error) bool {
			var p *PreconditionError
			return errors.As(err, &p) && p.Reason == "delegation_depth_exceeded" && errors.Is(err, ErrFailedPrecondition) && !errors.Is(err, ErrForbidden)
		}},
		{delegation.ErrUnavailable, func(err error) bool { return errors.Is(err, ErrDependency) }},
		{errors.New("anything else"), func(err error) bool { return errors.Is(err, ErrDependency) }},
	} {
		if got := mapDelegationError(tc.in); !tc.want(got) {
			t.Fatalf("mapDelegationError(%v) = %v", tc.in, got)
		}
	}
	if err = InstallDelegationChecker(nil); err == nil {
		t.Fatal("InstallDelegationChecker(nil) accepted")
	}
}

type recordingResolver struct{ inner delegation.Resolver }

func (r recordingResolver) Delegations(ctx context.Context, a, b string) ([]delegation.Delegation, error) {
	return r.inner.Delegations(ctx, a, b)
}
func (r recordingResolver) AgentSponsor(ctx context.Context, a string) (string, bool, error) {
	return r.inner.AgentSponsor(ctx, a)
}

// TestP3RegistrarsNotRewritten (ownership): register.go keeps exactly the P3/CX registrars
// and the P4 registrars live only in p4register.go.
func TestP3RegistrarsNotRewritten(t *testing.T) {
	exported := func(file string) []string {
		parsed, err := parser.ParseFile(token.NewFileSet(), file, nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		var names []string
		for _, decl := range parsed.Decls {
			if fn, ok := decl.(*ast.FuncDecl); ok && fn.Recv == nil && ast.IsExported(fn.Name.Name) {
				names = append(names, fn.Name.Name)
			}
		}
		slices.Sort(names)
		return names
	}
	if got := exported("register.go"); !slices.Equal(got, []string{"RegisterExecutor", "RegisterKillPoller", "RegisterLimiter", "RegisterObserveGate"}) {
		t.Fatalf("register.go registrars = %v", got)
	}
	want := []string{"RegisterApprovalGate", "RegisterDelegationChecker", "RegisterIdentityVerifier", "RegisterRetryEmitter", "RegisterRiskGate"}
	if got := exported("p4register.go"); !slices.Equal(got, want) {
		t.Fatalf("p4register.go registrars = %v", got)
	}
}
