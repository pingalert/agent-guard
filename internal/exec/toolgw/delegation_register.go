package toolgw

import (
	"context"
	"database/sql"
	"errors"
	"time"

	platformv1 "github.com/pingalert/agent-guard/gen/go/platform/v1"
	"github.com/pingalert/agent-guard/internal/shared/delegation"
	"github.com/pingalert/agent-guard/internal/shared/tenancy"
	"github.com/pingalert/agent-guard/internal/shared/types"
	"github.com/lib/pq"
)

// delegation wiring. SharedDelegationChecker adapts the shared chain
// checker (internal/shared/delegation, exec -> shared only) to the gateway's
// DelegationChecker hook. cmd/tool-gw/main.go installs it with InstallDelegationChecker
// when agp.identity is on (AGP_IDENTITY_ENABLED=true).

// SharedDelegationChecker proves the envelope delegation_chain for one call.
type SharedDelegationChecker struct {
	Checker delegation.Checker
}

// Check builds the subject from the authenticated tenant (ctx), the validated envelope
// principal and delegation_chain, and the registry capability metadata; nothing comes from
// request data that authentication has not already bound.
func (s SharedDelegationChecker) Check(ctx context.Context, call Call, envelope *platformv1.ActionEnvelopeV1) (DelegationDecision, error) {
	scope, ok := tenancy.FromContext(ctx)
	if !ok || scope.TenantID != call.TenantID || envelope == nil || s.Checker.Resolver == nil || s.Checker.Now == nil {
		return DelegationDecision{}, ErrDependency
	}
	decision, err := s.Checker.Check(ctx, subjectFor(call, envelope))
	if err != nil {
		return DelegationDecision{}, mapDelegationError(err)
	}
	out := DelegationDecision{Depth: decision.Depth, OrphanSponsor: decision.OrphanSponsor}
	// The shared checker lists one grant per hop, root first: the last is the grant to the
	// calling principal, the one this call rests on (recorded in the decision log).
	if n := len(decision.Delegations); n > 0 {
		out.DelegationID = decision.Delegations[n-1]
	}
	return out, nil
}

// subjectFor maps the envelope to a shared Subject. Privileged is a high base risk or an
// irreversible tool (the registry values, never the caller-asserted risk).
func subjectFor(call Call, envelope *platformv1.ActionEnvelopeV1) delegation.Subject {
	subject := delegation.Subject{
		Principal:  principalOf(envelope.GetPrincipal()),
		Capability: call.Capability, Environment: call.Environment,
		Privileged: call.BaseRisk == "high" || call.Reversibility == "irreversible",
	}
	for _, link := range envelope.GetDelegationChain() {
		subject.Chain = append(subject.Chain, principalOf(link))
	}
	return subject
}

// principalOf maps PrincipalTypeV1; an unspecified or unknown type has no kind and the
// shared checker rejects it (fail closed).
func principalOf(ref *platformv1.PrincipalRefV1) delegation.Principal {
	kind := ""
	switch ref.GetType() {
	case platformv1.PrincipalTypeV1_PRINCIPAL_TYPE_V1_USER:
		kind = delegation.KindUser
	case platformv1.PrincipalTypeV1_PRINCIPAL_TYPE_V1_AGENT:
		kind = delegation.KindAgent
	case platformv1.PrincipalTypeV1_PRINCIPAL_TYPE_V1_SERVICE:
		kind = delegation.KindService
	}
	return delegation.Principal{ID: ref.GetId(), Kind: kind}
}

// mapDelegationError: depth cap is 412, every other shared deny is 403 with its reason,
// anything the checker could not decide is 503.
func mapDelegationError(err error) error {
	var shared *delegation.Error
	if errors.As(err, &shared) {
		if shared.Precondition {
			return &PreconditionError{Reason: shared.Reason}
		}
		return deny(shared.Reason)
	}
	return ErrDependency
}

// InstallDelegationChecker registers the Postgres-backed checker.
func InstallDelegationChecker(db *sql.DB) error {
	if db == nil {
		return errNilHook
	}
	return RegisterDelegationChecker(SharedDelegationChecker{Checker: delegation.Checker{Resolver: PostgresDelegations{DB: db}, Now: time.Now}})
}

// PostgresDelegations is a narrow, read-only view of the governance delegations table
// (migrations/modules/governance/0005_agp_identity) and of the agent registry sponsor
// (0001_agp_core). internal/exec may not import internal/modules, so, like
// PostgresCapabilities, it reads those tables in read-only transactions bound to the
// authenticated tenant with tenancy.BindTx: RLS is the isolation boundary and no query
// takes a tenant predicate from the caller. It never writes. Drift risk: a schema change
// must keep these queries and delegation_integration_test.go (seeded through the real
// migration runner) green.
type PostgresDelegations struct {
	DB *sql.DB
}

// delegationQuery reads at most $4 (delegation.MaxLiveGrantsPerPair, 64) grants of the pair: those live at $3 first
// (active and not_before <= $3 < expires_at, the checker's rule), then the rest, each group oldest first. So the window
// never hides a live grant behind expired, revoked or not-yet-valid ones, and a pair with no live grant
// reads its 64 oldest, as before, so the checker's deny reason (delegation_expired and the rest) is unchanged. $3 is
// the checker's instant. Governance 0052 keeps a pair's live grants within the window.
const delegationQuery = `SELECT id::text, tenant_id::text, grantor_principal_id::text, grantee_principal_id::text, coalesce(parent_id::text, ''),
	capabilities, environments, not_before, expires_at, chain_depth, sponsor_principal_id::text, state, created_at
	FROM delegations WHERE grantor_principal_id = $1::uuid AND grantee_principal_id = $2::uuid
	ORDER BY (state = 'active' AND not_before <= $3::timestamptz AND expires_at > $3::timestamptz) DESC, created_at, id LIMIT $4`

const sponsorQuery = `SELECT sponsor_principal_id::text FROM agents WHERE id = $1::uuid AND deleted_at IS NULL`

func (p PostgresDelegations) read(ctx context.Context, fn func(*sql.Tx) error) error {
	if p.DB == nil {
		return delegation.ErrUnavailable
	}
	if _, ok := tenancy.FromContext(ctx); !ok {
		return delegation.ErrUnavailable
	}
	tx, err := p.DB.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return delegation.ErrUnavailable
	}
	defer func() { _ = tx.Rollback() }()
	if err = tenancy.BindTx(ctx, tx); err != nil {
		return delegation.ErrUnavailable
	}
	if err = fn(tx); err != nil {
		return err
	}
	if err = tx.Commit(); err != nil {
		return delegation.ErrUnavailable
	}
	return nil
}

var _ delegation.RankedResolver = PostgresDelegations{}

// Delegations reads the pair ranked at the gateway's wall clock; the checker calls DelegationsAt with its own instant.
func (p PostgresDelegations) Delegations(ctx context.Context, grantor, grantee string) ([]delegation.Delegation, error) {
	return p.DelegationsAt(ctx, grantor, grantee, time.Now())
}

// DelegationsAt reads the pair ranked at now. The column stores microseconds and Postgres rounds a finer instant to
// the nearest one, so now is truncated first: a grant is ranked live exactly when Delegation.ActiveAt(now) is nil.
func (p PostgresDelegations) DelegationsAt(ctx context.Context, grantor, grantee string, now time.Time) ([]delegation.Delegation, error) {
	if !types.Valid(types.PrincipalID(grantor)) || !types.Valid(types.PrincipalID(grantee)) {
		return nil, nil
	}
	var out []delegation.Delegation
	err := p.read(ctx, func(tx *sql.Tx) error {
		rows, err := tx.QueryContext(ctx, delegationQuery, grantor, grantee, now.UTC().Truncate(time.Microsecond), delegation.MaxLiveGrantsPerPair)
		if err != nil {
			return delegation.ErrUnavailable
		}
		defer rows.Close()
		for rows.Next() {
			var d delegation.Delegation
			var tenant, grantorID, granteeID, sponsor string
			if err = rows.Scan(&d.ID, &tenant, &grantorID, &granteeID, &d.ParentID, pq.Array(&d.Capabilities), pq.Array(&d.Environments),
				&d.NotBefore, &d.ExpiresAt, &d.ChainDepth, &sponsor, &d.State, &d.CreatedAt); err != nil {
				return delegation.ErrUnavailable
			}
			d.TenantID, d.GrantorPrincipalID, d.GranteePrincipalID, d.SponsorPrincipalID = types.TenantID(tenant), types.PrincipalID(grantorID), types.PrincipalID(granteeID), types.PrincipalID(sponsor)
			out = append(out, d)
		}
		if rows.Err() != nil {
			return delegation.ErrUnavailable
		}
		return nil
	})
	return out, err
}

func (p PostgresDelegations) AgentSponsor(ctx context.Context, agentID string) (string, bool, error) {
	if !types.Valid(types.AgentID(agentID)) {
		return "", false, nil
	}
	var sponsor string
	found := false
	err := p.read(ctx, func(tx *sql.Tx) error {
		err := tx.QueryRowContext(ctx, sponsorQuery, agentID).Scan(&sponsor)
		if errors.Is(err, sql.ErrNoRows) {
			return nil
		}
		if err != nil {
			return delegation.ErrUnavailable
		}
		found = true
		return nil
	})
	return sponsor, found, err
}
