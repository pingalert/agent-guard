package agent

import (
	"errors"
	"time"

	"github.com/pingalert/agent-guard/internal/shared/runtoken"
	"github.com/pingalert/agent-guard/internal/shared/types"
)

// the holder-bound run token. With WithRunTokens, the start answer of a run an
// agent starts for itself (selfRun: its direct start, a child run it starts, or a start through the Tool
// Gateway's run relay), and of its idempotent replay while the run is running, carries run_token (a
// compact ES256 JWS naming the tenant, the agent, the version and the run, bound by cnf to the agent's
// SPIFFE ID; internal/shared/runtoken) and run_token_expires_at (the earlier of started_at plus the run
// lease and now plus runtoken.MaxLifetime, cut to the second). A person's or a service's start gets none:
// only the agent's SVID can present a token bound to it, so a token handed to anyone else is exposure with
// no use. The Tool Gateway then trusts the token's run over the agent_run_id label. A replay issues a
// fresh token with the same expiry; a run whose lease has passed, or that has ended, is answered without
// one. The token is never stored, audited, emitted or returned by any other route. StartRun issues it
// before the run-start hooks, which act outside the transaction (the run taint's Valkey write, the
// runtime hand-off), and before the commit: an issue failure other than a passed lease fails the start
// (ErrUnavailable) before any hook runs, and its transaction rolls back, so a run is never started
// without its token while tokens are on. The hooks take the run by value and never see the token.

// RunTokenIssuer signs a run token (runtoken.Issuer; cmd/control-api counts its results).
type RunTokenIssuer interface {
	Issue(sub runtoken.Subject, expiresAt time.Time) (string, runtoken.Claims, error)
}

// WithRunTokens makes StartRun answer run tokens that expire lease after started_at (cmd/control-api
// passes CONTROL_API_RUN_LEASE). A nil issuer or a lease of zero or less issues none.
func WithRunTokens(issuer RunTokenIssuer, lease time.Duration) Option {
	return func(s *Service) { s.runTokens, s.runTokenLease = issuer, lease }
}

// withRunToken returns run with its token when tokens are on, the start is the agent's own (self) and
// the run is running. The expiry is started_at plus the lease, capped at runtoken.MaxLifetime from now:
// a started_at ahead of this replica's clock (a child raised to its parent's started_at, a replay of a
// row another replica wrote) never makes the issuer refuse a lease of up to 24 hours.
func (s *Service) withRunToken(run AgentRun, agentID types.AgentID, self bool) (AgentRun, error) {
	if !self || s.runTokens == nil || s.runTokenLease <= 0 || run.State != RunRunning {
		return run, nil
	}
	exp := run.StartedAt.Add(s.runTokenLease)
	if limit := s.clock().Add(runtoken.MaxLifetime); exp.After(limit) {
		exp = limit
	}
	token, claims, err := s.runTokens.Issue(runtoken.Subject{TenantID: string(run.TenantID), AgentID: string(agentID),
		AgentVersionID: string(run.AgentVersionID), RunID: string(run.ID)}, exp)
	switch {
	case errors.Is(err, runtoken.ErrExpired):
		return run, nil // the lease has passed: no token, the agent starts a new run
	case err != nil:
		return AgentRun{}, ErrUnavailable
	}
	expires := claims.ExpiresAt
	run.RunToken, run.RunTokenExpiresAt = token, &expires
	return run, nil
}
