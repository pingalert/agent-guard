package webhook

import (
	"context"
	"errors"
	"time"

	"github.com/pingalert/agent-guard/internal/adapters/secrets"
	"github.com/pingalert/agent-guard/internal/adapters/secrets/vault"
	"github.com/pingalert/agent-guard/internal/exec/toolgw"
	"github.com/pingalert/agent-guard/internal/shared/audit/decisionlog"
)

// The dynamic_secret credential mode.
//
// One Issue per live call at the entry's Vault path, through the lease source (a *vault.Client: its own TLS
// client, login and timeout; TOOLGW_VAULT_*), within the executor timeout. The callback carries the secret's
// members and the lease's expiry, and the executor revokes the lease once the call is over (release), whatever
// its outcome: delivered, refused, failed or never sent. The secret is used only when Vault leases it for 1
// second to the mint TTL; a longer lease is revoked at once and the call fails closed (lease_ttl_refused), so
// a secret the call used dies within the mint TTL even when its revocation fails. Every member is concealed
// (toolgw.Call.Conceal) before it is returned, so an executor echoing one cannot hand it to the model. Vault's
// refusal is ErrCredentialRefused, every other failure ErrCredentialUnavailable; neither the secret, the
// lease id nor Vault's answer is ever logged or put in an error.

// LeaseSource issues and revokes the dynamic secrets of the dynamic_secret mode: *vault.Client.
type LeaseSource interface {
	Issue(ctx context.Context, path string) (vault.Lease, error)
	Revoke(ctx context.Context, leaseID string) error
}

var _ LeaseSource = (*vault.Client)(nil)

// useLeases gives the broker its lease source; a dynamic_secret entry without one is a configuration error.
func (b *broker) useLeases(leases LeaseSource) error {
	for _, entry := range b.entries {
		if entry.Mode == decisionlog.CredentialModeDynamicSecret && leases == nil {
			return errors.New("webhook: a dynamic_secret entry needs Vault (" + EnvVaultPrefix + "*)")
		}
	}
	b.leases = leases
	return nil
}

// lease is the dynamic_secret credential of call. A refused lease is returned with its id on the failed
// credential, so the executor revokes it as it revokes every lease.
func (b *broker) lease(ctx context.Context, call toolgw.Call, entry CredentialEntry) (Credential, error) {
	started := b.clock.Now().UTC() // the lease's lifetime runs from the request, not from the answer
	issueCtx, cancel := context.WithTimeout(ctx, b.timeout)
	defer cancel()
	lease, err := b.leases.Issue(issueCtx, entry.SecretPath)
	switch {
	case errors.Is(err, secrets.ErrDenied):
		return Credential{}, credentialFailure("secret_denied", ErrCredentialRefused)
	case errors.Is(err, secrets.ErrNotFound):
		return Credential{}, credentialFailure("secret_not_found", ErrCredentialUnavailable)
	case err != nil:
		return Credential{}, credentialFailure("secret_unavailable", ErrCredentialUnavailable)
	}
	issued := Credential{Mode: decisionlog.CredentialModeDynamicSecret, leaseID: lease.ID}
	if lease.Duration < time.Second || lease.Duration > b.ttl {
		return issued, credentialFailure("lease_ttl_refused", ErrCredentialUnavailable)
	}
	for _, value := range lease.Data {
		if !call.Conceal([]byte(value)) {
			return issued, credentialFailure("conceal_failed", ErrCredentialUnavailable)
		}
	}
	expires := started.Add(lease.Duration)
	issued.Secret, issued.ExpiresAt = lease.Data, &expires
	return issued, nil
}

// release revokes the lease of a dynamic-secret credential once its call is over, on a context the call's
// cancellation does not end, within the executor timeout. A failure is logged with a fixed reason and counted;
// the lease then ends at its own expiry, at most the mint TTL later for a lease the call used.
func (e *Executor) release(ctx context.Context, call toolgw.Call, credential Credential) {
	if credential.leaseID == "" {
		return
	}
	revokeCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), e.cfg.Timeout)
	defer cancel()
	err := e.cfg.Leases.Revoke(revokeCtx, credential.leaseID)
	if err == nil {
		e.metrics.revocations.WithLabelValues("revoked").Inc()
		return
	}
	reason := "revoke_unavailable"
	switch {
	case errors.Is(err, secrets.ErrDenied):
		reason = "revoke_denied"
	case errors.Is(err, secrets.ErrNotFound):
		reason = "revoke_not_found"
	}
	e.metrics.revocations.WithLabelValues("failed").Inc()
	e.logger.WarnContext(ctx, "toolgw.webhook.lease_revoke_failed", "capability", call.Capability, "reason", reason)
}
