package main

import (
	"errors"
	"fmt"
	"time"

	"github.com/pingalert/agent-guard/internal/modules/governance/agent"
	"github.com/pingalert/agent-guard/internal/shared/contracts/policyversion"
	"github.com/pingalert/agent-guard/internal/shared/kill"
	"github.com/pingalert/agent-guard/internal/shared/runtoken"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/spiffe/go-spiffe/v2/spiffeid"
)

// the run-token key. With it, the start answer of every run an agent starts
// for itself carries a holder-bound run token (internal/shared/runtoken; the agent module's
// runtoken.go) that expires CONTROL_API_RUN_LEASE after the run's started_at:
//
//	CONTROL_API_RUN_TOKEN_KEY_FILE      the dedicated run-token key: one PEM "PRIVATE KEY" block (PKCS #8)
//	                                    holding an ECDSA P-256 key
//	CONTROL_API_RUN_TOKEN_KEYRING_FILE  the run-token public keyring (runtoken.ParseKeyring), the file
//	                                    tool-gw reads as TOOLGW_RUN_TOKEN_KEYRING_FILE; the key must be
//	                                    one of its active, unexpired keys
//	CONTROL_API_RUN_TOKEN_TRUST_DOMAIN  the SPIFFE trust domain of the agents' SVIDs (the tokens' cnf); it
//	                                    must equal CONTROL_API_SPIFFE_TRUST_DOMAIN where that is set, since
//	                                    a gateway of another trust domain refuses every token not_holder
//
// The three are set together or not at all. The key must be its own: one that is also the kill snapshot
// key (CONTROL_API_KILL_SIGNING_KEY_FILE), the local issuer's (CONTROL_API_SPIFFE_LOCAL_ISSUER_PUBLIC_KEY_FILE)
// or a Policy Studio key (CONTROL_API_POLICY_PUBLIC_KEY_FILE, whose private half worker-temporal holds) is
// refused, since a holder of any of them could then sign run tokens. The verdict key is Ed25519 and can
// never be this P-256 key. Every refusal names its variable, never the file's content. Unset: no run
// tokens, and runs start exactly as before.
const (
	envRunKeyFile     = "CONTROL_API_RUN_TOKEN_KEY_FILE"
	envRunKeyringFile = "CONTROL_API_RUN_TOKEN_KEYRING_FILE"
	envRunTrustDomain = "CONTROL_API_RUN_TOKEN_TRUST_DOMAIN"
)

// runTokenResults is the closed result label set of control_api_run_tokens_total.
var runTokenResults = []string{"issued", "lease_over", "error"}

// loadRunTokenConfig validates the three variables and builds the issuer (c.runTokens); it runs after
// the Policy Studio, kill and agent identity settings are loaded.
func loadRunTokenConfig(c *config, getenv func(string) string) error {
	keyFile, ringFile, rawTD := getenv(envRunKeyFile), getenv(envRunKeyringFile), getenv(envRunTrustDomain)
	if keyFile == "" {
		if ringFile != "" || rawTD != "" {
			return fmt.Errorf("%s and %s require %s", envRunKeyringFile, envRunTrustDomain, envRunKeyFile)
		}
		return nil
	}
	if ringFile == "" {
		return fmt.Errorf("%s is required with %s", envRunKeyringFile, envRunKeyFile)
	}
	td, err := spiffeid.TrustDomainFromString(rawTD)
	if rawTD == "" || err != nil || td.Name() != rawTD {
		return fmt.Errorf("%s must be the agents' SPIFFE trust domain with %s", envRunTrustDomain, envRunKeyFile)
	}
	if !c.agents.trustDomain.IsZero() && c.agents.trustDomain != td {
		return fmt.Errorf("%s must equal CONTROL_API_SPIFFE_TRUST_DOMAIN", envRunTrustDomain)
	}
	raw, err := readBounded(keyFile)
	if err != nil {
		return fmt.Errorf("%s is unreadable or too large", envRunKeyFile)
	}
	key, err := runtoken.ParsePrivateKeyPEM(raw)
	if err != nil {
		return fmt.Errorf("%s: %w", envRunKeyFile, err)
	}
	if raw, err = readBounded(ringFile); err != nil {
		return fmt.Errorf("%s is unreadable or too large", envRunKeyringFile)
	}
	ring, err := runtoken.ParseKeyring(raw)
	if err != nil {
		return fmt.Errorf("%s: %w", envRunKeyringFile, err)
	}
	if c.agents.key != nil && c.agents.key.Equal(&key.PublicKey) {
		return fmt.Errorf("%s must not be the local issuer's key (CONTROL_API_SPIFFE_LOCAL_ISSUER_PUBLIC_KEY_FILE)", envRunKeyFile)
	}
	if killFile := getenv("CONTROL_API_KILL_SIGNING_KEY_FILE"); killFile != "" {
		if rawKill, err := readBounded(killFile); err == nil {
			if killKey, err := kill.ParsePrivateKeyPEM(rawKill); err == nil && killKey.PublicKey.Equal(&key.PublicKey) {
				return fmt.Errorf("%s must not be the kill snapshot key (CONTROL_API_KILL_SIGNING_KEY_FILE)", envRunKeyFile)
			}
		}
	}
	if policyFile := getenv("CONTROL_API_POLICY_PUBLIC_KEY_FILE"); policyFile != "" {
		if rawPolicy, err := readBounded(policyFile); err == nil {
			if policyKeys, err := policyversion.ParsePublicKeysPEM(rawPolicy); err == nil {
				for _, policyKey := range policyKeys {
					if policyKey.Equal(&key.PublicKey) {
						return fmt.Errorf("%s must not be a Policy Studio key (CONTROL_API_POLICY_PUBLIC_KEY_FILE)", envRunKeyFile)
					}
				}
			}
		}
	}
	if c.runTokens, err = runtoken.NewIssuer(key, ring, td, nil); err != nil {
		if errors.Is(err, runtoken.ErrKeyNotActive) {
			return fmt.Errorf("%s is not an active key of %s", envRunKeyFile, envRunKeyringFile)
		}
		return fmt.Errorf("%s: %w", envRunKeyFile, err)
	}
	// the chat route verifies the tokens of the same keyring the gateways read.
	if c.runTokenVerifier, err = runtoken.NewVerifier(ring, nil); err != nil {
		return fmt.Errorf("%s: %w", envRunKeyringFile, err)
	}
	return nil
}

// countingRunTokens counts every issue on control_api_run_tokens_total{result}.
type countingRunTokens struct {
	next  agent.RunTokenIssuer
	total *prometheus.CounterVec
}

func (c countingRunTokens) Issue(sub runtoken.Subject, expiresAt time.Time) (string, runtoken.Claims, error) {
	token, claims, err := c.next.Issue(sub, expiresAt)
	switch {
	case err == nil:
		c.total.WithLabelValues("issued").Inc()
	case errors.Is(err, runtoken.ErrExpired):
		c.total.WithLabelValues("lease_over").Inc()
	default:
		c.total.WithLabelValues("error").Inc()
	}
	return token, claims, err
}

// runTokenOption is the agent.NewService option that issues run tokens, nil without the key.
func (d *deps) runTokenOption() (agent.Option, error) {
	if d.cfg.runTokens == nil {
		return nil, nil
	}
	total := prometheus.NewCounterVec(prometheus.CounterOpts{Name: "control_api_run_tokens_total",
		Help: "Run tokens at run start, by result: issued (signed for a start answer, counted before the commit), lease_over (no token), error (the start fails 503)."}, []string{"result"})
	for _, result := range runTokenResults {
		total.WithLabelValues(result)
	}
	if d.metrics != nil {
		var err error
		if total, err = registerCounterVec(d.metrics.registry, total); err != nil {
			return nil, err
		}
	}
	return agent.WithRunTokens(countingRunTokens{next: d.cfg.runTokens, total: total}, d.cfg.runLease), nil
}
