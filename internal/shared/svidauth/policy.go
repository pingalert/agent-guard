// Package svidauth is the shared X.509-SVID verifier for platform callers (
//). A Policy names exactly one trust domain and the exact SPIFFE IDs allowed
// to call, each with its caller role and route groups. Its Authorizer refuses every other peer
// during the TLS handshake, and Verify re-checks the verified leaf on every request.
//
// There is no template, prefix or wildcard matching (chose exact IDs, also for the
// sandbox controller verifier). Errors are typed and never carry the peer's
// SPIFFE ID.
//
// The package imports only the standard library and go-spiffe. It exports no http.Handler
// constructor and takes no *http.ServeMux, so the control-api mount inventory scan is
// unaffected. Request middleware lives in each binary.
package svidauth

import (
	"errors"
	"fmt"

	"github.com/spiffe/go-spiffe/v2/spiffeid"
	"github.com/spiffe/go-spiffe/v2/spiffetls/tlsconfig"
)

// Typed refusals. They never include the peer's SPIFFE ID.
var (
	// ErrNoPeer: no verified TLS 1.3 peer certificate on the connection.
	ErrNoPeer = errors.New("svidauth: no verified peer")
	// ErrTrustDomain: the peer's SVID belongs to another trust domain.
	ErrTrustDomain = errors.New("svidauth: trust domain not accepted")
	// ErrNotAllowed: the peer's SPIFFE ID is not an exact allowlist entry.
	ErrNotAllowed = errors.New("svidauth: SPIFFE ID not allowlisted")
	// ErrExpired: the leaf is outside NotBefore..NotAfter.
	ErrExpired = errors.New("svidauth: SVID expired or not yet valid")
	// ErrMalformed: the leaf is not an X.509-SVID with exactly one SPIFFE ID URI SAN.
	ErrMalformed = errors.New("svidauth: malformed SVID")
)

// Caller is what an allowlisted SPIFFE ID may do: a caller role and the named route groups
// it may reach. Name is a short operator label (the workload name), never used to match.
type Caller struct {
	Name   string
	Role   string
	Groups []string
}

func (c Caller) clone() Caller {
	c.Groups = append([]string(nil), c.Groups...)
	return c
}

// Policy is the boot-validated allowlist: exactly one trust domain and exact SPIFFE IDs.
// Build it with NewPolicy, which validates and copies; the zero Policy refuses every peer.
type Policy struct {
	TrustDomain spiffeid.TrustDomain
	Exact       map[spiffeid.ID]Caller
}

// Identity is a verified, allowlisted peer. It carries no tenant: a route that accepts one
// takes it from a bounded header (control-api) or a recorded binding (sandbox controller).
type Identity struct {
	ID     spiffeid.ID
	Caller Caller
}

// NewPolicy validates td and exact and returns a deep copy, so later changes to the caller's
// map or slices cannot widen the policy.
func NewPolicy(td spiffeid.TrustDomain, exact map[spiffeid.ID]Caller) (Policy, error) {
	if td.IsZero() {
		return Policy{}, errors.New("svidauth: a trust domain is required")
	}
	if len(exact) == 0 {
		return Policy{}, errors.New("svidauth: at least one allowlisted SPIFFE ID is required")
	}
	out := Policy{TrustDomain: td, Exact: make(map[spiffeid.ID]Caller, len(exact))}
	n := 0
	for id, c := range exact {
		n++
		switch {
		case id.IsZero():
			return Policy{}, fmt.Errorf("svidauth: entry %d: empty SPIFFE ID", n)
		case id.TrustDomain() != td:
			return Policy{}, fmt.Errorf("svidauth: entry %d: SPIFFE ID outside the trust domain", n)
		case id.Path() == "":
			return Policy{}, fmt.Errorf("svidauth: entry %d: a trust domain ID is not a workload", n)
		case c.Role == "":
			return Policy{}, fmt.Errorf("svidauth: entry %d: caller role required", n)
		case len(c.Groups) == 0:
			return Policy{}, fmt.Errorf("svidauth: entry %d: at least one route group required", n)
		}
		seen := map[string]bool{}
		for _, g := range c.Groups {
			if g == "" || seen[g] {
				return Policy{}, fmt.Errorf("svidauth: entry %d: empty or duplicate route group", n)
			}
			seen[g] = true
		}
		out.Exact[id] = c.clone()
	}
	return out, nil
}

// lookup classifies id against the policy.
func (p Policy) lookup(id spiffeid.ID) (Caller, error) {
	if p.TrustDomain.IsZero() || len(p.Exact) == 0 {
		return Caller{}, ErrNotAllowed
	}
	if id.IsZero() {
		return Caller{}, ErrMalformed
	}
	if id.TrustDomain() != p.TrustDomain {
		return Caller{}, ErrTrustDomain
	}
	c, ok := p.Exact[id]
	if !ok {
		return Caller{}, ErrNotAllowed
	}
	return c.clone(), nil
}

// Authorizer is the handshake authorizer for tlsconfig.MTLSServerConfig: it accepts a peer
// only when its (already chain-verified) SPIFFE ID is an exact entry in the trust domain.
func (p Policy) Authorizer() tlsconfig.Authorizer {
	return func(id spiffeid.ID, _ [][]*x509Certificate) error {
		_, err := p.lookup(id)
		return err
	}
}
