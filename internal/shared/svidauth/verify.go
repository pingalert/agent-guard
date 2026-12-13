package svidauth

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"sync"
	"time"

	"github.com/spiffe/go-spiffe/v2/bundle/x509bundle"
	"github.com/spiffe/go-spiffe/v2/spiffeid"
	"github.com/spiffe/go-spiffe/v2/svid/x509svid"
)

// x509Certificate keeps the Authorizer signature readable (tlsconfig.Authorizer's chains).
type x509Certificate = x509.Certificate

// Verify re-checks a request's connection: the peer leaf must be the leaf of a chain the TLS
// 1.3 handshake verified, be an X.509-SVID with exactly one SPIFFE ID URI SAN, belong to the
// policy's trust domain, exactly match an allowlisted ID and be valid at now. The returned
// Identity's Caller is a copy.
func (p Policy) Verify(state *tls.ConnectionState, now time.Time) (Identity, error) {
	if state == nil || !state.HandshakeComplete || state.Version != tls.VersionTLS13 || len(state.PeerCertificates) == 0 {
		return Identity{}, ErrNoPeer
	}
	leaf := state.PeerCertificates[0]
	if len(state.VerifiedChains) == 0 || len(state.VerifiedChains[0]) == 0 || !state.VerifiedChains[0][0].Equal(leaf) {
		return Identity{}, ErrNoPeer
	}
	if leaf.IsCA || len(leaf.URIs) != 1 {
		return Identity{}, ErrMalformed
	}
	id, err := x509svid.IDFromCert(leaf)
	if err != nil {
		return Identity{}, ErrMalformed
	}
	caller, err := p.lookup(id)
	if err != nil {
		return Identity{}, err
	}
	if now.Before(leaf.NotBefore) || now.After(leaf.NotAfter) {
		return Identity{}, ErrExpired
	}
	return Identity{ID: id, Caller: caller}, nil
}

// LazySource is an x509svid.Source and x509bundle.Source that fails every lookup until Set
// is called with the Workload API's source. A listener or client built on it refuses every
// handshake until then (fail closed), and Ready reports whether it has been set.
type LazySource struct {
	mu      sync.RWMutex
	svid    x509svid.Source
	bundles x509bundle.Source
}

// Set installs the live sources (normally one *workloadapi.X509Source for both).
func (l *LazySource) Set(svid x509svid.Source, bundles x509bundle.Source) {
	l.mu.Lock()
	l.svid, l.bundles = svid, bundles
	l.mu.Unlock()
}

func (l *LazySource) get() (x509svid.Source, x509bundle.Source) {
	if l == nil {
		return nil, nil
	}
	l.mu.RLock()
	defer l.mu.RUnlock()
	return l.svid, l.bundles
}

// Ready is nil once both sources are set and the SVID source answers.
func (l *LazySource) Ready() error {
	svid, bundles := l.get()
	if svid == nil || bundles == nil {
		return errSourceNotReady
	}
	if _, err := svid.GetX509SVID(); err != nil {
		return errSourceNotReady
	}
	return nil
}

// GetX509SVID implements x509svid.Source.
func (l *LazySource) GetX509SVID() (*x509svid.SVID, error) {
	svid, _ := l.get()
	if svid == nil {
		return nil, errSourceNotReady
	}
	return svid.GetX509SVID()
}

// GetX509BundleForTrustDomain implements x509bundle.Source.
func (l *LazySource) GetX509BundleForTrustDomain(td spiffeid.TrustDomain) (*x509bundle.Bundle, error) {
	_, bundles := l.get()
	if bundles == nil {
		return nil, errSourceNotReady
	}
	return bundles.GetX509BundleForTrustDomain(td)
}

var errSourceNotReady = errors.New("svidauth: X.509 source not ready")
