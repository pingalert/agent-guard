// Package testsvid is the recorded-SVID test fixture of (precedent): a
// test CA standing in for one trust domain's X.509 bundle, leaf X.509-SVIDs minted from it at
// run time, and a static x509svid.Source/x509bundle.Source over them. Every key is generated
// in memory by the caller's test run; nothing here is a committed credential.
//
// It is a test helper only. It is imported by _test.go files (svidauth, cmd/control-api,
// cmd/worker-temporal and the sandbox controller verifier); no production
// package may import it (TestTestSVIDNotInProductionBinaries pins that with go list -deps).
package testsvid

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"math/big"
	"net/url"
	"time"

	"github.com/spiffe/go-spiffe/v2/bundle/x509bundle"
	"github.com/spiffe/go-spiffe/v2/spiffeid"
	"github.com/spiffe/go-spiffe/v2/svid/x509svid"
)

// CA is one trust domain's fixture certificate authority.
type CA struct {
	TrustDomain spiffeid.TrustDomain
	Cert        *x509.Certificate
	key         crypto.Signer
}

// NewCA creates a self-signed CA for td, valid from an hour ago for a day.
func NewCA(td string) (*CA, error) {
	domain, err := spiffeid.TrustDomainFromString(td)
	if err != nil {
		return nil, err
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	now := time.Now()
	tmpl := &x509.Certificate{
		SerialNumber:          serial(),
		Subject:               pkix.Name{CommonName: "testsvid CA " + td},
		URIs:                  []*url.URL{domain.ID().URL()},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(24 * time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
	}
	raw, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return nil, err
	}
	cert, err := x509.ParseCertificate(raw)
	if err != nil {
		return nil, err
	}
	return &CA{TrustDomain: domain, Cert: cert, key: key}, nil
}

// Bundle is the CA as the trust domain's X.509 bundle.
func (c *CA) Bundle() *x509bundle.Bundle {
	return x509bundle.FromX509Authorities(c.TrustDomain, []*x509.Certificate{c.Cert})
}

// Leaf describes one minted leaf. URIs, when non-nil, replaces the single SPIFFE ID URI SAN
// (zero or several URI SANs make a malformed SVID). NotBefore/NotAfter default to a 10-minute
// SVID backdated 10s, as SPIRE issues them.
type Leaf struct {
	ID        string
	URIs      []string
	NotBefore time.Time
	NotAfter  time.Time
}

// Minted is a leaf certificate, its key and the chain as a tls.Certificate.
type Minted struct {
	Cert *x509.Certificate
	Key  crypto.Signer
	TLS  tls.Certificate
}

// Mint signs a leaf for l with this CA. It never validates the leaf as an SVID, so malformed
// fixtures (no URI SAN, two URI SANs) can be minted on purpose.
func (c *CA) Mint(l Leaf) (*Minted, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	uris := l.URIs
	if uris == nil {
		if l.ID == "" {
			return nil, errors.New("testsvid: a leaf needs an ID or explicit URIs")
		}
		uris = []string{l.ID}
	}
	var parsed []*url.URL
	for _, u := range uris {
		p, err := url.Parse(u)
		if err != nil {
			return nil, err
		}
		parsed = append(parsed, p)
	}
	now := time.Now()
	nb, na := l.NotBefore, l.NotAfter
	if nb.IsZero() {
		nb = now.Add(-10 * time.Second)
	}
	if na.IsZero() {
		na = now.Add(10 * time.Minute)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          serial(),
		Subject:               pkix.Name{CommonName: "testsvid leaf"},
		URIs:                  parsed,
		NotBefore:             nb,
		NotAfter:              na,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageKeyAgreement,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth},
	}
	raw, err := x509.CreateCertificate(rand.Reader, tmpl, c.Cert, &key.PublicKey, c.key)
	if err != nil {
		return nil, err
	}
	cert, err := x509.ParseCertificate(raw)
	if err != nil {
		return nil, err
	}
	return &Minted{Cert: cert, Key: key, TLS: tls.Certificate{Certificate: [][]byte{raw}, PrivateKey: key, Leaf: cert}}, nil
}

// SVID is m as an x509svid.SVID (only for a well-formed leaf).
func (m *Minted) SVID() (*x509svid.SVID, error) {
	id, err := x509svid.IDFromCert(m.Cert)
	if err != nil {
		return nil, err
	}
	return &x509svid.SVID{ID: id, Certificates: []*x509.Certificate{m.Cert}, PrivateKey: m.Key}, nil
}

// Source is a static x509svid.Source and x509bundle.Source: one SVID and a set of bundles.
// A nil SVID or an empty bundle set fails every lookup (a Workload API that is not ready).
type Source struct {
	SVID    *x509svid.SVID
	Bundles *x509bundle.Set
}

// NewSource builds a Source presenting svid and trusting each CA.
func NewSource(svid *x509svid.SVID, cas ...*CA) *Source {
	set := x509bundle.NewSet()
	for _, ca := range cas {
		set.Add(ca.Bundle())
	}
	return &Source{SVID: svid, Bundles: set}
}

// GetX509SVID implements x509svid.Source.
func (s *Source) GetX509SVID() (*x509svid.SVID, error) {
	if s == nil || s.SVID == nil {
		return nil, errors.New("testsvid: no SVID")
	}
	return s.SVID, nil
}

// GetX509BundleForTrustDomain implements x509bundle.Source.
func (s *Source) GetX509BundleForTrustDomain(td spiffeid.TrustDomain) (*x509bundle.Bundle, error) {
	if s == nil || s.Bundles == nil {
		return nil, errors.New("testsvid: no bundles")
	}
	return s.Bundles.GetX509BundleForTrustDomain(td)
}

func serial() *big.Int {
	n, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 120))
	if err != nil || n.Sign() == 0 {
		return big.NewInt(time.Now().UnixNano())
	}
	return n
}
