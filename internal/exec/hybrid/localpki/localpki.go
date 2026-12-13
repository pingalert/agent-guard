// Package localpki mints the local demo stack's hybrid mutual-TLS PKI: one
// throwaway certificate authority, the certificate of the control plane's data-plane listener and
// one data plane's client certificate, in the shapes the real listener (cmd/control-api
// dataplane_mtls.go: TLS 1.3, RequireAndVerifyClientCert, the Subject CN
// spiffe://<trust-domain>/tenant/<tenant_id>/dataplane/<dataplane_id> with an equal URI SAN) and
// the real data-plane client (hybrid.NewMTLSClient) take.
//
// The authority's private key lives only inside Mint: it is never returned or written, so nothing
// can issue another certificate under it later (regenerate the whole set instead). Every key is
// ECDSA P-256 from the Go standard library (no primitive is implemented here). It is for
// the local demo only (scripts/local/demokeys hybrid); a real data plane's certificates come from
// the customer's PKI (docs/operator/hybrid.md "Attach cluster").
package localpki

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"math/big"
	"net"
	"net/url"
	"regexp"
	"time"

	"github.com/pingalert/agent-guard/internal/exec/temporal/hybridretention"
	"github.com/pingalert/agent-guard/internal/shared/types"

	"github.com/spiffe/go-spiffe/v2/spiffeid"
)

// Validity is the lifetime of every certificate Mint issues, the authority's included.
const Validity = 365 * 24 * time.Hour

// caName is the authority's Subject CN.
const caName = "agent-guard local hybrid CA"

// ErrInvalid is a configuration Mint refuses, or a set Check refuses.
var ErrInvalid = errors.New("localpki: invalid")

// hostName is a lowercase DNS name: dot-separated labels of 1..63 letters, digits and inner hyphens.
var hostName = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)*$`)

// Config names what Mint issues for.
type Config struct {
	TrustDomain string    // the listener's CONTROL_API_DATAPLANE_TRUST_DOMAIN
	TenantID    string    // the data plane's tenant, a UUIDv7
	DataplaneID string    // the data plane, [A-Za-z0-9._-]{1,128}
	ControlHost string    // the DNS name the data plane dials the listener by
	Now         time.Time // the start of every certificate's validity
}

// PKI is one minted set, every part PEM: the authority's certificate, the listener's certificate
// and SEC1 key, and the data plane's certificate and SEC1 key. It holds no authority key.
type PKI struct {
	CACert        []byte
	ControlCert   []byte
	ControlKey    []byte
	DataplaneCert []byte
	DataplaneKey  []byte
}

// SPIFFEID is the data plane's identity, the client certificate's Subject CN and URI SAN.
func SPIFFEID(trustDomain, tenantID, dataplaneID string) (string, error) {
	td, err := spiffeid.TrustDomainFromString(trustDomain)
	if err != nil || td.Name() != trustDomain {
		return "", ErrInvalid
	}
	if !types.Valid(types.TenantID(tenantID)) || !hybridretention.ValidDataplaneID(dataplaneID) {
		return "", ErrInvalid
	}
	id, err := spiffeid.FromSegments(td, "tenant", tenantID, "dataplane", dataplaneID)
	if err != nil {
		return "", ErrInvalid
	}
	return id.String(), nil
}

// Mint issues a fresh set for c.
func Mint(c Config) (PKI, error) {
	id, err := SPIFFEID(c.TrustDomain, c.TenantID, c.DataplaneID)
	if err != nil {
		return PKI{}, err
	}
	if len(c.ControlHost) > 253 || !hostName.MatchString(c.ControlHost) || c.Now.IsZero() {
		return PKI{}, ErrInvalid
	}
	uri, err := url.Parse(id)
	if err != nil {
		return PKI{}, ErrInvalid
	}
	notBefore, notAfter := c.Now.Add(-5*time.Minute).UTC(), c.Now.Add(Validity).UTC()
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return PKI{}, err
	}
	serial, err := newSerial()
	if err != nil {
		return PKI{}, err
	}
	caTemplate := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: caName},
		NotBefore:             notBefore,
		NotAfter:              notAfter,
		IsCA:                  true,
		BasicConstraintsValid: true,
		MaxPathLenZero:        true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTemplate, caTemplate, &caKey.PublicKey, caKey)
	if err != nil {
		return PKI{}, err
	}
	ca, err := x509.ParseCertificate(caDER)
	if err != nil {
		return PKI{}, err
	}
	issue := func(template *x509.Certificate) (certPEM, keyPEM []byte, err error) {
		key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			return nil, nil, err
		}
		if template.SerialNumber, err = newSerial(); err != nil {
			return nil, nil, err
		}
		template.NotBefore, template.NotAfter = notBefore, notAfter
		template.KeyUsage = x509.KeyUsageDigitalSignature
		der, err := x509.CreateCertificate(rand.Reader, template, ca, &key.PublicKey, caKey)
		if err != nil {
			return nil, nil, err
		}
		keyDER, err := x509.MarshalECPrivateKey(key)
		if err != nil {
			return nil, nil, err
		}
		return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER}), nil
	}
	p := PKI{CACert: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER})}
	if p.ControlCert, p.ControlKey, err = issue(&x509.Certificate{
		Subject:     pkix.Name{CommonName: c.ControlHost},
		DNSNames:    []string{c.ControlHost, "localhost"},
		IPAddresses: []net.IP{net.IPv4(127, 0, 0, 1)},
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}); err != nil {
		return PKI{}, err
	}
	if p.DataplaneCert, p.DataplaneKey, err = issue(&x509.Certificate{
		Subject:     pkix.Name{CommonName: id},
		URIs:        []*url.URL{uri},
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}); err != nil {
		return PKI{}, err
	}
	return p, nil
}

// Check reads a set back as its two peers will at time at: the authority is one certificate; the
// listener's certificate is its key's and chains to the authority for server use under
// c.ControlHost; the data plane's is its key's, chains to it for client use, and names c's SPIFFE
// ID as its CN and only URI SAN.
func Check(p PKI, c Config, at time.Time) error {
	id, err := SPIFFEID(c.TrustDomain, c.TenantID, c.DataplaneID)
	if err != nil {
		return err
	}
	block, rest := pem.Decode(p.CACert)
	if block == nil || block.Type != "CERTIFICATE" || len(bytes.TrimSpace(rest)) != 0 {
		return ErrInvalid
	}
	ca, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return ErrInvalid
	}
	roots := x509.NewCertPool()
	roots.AddCert(ca)
	leaf := func(certPEM, keyPEM []byte, usage x509.ExtKeyUsage, host string) (*x509.Certificate, error) {
		pair, err := tls.X509KeyPair(certPEM, keyPEM)
		if err != nil {
			return nil, ErrInvalid
		}
		cert, err := x509.ParseCertificate(pair.Certificate[0])
		if err != nil {
			return nil, ErrInvalid
		}
		if _, err = cert.Verify(x509.VerifyOptions{Roots: roots, DNSName: host, CurrentTime: at, KeyUsages: []x509.ExtKeyUsage{usage}}); err != nil {
			return nil, ErrInvalid
		}
		return cert, nil
	}
	if _, err = leaf(p.ControlCert, p.ControlKey, x509.ExtKeyUsageServerAuth, c.ControlHost); err != nil {
		return err
	}
	dp, err := leaf(p.DataplaneCert, p.DataplaneKey, x509.ExtKeyUsageClientAuth, "")
	if err != nil {
		return err
	}
	if dp.Subject.CommonName != id || len(dp.URIs) != 1 || dp.URIs[0].String() != id {
		return ErrInvalid
	}
	return nil
}

// newSerial is a random positive 127-bit serial number.
func newSerial() (*big.Int, error) {
	n, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 127))
	if err != nil {
		return nil, err
	}
	return n.Add(n, big.NewInt(1)), nil
}
