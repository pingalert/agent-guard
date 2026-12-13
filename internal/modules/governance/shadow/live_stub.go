package shadow

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"errors"
	"io"
	"log"
	"math/big"
	"net"
	"net/http"
	"regexp"
	"strings"
	"sync"
	"time"
)

// This file is the authenticated HTTPS inventory stub used by the live-feed tests and by
// scripts/e2e/shadow_live_stub.sh. It is never mounted by a production binary. Its
// certificate authority and server key are generated in memory for each run; no key
// material is committed or written to disk.

// StubPKI is a throwaway certificate authority plus one server certificate.
type StubPKI struct {
	// CertPool trusts only this run's CA.
	CertPool *x509.CertPool
	// Certificate is the server certificate and key for the listed hosts.
	Certificate tls.Certificate
	// FingerprintSHA256 is the hex sha256 of the server certificate (DER).
	FingerprintSHA256 string
}

// NewStubPKI issues a CA and a server certificate valid for the next hour.
func NewStubPKI(hosts ...string) (*StubPKI, error) {
	now := time.Now()
	return NewStubPKIValidity(now.Add(-time.Minute), now.Add(time.Hour), hosts...)
}

// NewStubPKIValidity issues a CA and a server certificate valid in [notBefore, notAfter].
func NewStubPKIValidity(notBefore, notAfter time.Time, hosts ...string) (*StubPKI, error) {
	if len(hosts) == 0 {
		return nil, errors.New("stub pki: at least one host")
	}
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	caTemplate := &x509.Certificate{
		SerialNumber: serial(), Subject: pkix.Name{CommonName: "agent-guard shadow live stub CA"},
		NotBefore: notBefore.Add(-time.Minute), NotAfter: notAfter.Add(time.Minute),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTemplate, caTemplate, &caKey.PublicKey, caKey)
	if err != nil {
		return nil, err
	}
	ca, err := x509.ParseCertificate(caDER)
	if err != nil {
		return nil, err
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	leaf := &x509.Certificate{
		SerialNumber: serial(), Subject: pkix.Name{CommonName: hosts[0]}, NotBefore: notBefore, NotAfter: notAfter,
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	for _, host := range hosts {
		if ip := net.ParseIP(host); ip != nil {
			leaf.IPAddresses = append(leaf.IPAddresses, ip)
		} else {
			leaf.DNSNames = append(leaf.DNSNames, host)
		}
	}
	leafDER, err := x509.CreateCertificate(rand.Reader, leaf, ca, &key.PublicKey, caKey)
	if err != nil {
		return nil, err
	}
	pool := x509.NewCertPool()
	pool.AddCert(ca)
	sum := sha256.Sum256(leafDER)
	return &StubPKI{CertPool: pool, Certificate: tls.Certificate{Certificate: [][]byte{leafDER, caDER}, PrivateKey: key},
		FingerprintSHA256: hex.EncodeToString(sum[:])}, nil
}

func serial() *big.Int {
	n, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 120))
	if err != nil {
		return big.NewInt(time.Now().UnixNano())
	}
	return n
}

// LiveStubConfig configures StartLiveStub. Feeds maps a feed name (the connector kind) to
// the JSON served at /v1/inventory/{name}.
type LiveStubConfig struct {
	PKI   *StubPKI
	Token []byte
	Feeds map[string][]byte
}

// StubStats counts what the stub saw after TLS. ExecuteCalls counts every request that is
// not an inventory read (any non-GET method, or an execute/invoke/run/call/action path), so
// a connector that tried to act on the inventory would be recorded.
type StubStats struct {
	Requests      int `json:"requests"`
	InventoryGets int `json:"inventory_gets"`
	Unauthorized  int `json:"unauthorized"`
	ExecuteCalls  int `json:"execute_calls"`
	NonGET        int `json:"non_get"`
}

// LiveStub is a TLS 1.3 HTTPS inventory server requiring a bearer credential.
type LiveStub struct {
	base     string
	server   *http.Server
	listener net.Listener
	token    []byte
	feeds    map[string][]byte
	mu       sync.Mutex
	stats    StubStats
	done     chan struct{}
}

var executePath = regexp.MustCompile(`(?i)/(execute|exec|invoke|run|runs|call|calls|actions?|tools)(/|$)`)

// StartLiveStub listens on 127.0.0.1 with an ephemeral port.
func StartLiveStub(cfg LiveStubConfig) (*LiveStub, error) {
	if cfg.PKI == nil || len(cfg.Token) < 16 || len(cfg.Feeds) == 0 {
		return nil, errors.New("live stub: pki, a 16+ byte token and at least one feed are required")
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, err
	}
	s := &LiveStub{token: append([]byte(nil), cfg.Token...), feeds: map[string][]byte{}, done: make(chan struct{})}
	for name, body := range cfg.Feeds {
		s.feeds[name] = append([]byte(nil), body...)
	}
	s.listener = tls.NewListener(ln, &tls.Config{Certificates: []tls.Certificate{cfg.PKI.Certificate}, MinVersion: tls.VersionTLS13})
	s.base = "https://" + ln.Addr().String()
	s.server = &http.Server{Handler: http.HandlerFunc(s.serve), ReadHeaderTimeout: 5 * time.Second,
		ErrorLog: log.New(io.Discard, "", 0)}
	go func() {
		defer close(s.done)
		_ = s.server.Serve(s.listener)
	}()
	return s, nil
}

// URL is the https URL of one feed.
func (s *LiveStub) URL(feed string) string { return s.base + "/v1/inventory/" + feed }

// Stats returns a snapshot of the counters.
func (s *LiveStub) Stats() StubStats {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.stats
}

func (s *LiveStub) Close() error {
	err := s.server.Close()
	<-s.done
	return err
}

func (s *LiveStub) serve(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	s.mu.Lock()
	s.stats.Requests++
	nonGet := r.Method != http.MethodGet
	execute := nonGet || executePath.MatchString(r.URL.Path)
	if nonGet {
		s.stats.NonGET++
	}
	if execute {
		s.stats.ExecuteCalls++
	}
	s.mu.Unlock()
	if execute {
		// The stub never performs anything; it only records the attempt.
		http.Error(w, "observe-only inventory", http.StatusMethodNotAllowed)
		return
	}
	if !s.authorized(r.Header.Get("Authorization")) {
		s.mu.Lock()
		s.stats.Unauthorized++
		s.mu.Unlock()
		w.Header().Set("WWW-Authenticate", `Bearer realm="shadow-inventory"`)
		http.Error(w, "authentication required", http.StatusUnauthorized)
		return
	}
	name, ok := strings.CutPrefix(r.URL.Path, "/v1/inventory/")
	body, found := s.feeds[name]
	if !ok || !found {
		http.NotFound(w, r)
		return
	}
	s.mu.Lock()
	s.stats.InventoryGets++
	s.mu.Unlock()
	w.Header().Set("Content-Type", "application/json")
	_, _ = w.Write(body)
}

func (s *LiveStub) authorized(header string) bool {
	token, ok := strings.CutPrefix(header, "Bearer ")
	return ok && subtle.ConstantTimeCompare([]byte(token), s.token) == 1
}
