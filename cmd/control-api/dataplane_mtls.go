package main

// Data-plane mTLS listener (spec §6, F15). TLS 1.3, RequireAndVerifyClientCert against the
// hybrid CA. The client certificate's Subject CN is the shipped SPIFFE-style string
// "spiffe://<trust-domain>/tenant/<tenant_id>/dataplane/<dataplane_id>"
// (deploy/helm/dataplane/templates/mtls.yaml, docs/operator/hybrid.md); a URI SAN, when
// present, must equal it. The extracted tenant and data plane are the request's only identity:
// a body or path tenant_id/dataplane_id that differs is a 404 byte-identical to an unknown data
// plane. Revocation is a static file re-read at most every 30s and
// checked at the handshake AND on every request, so a keep-alive connection cannot outlive a
// revocation; an unreadable, invalid or stale (older than the max age) file refuses everything.

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/pingalert/agent-guard/internal/shared/entitlement"
	"github.com/pingalert/agent-guard/internal/shared/kernel"
	"github.com/pingalert/agent-guard/internal/shared/tenancy"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/spiffe/go-spiffe/v2/spiffeid"
)

const (
	revocationSchema       = "dataplane-revocations.v1"
	revocationReloadPeriod = 30 * time.Second
	maxDataplaneBody       = 1 << 20
)

var (
	dataplaneIDPattern = regexp.MustCompile(`^[A-Za-z0-9._-]{1,128}$`)
	serialPattern      = regexp.MustCompile(`^[0-9a-f]{1,128}$`)
)

// Refusal reasons for control_api_dataplane_refusals_total{reason}.
const (
	refuseIdentity   = "identity"
	refuseRevoked    = "revoked"
	refuseRevocation = "revocation_list"
	refuseMismatch   = "mismatch"
	refuseNoCert     = "no_certificate"
)

// dataplaneID is the identity a verified client certificate carries.
type dataplaneID struct {
	TenantID    string
	DataplaneID string
}

type dataplaneKey struct{}

func dataplaneFrom(ctx context.Context) (dataplaneID, bool) {
	v, ok := ctx.Value(dataplaneKey{}).(dataplaneID)
	return v, ok
}

// certIdentity extracts the data-plane identity from a verified leaf certificate.
func certIdentity(cert *x509.Certificate, td spiffeid.TrustDomain) (dataplaneID, error) {
	if cert == nil {
		return dataplaneID{}, errors.New("no certificate")
	}
	cn := cert.Subject.CommonName
	id, err := spiffeid.FromString(cn)
	if err != nil || id.String() != cn {
		return dataplaneID{}, errors.New("CN is not a SPIFFE ID")
	}
	if td.IsZero() || id.TrustDomain() != td {
		return dataplaneID{}, errors.New("wrong trust domain")
	}
	parts := strings.Split(strings.TrimPrefix(id.Path(), "/"), "/")
	if len(parts) != 4 || parts[0] != "tenant" || parts[2] != "dataplane" || !uuidV7.MatchString(parts[1]) ||
		!dataplaneIDPattern.MatchString(parts[3]) || parts[3] == "." || parts[3] == ".." {
		return dataplaneID{}, errors.New("path is not /tenant/<uuidv7>/dataplane/<id>")
	}
	if len(cert.URIs) > 0 {
		if len(cert.URIs) != 1 || cert.URIs[0].String() != cn {
			return dataplaneID{}, errors.New("URI SAN disagrees with the CN")
		}
	}
	return dataplaneID{TenantID: parts[1], DataplaneID: parts[3]}, nil
}

// revocations is one parsed revocation file.
type revocations struct {
	serials    map[string]bool
	dataplanes map[string]bool
	issuedAt   time.Time
}

func parseRevocations(raw []byte) (revocations, error) {
	obj, err := strictObject(raw, map[string]bool{"schema": true, "serials": true, "dataplanes": true, "issued_at": true})
	if err != nil {
		return revocations{}, err
	}
	if len(obj) != 4 {
		return revocations{}, errors.New("schema, serials, dataplanes and issued_at are required")
	}
	var schema, issued string
	if json.Unmarshal(obj["schema"], &schema) != nil || schema != revocationSchema {
		return revocations{}, errors.New("unknown schema")
	}
	if json.Unmarshal(obj["issued_at"], &issued) != nil {
		return revocations{}, errors.New("issued_at must be RFC3339")
	}
	at, err := time.Parse(time.RFC3339, issued)
	if err != nil {
		return revocations{}, errors.New("issued_at must be RFC3339")
	}
	r := revocations{serials: map[string]bool{}, dataplanes: map[string]bool{}, issuedAt: at.UTC()}
	var serials, planes []string
	if bytes.TrimSpace(obj["serials"])[0] != '[' || json.Unmarshal(obj["serials"], &serials) != nil {
		return revocations{}, errors.New("serials must be a list")
	}
	if bytes.TrimSpace(obj["dataplanes"])[0] != '[' || json.Unmarshal(obj["dataplanes"], &planes) != nil {
		return revocations{}, errors.New("dataplanes must be a list")
	}
	for _, s := range serials {
		if !serialPattern.MatchString(s) {
			return revocations{}, errors.New("serials are lowercase hex")
		}
		r.serials[strings.TrimLeft(s, "0")] = true
	}
	for _, d := range planes {
		if !dataplaneIDPattern.MatchString(d) {
			return revocations{}, errors.New("invalid dataplane id")
		}
		r.dataplanes[d] = true
	}
	return r, nil
}

// revocationList is the live, fail-closed view of the revocation file.
type revocationList struct {
	path    string
	maxAge  time.Duration
	now     func() time.Time
	mu      sync.Mutex
	loaded  time.Time
	current revocations
	valid   bool
}

func newRevocationList(path string, maxAge time.Duration, now func() time.Time) *revocationList {
	if now == nil {
		now = time.Now
	}
	return &revocationList{path: path, maxAge: maxAge, now: now}
}

// snapshot re-reads the file when the last read is older than the reload period. ok is false
// when the file is unreadable, invalid or stale: every connection and request is refused.
func (l *revocationList) snapshot() (revocations, bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.now()
	if l.loaded.IsZero() || now.Sub(l.loaded) >= revocationReloadPeriod {
		l.loaded = now
		raw, err := readBounded(l.path)
		if err == nil {
			l.current, err = parseRevocations(raw)
		}
		l.valid = err == nil
	}
	if !l.valid || now.Sub(l.current.issuedAt) > l.maxAge {
		return revocations{}, false
	}
	return l.current, true
}

// Ready reports the readiness dependency dataplane_revocations.
func (l *revocationList) Ready(context.Context) error {
	if _, ok := l.snapshot(); !ok {
		return errors.New("dataplane revocations unavailable or stale")
	}
	return nil
}

// check refuses a revoked serial or data plane.
func (l *revocationList) check(cert *x509.Certificate, id dataplaneID) (string, bool) {
	rev, ok := l.snapshot()
	if !ok {
		return refuseRevocation, false
	}
	if rev.serials[strings.TrimLeft(fmt.Sprintf("%x", cert.SerialNumber), "0")] || rev.dataplanes[id.DataplaneID] {
		return refuseRevoked, false
	}
	return "", true
}

// dataplaneGuard is the per-request check on the data-plane listener.
type dataplaneGuard struct {
	td       spiffeid.TrustDomain
	revoked  *revocationList
	ents     *entitlement.Store
	refusals *prometheus.CounterVec
}

func (g dataplaneGuard) refuse(reason string) {
	if g.refusals != nil {
		g.refusals.WithLabelValues(reason).Inc()
	}
}

// verifyConnection is the handshake check (tls.Config.VerifyConnection). Unlike
// VerifyPeerCertificate it also runs on resumed TLS sessions (gosec G123), so a session ticket
// cannot carry a revoked or re-identified certificate past it; the chain was already verified
// against the hybrid CA (RequireAndVerifyClientCert).
func (g dataplaneGuard) verifyConnection(cs tls.ConnectionState) error {
	if len(cs.VerifiedChains) == 0 || len(cs.VerifiedChains[0]) == 0 {
		g.refuse(refuseNoCert)
		return errors.New("no verified client certificate")
	}
	leaf := cs.VerifiedChains[0][0]
	id, err := certIdentity(leaf, g.td)
	if err != nil {
		g.refuse(refuseIdentity)
		return err
	}
	if reason, ok := g.revoked.check(leaf, id); !ok {
		g.refuse(reason)
		return errors.New("client certificate refused")
	}
	return nil
}

func dataplaneNotFound(w http.ResponseWriter) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusNotFound)
	_ = json.NewEncoder(w).Encode(map[string]string{"code": "ERROR_CODE_V1_NOT_FOUND", "message": "not found", "request_id": randomUUIDv7()})
}

// wrap applies the per-request identity, revocation, pack (agp.hybrid) and cross-check.
func (g dataplaneGuard) wrap(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.TLS == nil || len(r.TLS.PeerCertificates) == 0 {
			g.refuse(refuseNoCert)
			dataplaneNotFound(w)
			return
		}
		leaf := r.TLS.PeerCertificates[0]
		id, err := certIdentity(leaf, g.td)
		if err != nil {
			g.refuse(refuseIdentity)
			dataplaneNotFound(w)
			return
		}
		if reason, ok := g.revoked.check(leaf, id); !ok {
			g.refuse(reason)
			writeError(w, nil, http.StatusUnauthorized, "ERROR_CODE_V1_UNAUTHENTICATED", "authentication required")
			return
		}
		ctx, err := tenancy.WithTenant(r.Context(), id.TenantID)
		if err != nil {
			dataplaneNotFound(w)
			return
		}
		if g.ents == nil {
			dataplaneNotFound(w)
			return
		}
		state, err := g.ents.State(ctx, packAgpHybrid)
		if err != nil || state != kernel.PackEnabled {
			dataplaneNotFound(w)
			return
		}
		if !pathMatches(r, id) {
			g.refuse(refuseMismatch)
			dataplaneNotFound(w)
			return
		}
		if r.Body != nil && r.ContentLength != 0 {
			raw, err := io.ReadAll(http.MaxBytesReader(nil, r.Body, maxDataplaneBody))
			if err != nil || !bodyMatches(raw, id) {
				g.refuse(refuseMismatch)
				dataplaneNotFound(w)
				return
			}
			r.Body = io.NopCloser(bytes.NewReader(raw))
		}
		next.ServeHTTP(w, r.WithContext(context.WithValue(ctx, dataplaneKey{}, id)))
	})
}

// pathMatches compares any tenant/dataplane path value with the certificate identity.
func pathMatches(r *http.Request, id dataplaneID) bool {
	for _, name := range []string{"tenant_id", "tenant"} {
		if v := r.PathValue(name); v != "" && v != id.TenantID {
			return false
		}
	}
	for _, name := range []string{"dataplane_id", "dataplane"} {
		if v := r.PathValue(name); v != "" && v != id.DataplaneID {
			return false
		}
	}
	return true
}

// bodyMatches compares a JSON object body's top-level tenant_id/dataplane_id with the
// certificate identity. Duplicate or case-variant keys are a mismatch (fail closed); a
// non-object body names no identity.
func bodyMatches(raw []byte, id dataplaneID) bool {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || trimmed[0] != '{' {
		return true
	}
	obj, err := strictObject(trimmed, nil)
	if err != nil {
		return false
	}
	for key, val := range obj {
		lower := strings.ToLower(key)
		if lower != "tenant_id" && lower != "dataplane_id" {
			continue
		}
		if key != lower {
			return false
		}
		var s string
		if json.Unmarshal(val, &s) != nil {
			return false
		}
		if (key == "tenant_id" && s != id.TenantID) || (key == "dataplane_id" && s != id.DataplaneID) {
			return false
		}
	}
	return true
}

// newDataplaneServer builds the data-plane TLS listener's server.
func newDataplaneServer(d *deps, guard dataplaneGuard, handler http.Handler) (*http.Server, error) {
	cfg := d.cfg.dataplane
	caPEM, err := os.ReadFile(cfg.caFile)
	if err != nil {
		return nil, errors.New("data-plane CA unreadable")
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(caPEM) {
		return nil, errors.New("data-plane CA invalid")
	}
	cert, err := tls.LoadX509KeyPair(cfg.certFile, cfg.keyFile)
	if err != nil {
		return nil, errors.New("data-plane server certificate invalid")
	}
	return &http.Server{
		Addr:              cfg.addr,
		Handler:           handler,
		TLSConfig:         dataplaneTLSConfig(pool, cert, guard),
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      60 * time.Second,
		IdleTimeout:       120 * time.Second,
	}, nil
}

func dataplaneTLSConfig(pool *x509.CertPool, cert tls.Certificate, guard dataplaneGuard) *tls.Config {
	return &tls.Config{
		MinVersion:       tls.VersionTLS13,
		ClientAuth:       tls.RequireAndVerifyClientCert,
		ClientCAs:        pool,
		Certificates:     []tls.Certificate{cert},
		VerifyConnection: guard.verifyConnection,
	}
}
