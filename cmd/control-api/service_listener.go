package main

// In-cluster service listener.
//
// Platform callers (today tool-gw's injection classifier) reach control-api over mutual TLS
// 1.3 on CONTROL_API_SERVICE_ADDR (chart port 8444). The peer's X.509-SVID is the only
// credential (NT2-Q1): an Authorization header on this listener is 401. The handshake accepts
// only a client certificate that chains to the trust domain's SPIRE bundle and whose SPIFFE ID
// is an exact allowlist entry (svidauth.Policy.Authorizer); every request re-checks the
// verified leaf (svidauth.Policy.Verify).
//
// The listener serves only the route templates named in the allowlist's groups, using the
// same composed module handlers and the same chain as the human listener (counted, bridge,
// Pack, serviceGuard, module), with the identity taken from the connection instead of a
// bearer token. A caller reaching a served route outside its own groups is 403 after Pack;
// every other path is the human listener's 404. Sessions, CSRF and /auth/* are not served.
//
// Until the Workload API delivers the listener's own SVID and the trust bundle, every
// handshake is refused and readiness dependency service_svid is not ready; the human listener
// keeps serving (fail closed for services only).

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"log"
	"net/http"
	"strings"
	"time"

	"github.com/pingalert/agent-guard/internal/shared/svidauth"
	"github.com/pingalert/agent-guard/internal/shared/telemetry"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/spiffe/go-spiffe/v2/bundle/x509bundle"
	"github.com/spiffe/go-spiffe/v2/spiffetls/tlsconfig"
	"github.com/spiffe/go-spiffe/v2/svid/x509svid"
)

// serviceSource is what the listener needs from the Workload API: its own SVID and bundles.
type serviceSource interface {
	x509svid.Source
	x509bundle.Source
}

var errServiceSourceNotReady = errors.New("service listener: X.509 source not ready")

// newServiceTLSConfig is the listener's TLS configuration: go-spiffe's mTLS server config with
// the allowlist authorizer, TLS 1.3 only, a client certificate required and verified against
// the trust domain's current bundle (set per handshake, so bundle rotation applies), and no
// session resumption (every connection re-verifies its certificate).
func newServiceTLSConfig(src serviceSource, policy svidauth.Policy) *tls.Config {
	base := tlsconfig.MTLSServerConfig(src, src, policy.Authorizer())
	base.MinVersion = tls.VersionTLS13
	base.ClientAuth = tls.RequireAndVerifyClientCert
	base.SessionTicketsDisabled = true
	base.GetConfigForClient = func(*tls.ClientHelloInfo) (*tls.Config, error) {
		if src == nil {
			return nil, errServiceSourceNotReady
		}
		if _, err := src.GetX509SVID(); err != nil {
			return nil, errServiceSourceNotReady
		}
		b, err := src.GetX509BundleForTrustDomain(policy.TrustDomain)
		if err != nil || len(b.X509Authorities()) == 0 {
			return nil, errServiceSourceNotReady
		}
		pool := x509.NewCertPool()
		for _, c := range b.X509Authorities() {
			pool.AddCert(c)
		}
		cfg := base.Clone()
		cfg.GetConfigForClient = nil
		cfg.ClientCAs = pool
		return cfg, nil
	}
	return base
}

// serviceSVIDReadiness is the readiness dependency service_svid: not ready until the Workload
// API has delivered the listener's X.509-SVID.
func serviceSVIDReadiness(src *svidauth.LazySource) telemetry.Dependency {
	return telemetry.Dependency{Name: "service_svid", Required: true, Check: func(context.Context) error { return src.Ready() }}
}

// handshakeRefusal maps a refused handshake's error text to the bounded reason label of
// control_api_service_handshake_refusals_total ("" when it is not a refusal reason, e.g. a
// client that hung up or a source that is not ready yet).
func handshakeRefusal(msg string) string {
	switch {
	case strings.Contains(msg, "didn't provide a certificate"):
		return "no_cert"
	case strings.Contains(msg, "unsupported versions"), strings.Contains(msg, "protocol version not supported"):
		return "tls_version"
	case strings.Contains(msg, "expired or is not yet valid"):
		return "expired"
	case strings.Contains(msg, svidauth.ErrNotAllowed.Error()):
		return "not_allowed"
	case strings.Contains(msg, svidauth.ErrTrustDomain.Error()), strings.Contains(msg, "signed by unknown authority"),
		strings.Contains(msg, "could not get X509 bundle"):
		return "trust_domain"
	case strings.Contains(msg, "URI SAN"), strings.Contains(msg, "incompatible key usage"), strings.Contains(msg, "leaf SPIFFE ID"),
		strings.Contains(msg, "leaf certificate with"), strings.Contains(msg, svidauth.ErrMalformed.Error()):
		return "malformed"
	}
	return ""
}

// handshakeLog is the service server's ErrorLog: it counts refused handshakes by reason and
// logs only the bounded reason (never the peer address, certificate or SPIFFE ID).
type handshakeLog struct{ refusals *prometheus.CounterVec }

func (h handshakeLog) Write(p []byte) (int, error) {
	msg := string(p)
	if !strings.Contains(msg, "TLS handshake error") {
		log.Printf("control-api service listener: server error")
		return len(p), nil
	}
	if reason := handshakeRefusal(msg); reason != "" {
		if h.refusals != nil {
			h.refusals.WithLabelValues(reason).Inc()
		}
		log.Printf("control-api service listener: handshake refused reason=%s", reason)
	}
	return len(p), nil
}

// serviceAuth is the service listener's first link: the X.509-SVID verified on the connection
// is the identity; any Authorization header, an SVID that fails Verify or a missing,
// duplicated or non-UUIDv7 tenant header is 401.
type serviceAuth struct {
	allow *serviceAllowlist
	now   func() time.Time
}

func (a serviceAuth) clock() time.Time {
	if a.now != nil {
		return a.now()
	}
	return time.Now()
}

func (a serviceAuth) wrap(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// the relay's agent header is honoured on the relay routes only (relayAuth).
		if len(r.Header.Values("Authorization")) > 0 || len(r.Header.Values(serviceAgentHeader)) > 0 {
			writeError(w, r, http.StatusUnauthorized, "ERROR_CODE_V1_UNAUTHENTICATED", "authentication required")
			return
		}
		id, err := a.allow.policy.Verify(r.TLS, a.clock())
		if err != nil {
			writeError(w, r, http.StatusUnauthorized, "ERROR_CODE_V1_UNAUTHENTICATED", "authentication required")
			return
		}
		grant, ok := a.allow.callers[id.ID.String()]
		if !ok {
			writeError(w, r, http.StatusUnauthorized, "ERROR_CODE_V1_UNAUTHENTICATED", "authentication required")
			return
		}
		v, ok := serviceIdentity(r, id.ID.String(), grant)
		if !ok {
			writeError(w, r, http.StatusUnauthorized, "ERROR_CODE_V1_UNAUTHENTICATED", "authentication required")
			return
		}
		next.ServeHTTP(w, r.WithContext(withVerified(r.Context(), v)))
	})
}

// serviceCounted records control_api_service_requests_total{group,result}.
func (d *deps) serviceCounted(group string, next http.Handler) http.Handler {
	if d.metrics == nil {
		return next
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rec := &statusRecorder{ResponseWriter: w}
		next.ServeHTTP(rec, r)
		d.metrics.serviceRequests.WithLabelValues(group, statusClass(rec.status)).Inc()
	})
}

// serviceHandler composes the service listener from the human listener's mounted module
// handlers: only the allowlist's route templates, each behind serviceAuth, bridge, Pack and
// serviceGuard; anything else is the human listener's 404.
func (d *deps) serviceHandler(comp *composition, allow *serviceAllowlist, now func() time.Time) (http.Handler, error) {
	if comp == nil || allow == nil {
		return nil, errors.New("service listener: a v2 allowlist and a composition are required")
	}
	byRoute := map[string]inventoryEntry{}
	for _, e := range mountInventory {
		if e.Chain != chainHuman {
			continue
		}
		for _, r := range e.Routes {
			byRoute[r] = e
		}
	}
	guard := serviceGuard{db: d.db}
	if d.metrics != nil {
		guard.reads = d.metrics.serviceReads
	}
	auth := serviceAuth{allow: allow, now: now}
	mux := http.NewServeMux()
	for _, route := range allow.routes() {
		e, ok := byRoute[route]
		if !ok {
			return nil, fmt.Errorf("service listener: route %q is not served on the human chain", route)
		}
		h, ok := comp.mounted[e.Constructor]
		if !ok || h == nil {
			return nil, fmt.Errorf("service listener: %s is not mounted", e.Constructor)
		}
		inner := guard.wrap(h)
		if len(e.Packs) > 0 {
			inner = packGate(d.ents, e.Packs, inner)
		} else {
			inner = requireHumanOrServiceTenant(inner)
		}
		// the licence gate sits after service authentication and before the bridge and the pack gate.
		chain := d.counted(e.Plane, d.serviceCounted(allow.routeGroup(route), auth.wrap(d.editionGate(e, route, bridge(d.cfg.environment, inner)))))
		if agentRunRelayRoutes[route] {
			chain = d.relayChain(e, allow, now, h) // the run relay (run_relay.go)
		}
		mux.Handle(route, chain)
	}
	mux.HandleFunc("/", notFound)
	var root http.Handler = inflight(d.inflight, mux)
	if d.tele != nil {
		root = d.tele.Wrap(root)
	}
	return securityHeaders(root), nil
}

// newServiceServer is the service listener's http.Server (the human listener's timeouts).
func newServiceServer(address string, handler http.Handler, tlsCfg *tls.Config, refusals *prometheus.CounterVec) *http.Server {
	srv := newServer(address, handler)
	srv.MaxHeaderBytes = 64 << 10
	srv.TLSConfig = tlsCfg
	srv.ErrorLog = log.New(handshakeLog{refusals: refusals}, "", 0)
	return srv
}
