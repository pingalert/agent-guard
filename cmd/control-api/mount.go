package main

// Composition of the human listener (spec §1, §2). Every inventory route is registered on one
// ServeMux with the chain its entry names; anything else is a 404 indistinguishable from a
// disabled pack. A group whose dependencies are not configured stays mounted and answers 503
// to every authenticated request in its packs.

import (
	"bytes"
	"context"
	"database/sql"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"time"

	"github.com/pingalert/agent-guard/internal/exec/modelgw"
	"github.com/pingalert/agent-guard/internal/exec/runtime"
	"github.com/pingalert/agent-guard/internal/modules/governance/invoke"
	"github.com/pingalert/agent-guard/internal/shared/api/middleware"
	"github.com/pingalert/agent-guard/internal/shared/edition"
	"github.com/pingalert/agent-guard/internal/shared/entitlement"
	"github.com/pingalert/agent-guard/internal/shared/identity"
	"github.com/pingalert/agent-guard/internal/shared/identity/scim"
	"github.com/pingalert/agent-guard/internal/shared/kernel"
	"github.com/pingalert/agent-guard/internal/shared/kill"
	"github.com/pingalert/agent-guard/internal/shared/statuspage"
	"github.com/pingalert/agent-guard/internal/shared/storage/object"
	"github.com/pingalert/agent-guard/internal/shared/taint"
	"github.com/pingalert/agent-guard/internal/shared/telemetry"
	"github.com/pingalert/agent-guard/internal/shared/valkey"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promhttp"
)

// deps are the composition inputs; a nil field is an unconfigured dependency.
type deps struct {
	cfg      config
	db       *sql.DB
	objects  object.ObjectStore
	ents     *entitlement.Store
	install  kernel.Entitlements
	resolved kernel.Resolution
	sessions identity.SessionStore
	login    identity.Deps // /auth/* adapters (OIDC/SAML, audit sink)
	services *serviceVerifier
	// agents verifies agent bearers of the local issuer (nil unless configured).
	agents *agentVerifier
	// serviceSource is the service listener's Workload API X.509 source (nil: no listener).
	serviceSource serviceSource
	temporal      *temporalDeps
	risk          riskDecider
	policies      policySources
	// revocations is the data-plane revocation list (nil: no data-plane listener).
	revocations *revocationList
	gateway     modelgw.ModelGateway
	status      statuspage.Source
	tele        *telemetry.Telemetry
	readiness   []telemetry.Dependency
	metrics     *compositionMetrics
	// SCIM test overrides: the principal store, the session revoker, the
	// login gate and the gate cache's clock. scimGate also holds the one gate built per
	// composition.
	scimStore   scim.PrincipalStore
	scimRevoker scim.SessionRevoker
	scimGate    loginGate
	scimClock   func() time.Time
	inflight    *atomic.Int64
	// runStore overrides the run-taint Valkey store (tests). runTaint is the
	// run taint composed with CONTROL_API_RUN_TAINT=enabled, which the runtime manager's run
	// binder binds every driven run to (runtime_compose.go); nil when it is off.
	runStore taint.RunStore
	runTaint *invoke.RunTaint

	// the composed runtime (nil: CONTROL_API_RUNTIME
	// unset), the gateway budget test override and the completion metrics.
	runtime           *runtimeComposition
	gatewayBudget     modelgw.Budget
	completionMetrics *completionMetrics

	// kill is the composed kill snapshot publisher and kill API service (
	// kill_publisher.go); nil: kill unconfigured or agp.tools and agp.hybrid off at install.
	kill *killComposition

	// killChecker and killAgentOf override control-api's kill reader and the runtime's agent lookup
	// (tests, kill_guard.go). nil: the kill_records reads (kill.TxChecker on a run start's
	// transaction, kill.PostgresChecker elsewhere) and the agent_versions read over db.
	killChecker kill.Checker
	killAgentOf runtime.AgentOf

	// killContain is the kill switch's engage consumer (kill_contain.go); nil: not started
	// (kill unconfigured or agp.tools and agp.hybrid off at install).
	killContain *killContainment

	// ssf is the SSF/CAEP receiver (ssf_receiver.go); nil: CONTROL_API_SSF_RECEIVER unset.
	ssf *ssfComposition

	// lifecyclePub overrides the publisher a tenant lifecycle transition republishes the tenant's kill
	// snapshot through (tests, tenant_suspend.go). nil: kill.pub when kill is composed.
	lifecyclePub snapshotPublisher

	// edition is the installation's licence, loaded once at boot; nil: defaultEdition.
	edition *edition.State
}

// editionState is the installation's licence: d.edition, or defaultEdition when it is nil.
func (d *deps) editionState() *edition.State {
	if d.edition != nil {
		return d.edition
	}
	return defaultEdition
}

// licensed reports whether the licence enables f now.
func (d *deps) licensed(f edition.Feature) bool { return d.editionState().Enabled(f) }

// editionGate is the licence gate of one route pattern: next when the pattern needs no feature, else
// edition.Require. Both listeners apply it after authentication and before the bridge and the pack gate, so a gated
// route of an unlicensed install answers the licence 403 whatever its pack state, and an anonymous request still 401.
func (d *deps) editionGate(e inventoryEntry, pattern string, next http.Handler) http.Handler {
	f := e.featureOf(pattern)
	if f == "" {
		return next
	}
	return edition.Require(d.editionState(), f, next)
}

// compositionMetrics are the control-api metrics (spec Observability).
type compositionMetrics struct {
	registry     *prometheus.Registry
	requests     *prometheus.CounterVec
	dpRefusals   *prometheus.CounterVec
	serviceReads *prometheus.CounterVec
	// service listener requests, handshake refusals, plaintext bearer refusals.
	serviceRequests   *prometheus.CounterVec
	serviceHandshakes *prometheus.CounterVec
	plaintextRefused  *prometheus.CounterVec
	saturation        *prometheus.GaugeVec
	backlog           *prometheus.GaugeVec
	// SCIM operations, sessions revoked and login-gate refusals.
	scimOperations    *prometheus.CounterVec
	scimRevoked       prometheus.Counter
	scimLoginRefusals *prometheus.CounterVec
	// deprovision cascade starts by result (deprovision_cascade.go).
	deprovisionCascadeStarts *prometheus.CounterVec
}

func newCompositionMetrics() *compositionMetrics {
	m := &compositionMetrics{
		registry:        prometheus.NewRegistry(),
		requests:        prometheus.NewCounterVec(prometheus.CounterOpts{Name: "control_api_requests_total", Help: "Mounted-route requests by plane group and status class."}, []string{"group", "result"}),
		dpRefusals:      prometheus.NewCounterVec(prometheus.CounterOpts{Name: "control_api_dataplane_refusals_total", Help: "Data-plane connections or requests refused, by reason."}, []string{"reason"}),
		serviceReads:    prometheus.NewCounterVec(prometheus.CounterOpts{Name: "control_api_service_reads_total", Help: "Allowlisted service reads, by route template."}, []string{"route"}),
		serviceRequests: prometheus.NewCounterVec(prometheus.CounterOpts{Name: "control_api_service_requests_total", Help: "Service-listener requests by allowlist route group and status class."}, []string{"group", "result"}),
		serviceHandshakes: prometheus.NewCounterVec(prometheus.CounterOpts{Name: "control_api_service_handshake_refusals_total",
			Help: "Service-listener TLS handshakes refused, by reason."}, []string{"reason"}),
		plaintextRefused: prometheus.NewCounterVec(prometheus.CounterOpts{Name: "control_api_service_plaintext_refused_total",
			Help: "Bearer credentials refused on the plain-HTTP listener: service (outside local/ci), agent (a refused local agent bearer)."}, []string{"credential"}),
		saturation: prometheus.NewGaugeVec(prometheus.GaugeOpts{Name: "platform_saturation_ratio", Help: "Saturation 0..1: max of in-flight, DB pool and span-queue fill."}, []string{"component"}),
		backlog:    prometheus.NewGaugeVec(prometheus.GaugeOpts{Name: "platform_outbox_backlog", Help: "Install-wide unpublished, non-poisoned outbox rows (absent when the count function is unusable)."}, []string{"scope"}),
		scimOperations: prometheus.NewCounterVec(prometheus.CounterOpts{Name: "control_api_scim_operations_total",
			Help: "SCIM sync and deprovision operations by result."}, []string{"kind", "result"}),
		scimRevoked: prometheus.NewCounter(prometheus.CounterOpts{Name: "control_api_scim_sessions_revoked_total",
			Help: "Sessions revoked by SCIM deprovisioning."}),
		scimLoginRefusals: prometheus.NewCounterVec(prometheus.CounterOpts{Name: "control_api_scim_login_refusals_total",
			Help: "Sessions refused because SCIM deactivated their principal, refusal audit failures and gate store failures."}, []string{"result"}),
		deprovisionCascadeStarts: prometheus.NewCounterVec(prometheus.CounterOpts{Name: "control_api_deprovision_cascade_starts_total",
			Help: "Deprovision cascade starts after a SCIM deprovision: started, not_entitled, start_failed, schedule_failed."}, []string{"result"}),
	}
	for _, result := range cascadeResults {
		m.deprovisionCascadeStarts.WithLabelValues(result)
	}
	m.registry.MustRegister(m.requests, m.dpRefusals, m.serviceReads, m.serviceRequests,
		m.serviceHandshakes, m.plaintextRefused, m.saturation, m.backlog, m.scimOperations, m.scimRevoked, m.scimLoginRefusals,
		m.deprovisionCascadeStarts)
	// the shared Valkey client's connection and command counters.
	if err := valkey.RegisterMetrics(m.registry); err != nil {
		panic(err)
	}
	return m
}

// composition is the built human listener.
type composition struct {
	handler  http.Handler
	handlers map[string]http.Handler // by inventory constructor (nil: unconfigured)
	mounted  map[string]http.Handler // the handler actually registered, after wrappers
}

// packGate nests middleware.Pack for every pack (all must be enabled; 404 otherwise).
func packGate(store *entitlement.Store, ids []kernel.PackID, next http.Handler) http.Handler {
	h := next
	for i := len(ids) - 1; i >= 0; i-- {
		h = middleware.Pack(store, ids[i], h)
	}
	return h
}

// unavailable answers 503 for an authenticated request to a group without its dependencies.
func unavailable() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		writeError(w, r, http.StatusServiceUnavailable, "ERROR_CODE_V1_UNAVAILABLE", "unavailable")
	})
}

func notFound(w http.ResponseWriter, r *http.Request) {
	writeError(w, r, http.StatusNotFound, "ERROR_CODE_V1_NOT_FOUND", "not found")
}

// humanChain is authenticate -> bridge -> Pack -> service guard -> CSRF -> module.
func (d *deps) humanChain(e inventoryEntry, h http.Handler) http.Handler {
	return d.authenticate(d.postAuthChain(e, h))
}

// humanRoute is one pattern's human chain: authenticate -> edition gate -> agent guard -> bridge -> Pack ->
// service guard -> CSRF -> module.
func (d *deps) humanRoute(e inventoryEntry, pattern string, h http.Handler) http.Handler {
	return d.authenticate(d.editionGate(e, pattern, d.postAuthChain(e, h)))
}

// authenticate wraps next in the human listener's authenticator.
func (d *deps) authenticate(next http.Handler) http.Handler {
	auth := authenticator{sessions: sessionAuth{store: d.sessions, roles: d.cfg.roleMap}, services: d.services, agents: d.agents, local: d.cfg.local,
		bearer: d.cfg.plaintextBearer, gate: d.loginGate()}
	if d.metrics != nil {
		auth.plaintextRefused = d.metrics.plaintextRefused
		auth.refusals = d.metrics.scimLoginRefusals
	}
	return auth.Authenticate(next)
}

// postAuthChain is everything after authenticate: agent guard -> bridge -> Pack -> service
// guard -> CSRF -> module. The agent guard
// (agent_identity.go) is first, so an agent principal is refused everywhere but its three
// route templates before the bridge, a pack lookup or a module runs.
func (d *deps) postAuthChain(e inventoryEntry, h http.Handler) http.Handler {
	guard := serviceGuard{db: d.db}
	if d.metrics != nil {
		guard.reads = d.metrics.serviceReads
	}
	inner := guard.wrap(csrfGuard(h))
	if len(e.Packs) > 0 {
		inner = packGate(d.ents, e.Packs, inner)
	} else {
		inner = requireHumanOrServiceTenant(inner)
	}
	return agentGuard(bridge(d.cfg.environment, inner))
}

// requireHumanOrServiceTenant is the core-route equivalent of Pack's tenant check: core
// groups (tenancy, kill, audit trail) have no pack but still need the bridged tenant, and a
// service identity reaching one is refused by the service guard.
func requireHumanOrServiceTenant(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		next.ServeHTTP(w, r)
	})
}

// counted records control_api_requests_total{group,result}.
func (d *deps) counted(group string, next http.Handler) http.Handler {
	if d.metrics == nil {
		return next
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rec := &statusRecorder{ResponseWriter: w}
		next.ServeHTTP(rec, r)
		d.metrics.requests.WithLabelValues(group, statusClass(rec.status)).Inc()
	})
}

func statusClass(status int) string {
	if status == 0 {
		status = http.StatusOK
	}
	switch status / 100 {
	case 2:
		return "2xx"
	case 3:
		return "3xx"
	case 4:
		return "4xx"
	default:
		return "5xx"
	}
}

// statusRecorder captures the status code a handler wrote.
type statusRecorder struct {
	http.ResponseWriter
	status int
}

func (s *statusRecorder) WriteHeader(code int) {
	if s.status == 0 {
		s.status = code
	}
	s.ResponseWriter.WriteHeader(code)
}

func (s *statusRecorder) Write(p []byte) (int, error) {
	if s.status == 0 {
		s.status = http.StatusOK
	}
	return s.ResponseWriter.Write(p)
}

// Unwrap lets http.ResponseController reach the connection's Flush and deadlines (streams).
func (s *statusRecorder) Unwrap() http.ResponseWriter { return s.ResponseWriter }

// compose builds every module handler and registers the human listener.
func compose(d *deps) (*composition, error) {
	if d.metrics == nil {
		d.metrics = newCompositionMetrics()
	}
	if d.inflight == nil {
		d.inflight = &atomic.Int64{}
	}
	handlers := map[string]http.Handler{}
	for _, build := range []func(*deps, map[string]http.Handler) error{mountGovernance, mountShared} {
		if err := build(d, handlers); err != nil {
			return nil, err
		}
	}
	// GET /v1/edition reads only the installation's licence (no dependency).
	handlers["shared/edition.NewHandler"] = edition.NewHandler(d.editionState())
	c := &composition{handlers: handlers, mounted: map[string]http.Handler{}}
	mux := http.NewServeMux()
	for _, e := range mountInventory {
		h := handlers[e.Constructor]
		switch {
		case h == nil && e.Chain == chainPublic:
			// A disabled public surface (status page off, no session store) is absent.
			h = http.HandlerFunc(notFound)
		case h == nil:
			h = unavailable()
		}
		c.mounted[e.Constructor] = h
		for _, pattern := range e.Routes {
			var chain http.Handler
			switch e.Chain {
			case chainPublic, chainOwnAuth:
				chain = h
			default:
				chain = d.humanRoute(e, pattern, h)
			}
			mux.Handle(pattern, d.counted(e.Plane, chain))
		}
	}
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusOK) })
	mux.Handle("GET /metrics", d.metricsHandler())
	mux.Handle("GET /api/v1/packs", d.packsRoute())
	mux.HandleFunc("/", notFound)
	var root http.Handler = inflight(d.inflight, mux)
	if d.tele != nil {
		root = d.tele.Wrap(root)
	}
	// every human-listener response (routes, probes, metrics, errors, the 404)
	// carries nosniff, the strict JSON-only CSP and X-Frame-Options DENY.
	c.handler = securityHeaders(root)
	return c, nil
}

func inflight(n *atomic.Int64, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n.Add(1)
		defer n.Add(-1)
		next.ServeHTTP(w, r)
	})
}

// metricsHandler serves the telemetry registry and the composition registry in the plain
// text exposition format (one scrape, two registries with disjoint metric families).
func (d *deps) metricsHandler() http.Handler {
	own := promhttp.HandlerFor(d.metrics.registry, promhttp.HandlerOpts{})
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		plain := r.Clone(context.Background())
		plain.Header.Del("Accept")
		// promhttp gzips when asked; the two bodies are concatenated and labelled plain text.
		plain.Header.Del("Accept-Encoding")
		var body bytes.Buffer
		for _, h := range []http.Handler{d.teleMetrics(), own} {
			if h == nil {
				continue
			}
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, plain)
			if rec.Code != http.StatusOK {
				w.WriteHeader(http.StatusInternalServerError)
				return
			}
			body.Write(rec.Body.Bytes())
		}
		w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
		_, _ = w.Write(body.Bytes())
	})
}

func (d *deps) teleMetrics() http.Handler {
	if d.tele == nil {
		return nil
	}
	return d.tele.Metrics()
}
