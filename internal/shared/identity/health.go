package identity

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"sync"
	"sync/atomic"
	"time"
)

// Identity health (console P0-7). The facts are install-wide opaque keys of the session store: self-hosted is one
// organisation. Each holds the RFC 3339 time it was last written and nothing else, never a group, a
// tenant, a subject or a configuration value. groups_claim and bootstrap_group are monotone: once a good
// sign-in is recorded, a later bad one never turns the check failing.
const (
	HealthLastLoginKey             = "health:last_login_at"
	HealthLastGroupsKey            = "health:last_login_groups_at"
	HealthLastLoginNotBootstrapKey = "health:last_login_not_bootstrap_at"
	HealthLastLoginBootstrapKey    = "health:last_login_bootstrap_at"
	HealthLastSCIMKey              = "health:last_scim_at"

	// HealthTTL keeps a fact for 400 days after it was last written.
	HealthTTL = 400 * 24 * time.Hour
	// SCIMHealthInterval: a replica writes the SCIM fact at most once per interval.
	SCIMHealthInterval = time.Minute
	// DiscoveryInterval: the issuer's discovery document is fetched at most once per interval per replica, with
	// DiscoveryTimeout; StatusTTL: the computed answer of GET /auth/setup-status is reused for StatusTTL.
	DiscoveryInterval = 60 * time.Second
	DiscoveryTimeout  = 5 * time.Second
	StatusTTL         = 10 * time.Second

	// statusComputeTimeout bounds one computation (the fact reads; the discovery fetch has its own timeout).
	statusComputeTimeout = 10 * time.Second
	// healthWriteTimeout bounds the best-effort fact writes of a sign-in and of a SCIM request, on a context the
	// caller cannot cancel: a stalled store slows neither by more than this.
	healthWriteTimeout = time.Second
)

// The checks of GET /auth/setup-status, their statuses and the overall state.
const (
	CheckIssuerDiscovery = "issuer_discovery"
	CheckGroupsClaim     = "groups_claim"
	CheckBootstrapGroup  = "bootstrap_group"
	CheckSCIMSync        = "scim_sync"

	StatusOK      = "ok"
	StatusFailing = "failing"
	StatusUnknown = "unknown"

	StateOK         = "ok"
	StateIncomplete = "incomplete"
)

// Remedies are fixed sentences: they never carry a configuration value, a group, a URL or an IdP's error text.
const (
	RemedyIssuerDiscovery = "The control API cannot read a valid OpenID Connect discovery document from the identity provider. Check the issuer URL in the install values and that the control API can reach the identity provider over HTTPS."
	RemedyGroupsClaim     = "No sign-in has carried a groups claim yet. Configure the identity provider to send the groups claim in the ID token, then sign in again."
	RemedyBootstrapGroup  = "No member of the bootstrap admin group has signed in while setup is open. Sign in as a member of that group, or correct the group in the install values."
	RemedySCIMSync        = "No SCIM request has reached the control API yet. Connect the identity provider's SCIM provisioning with the SCIM base URL and a token from the setup checklist."
)

// ErrIssuerNotConfigured is the issuer_discovery failure of an install without OIDC.
var ErrIssuerNotConfigured = errors.New("identity: no OIDC issuer configured")

// HealthHooks lets the login path record whether a person who signed in while setup was open is a bootstrap admin.
// Both are needed; without them no bootstrap fact is recorded.
type HealthHooks struct {
	// SetupOpen reports whether the tenant's first-run setup is still open; an error records nothing.
	SetupOpen func(ctx context.Context, tenantID string) (bool, error)
	// BootstrapAdmin reports whether groups hold the install's bootstrap admin group (rolemap.IsBootstrapAdmin).
	BootstrapAdmin func(groups []string) bool
}

// recordLoginHealth writes the facts of a completed sign-in: always the last sign-in; the last sign-in that carried
// groups; while the tenant's setup is open, the last bootstrap-admin or the last not-bootstrap sign-in. Best effort:
// a store error is ignored and never fails the sign-in, and the whole write (setup-state read included) is bounded by
// healthWriteTimeout on a context the caller cannot cancel.
func (s *service) recordLoginHealth(ctx context.Context, session Session) {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), healthWriteTimeout)
	defer cancel()
	store := s.deps.Store
	at := s.now().Format(time.RFC3339Nano)
	if h := s.deps.Health; h != nil && h.SetupOpen != nil && h.BootstrapAdmin != nil {
		if open, err := h.SetupOpen(ctx, session.TenantID); err == nil && open {
			key := HealthLastLoginNotBootstrapKey
			if h.BootstrapAdmin(session.Groups) {
				key = HealthLastLoginBootstrapKey
			}
			_ = store.PutOpaque(ctx, key, at, HealthTTL)
		}
	}
	if len(session.Groups) > 0 {
		_ = store.PutOpaque(ctx, HealthLastGroupsKey, at, HealthTTL)
	}
	_ = store.PutOpaque(ctx, HealthLastLoginKey, at, HealthTTL)
}

// SCIMHealth records the last successful SCIM request, at most once per SCIMHealthInterval per replica.
type SCIMHealth struct {
	store SessionStore
	now   func() time.Time
	last  atomic.Int64 // unix nanoseconds of the last write this replica attempted
}

// NewSCIMHealth returns the recorder; now nil is time.Now.
func NewSCIMHealth(store SessionStore, now func() time.Time) *SCIMHealth {
	if now == nil {
		now = time.Now
	}
	return &SCIMHealth{store: store, now: now}
}

// Synced records a successful SCIM request (best effort, bounded by healthWriteTimeout). A clock that stepped
// back since the last write (a negative age) writes again rather than waiting for the clock to catch up.
func (h *SCIMHealth) Synced(ctx context.Context) {
	if h == nil || h.store == nil {
		return
	}
	now := h.now().UTC()
	last := h.last.Load()
	if age := now.Sub(time.Unix(0, last)); last != 0 && age >= 0 && age < SCIMHealthInterval {
		return
	}
	if !h.last.CompareAndSwap(last, now.UnixNano()) {
		return
	}
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), healthWriteTimeout)
	defer cancel()
	_ = h.store.PutOpaque(ctx, HealthLastSCIMKey, now.Format(time.RFC3339Nano), HealthTTL)
}

// CheckResult is one check of the setup status.
type CheckResult struct {
	Check  string `json:"check"`
	Status string `json:"status"`
	Remedy string `json:"remedy"`
}

// SetupStatus is the body of GET /auth/setup-status.
type SetupStatus struct {
	State  string        `json:"state"`
	Checks []CheckResult `json:"checks"`
}

// HealthConfig composes a HealthStatus.
type HealthConfig struct {
	// Store holds the facts; nil reads every fact as unknown.
	Store SessionStore
	// Discovery checks the issuer's discovery document; nil is an install without OIDC (issuer_discovery failing).
	// Its error is never shown.
	Discovery func(ctx context.Context) error
	// BootstrapTracked is true when the login path records the bootstrap fact (HealthHooks composed); false reports
	// bootstrap_group unknown.
	BootstrapTracked bool
	// Now is the clock (nil: time.Now).
	Now func() time.Time
	// Observe, when set, receives every computed status (metrics).
	Observe func(SetupStatus)
}

// HealthStatus computes the setup status at bounded cost: the discovery document at most once per
// DiscoveryInterval (one fetch at a time, DiscoveryTimeout each, on a context the caller cannot cancel), the answer
// at most once per StatusTTL (one computation at a time; concurrent callers wait for it).
type HealthStatus struct {
	cfg HealthConfig

	discMu  sync.Mutex
	discAt  time.Time
	discErr error
	discSet bool

	mu     sync.Mutex
	body   []byte
	bodyAt time.Time
	flight chan struct{}

	// computeTimeout is statusComputeTimeout; the in-package tests shorten it.
	computeTimeout time.Duration
}

// NewHealthStatus returns the status source.
func NewHealthStatus(cfg HealthConfig) *HealthStatus {
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	return &HealthStatus{cfg: cfg, computeTimeout: statusComputeTimeout}
}

// DiscoveryCheck is the readiness check of the identity dependency (Required: false, P0-7): the cached
// issuer_discovery result.
func (h *HealthStatus) DiscoveryCheck(ctx context.Context) error { return h.discovery(ctx) }

func (h *HealthStatus) discovery(ctx context.Context) error {
	h.discMu.Lock()
	defer h.discMu.Unlock()
	now := h.cfg.Now()
	if h.discSet && now.Sub(h.discAt) < DiscoveryInterval {
		return h.discErr
	}
	err := ErrIssuerNotConfigured
	if h.cfg.Discovery != nil {
		dctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), DiscoveryTimeout)
		err = h.cfg.Discovery(dctx)
		cancel()
	}
	h.discErr, h.discAt, h.discSet = err, now, true
	return err
}

// Status returns the current status, computing it at most once per StatusTTL.
func (h *HealthStatus) Status(ctx context.Context) (SetupStatus, bool) {
	body, ok := h.answer(ctx)
	if !ok {
		return SetupStatus{}, false
	}
	var out SetupStatus
	if err := json.Unmarshal(body, &out); err != nil {
		return SetupStatus{}, false
	}
	return out, true
}

func (h *HealthStatus) answer(ctx context.Context) ([]byte, bool) {
	done := make(chan struct{})
	for {
		h.mu.Lock()
		if h.body != nil && h.cfg.Now().Sub(h.bodyAt) < StatusTTL {
			body := h.body
			h.mu.Unlock()
			return body, true
		}
		if h.flight == nil {
			h.flight = done
			h.mu.Unlock()
			break
		}
		wait := h.flight
		h.mu.Unlock()
		select {
		case <-wait:
		case <-ctx.Done():
			return nil, false
		}
	}
	status, body, err := h.lead(ctx, done)
	if err != nil {
		return nil, false
	}
	if h.cfg.Observe != nil {
		h.cfg.Observe(status)
	}
	return body, true
}

// lead computes the answer for every caller waiting on done. The flight is released by a deferred call, so a panic
// in a check or in Marshal caches nothing and never leaves later callers waiting on a flight that will not end.
func (h *HealthStatus) lead(ctx context.Context, done chan struct{}) (SetupStatus, []byte, error) {
	defer h.release(done)
	// The leader computes on a context its caller cannot cancel, bounded by computeTimeout: a caller that goes away
	// never leaves a failed read or fetch in the cache, and a stalled store costs at most computeTimeout.
	cctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), h.computeTimeout)
	defer cancel()
	status := h.compute(cctx)
	body, err := json.Marshal(status)
	if err == nil {
		h.mu.Lock()
		h.body, h.bodyAt = body, h.cfg.Now()
		h.mu.Unlock()
	}
	return status, body, err
}

func (h *HealthStatus) release(done chan struct{}) {
	h.mu.Lock()
	h.flight = nil
	h.mu.Unlock()
	close(done)
}

func (h *HealthStatus) compute(ctx context.Context) SetupStatus {
	discovery := StatusOK
	if h.discovery(ctx) != nil {
		discovery = StatusFailing
	}
	// Five reads per computation, whatever the facts hold.
	lastLogin, loginOK := h.fact(ctx, HealthLastLoginKey)
	grouped, groupedOK := h.fact(ctx, HealthLastGroupsKey)
	notBootstrap, notBootstrapOK := h.fact(ctx, HealthLastLoginNotBootstrapKey)
	bootstrapAt, bootstrapOK := h.fact(ctx, HealthLastLoginBootstrapKey)
	scimAt, _ := h.fact(ctx, HealthLastSCIMKey)

	// groups_claim (monotone): ok once a sign-in that carried groups is recorded, whatever came after; failing while
	// sign-ins are recorded and none carried groups; unknown otherwise, or when a fact it needs cannot be read.
	groupsStatus := StatusUnknown
	switch {
	case !groupedOK || (grouped != "" && !recorded(grouped)):
	case recorded(grouped):
		groupsStatus = StatusOK
	case loginOK && recorded(lastLogin):
		groupsStatus = StatusFailing
	}

	// bootstrap_group (monotone): ok once a bootstrap admin's sign-in during open setup is recorded, whatever came after;
	// failing while a not-bootstrap sign-in during open setup is recorded and no bootstrap one is; unknown when the
	// login path does not track it, when neither is recorded, or when a fact it needs cannot be read.
	bootstrap := StatusUnknown
	switch {
	case !h.cfg.BootstrapTracked || !bootstrapOK || (bootstrapAt != "" && !recorded(bootstrapAt)):
	case recorded(bootstrapAt):
		bootstrap = StatusOK
	case notBootstrapOK && recorded(notBootstrap):
		bootstrap = StatusFailing
	}

	scimStatus := StatusUnknown
	if recorded(scimAt) {
		scimStatus = StatusOK
	}

	checks := []CheckResult{
		{Check: CheckIssuerDiscovery, Status: discovery, Remedy: RemedyIssuerDiscovery},
		{Check: CheckGroupsClaim, Status: groupsStatus, Remedy: RemedyGroupsClaim},
		{Check: CheckBootstrapGroup, Status: bootstrap, Remedy: RemedyBootstrapGroup},
		{Check: CheckSCIMSync, Status: scimStatus, Remedy: RemedySCIMSync},
	}
	state := StateOK
	for _, c := range checks {
		if c.Status == StatusFailing {
			state = StateIncomplete
		}
	}
	return SetupStatus{State: state, Checks: checks}
}

// fact reads one fact: ok is false only when the store cannot answer ("" with ok true: not recorded).
func (h *HealthStatus) fact(ctx context.Context, key string) (string, bool) {
	if h.cfg.Store == nil {
		return "", false
	}
	value, err := h.cfg.Store.GetOpaque(ctx, key)
	if errors.Is(err, errNotFound) {
		return "", true
	}
	if err != nil {
		return "", false
	}
	return value, true
}

// recorded reports whether value is a recorded fact (an RFC 3339 time); "" is not recorded.
func recorded(value string) bool {
	if value == "" {
		return false
	}
	_, err := time.Parse(time.RFC3339Nano, value)
	return err == nil
}

// NewSetupStatusHandler serves GET /auth/setup-status: public, no request input read, Cache-Control: no-store,
// always 200 with the computed status (console P0-7, Review Focus 5).
func NewSetupStatusHandler(h *HealthStatus) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /auth/setup-status", func(w http.ResponseWriter, r *http.Request) {
		body, ok := h.answer(r.Context())
		if !ok {
			return // the caller went away while another request computed the answer
		}
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "no-store")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(body)
	})
	return mux
}
