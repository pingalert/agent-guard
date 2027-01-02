package identity

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"time"

	"github.com/pingalert/agent-guard/internal/shared/audit"
	"github.com/pingalert/agent-guard/internal/shared/rbac"
	"github.com/pingalert/agent-guard/internal/shared/tenancy"
)

// ProviderRoute is the one route NewProviderHandler serves: the install's identity provider as the console's
// Identity provider screen shows it.
const ProviderRoute = "GET /v1/identity/provider"

// Protocols a ProviderConfig may name.
const (
	ProtocolOIDC = "oidc"
	ProtocolSAML = "saml"
)

// ProviderConfig is what GET /v1/identity/provider reports. Every string is a value the install already shows its
// admins (the issuer, the client ID, the bootstrap admin group, the SCIM base URL); "" is unset and reads as null.
// It has no field for the client secret, the name of the Secret or file holding it, or any IdP response, so the
// route cannot return them.
type ProviderConfig struct {
	// Protocol is ProtocolOIDC, ProtocolSAML or "" when no sign-in is configured.
	Protocol            string
	Issuer              string
	ClientID            string
	BootstrapAdminGroup string
	SCIMEnabled         bool
	// SCIMBaseURL is reported only while SCIMEnabled.
	SCIMBaseURL string
	// Store holds the install-wide health facts (the last sign-in, the last SCIM request); nil reads both as null.
	Store SessionStore
	// Health is the setup status whose check statuses the route reports; nil answers 503.
	Health *HealthStatus
}

// ProviderCheck is one check of the setup status, without its remedy.
type ProviderCheck struct {
	Check  string `json:"check"`
	Status string `json:"status"`
}

// ProviderView is the body of GET /v1/identity/provider. Times are RFC 3339, UTC, whole seconds.
type ProviderView struct {
	Protocol            *string         `json:"protocol"`
	Issuer              *string         `json:"issuer"`
	ClientID            *string         `json:"client_id"`
	BootstrapAdminGroup *string         `json:"bootstrap_admin_group"`
	SCIMEnabled         bool            `json:"scim_enabled"`
	SCIMBaseURL         *string         `json:"scim_base_url"`
	LastLoginAt         *string         `json:"last_login_at"`
	LastSCIMAt          *string         `json:"last_scim_at"`
	Checks              []ProviderCheck `json:"checks"`
}

// NewProviderHandler serves ProviderRoute behind cmd/control-api's human chain. The caller needs a verified identity
// bound to a tenant (401) whose role holds entitlement.manage (403), checked before anything is read. The facts are
// install-wide, as GET /auth/setup-status's are: self-hosted is one organisation. A fact the store cannot read, or a
// status that cannot be computed, is 503. Any other method or path is a 404 ErrorV1.
func NewProviderHandler(cfg ProviderConfig) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc(ProviderRoute, func(w http.ResponseWriter, r *http.Request) {
		scope, scoped := tenancy.FromContext(r.Context())
		role, _, verified := audit.VerifiedIdentityFrom(r.Context())
		if !scoped || !verified || !uuidV7.MatchString(scope.TenantID) {
			writeAuthError(w, ErrUnauthenticated)
			return
		}
		if !rbac.Allowed(role, rbac.EntitlementManage) {
			writeErrorV1(w, http.StatusForbidden, "ERROR_CODE_V1_PERMISSION_DENIED", "permission denied")
			return
		}
		view, err := providerView(r.Context(), cfg)
		if err != nil {
			writeUnavailable(w)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(view)
	})
	mux.HandleFunc("/", func(w http.ResponseWriter, _ *http.Request) { writeNotFound(w) })
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		mux.ServeHTTP(w, r)
	})
}

// errStatusUnavailable: the setup status could not be computed (no health status, or the caller left while another
// request computed it).
var errStatusUnavailable = errors.New("identity: setup status unavailable")

func providerView(ctx context.Context, cfg ProviderConfig) (ProviderView, error) {
	view := ProviderView{Protocol: optional(cfg.Protocol), Issuer: optional(cfg.Issuer), ClientID: optional(cfg.ClientID),
		BootstrapAdminGroup: optional(cfg.BootstrapAdminGroup), SCIMEnabled: cfg.SCIMEnabled, Checks: []ProviderCheck{}}
	if cfg.Protocol != ProtocolOIDC && cfg.Protocol != ProtocolSAML {
		view.Protocol = nil
	}
	if cfg.SCIMEnabled {
		view.SCIMBaseURL = optional(cfg.SCIMBaseURL)
	}
	var err error
	if view.LastLoginAt, err = providerFact(ctx, cfg.Store, HealthLastLoginKey); err != nil {
		return ProviderView{}, err
	}
	if view.LastSCIMAt, err = providerFact(ctx, cfg.Store, HealthLastSCIMKey); err != nil {
		return ProviderView{}, err
	}
	if cfg.Health == nil {
		return ProviderView{}, errStatusUnavailable
	}
	status, ok := cfg.Health.Status(ctx)
	if !ok {
		return ProviderView{}, errStatusUnavailable
	}
	for _, c := range status.Checks {
		view.Checks = append(view.Checks, ProviderCheck{Check: c.Check, Status: c.Status})
	}
	return view, nil
}

// providerFact reads one health fact as an RFC 3339 time in UTC, whole seconds: nil when it was never recorded or
// holds anything but a time; an error only when the store cannot answer.
func providerFact(ctx context.Context, store SessionStore, key string) (*string, error) {
	if store == nil {
		return nil, nil
	}
	value, err := store.GetOpaque(ctx, key)
	if errors.Is(err, errNotFound) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	at, err := time.Parse(time.RFC3339Nano, value)
	if err != nil {
		return nil, nil
	}
	formatted := at.UTC().Truncate(time.Second).Format(time.RFC3339)
	return &formatted, nil
}

// optional is nil for "" and a pointer to value otherwise.
func optional(value string) *string {
	if value == "" {
		return nil
	}
	return &value
}
