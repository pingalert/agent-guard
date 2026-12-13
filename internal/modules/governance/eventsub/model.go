// Package eventsub is the tenant event-subscription API and store. A tenant names the
// outbox event types it wants, an HTTPS endpoint that passes the operator's egress allow-list
// (internal/shared/netutil) and the name of its signing secret, held by reference in its own SecretProvider
// namespace (internal/adapters/secrets). Nothing is delivered here: outbox-publisher loop reads
// the store through ActiveFor and re-checks every subscription with ValidEndpoint and ValidSecretRef before
// it signs and sends. Rows live in event_subscriptions (governance 0038): FORCE RLS on app.tenant_id, at
// most MaxActivePerTenant active per tenant, retained when deleted.
package eventsub

import (
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/pingalert/agent-guard/internal/shared/audit/archive"
	"github.com/pingalert/agent-guard/internal/shared/kernel"
	"github.com/pingalert/agent-guard/internal/shared/netutil"
	"github.com/pingalert/agent-guard/internal/shared/rbac"
	"github.com/pingalert/agent-guard/internal/shared/types"
)

// Pack gates the routes: the core pack (no new entitlement).
const Pack kernel.PackID = "agp.core"

const (
	StateActive       = "active"
	StateDeleted      = "deleted"
	FormatCloudEvents = "cloudevents"

	// MaxActivePerTenant is the per-tenant cap; governance 0038's insert trigger enforces it.
	MaxActivePerTenant = 20
	maxTypes           = 32
	maxEndpointBytes   = 2048

	// capabilityManage creates and deletes subscriptions: an outbound integration is tenant
	// administration (as hybrid's registry and bundle publish). keeps entitlement.manage.
	capabilityManage = "entitlement.manage"
	// capabilityRead also reads them: an auditor reviews where the tenant's events go.
	capabilityRead = "audit.read"
)

var (
	ErrNotFound        = errors.New("not found")
	ErrConflict        = errors.New("conflict")
	ErrUnauthenticated = errors.New("unauthenticated")
	ErrForbidden       = errors.New("forbidden")
	ErrUnavailable     = errors.New("unavailable")
	ErrInvalid         = errors.New("invalid request")
	// ErrEndpointNotAllowed is a 400 whose only ErrorV1 detail is endpoint_not_allowed (ValidEndpoint).
	ErrEndpointNotAllowed = fmt.Errorf("%w: endpoint not allowed", ErrInvalid)
	// ErrLimit: the tenant already has MaxActivePerTenant active subscriptions.
	ErrLimit = errors.New("subscription limit reached")
)

var (
	eventType  = regexp.MustCompile(`^(agp|platform)(\.[a-z][a-z0-9_]{0,62}){2,6}$`)
	secretName = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,62}$`)
	safeKey    = regexp.MustCompile(`^[a-zA-Z0-9._:/-]{1,256}$`)
	keyLeak    = regexp.MustCompile(`(?i)(password|secret|token|authorization|credential|bearer|sk_live_|ghp_|AKIA)`)
	tokenRun   = regexp.MustCompile(`[A-Za-z0-9]{16,}`)
)

// StatusOf maps a domain error to its HTTP status and ErrorV1 code.
func StatusOf(err error) (int, string) {
	switch {
	case errors.Is(err, ErrInvalid):
		return 400, "ERROR_CODE_V1_INVALID_ARGUMENT"
	case errors.Is(err, ErrUnauthenticated):
		return 401, "ERROR_CODE_V1_UNAUTHENTICATED"
	case errors.Is(err, ErrForbidden):
		return 403, "ERROR_CODE_V1_PERMISSION_DENIED"
	case errors.Is(err, ErrNotFound):
		return 404, "ERROR_CODE_V1_NOT_FOUND"
	case errors.Is(err, ErrConflict):
		return 409, "ERROR_CODE_V1_ALREADY_EXISTS"
	case errors.Is(err, ErrLimit):
		return 429, "ERROR_CODE_V1_RESOURCE_EXHAUSTED"
	default:
		return 503, "ERROR_CODE_V1_UNAVAILABLE"
	}
}

// Subscription is one tenant event subscription. SecretRef is the full SecretProvider name.
type Subscription struct {
	ID         string     `json:"id"`
	EventTypes []string   `json:"event_types"`
	Endpoint   string     `json:"endpoint"`
	SecretRef  string     `json:"secret_ref"`
	Format     string     `json:"format"`
	State      string     `json:"state"`
	CreatedBy  string     `json:"created_by"`
	CreatedAt  time.Time  `json:"created_at"`
	DeletedAt  *time.Time `json:"deleted_at,omitempty"`
}

// CreateInput is presence-checked; format may be absent (cloudevents). SecretRef is a plain name.
type CreateInput struct {
	EventTypes *[]string `json:"event_types"`
	Endpoint   *string   `json:"endpoint"`
	SecretRef  *string   `json:"secret_ref"`
	Format     *string   `json:"format"`
}

// ValidEndpoint reports whether raw may be a subscription endpoint under egress (nil denies everything):
// https only, no query, fragment or @, no credential-shaped text, no capability token in the path, at most
// 2048 bytes, and netutil's Permit (a public name or address whose host:port is on the operator's
// allow-list; private, loopback, link-local and metadata targets are refused in every environment). A
// public name that resolves to a private address is refused only at delivery (DialControl).
// Delivery calls it again before each send.
func ValidEndpoint(egress *netutil.AllowList, raw string) bool {
	switch {
	case len(raw) > maxEndpointBytes:
		return false // the record keeps the endpoint whole
	case !strings.HasPrefix(raw, "https://"):
		return false // https only, whatever the allow-list admits
	case strings.ContainsAny(raw, "?#@"):
		return false // a query may carry a credential; @ is refused anywhere, as the table CHECK does
	case keyLeak.MatchString(raw):
		return false // credentials belong in the secret, not the URL
	case capabilityToken(urlPath(raw)):
		return false // a capability URL carries its secret in the path; holds secrets by reference
	}
	return egress.Permit(raw) == nil
}

// urlPath is raw's path, from the first "/" after the scheme ("" without one); ?, # and @ are already
// refused.
func urlPath(raw string) string {
	rest := strings.TrimPrefix(raw, "https://")
	if i := strings.IndexByte(rest, '/'); i >= 0 {
		return rest[i:]
	}
	return ""
}

// capabilityToken: a run of 16 or more letters and digits that mixes both is a credential carried in the
// URL (Slack, Teams and Discord webhook tokens, hex and base64url keys). The host is not checked: each
// host:port is vetted on the operator's allow-list (an AWS Lambda function URL's id label is allowed).
func capabilityToken(s string) bool {
	for _, run := range tokenRun.FindAllString(s, -1) {
		if strings.ContainsAny(run, "0123456789") && strings.Trim(run, "0123456789") != "" {
			return true
		}
	}
	return false
}

// secretPrefix is the tenant's namespace of SecretProvider names.
func secretPrefix(tenantID string) string {
	return "tenants/" + tenantID + "/event-subscriptions/"
}

// SecretRef returns the SecretProvider name of the tenant's signing secret called name, or false when name
// is not one plain lowercase name. Every name lands under the tenant's own namespace, so a subscription can
// never name another tenant's secret or a platform secret (governance 0038 checks the same prefix).
func SecretRef(tenantID, name string) (string, bool) {
	switch {
	case !types.Valid(types.TenantID(tenantID)):
		return "", false
	case !secretName.MatchString(name):
		return "", false // lowercase, no slash: one name in the tenant's namespace
	case strings.Contains(name, ".."):
		return "", false
	case keyLeak.MatchString(name):
		return "", false // a secret's value pasted as its name
	}
	return secretPrefix(tenantID) + name, true
}

// ValidSecretRef reports whether ref is a SecretRef of tenantID. Delivery checks it before it
// resolves ref through the SecretProvider.
func ValidSecretRef(tenantID, ref string) bool {
	name, ok := strings.CutPrefix(ref, secretPrefix(tenantID))
	if !ok {
		return false // another tenant's namespace, or a platform secret
	}
	_, ok = SecretRef(tenantID, name)
	return ok
}

// validateCreate checks a body against the tenant and the allow-list before any database work.
func validateCreate(tenantID string, egress *netutil.AllowList, in CreateInput) (Subscription, error) {
	if in.EventTypes == nil || in.Endpoint == nil || in.SecretRef == nil {
		return Subscription{}, ErrInvalid
	}
	format := FormatCloudEvents
	if in.Format != nil {
		format = *in.Format
	}
	if format != FormatCloudEvents && !streamFormat(format) {
		return Subscription{}, ErrInvalid
	}
	list := *in.EventTypes
	if len(list) == 0 {
		return Subscription{}, ErrInvalid
	}
	if len(list) > maxTypes {
		return Subscription{}, ErrInvalid
	}
	for i, t := range list {
		if !eventType.MatchString(t) {
			return Subscription{}, ErrInvalid
		}
		if slices.Contains(list[:i], t) {
			return Subscription{}, ErrInvalid // a type named twice
		}
	}
	// c: the audit stream is a stream format only (ocsf or a vendor sink) and alone in its subscription,
	// and a stream format is the audit stream only.
	if stream := slices.Contains(list, archive.EventAuditRecorded); stream != streamFormat(format) || (stream && len(list) != 1) {
		return Subscription{}, ErrInvalid
	}
	ref, ok := SecretRef(tenantID, *in.SecretRef)
	if !ok {
		return Subscription{}, ErrInvalid
	}
	if !ValidEndpoint(egress, *in.Endpoint) {
		return Subscription{}, ErrEndpointNotAllowed
	}
	if sinkFormat(format) && urlPath(*in.Endpoint) != "" {
		return Subscription{}, ErrInvalid // a sink's endpoint is its ingestion origin; the sink adds the path
	}
	return Subscription{EventTypes: slices.Clone(list), Endpoint: *in.Endpoint, SecretRef: ref, Format: format}, nil
}

// permitted: a write needs capabilityManage; a read capabilityManage or capabilityRead.
func permitted(role string, write bool) bool {
	if rbac.Allowed(role, capabilityManage) {
		return true
	}
	return !write && rbac.Allowed(role, capabilityRead)
}

func validKey(key string) bool { return safeKey.MatchString(key) && !keyLeak.MatchString(key) }
