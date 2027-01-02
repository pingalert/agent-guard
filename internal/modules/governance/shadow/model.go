// Package shadow is the agp.shadow observe-only inventory pack.
//
// Connectors pull authenticated inventory feeds (cloud agent services, unusual service
// accounts, MCP server lists, generic HTTPS inventories) and normalize them into
// observations. Each observation becomes an agent registry row with
// origin=discovered and attachment_mode=discovered, plus an immutable ShadowItem with
// coverage_percent=0 and qualify_eligible=false. The connector protocol exposes pull and
// normalize only: there is no execute method, the connector transport refuses every HTTP
// method but GET, and a discovered item can never QUALIFY.
//
// Other planes consume this module's public HTTP and events only; they never import it.
package shadow

import (
	"errors"
	"fmt"
	"net/url"
	"regexp"
	"strings"
	"time"

	"github.com/pingalert/agent-guard/internal/modules/governance/agent"
	"github.com/pingalert/agent-guard/internal/shared/kernel"
	"github.com/pingalert/agent-guard/internal/shared/types"
)

// Pack gates every shadow route, sync and cron run; with it off every path is an
// indistinguishable 404 and the cron's desired workload is zero.
const Pack kernel.PackID = "agp.shadow"

// Connector kinds (ShadowConnectorV1.kind).
const (
	KindCloudAgent    = "cloud_agent"
	KindUnusualSA     = "unusual_sa"
	KindMCPList       = "mcp_list"
	KindHTTPInventory = "http_inventory"

	// Vendor registry kinds (governance 0053): built only through a KindBuilder the installation provides.
	KindAWSAgentRegistry    = "aws_agent_registry"
	KindGoogleAgentRegistry = "google_agent_registry"
)

// CoverageDiscovered is the coverage percent for discovered agents.
const CoverageDiscovered = 0

// FeedVersion is the only inventory feed envelope version accepted.
const FeedVersion = "1"

// Feed transports.
const (
	TransportRecorded = "recorded"
	TransportHTTPS    = "https"
)

// Bounds on one feed.
const (
	MaxFeedItems = 1000
	MaxFeedBytes = 4 << 20
)

// Quarantine reasons: sanitized, closed vocabulary (agp_shadow_quarantine_reason).
const (
	ReasonInvalidFeed           = "invalid_feed"
	ReasonKindMismatch          = "kind_mismatch"
	ReasonTooManyItems          = "too_many_items"
	ReasonMissingField          = "missing_field"
	ReasonInvalidField          = "invalid_field"
	ReasonCredentialLikeContent = "credential_like_content" // #nosec G101 -- constant rejection-reason code, not a credential
	ReasonDuplicateItem         = "duplicate_item"
)

var kinds = map[string]bool{KindCloudAgent: true, KindUnusualSA: true, KindMCPList: true, KindHTTPInventory: true,
	KindAWSAgentRegistry: true, KindGoogleAgentRegistry: true}

// VendorOf returns the vendor of a vendor registry kind ("aws" or "google"), or "" for every other kind. A vendor
// kind's observations carry a region and an account, recorded as a sighting (governance 0053).
func VendorOf(kind string) string {
	switch kind {
	case KindAWSAgentRegistry:
		return "aws"
	case KindGoogleAgentRegistry:
		return "google"
	}
	return ""
}

// The registry's sentinels are reused so a registry error keeps its HTTP mapping.
var (
	ErrNotFound        = agent.ErrNotFound
	ErrConflict        = agent.ErrConflict
	ErrPrecondition    = agent.ErrPrecondition
	ErrUnauthenticated = agent.ErrUnauthenticated
	ErrForbidden       = agent.ErrForbidden
	ErrUnavailable     = agent.ErrUnavailable
	ErrInvalid         = agent.ErrInvalid

	// ErrDiscoveredCannotQualify is the registry's own FAILED_PRECONDITION: a discovered
	// agent is observed only, so it is never QUALIFY-eligible or QUALIFIED.
	ErrDiscoveredCannotQualify = agent.ErrDiscoveredCannotQualify

	// ErrAuthenticationRequired is FAILED_PRECONDITION: the connector could not
	// authenticate the feed (no credential, rejected credential, or a server certificate
	// that does not verify). Nothing is pulled or written.
	ErrAuthenticationRequired = fmt.Errorf("connector authentication required: %w", ErrPrecondition)
	// ErrInvalidFeed is FAILED_PRECONDITION: the feed could not be parsed or classified
	// (it is quarantined, never guessed).
	ErrInvalidFeed = fmt.Errorf("inventory feed rejected: %w", ErrPrecondition)
	// ErrObserveOnly is FAILED_PRECONDITION: something asked a connector to do more than
	// observe (observe_only=false, or an HTTP method other than GET).
	ErrObserveOnly = fmt.Errorf("connector is observe-only: %w", ErrPrecondition)
)

// The reasons an ErrorV1 names among its details: why a sync was refused with 412, and that the operator's allow-list
// is what refused a connector's endpoint.
const (
	reasonAuthenticationRequired = "connector_authentication_required"
	reasonFeedInvalid            = "connector_feed_invalid"
	reasonObserveOnly            = "connector_observe_only"
	reasonEndpointNotAllowed     = "endpoint_not_allowed"
)

// RefusedError is a create or update body the registry refuses: its cause (ErrInvalid, or ErrEgressNotAllowed for the
// endpoint), a fixed reason or none, and the fields at fault as paths into the body. It never holds a value of the body.
type RefusedError struct {
	cause  error
	reason string
	fields []string
}

func (e *RefusedError) Error() string { return e.cause.Error() }
func (e *RefusedError) Unwrap() error { return e.cause }

// errorDetails is an error's ErrorV1 details, never nil: a refused body's reason and fields, a refused sync's reason,
// and nothing for any other error.
func errorDetails(err error) []string {
	details := []string{}
	var refused *RefusedError
	switch {
	case errors.As(err, &refused):
		if refused.reason != "" {
			details = append(details, refused.reason)
		}
		for _, field := range refused.fields {
			details = append(details, "field:"+field)
		}
	case errors.Is(err, ErrAuthenticationRequired):
		details = append(details, reasonAuthenticationRequired)
	case errors.Is(err, ErrInvalidFeed):
		details = append(details, reasonFeedInvalid)
	case errors.Is(err, ErrObserveOnly):
		details = append(details, reasonObserveOnly)
	}
	return details
}

var (
	authRef    = regexp.MustCompile(`^[a-z0-9][a-z0-9._/-]{0,127}$`)
	sourceFeed = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,63}$`)
	// keyLeak matches credential-like text; such content is quarantined, never stored.
	keyLeak = regexp.MustCompile(`(?i)(password|passwd|secret|token|authorization|credential|bearer|api[_-]?key|sk_live_|ghp_|github_pat_|xox[bpas]-|AKIA|-----BEGIN)`)
)

// ShadowConnectorV1 describes one observe-only inventory connector. AuthRef names the
// credential in the SecretProvider; the credential itself is never part of the descriptor.
type ShadowConnectorV1 struct {
	ID          string `json:"id"`
	Kind        string `json:"kind"`
	Endpoint    string `json:"endpoint"`
	AuthRef     string `json:"auth_ref"`
	ObserveOnly bool   `json:"observe_only"`
}

// Validate fails closed: a canonical id, a known kind, an https endpoint without
// credentials, query or fragment, a SecretProvider reference, and observe_only=true.
func (c ShadowConnectorV1) Validate() error {
	if !c.ObserveOnly {
		return ErrObserveOnly
	}
	if !types.Valid(types.PrincipalID(c.ID)) || !kinds[c.Kind] || !authRef.MatchString(c.AuthRef) ||
		strings.Contains(c.AuthRef, "..") || keyLeak.MatchString(c.AuthRef) {
		return ErrInvalid
	}
	if _, err := endpointURL(c.Endpoint); err != nil {
		return err
	}
	return nil
}

func endpointURL(raw string) (*url.URL, error) {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" ||
		u.Opaque != "" || strings.ContainsAny(raw, " \r\n\t") {
		return nil, ErrInvalid
	}
	return u, nil
}

// ShadowItem is one immutable, tenant-scoped discovered observation.
type ShadowItem struct {
	ID              string         `json:"id"`
	TenantID        types.TenantID `json:"tenant_id"`
	AgentID         types.AgentID  `json:"agent_id"`
	ConnectorID     string         `json:"connector_id"`
	Kind            string         `json:"kind"`
	ExternalID      string         `json:"external_id"`
	SourceFeed      string         `json:"source_feed"`
	Origin          string         `json:"origin"`
	AttachmentMode  string         `json:"attachment_mode"`
	CoveragePercent int            `json:"coverage_percent"`
	QualifyEligible bool           `json:"qualify_eligible"`
	ObservedAt      time.Time      `json:"observed_at"`
}

// Observation is one normalized inventory entry. Region and Account are set by vendor registry kinds only (the
// vendor's region or location, and its account or project).
type Observation struct {
	Kind       string `json:"kind"`
	ExternalID string `json:"external_id"`
	Name       string `json:"name"`
	Region     string `json:"region,omitempty"`
	Account    string `json:"account,omitempty"`
}

// Quarantined is a poison item (or a whole rejected feed): a sanitized reason and the
// sha256 of the raw bytes, never the bytes themselves.
type Quarantined struct {
	Reason     string `json:"reason"`
	ItemSHA256 string `json:"item_sha256"`
}

// Normalized is the output of Connector.Normalize.
type Normalized struct {
	SourceFeed   string        `json:"source_feed"`
	Observations []Observation `json:"observations"`
	Quarantined  []Quarantined `json:"quarantined"`
}

// Feed is the raw result of Connector.Pull plus how it was obtained.
type Feed struct {
	Raw        []byte `json:"-"`
	Transport  string `json:"transport"`
	TLSVersion string `json:"tls_version,omitempty"`
	PeerSHA256 string `json:"peer_sha256,omitempty"`
}

// QuarantineRecord is a persisted quarantine row.
type QuarantineRecord struct {
	ID          string    `json:"id"`
	ConnectorID string    `json:"connector_id"`
	SourceFeed  string    `json:"source_feed"`
	Reason      string    `json:"reason"`
	ItemSHA256  string    `json:"item_sha256"`
	At          time.Time `json:"quarantined_at"`
}

// SyncResult reports one connector pull.
type SyncResult struct {
	ConnectorID       string         `json:"connector_id"`
	Kind              string         `json:"kind"`
	SourceFeed        string         `json:"source_feed"`
	Transport         string         `json:"transport"`
	Observed          int            `json:"observed"`
	Created           int            `json:"created"`
	Existing          int            `json:"existing"`
	Quarantined       int            `json:"quarantined"`
	QuarantineReasons map[string]int `json:"quarantine_reasons"`
	Items             []ShadowItem   `json:"items"`
}

// StatusOf maps a domain error to its HTTP status and ErrorV1 code.
func StatusOf(err error) (int, string) { return agent.StatusOf(err) }

// publicMessage is a fixed, non-disclosing message per error class.
func publicMessage(err error) string {
	switch {
	case errors.Is(err, ErrDiscoveredCannotQualify):
		return "discovered agents cannot qualify"
	case errors.Is(err, ErrAuthenticationRequired):
		return "connector authentication required"
	case errors.Is(err, ErrInvalidFeed):
		return "inventory feed rejected"
	case errors.Is(err, ErrObserveOnly):
		return "connector is observe-only"
	case errors.Is(err, ErrInvalid):
		return "invalid request"
	case errors.Is(err, ErrUnauthenticated):
		return "unauthenticated"
	case errors.Is(err, ErrForbidden):
		return "permission denied"
	case errors.Is(err, ErrNotFound):
		return "not found"
	case errors.Is(err, ErrConflict):
		return "conflict"
	case errors.Is(err, ErrPrecondition):
		return "failed precondition"
	default:
		return "unavailable"
	}
}
