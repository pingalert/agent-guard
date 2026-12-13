// Package googleregistry is the observe-only shadow discovery connector for the Google Agent Registry (kind
// google_agent_registry). It lists the agents of one project and location through Agent Registry API
// v1 projects.locations.agents.list (GET, paged by pageToken, bounded), with an access token obtained by a
// service-account RS256 assertion (jwt.go) exchanged at oauth2.googleapis.com for the read-only scope (token.go) and
// cached in memory per process. The key file is read from the SecretProvider at each pull. The guarded client admits
// exactly the list route of this connector's project and location and the token route, so the connector can read and
// never write. Its observations become discovered, observe-only, never-qualifying agents through the shadow Service
// like every other connector's.
//
// Only cmd/internal/inventorykinds imports this package.
package googleregistry

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/pingalert/agent-guard/internal/adapters/secrets"
	"github.com/pingalert/agent-guard/internal/modules/governance/shadow"
	"github.com/pingalert/agent-guard/internal/shared/netutil"
)

const (
	// Endpoint is the one google_agent_registry endpoint.
	Endpoint = "https://agentregistry.googleapis.com"
	// SourceFeed names the feed of every google_agent_registry connector.
	SourceFeed = "google-agent-registry"
	// PageSize is the list request's pageSize (O-4).
	PageSize = 100
)

// Bounds.
const (
	maxResponse      = 1 << 20
	maxAssertionBody = 8 << 10
	maxPages         = 100
	maxPageToken     = 2048
	requestTimeout   = 15 * time.Second
)

var (
	// agentResource is F7: the project, location and agent segments of an agent's resource name.
	agentResource = regexp.MustCompile(`^projects/([a-z0-9][a-z0-9-]{0,62})/locations/([a-z][a-z0-9-]{0,62})/agents/([A-Za-z0-9][A-Za-z0-9._-]{0,62})$`)
	// registryHost is the list route's host.
	registryHost = strings.TrimPrefix(Endpoint, "https://")
)

// Config is what one connector is built with.
type Config struct {
	Secrets  secrets.SecretProvider // required unless Recorded
	Egress   *netutil.AllowList     // required
	RootCAs  *x509.CertPool
	Tokens   *TokenCache // required unless Recorded
	Recorded bool
}

// Connector is one google_agent_registry registry row. Its exported methods are exactly the shadow.Connector protocol.
type Connector struct {
	desc     shadow.ShadowConnectorV1
	location string
	listURL  string
	secrets  secrets.SecretProvider
	egress   *netutil.AllowList
	client   *http.Client
	tokens   *TokenCache
	recorded bool
	// now and sleep are the clock and the wait between attempts; package tests replace them.
	now   func() time.Time
	sleep func(context.Context, time.Duration) error
}

var _ shadow.Connector = (*Connector)(nil)

// routes are the only requests the connector sends: its own list GET and the token POST.
func routes(project, location string) []shadow.Route {
	return []shadow.Route{
		{Method: http.MethodGet, Host: registryHost,
			Path:      regexp.MustCompile(`^/v1/projects/` + regexp.QuoteMeta(project) + `/locations/` + regexp.QuoteMeta(location) + `/agents$`),
			QueryKeys: []string{"pageSize", "pageToken"}},
		{Method: http.MethodPost, Host: "oauth2.googleapis.com", Path: regexp.MustCompile(`^/token$`), ContentType: formMediaType,
			MaxBody: maxAssertionBody, DenyHeaders: []string{"Authorization"}},
	}
}

// New builds the connector for one registry row (kind google_agent_registry, settings already valid): checks
// egress.Permit(settings.Endpoint) and egress.Permit(TokenURL) (ErrEgressNotAllowed, F16), the required fields
// (ErrInvalid), and builds one guarded client with two routes. It never touches the network.
func New(desc shadow.ShadowConnectorV1, settings shadow.ConnectorSettings, cfg Config) (shadow.Connector, error) {
	if err := desc.Validate(); err != nil {
		return nil, err
	}
	if desc.Kind != shadow.KindGoogleAgentRegistry || desc.Endpoint != settings.Endpoint || settings.Endpoint != Endpoint || cfg.Egress == nil {
		return nil, shadow.ErrInvalid
	}
	if !cfg.Recorded && cfg.Secrets == nil {
		return nil, shadow.ErrInvalid
	}
	if !cfg.Recorded && cfg.Tokens == nil {
		return nil, shadow.ErrInvalid
	}
	if cfg.Egress.Permit(settings.Endpoint) != nil {
		return nil, shadow.ErrEgressNotAllowed
	}
	if cfg.Egress.Permit(TokenURL) != nil {
		return nil, shadow.ErrEgressNotAllowed
	}
	if !shadow.ValidVendorSettings(cfg.Egress, desc.Kind, settings) {
		return nil, shadow.ErrInvalid
	}
	guarded := shadow.GuardedClientConfig{Egress: cfg.Egress, RootCAs: cfg.RootCAs, Timeout: requestTimeout,
		Routes: routes(settings.Project, settings.Location)}
	if cfg.Recorded {
		guarded.Transport = recordedTransport{}
	}
	client, err := shadow.NewGuardedClient(guarded)
	if err != nil {
		return nil, shadow.ErrInvalid
	}
	return &Connector{desc: desc, location: settings.Location,
		listURL: Endpoint + "/v1/projects/" + settings.Project + "/locations/" + settings.Location + "/agents",
		secrets: cfg.Secrets, egress: cfg.Egress, client: client, tokens: cfg.Tokens, recorded: cfg.Recorded, now: time.Now}, nil
}

func (c *Connector) Descriptor() shadow.ShadowConnectorV1 { return c.desc }

// Pull, unless recorded, reads and parses the key file (a missing or malformed one never reaches the network) and
// gets an access value from the cache; then it pages the list route within bounds. Any page that does not parse,
// a looping or malformed page token, or a bound exceeded fails the whole pull with nothing returned; the agents stay
// raw for Normalize, with only name and displayName kept. A list 401 or 403 drops the cached value.
func (c *Connector) Pull(ctx context.Context) (shadow.Feed, error) {
	var sa ServiceAccount
	var access string
	if !c.recorded {
		var err error
		if sa, err = c.serviceAccount(ctx); err != nil {
			return shadow.Feed{}, shadow.ErrAuthenticationRequired
		}
		if c.egress.Permit(c.desc.Endpoint) != nil || c.egress.Permit(TokenURL) != nil {
			return shadow.Feed{}, shadow.ErrEgressNotAllowed
		}
		if access, err = c.tokens.Token(ctx, c.client, c.desc.AuthRef, sa, c.now); err != nil {
			return shadow.Feed{}, err
		}
	}
	items, last, err := c.list(ctx, access)
	if err != nil {
		if errors.Is(err, shadow.ErrAuthenticationRequired) && !c.recorded {
			c.tokens.Invalidate(c.desc.AuthRef, sa)
		}
		return shadow.Feed{}, err
	}
	raw, err := json.Marshal(struct {
		FeedVersion string            `json:"feed_version"`
		Kind        string            `json:"kind"`
		SourceFeed  string            `json:"source_feed"`
		Items       []json.RawMessage `json:"items"`
	}{shadow.FeedVersion, shadow.KindGoogleAgentRegistry, SourceFeed, items})
	if err != nil || len(raw) > shadow.MaxFeedBytes {
		return shadow.Feed{}, shadow.ErrInvalidFeed
	}
	feed := shadow.Feed{Raw: raw, Transport: shadow.TransportHTTPS, TLSVersion: last.TLSVersion, PeerSHA256: last.PeerSHA256}
	if c.recorded {
		feed.Transport = shadow.TransportRecorded
	}
	return feed, nil
}

// serviceAccount reads and parses the key file; a misbehaving provider (a panic) fails closed.
func (c *Connector) serviceAccount(ctx context.Context) (sa ServiceAccount, err error) {
	defer func() {
		if recover() != nil {
			sa, err = ServiceAccount{}, shadow.ErrAuthenticationRequired
		}
	}()
	raw, err := c.secrets.Get(ctx, c.desc.AuthRef)
	if err != nil {
		return ServiceAccount{}, shadow.ErrAuthenticationRequired
	}
	return ParseServiceAccount(raw)
}

// list walks the list route: at most maxPages requests and shadow.MaxFeedItems agents, every page token checked
// before the next request.
func (c *Connector) list(ctx context.Context, access string) ([]json.RawMessage, shadow.Response, error) {
	items := []json.RawMessage{}
	seen := map[string]bool{}
	var last shadow.Response
	pageToken := ""
	for pages := 0; ; pages++ {
		if pages >= maxPages {
			return nil, last, shadow.ErrInvalidFeed
		}
		resp, err := shadow.Do(ctx, c.client, c.build(pageToken, access), maxResponse, c.sleep)
		if err != nil {
			return nil, last, err
		}
		last = resp
		agents, next, err := decodePage(resp.Body)
		if err != nil {
			return nil, last, err
		}
		for _, raw := range agents {
			items = append(items, keep(raw))
		}
		if len(items) > shadow.MaxFeedItems {
			return nil, last, shadow.ErrInvalidFeed // O-6: item 1001 stops the pull
		}
		if next == "" {
			return items, last, nil
		}
		if !printable(next, maxPageToken) {
			return nil, last, shadow.ErrInvalidFeed
		}
		if seen[next] {
			return nil, last, shadow.ErrInvalidFeed
		}
		seen[next] = true
		pageToken = next
	}
}

// build returns the request builder shadow.Do calls at each attempt: a fresh GET of the list route with the bearer
// (none in recorded mode).
func (c *Connector) build(pageToken, access string) func() (*http.Request, error) {
	return func() (*http.Request, error) {
		q := url.Values{"pageSize": {strconv.Itoa(PageSize)}}
		if pageToken != "" {
			q.Set("pageToken", pageToken)
		}
		req, err := http.NewRequest(http.MethodGet, c.listURL+"?"+q.Encode(), nil)
		if err != nil {
			return nil, shadow.ErrInvalid
		}
		req.Host = "" // the URL's host is the one sent
		req.Header.Set("Accept", "application/json")
		if !c.recorded {
			req.Header.Set("Authorization", "Bearer "+access)
		}
		return req, nil
	}
}

// decodePage applies to one page: strict JSON, an object whose keys match case-sensitively; agents absent (none)
// or an array; nextPageToken absent or a string (empty ends the list); other keys dropped.
func decodePage(body []byte) ([]json.RawMessage, string, error) {
	var fields map[string]json.RawMessage
	if shadow.DecodeStrict(body, &fields) != nil || fields == nil {
		return nil, "", shadow.ErrInvalidFeed
	}
	var agents []json.RawMessage
	if raw, ok := fields["agents"]; ok {
		if !bytes.HasPrefix(bytes.TrimSpace(raw), []byte("[")) || json.Unmarshal(raw, &agents) != nil {
			return nil, "", shadow.ErrInvalidFeed
		}
	}
	next := ""
	if raw, ok := fields["nextPageToken"]; ok {
		var s bool
		if next, s = jsonString(raw); !s {
			return nil, "", shadow.ErrInvalidFeed
		}
	}
	return agents, next, nil
}

// keep drops every field of an agent object but name and displayName (matched case-sensitively); anything that is not
// an object stays as it is, for Normalize to quarantine.
func keep(raw json.RawMessage) json.RawMessage {
	var fields map[string]json.RawMessage
	if !bytes.HasPrefix(bytes.TrimSpace(raw), []byte("{")) || json.Unmarshal(raw, &fields) != nil {
		return raw
	}
	kept := map[string]json.RawMessage{}
	for _, key := range []string{"name", "displayName"} {
		if value, ok := fields[key]; ok {
			kept[key] = value
		}
	}
	out, err := json.Marshal(kept)
	if err != nil {
		return raw
	}
	return out
}

// Normalize applies through the shared envelope rules.
func (c *Connector) Normalize(feed shadow.Feed) (shadow.Normalized, error) {
	return shadow.NormalizeEnvelope(shadow.KindGoogleAgentRegistry, feed.Raw, c.item)
}

// item: name a string (else missing_field) matching F7 in this connector's location (else invalid_field) and passing
// the text rule; Name the displayName when it is a non-empty string, else the agent segment, passing the text rule;
// Region the location and Account the project segment as returned.
func (c *Connector) item(raw json.RawMessage) (shadow.Observation, string) {
	var fields map[string]json.RawMessage
	if !bytes.HasPrefix(bytes.TrimSpace(raw), []byte("{")) || json.Unmarshal(raw, &fields) != nil {
		return shadow.Observation{}, shadow.ReasonInvalidField
	}
	name, ok := jsonString(fields["name"])
	if !ok {
		return shadow.Observation{}, shadow.ReasonMissingField
	}
	m := agentResource.FindStringSubmatch(name)
	if m == nil {
		return shadow.Observation{}, shadow.ReasonInvalidField
	}
	if m[2] != c.location {
		return shadow.Observation{}, shadow.ReasonInvalidField // an agent of another location is not this connector's
	}
	if reason := shadow.TextReason(name); reason != "" {
		return shadow.Observation{}, reason
	}
	display := m[3]
	if s, ok := jsonString(fields["displayName"]); ok && s != "" {
		display = s
	}
	if reason := shadow.TextReason(display); reason != "" {
		return shadow.Observation{}, reason
	}
	return shadow.Observation{Kind: shadow.KindGoogleAgentRegistry, ExternalID: name, Name: strings.TrimSpace(display), Region: m[2], Account: m[1]}, ""
}
