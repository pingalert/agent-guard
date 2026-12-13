// Package awsregistry is the observe-only shadow discovery connector for the AWS Agent Registry (kind
// aws_agent_registry). It lists the agents registered in a region's registries through Agent
// Registry Control: ListRegistries, then ListRegistryRecords filtered on recordType AGENT for each registry, paged and
// bounded, each request signed with AWS Signature Version 4 (sigv4.go) by a credential read from the SecretProvider at
// each pull. Both list operations are POST with a JSON body (AWS's access level List); the guarded client admits
// exactly those two routes and nothing else, so the connector can read and never write. Its observations become
// discovered, observe-only, never-qualifying agents through the shadow Service like every other connector's.
//
// Only cmd/internal/inventorykinds imports this package.
package awsregistry

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/json"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"

	"github.com/pingalert/agent-guard/internal/adapters/secrets"
	"github.com/pingalert/agent-guard/internal/modules/governance/shadow"
	"github.com/pingalert/agent-guard/internal/shared/netutil"
)

// SigningName is the SigV4 service name of Agent Registry Control (O-1: the GA namespace agent-registry; a wrong
// name is answered 403 SignatureDoesNotMatch).
const SigningName = "agent-registry"

// SourceFeed names the feed of every aws_agent_registry connector.
const SourceFeed = "aws-agent-registry"

// Bounds.
const (
	maxResponse    = 1 << 20
	maxRequestBody = 4 << 10
	pageSize       = 100
	maxPages       = 100
	maxRegistries  = 50
	maxToken       = 2048
	requestTimeout = 15 * time.Second
)

var (
	registryID = regexp.MustCompile(`^[a-zA-Z0-9]{12,16}$`)
	recordARN  = regexp.MustCompile(`^arn:aws(-[^:]+)?:agent-registry:[a-z0-9-]+:[0-9]{12}:registry/[a-zA-Z0-9]{12,16}/record/[a-zA-Z0-9]{12}$`)
	// keptFields are the record fields carried to Normalize; every other field is dropped at Pull.
	keptFields = map[string]bool{"recordArn": true, "recordId": true, "name": true, "displayName": true, "recordType": true, "status": true,
		"registryArn": true}
)

// Config is what one connector is built with.
type Config struct {
	Secrets  secrets.SecretProvider
	Egress   *netutil.AllowList
	RootCAs  *x509.CertPool
	Recorded bool
}

// Connector is one aws_agent_registry registry row. Its exported methods are exactly the shadow.Connector protocol.
type Connector struct {
	desc     shadow.ShadowConnectorV1
	region   string
	secrets  secrets.SecretProvider
	egress   *netutil.AllowList
	client   *http.Client
	recorded bool
	// now and sleep are the clock and the wait between attempts; package tests replace them.
	now   func() time.Time
	sleep func(context.Context, time.Duration) error
}

var _ shadow.Connector = (*Connector)(nil)

// routes are the only requests the connector sends.
func routes(host string) []shadow.Route {
	route := func(path string) shadow.Route {
		return shadow.Route{Method: http.MethodPost, Host: host, Path: regexp.MustCompile(path), ContentType: "application/json",
			MaxBody: maxRequestBody, DenyHeaders: []string{"X-Amz-Target"}}
	}
	return []shadow.Route{route(`^/registries-list$`), route(`^/registries/[a-zA-Z0-9]{12,16}/records-list$`)}
}

// New builds the connector for one registry row (kind aws_agent_registry, settings already valid). It checks again
// that the settings are, that the descriptor names their endpoint and that the allow-list admits it
// (ErrEgressNotAllowed); it never touches the network.
func New(desc shadow.ShadowConnectorV1, settings shadow.ConnectorSettings, cfg Config) (shadow.Connector, error) {
	if err := desc.Validate(); err != nil {
		return nil, err
	}
	if desc.Kind != shadow.KindAWSAgentRegistry || desc.Endpoint != settings.Endpoint || cfg.Egress == nil || (!cfg.Recorded && cfg.Secrets == nil) {
		return nil, shadow.ErrInvalid
	}
	if cfg.Egress.Permit(settings.Endpoint) != nil {
		return nil, shadow.ErrEgressNotAllowed
	}
	if !shadow.ValidVendorSettings(cfg.Egress, desc.Kind, settings) {
		return nil, shadow.ErrInvalid
	}
	u, err := url.Parse(settings.Endpoint)
	if err != nil {
		return nil, shadow.ErrInvalid
	}
	guarded := shadow.GuardedClientConfig{Egress: cfg.Egress, RootCAs: cfg.RootCAs, Timeout: requestTimeout, Routes: routes(u.Hostname())}
	if cfg.Recorded {
		guarded.Transport = recordedTransport{}
	}
	client, err := shadow.NewGuardedClient(guarded)
	if err != nil {
		return nil, shadow.ErrInvalid
	}
	return &Connector{desc: desc, region: settings.Region, secrets: cfg.Secrets, egress: cfg.Egress, client: client, recorded: cfg.Recorded,
		now: time.Now}, nil
}

func (c *Connector) Descriptor() shadow.ShadowConnectorV1 { return c.desc }

// Pull reads the credential first (a missing or malformed one never reaches the network; recorded mode reads none),
// re-checks the endpoint against the allow-list, then lists every registry and each registry's AGENT records. Any
// page that does not parse, a looping or malformed token, a bad registry id, or a bound exceeded fails the whole pull
// with nothing returned; the items stay raw for Normalize, with only fields kept.
func (c *Connector) Pull(ctx context.Context) (shadow.Feed, error) {
	var creds Credentials
	if !c.recorded {
		var err error
		if creds, err = c.credential(ctx); err != nil {
			return shadow.Feed{}, shadow.ErrAuthenticationRequired
		}
	}
	if c.egress.Permit(c.desc.Endpoint) != nil {
		return shadow.Feed{}, shadow.ErrEgressNotAllowed
	}
	p := &pager{c: c, creds: creds}
	registries, err := p.registries(ctx)
	if err != nil {
		return shadow.Feed{}, err
	}
	items := []json.RawMessage{}
	for _, id := range registries {
		if items, err = p.records(ctx, id, items); err != nil {
			return shadow.Feed{}, err
		}
	}
	raw, err := json.Marshal(struct {
		FeedVersion string            `json:"feed_version"`
		Kind        string            `json:"kind"`
		SourceFeed  string            `json:"source_feed"`
		Items       []json.RawMessage `json:"items"`
	}{shadow.FeedVersion, shadow.KindAWSAgentRegistry, SourceFeed, items})
	if err != nil || len(raw) > shadow.MaxFeedBytes {
		return shadow.Feed{}, shadow.ErrInvalidFeed
	}
	feed := shadow.Feed{Raw: raw, Transport: shadow.TransportHTTPS, TLSVersion: p.last.TLSVersion, PeerSHA256: p.last.PeerSHA256}
	if c.recorded {
		feed.Transport = shadow.TransportRecorded
	}
	return feed, nil
}

// credential resolves and parses the key pair; a misbehaving provider (a panic) fails closed.
func (c *Connector) credential(ctx context.Context) (creds Credentials, err error) {
	defer func() {
		if recover() != nil {
			creds, err = Credentials{}, shadow.ErrAuthenticationRequired
		}
	}()
	raw, err := c.secrets.Get(ctx, c.desc.AuthRef)
	if err != nil {
		return Credentials{}, shadow.ErrAuthenticationRequired
	}
	return ParseCredentials(raw)
}

// build returns the request builder shadow.Do calls at each attempt: a fresh body and, unless recorded, a fresh
// signature at the clock's time of that attempt.
func (c *Connector) build(path string, body []byte, creds Credentials) func() (*http.Request, error) {
	return func() (*http.Request, error) { return c.request(path, body, creds, c.now()) }
}

func (c *Connector) request(path string, body []byte, creds Credentials, at time.Time) (*http.Request, error) {
	req, err := http.NewRequest(http.MethodPost, c.desc.Endpoint+path, bytes.NewReader(body))
	if err != nil {
		return nil, shadow.ErrInvalid
	}
	req.Host = "" // the URL's host is the one sent and signed
	req.Header.Set("Content-Type", "application/json")
	if c.recorded {
		return req, nil
	}
	if err = Sign(req, body, creds, c.region, SigningName, at); err != nil {
		return nil, shadow.ErrInvalid
	}
	return req, nil
}

// pager walks the list operations within bounds.
type pager struct {
	c     *Connector
	creds Credentials
	pages int
	last  shadow.Response
}

type listRequest struct {
	Filters    []listFilter `json:"filters,omitempty"`
	MaxResults int          `json:"maxResults"`
	NextToken  string       `json:"nextToken,omitempty"`
}

type listFilter struct {
	Name   string   `json:"name"`
	Values []string `json:"values"`
}

// page sends one list request (counted against maxPages before it is sent) and decodes its page.
func (p *pager) page(ctx context.Context, path string, req listRequest, into any) error {
	if p.pages >= maxPages {
		return shadow.ErrInvalidFeed
	}
	p.pages++
	body, err := json.Marshal(req)
	if err != nil {
		return shadow.ErrInvalid
	}
	resp, err := shadow.Do(ctx, p.c.client, p.c.build(path, body, p.creds), maxResponse, p.c.sleep)
	if err != nil {
		return err
	}
	p.last = resp
	return shadow.DecodeStrict(resp.Body, into)
}

// nextToken checks one page's token: absent ends the listing; otherwise 1 to 2048 bytes of 0x21 to 0x7e, never
// seen before in this listing.
func nextToken(token *string, seen map[string]bool) (string, bool, error) {
	if token == nil {
		return "", false, nil
	}
	t := *token
	if len(t) < 1 || len(t) > maxToken || seen[t] {
		return "", false, shadow.ErrInvalidFeed
	}
	for i := 0; i < len(t); i++ {
		if t[i] < 0x21 || t[i] > 0x7e {
			return "", false, shadow.ErrInvalidFeed
		}
	}
	seen[t] = true
	return t, true, nil
}

// registries lists every registry id (ListRegistries), at most maxRegistries.
func (p *pager) registries(ctx context.Context) ([]string, error) {
	ids := []string{}
	seen := map[string]bool{}
	token := ""
	for {
		var page struct {
			Registries *[]json.RawMessage `json:"registries"`
			NextToken  *string            `json:"nextToken"`
		}
		if err := p.page(ctx, "/registries-list", listRequest{MaxResults: pageSize, NextToken: token}, &page); err != nil {
			return nil, err
		}
		if page.Registries == nil {
			return nil, shadow.ErrInvalidFeed
		}
		for _, raw := range *page.Registries {
			var r struct {
				RegistryID string `json:"registryId"`
			}
			if !bytes.HasPrefix(bytes.TrimSpace(raw), []byte("{")) || json.Unmarshal(raw, &r) != nil || !registryID.MatchString(r.RegistryID) {
				return nil, shadow.ErrInvalidFeed
			}
			ids = append(ids, r.RegistryID)
		}
		if len(ids) > maxRegistries {
			return nil, shadow.ErrInvalidFeed
		}
		next, more, err := nextToken(page.NextToken, seen)
		if err != nil {
			return nil, err
		}
		if !more {
			return ids, nil
		}
		token = next
	}
}

// records appends one registry's AGENT records (ListRegistryRecords) to items, at most shadow.MaxFeedItems in all.
func (p *pager) records(ctx context.Context, registry string, items []json.RawMessage) ([]json.RawMessage, error) {
	if !registryID.MatchString(registry) {
		return nil, shadow.ErrInvalidFeed
	}
	seen := map[string]bool{}
	token := ""
	for {
		var page struct {
			RegistryRecords *[]json.RawMessage `json:"registryRecords"`
			NextToken       *string            `json:"nextToken"`
		}
		req := listRequest{Filters: []listFilter{{Name: "recordType", Values: []string{"AGENT"}}}, MaxResults: pageSize, NextToken: token}
		if err := p.page(ctx, "/registries/"+registry+"/records-list", req, &page); err != nil {
			return nil, err
		}
		if page.RegistryRecords == nil {
			return nil, shadow.ErrInvalidFeed
		}
		for _, raw := range *page.RegistryRecords {
			items = append(items, keep(raw))
		}
		if len(items) > shadow.MaxFeedItems {
			return nil, shadow.ErrInvalidFeed // O-6: item 1001 stops the pull
		}
		next, more, err := nextToken(page.NextToken, seen)
		if err != nil {
			return nil, err
		}
		if !more {
			return items, nil
		}
		token = next
	}
}

// keep drops every field of a record object outside; anything that is not an object stays as it is, for
// Normalize to quarantine.
func keep(raw json.RawMessage) json.RawMessage {
	var fields map[string]json.RawMessage
	if !bytes.HasPrefix(bytes.TrimSpace(raw), []byte("{")) || json.Unmarshal(raw, &fields) != nil {
		return raw
	}
	kept := make(map[string]json.RawMessage, len(keptFields))
	for key, value := range fields {
		if keptFields[key] {
			kept[key] = value
		}
	}
	out, err := json.Marshal(kept)
	if err != nil {
		return raw
	}
	return out
}

// Normalize applies: the shared envelope rules, then per record the ARN (documented pattern, at most 256
// characters, the connector's region), the name (displayName, else name), the text rule on both, and recordType
// AGENT; a bad record is quarantined and the rest recorded.
func (c *Connector) Normalize(feed shadow.Feed) (shadow.Normalized, error) {
	return shadow.NormalizeEnvelope(shadow.KindAWSAgentRegistry, feed.Raw, c.item)
}

func (c *Connector) item(raw json.RawMessage) (shadow.Observation, string) {
	var fields map[string]json.RawMessage
	if !bytes.HasPrefix(bytes.TrimSpace(raw), []byte("{")) || json.Unmarshal(raw, &fields) != nil {
		return shadow.Observation{}, shadow.ReasonInvalidField
	}
	text := func(name string) (string, string) {
		value, ok := fields[name]
		if !ok {
			return "", shadow.ReasonMissingField
		}
		var s string
		if trimmed := bytes.TrimSpace(value); len(trimmed) == 0 || trimmed[0] != '"' || json.Unmarshal(trimmed, &s) != nil {
			return "", shadow.ReasonInvalidField
		}
		if reason := shadow.TextReason(s); reason != "" {
			return "", reason
		}
		return strings.TrimSpace(s), ""
	}
	recordArn, reason := text("recordArn")
	if reason != "" {
		return shadow.Observation{}, reason
	}
	if len(recordArn) > 256 || !recordARN.MatchString(recordArn) {
		return shadow.Observation{}, shadow.ReasonInvalidField
	}
	parts := strings.SplitN(recordArn, ":", 6)
	if parts[3] != c.region {
		return shadow.Observation{}, shadow.ReasonInvalidField // a record of another region is not this connector's
	}
	recordType, reason := text("recordType")
	if reason != "" {
		return shadow.Observation{}, reason
	}
	if recordType != "AGENT" {
		return shadow.Observation{}, shadow.ReasonKindMismatch
	}
	var name string
	if _, ok := fields["displayName"]; ok {
		name, reason = text("displayName")
	} else {
		name, reason = text("name")
	}
	if reason != "" {
		return shadow.Observation{}, reason
	}
	return shadow.Observation{Kind: shadow.KindAWSAgentRegistry, ExternalID: recordArn, Name: name, Region: parts[3], Account: parts[4]}, ""
}
