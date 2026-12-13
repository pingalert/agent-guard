// Package siemsink sends batches of the continuous audit stream's OCSF records (
// archive.OCSFRecordsFrom) to a vendor SIEM's ingestion API: Microsoft Sentinel through
// the Azure Monitor Logs Ingestion API (a data collection rule's custom stream) and Google Security
// Operations through the Ingestion API's UDM events. Each sink maps the records to its vendor shape
// (sentinel.go's SentinelRow, secops.go's UDMEvent), takes an OAuth2 access token
// with the tenant's credential document (resolved by reference from the tenant's SecretProvider namespace;
// never stored or logged here) and POSTs one batch. The request shapes are written from the vendors' public
// documentation and are tested against local fakes only: no cloud account was used. Nothing here
// touches the database: the event-subscription stream (internal/modules/governance/eventsub) owns the
// cursor, the retries and the halts.
package siemsink

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"time"

	"github.com/pingalert/agent-guard/internal/shared/audit/archive"
)

const (
	// KindSentinel and KindSecOps are the sinks, named as the subscription formats that select them.
	KindSentinel = "sentinel"
	KindSecOps   = "secops"

	// DefaultEntraAuthority is the Microsoft Entra authority of the public cloud.
	DefaultEntraAuthority = "https://login.microsoftonline.com"
	// DefaultGoogleOAuth2URL is Google's OAuth2 token endpoint.
	DefaultGoogleOAuth2URL = "https://oauth2.googleapis.com/token"

	userAgent      = "agent-guard-audit-stream/1"
	maxAnswer      = 64 << 10
	maxDocument    = 16 << 10
	refreshBefore  = 5 * time.Minute
	contentTypeAPI = "application/json"
)

var (
	// ErrCredentials: the credential document is not one this sink can use (not JSON, a field missing or out
	// of shape, a key that does not parse). The tenant fixes the secret in place.
	ErrCredentials = errors.New("siemsink: credential document unusable")
	// ErrInvalid: an unknown sink, nothing to send, or a record that does not encode.
	ErrInvalid = errors.New("siemsink: invalid batch")
	// ErrRefused: the Sender has no Client, the ingestion endpoint is not an https origin, or the token
	// endpoint is not on the operator's egress allow-list. Nothing was sent.
	ErrRefused = errors.New("siemsink: endpoint refused")
	// ErrTokenStatus: the token endpoint answered a status outside 2xx; Send returns that status with it.
	ErrTokenStatus = errors.New("siemsink: token request refused")
	// ErrTokenUnavailable: no usable token: the token request failed in transport (wrapped), or a 2xx answer
	// held no bearer token.
	ErrTokenUnavailable = errors.New("siemsink: token unavailable")
)

// Options are the operator's sink settings. The zero value is the public clouds without a token cache.
type Options struct {
	// Tokens caches access tokens across Sends; nil takes a new token for every Send.
	Tokens *Tokens
	// EntraAuthority is DefaultEntraAuthority when empty.
	EntraAuthority string
	// GoogleOAuth2URL is DefaultGoogleOAuth2URL when empty.
	GoogleOAuth2URL string
}

// Sender sends one batch per Send. Client should be the egress-checked client (outbox-publisher's webhook
// client), and a nil Client refuses every Send; Send never follows a redirect, whatever Client says. Permit
// is the operator's allow-list check (netutil.AllowList.Permit), applied to the token endpoint before every
// token request; nil refuses every token endpoint. The caller checks the ingestion endpoint against the same
// list before Send.
type Sender struct {
	Client  *http.Client
	Permit  func(raw string) error
	Now     func() time.Time // time.Now when nil
	Options Options
}

// sink is one vendor's credentials and request shapes.
type sink interface {
	// body is the longest prefix of records that fits the vendor's request limit, and always the first.
	body(records []archive.OCSFRecord) ([]byte, int, error)
	// ingestURL is the batch's URL under the endpoint origin.
	ingestURL(endpoint string) string
	// tokenRequest is the token endpoint and its form.
	tokenRequest(s Sender) (string, url.Values, error)
}

// Send maps records to kind's vendor shape, takes the longest prefix that fits the vendor's request limit
// (at least one record), takes an access token with doc's credentials and POSTs the batch to the ingestion
// endpoint, an https origin. It returns how many records the batch held and the HTTP status of the last
// request it made (the token endpoint's with ErrTokenStatus). A 401 answered to a cached token drops that
// token and resends once with a new one; Send retries nothing else.
func (s Sender) Send(ctx context.Context, kind, endpoint string, doc []byte, records []archive.OCSFRecord) (int, int, error) {
	if s.Client == nil || !origin(endpoint) {
		return 0, 0, ErrRefused
	}
	var c sink
	var err error
	switch kind {
	case KindSentinel:
		c, err = parseSentinel(doc)
	case KindSecOps:
		c, err = parseSecOps(doc)
	default:
		return 0, 0, ErrInvalid
	}
	if err != nil {
		return 0, 0, err
	}
	body, n, err := c.body(records)
	if err != nil {
		return 0, 0, err
	}
	key := tokenKey(kind, doc)
	token, cached := s.Options.Tokens.get(key, s.now())
	if !cached {
		var status int
		if token, status, err = s.fetch(ctx, c, key); err != nil {
			return 0, status, err
		}
	}
	status, err := s.post(ctx, c.ingestURL(endpoint), token, body)
	if err == nil && status == http.StatusUnauthorized && cached {
		s.Options.Tokens.drop(key) // revoked or expired early: one new token, one resend
		if token, status, err = s.fetch(ctx, c, key); err != nil {
			return 0, status, err
		}
		status, err = s.post(ctx, c.ingestURL(endpoint), token, body)
	}
	return n, status, err
}

// origin reports whether endpoint is an https origin: a host and an optional port, nothing else.
func origin(endpoint string) bool {
	u, err := url.Parse(endpoint)
	return err == nil && u.Scheme == "https" && u.Host != "" && u.User == nil && u.Path == "" && u.RawPath == "" &&
		!u.ForceQuery && u.RawQuery == "" && u.Fragment == "" && u.Opaque == ""
}

// tokenKey is the cache key of a sink's credential document: a rotated document gets a new token.
func tokenKey(kind string, doc []byte) [32]byte {
	h := sha256.New()
	h.Write([]byte(kind))
	h.Write([]byte{0})
	h.Write(doc)
	var key [32]byte
	copy(key[:], h.Sum(nil))
	return key
}

func (s Sender) now() time.Time {
	if s.Now != nil {
		return s.Now()
	}
	return time.Now()
}

func (s Sender) client() *http.Client {
	client := *s.Client // Send refuses a nil Client
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	return &client
}

// tokenAnswer is an OAuth2 token response; expires_in is a number (a quoted number is accepted).
type tokenAnswer struct {
	AccessToken string      `json:"access_token"`
	TokenType   string      `json:"token_type"`
	ExpiresIn   json.Number `json:"expires_in"`
}

// fetch takes a new access token and caches it until refreshBefore ahead of its expiry.
func (s Sender) fetch(ctx context.Context, c sink, key [32]byte) (string, int, error) {
	tokenURL, form, err := c.tokenRequest(s)
	if err != nil {
		return "", 0, err
	}
	if s.Permit == nil || s.Permit(tokenURL) != nil {
		return "", 0, ErrRefused
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, tokenURL, bytes.NewBufferString(form.Encode()))
	if err != nil {
		return "", 0, ErrRefused
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", contentTypeAPI)
	req.Header.Set("User-Agent", userAgent)
	resp, err := s.client().Do(req)
	if err != nil {
		return "", 0, fmt.Errorf("%w: %w", ErrTokenUnavailable, err)
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxAnswer))
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		return "", resp.StatusCode, ErrTokenStatus
	}
	var answer tokenAnswer
	if err != nil || json.Unmarshal(raw, &answer) != nil || answer.AccessToken == "" || len(answer.AccessToken) > maxAnswer ||
		!bytes.EqualFold([]byte(answer.TokenType), []byte("Bearer")) {
		return "", resp.StatusCode, ErrTokenUnavailable
	}
	if seconds, err := answer.ExpiresIn.Int64(); err == nil && seconds > 0 {
		seconds = min(seconds, maxTokenSeconds)
		issued := s.now()
		s.Options.Tokens.put(key, answer.AccessToken, issued.Add(time.Duration(seconds)*time.Second-refreshBefore), issued)
	}
	return answer.AccessToken, resp.StatusCode, nil
}

// post makes one ingestion POST with the bearer token and returns its status. The answer is read (bounded)
// and discarded: neither API reports a partial acceptance, so a 2xx is the whole batch.
func (s Sender) post(ctx context.Context, target, token string, body []byte) (int, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, target, bytes.NewReader(body))
	if err != nil {
		return 0, err
	}
	req.Header.Set("Content-Type", contentTypeAPI)
	req.Header.Set("User-Agent", userAgent)
	req.Header.Set("Authorization", "Bearer "+token)
	resp, err := s.client().Do(req)
	if err != nil {
		return 0, err
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, maxAnswer))
	return resp.StatusCode, nil
}

// batch joins the longest prefix of items whose encoding between open and close stays within maxBytes, and
// always the first item. It returns the body and how many items it holds.
func batch[T any](open, close string, items []T, maxBytes int) ([]byte, int, error) {
	if len(items) == 0 {
		return nil, 0, ErrInvalid
	}
	body := []byte(open)
	n := 0
	for _, item := range items {
		line, err := json.Marshal(item)
		if err != nil {
			return nil, 0, ErrInvalid
		}
		if n > 0 && len(body)+1+len(line)+len(close) > maxBytes {
			break
		}
		if n > 0 {
			body = append(body, ',')
		}
		body = append(body, line...)
		n++
	}
	return append(body, close...), n, nil
}

// recordTime is an OCSF record's time (epoch milliseconds) as RFC 3339 in UTC.
func recordTime(ms int64) string {
	return time.UnixMilli(ms).UTC().Format(time.RFC3339Nano)
}

// decodeDocument reads a credential document: one JSON object of at most maxDocument bytes. Fields the
// sink does not know are ignored (a pasted Google key file carries several), so every field the sink needs
// is checked by the sink.
func decodeDocument(doc []byte, into any) error {
	if len(doc) == 0 || len(doc) > maxDocument {
		return ErrCredentials
	}
	dec := json.NewDecoder(bytes.NewReader(doc))
	if err := dec.Decode(into); err != nil {
		return ErrCredentials
	}
	if _, err := dec.Token(); err != io.EOF {
		return ErrCredentials // a second value after the object
	}
	return nil
}
