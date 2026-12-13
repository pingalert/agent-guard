package qualification

// Client verifies qualification evidence from public HTTP and events only. It has no database
// handle and this package imports no SQL package or driver (TestNoDEPTableAccess), so evidence
// can reach it only as GET /v1/qualifications/{id}/attestation responses and
// agent.version.qualified|blocked CloudEvents. Every check fails closed: anything it cannot
// parse, any key it does not trust and any mismatch with what the consumer expects is an error.

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	platformv1 "github.com/pingalert/agent-guard/gen/go/platform/v1"
)

// Not-current outcomes. Each wraps ErrNotCurrent; a consumer that receives any of them must not
// treat the qualification as current (AGP maps them to FAILED_PRECONDITION).
var (
	ErrNotCurrent = errors.New("qualification evidence is not current")
	// ErrMissing: no attestation exists for the qualification (404, pack off, or an event
	// without attestation_ref).
	ErrMissing = fmt.Errorf("qualification evidence missing: %w", ErrNotCurrent)
	// ErrStale: the qualification is no longer its chain's current row, or the evidence is older
	// than the consumer's MaxAge.
	ErrStale = fmt.Errorf("qualification evidence stale: %w", ErrNotCurrent)
	// ErrExpired: the envelope's expires_at has passed.
	ErrExpired = fmt.Errorf("qualification evidence expired: %w", ErrNotCurrent)
	// ErrRevoked: the attestation was revoked, or its signing key is revoked.
	ErrRevoked = fmt.Errorf("qualification evidence revoked: %w", ErrNotCurrent)
	// ErrUnverifiable: malformed evidence, an unknown key, a signature that does not verify, or
	// evidence that names another qualification, tenant or attestation.
	ErrUnverifiable = fmt.Errorf("qualification evidence unverifiable: %w", ErrNotCurrent)
	// ErrFingerprintMismatch: the attested subject is not the subject the consumer runs.
	ErrFingerprintMismatch = fmt.Errorf("qualification evidence fingerprint mismatch: %w", ErrNotCurrent)
	// ErrScopeMismatch: the attested purpose, environment or coverage mode is not the one the
	// consumer requires.
	ErrScopeMismatch = fmt.Errorf("qualification evidence purpose, environment or coverage mismatch: %w", ErrNotCurrent)
)

var (
	// ErrUnavailable: the evidence could not be fetched (transport, 5xx, 429, no credentials).
	// It is not a verdict about the evidence; consumers fail closed and may retry.
	ErrUnavailable = errors.New("qualification evidence unavailable")
	// ErrInvalid: a client configuration or expectation the consumer cannot state correctly.
	ErrInvalid = errors.New("qualification client configuration or expectation invalid")
)

const maxResponseBody = 128 << 10

// Config configures a Client.
type Config struct {
	// BaseURL is the control API origin (http or https, no user info, query or fragment).
	BaseURL string
	// HTTPClient defaults to http.DefaultClient.
	HTTPClient *http.Client
	// Authorize adds the caller's credentials to each request. Without it the client never
	// sends a request and every verification is ErrUnavailable.
	Authorize func(ctx context.Context, req *http.Request) error
	// Keyring is the verification keyring (the Helm attestation rotation values).
	Keyring Keyring
	// Now defaults to time.Now.
	Now func() time.Time
	// MaxAge, when positive, makes evidence issued more than MaxAge ago stale.
	MaxAge time.Duration
}

// Client verifies attested qualification evidence.
type Client struct {
	base      *url.URL
	http      *http.Client
	authorize func(ctx context.Context, req *http.Request) error
	keyring   Keyring
	now       func() time.Time
	maxAge    time.Duration
}

// NewClient validates cfg. The keyring is re-parsed so a hand-built Keyring that is not
// canonical is refused.
func NewClient(cfg Config) (*Client, error) {
	base, err := url.Parse(cfg.BaseURL)
	if err != nil || (base.Scheme != "http" && base.Scheme != "https") || base.Host == "" || base.User != nil ||
		base.RawQuery != "" || base.Fragment != "" || strings.HasSuffix(cfg.BaseURL, "?") || strings.HasSuffix(cfg.BaseURL, "#") {
		return nil, fmt.Errorf("base url: %w", ErrInvalid)
	}
	raw, err := json.Marshal(cfg.Keyring)
	if err != nil {
		return nil, fmt.Errorf("keyring: %w", ErrInvalid)
	}
	ring, err := ParseKeyring(raw)
	if err != nil {
		return nil, fmt.Errorf("keyring: %v: %w", err, ErrInvalid)
	}
	if cfg.MaxAge < 0 {
		return nil, fmt.Errorf("max age: %w", ErrInvalid)
	}
	c := &Client{base: base, http: cfg.HTTPClient, authorize: cfg.Authorize, keyring: ring, now: cfg.Now, maxAge: cfg.MaxAge}
	if c.http == nil {
		c.http = http.DefaultClient
	}
	if c.now == nil {
		c.now = time.Now
	}
	return c, nil
}

// Expectation is what the consumer is about to run. Every field is required: the tenant from
// its authenticated context, the agent version and the subject Fingerprint it computes itself
// (Subject.Fingerprint over the version's artifact/config and its model, prompt, tool and policy
// digests), and the purpose, environment and coverage mode it requires.
type Expectation struct {
	TenantID       string
	AgentVersionID string
	Fingerprint    string
	Purpose        string
	Environment    string
	CoverageMode   string
}

func (w Expectation) validate() error {
	if !uuidV7Pattern.MatchString(w.TenantID) || !uuidV7Pattern.MatchString(w.AgentVersionID) || !digestPattern.MatchString(w.Fingerprint) ||
		!purposePattern.MatchString(w.Purpose) || !slices.Contains(Environments, w.Environment) ||
		(w.CoverageMode != CoverageFull && w.CoverageMode != CoveragePartial) {
		return fmt.Errorf("expectation: %w", ErrInvalid)
	}
	return nil
}

// Evidence is verified, current qualification evidence. State is QUALIFIED or BLOCKED: the
// evidence being current says nothing about the outcome, which the consumer still checks.
type Evidence struct {
	QualificationID string
	AgentVersionID  string
	State           string
	KeyID           string
	Envelope        EvidenceEnvelopeV1
}

// Verify fetches GET {BaseURL}/v1/qualifications/{id}/attestation and checks it (Check).
func (c *Client) Verify(ctx context.Context, qualificationID string, want Expectation) (Evidence, error) {
	if err := want.validate(); err != nil {
		return Evidence{}, err
	}
	if !uuidV7Pattern.MatchString(qualificationID) {
		return Evidence{}, fmt.Errorf("qualification id: %w", ErrInvalid)
	}
	body, err := c.fetch(ctx, qualificationID)
	if err != nil {
		return Evidence{}, err
	}
	return c.Check(body, qualificationID, want)
}

func (c *Client) fetch(ctx context.Context, qualificationID string) ([]byte, error) {
	if c == nil || c.authorize == nil {
		return nil, fmt.Errorf("no credentials: %w", ErrUnavailable)
	}
	target := c.base.JoinPath("v1", "qualifications", qualificationID, "attestation")
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, target.String(), nil)
	if err != nil {
		return nil, ErrUnavailable
	}
	req.Header.Set("Accept", "application/json")
	if err = c.authorize(ctx, req); err != nil {
		return nil, fmt.Errorf("authorize: %w", ErrUnavailable)
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return nil, fmt.Errorf("transport: %w", ErrUnavailable)
	}
	defer resp.Body.Close()
	switch {
	case resp.StatusCode == http.StatusOK:
	case resp.StatusCode == http.StatusNotFound:
		return nil, ErrMissing
	case resp.StatusCode == http.StatusTooManyRequests || resp.StatusCode >= 500:
		return nil, fmt.Errorf("status %d: %w", resp.StatusCode, ErrUnavailable)
	default:
		// 400/401/403 and anything else: the evidence cannot be read, so it is not verifiable.
		return nil, fmt.Errorf("status %d: %w", resp.StatusCode, ErrUnverifiable)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxResponseBody+1))
	if err != nil {
		return nil, fmt.Errorf("read: %w", ErrUnavailable)
	}
	if len(body) > maxResponseBody {
		return nil, fmt.Errorf("response too large: %w", ErrUnverifiable)
	}
	return body, nil
}

var responseKeys = []string{"qualification_id", "statement", "algorithm", "key_id", "signature", "current", "revoked", "revoked_at"}

// decodeResponse reads the public response strictly: exactly the known keys, each once and in
// exact case, with the declared JSON type (revoked_at may be null). The statement is parsed by
// ParseStatement and re-canonicalized before its signature is checked.
func decodeResponse(body []byte) (AttestationResponseV1, StatementV1, error) {
	dec := json.NewDecoder(bytes.NewReader(body))
	members, err := readMembers(dec, responseKeys)
	if err != nil {
		return AttestationResponseV1{}, StatementV1{}, err
	}
	if _, err = dec.Token(); !errors.Is(err, io.EOF) {
		return AttestationResponseV1{}, StatementV1{}, errors.New("trailing data")
	}
	var r AttestationResponseV1
	for key, into := range map[string]*string{"qualification_id": &r.QualificationID, "algorithm": &r.Algorithm, "key_id": &r.KeyID, "signature": &r.Signature} {
		if *into, err = decodeString(members[key]); err != nil {
			return AttestationResponseV1{}, StatementV1{}, fmt.Errorf("%s: %w", key, err)
		}
	}
	for key, into := range map[string]*bool{"current": &r.Current, "revoked": &r.Revoked} {
		v := string(members[key])
		if v != "true" && v != "false" {
			return AttestationResponseV1{}, StatementV1{}, fmt.Errorf("%s: not a boolean", key)
		}
		*into = v == "true"
	}
	if string(members["revoked_at"]) != "null" {
		var s string
		if s, err = decodeString(members["revoked_at"]); err != nil {
			return AttestationResponseV1{}, StatementV1{}, err
		}
		at, perr := time.Parse(time.RFC3339Nano, s)
		if perr != nil {
			return AttestationResponseV1{}, StatementV1{}, perr
		}
		r.RevokedAt = &at
	}
	if r.Revoked != (r.RevokedAt != nil) {
		return AttestationResponseV1{}, StatementV1{}, errors.New("revoked and revoked_at disagree")
	}
	st, err := ParseStatement(members["statement"])
	if err != nil {
		return AttestationResponseV1{}, StatementV1{}, err
	}
	r.Statement = members["statement"]
	return r, st, nil
}

// Check decides whether one public attestation response is current evidence for want. The
// order is fixed: integrity first (shape, qualification id, tenant, signature and key status,
// attestation reference), then identity (fingerprint and agent version), then scope (purpose,
// environment, coverage), then status (revoked, expired, stale).
func (c *Client) Check(body []byte, qualificationID string, want Expectation) (Evidence, error) {
	if err := want.validate(); err != nil {
		return Evidence{}, err
	}
	resp, st, err := decodeResponse(body)
	if err != nil {
		return Evidence{}, fmt.Errorf("decode: %v: %w", err, ErrUnverifiable)
	}
	if resp.Algorithm != Algorithm || resp.QualificationID != qualificationID || st.QualificationID != qualificationID {
		return Evidence{}, fmt.Errorf("algorithm or qualification id: %w", ErrUnverifiable)
	}
	if st.TenantID != want.TenantID {
		return Evidence{}, fmt.Errorf("tenant: %w", ErrUnverifiable)
	}
	canonical, err := CanonicalStatement(st)
	if err != nil {
		return Evidence{}, fmt.Errorf("canonical: %w", ErrUnverifiable)
	}
	if err = VerifySignature(canonical, resp.KeyID, resp.Signature, c.keyring); err != nil {
		return Evidence{}, err
	}
	env := st.Envelope
	if env.AttestationRef != AttestationRef(st.TenantID, st.QualificationID) {
		return Evidence{}, fmt.Errorf("attestation_ref names another qualification: %w", ErrUnverifiable)
	}
	fp, err := env.Subject().Fingerprint()
	if err != nil || fp != env.Fingerprint || env.Fingerprint != want.Fingerprint || st.AgentVersionID != want.AgentVersionID {
		return Evidence{}, ErrFingerprintMismatch
	}
	if env.Purpose != want.Purpose || env.Environment != want.Environment || env.CoverageMode != want.CoverageMode {
		return Evidence{}, ErrScopeMismatch
	}
	if resp.Revoked {
		return Evidence{}, ErrRevoked
	}
	now := c.now().UTC()
	if !env.ExpiresAt.After(now) {
		return Evidence{}, ErrExpired
	}
	if !resp.Current || (c.maxAge > 0 && now.Sub(env.IssuedAt) > c.maxAge) {
		return Evidence{}, ErrStale
	}
	return Evidence{QualificationID: st.QualificationID, AgentVersionID: st.AgentVersionID, State: st.State, KeyID: resp.KeyID, Envelope: env}, nil
}

// VerifyEvent verifies the evidence an agent.version.qualified|blocked event refers to: the
// event must carry data.attestation_ref (ErrMissing otherwise; other event types carry no
// evidence), belong to want's tenant, name a qualification of want's agent version in its
// subject, and the fetched, verified evidence must carry the same attestation_ref and the state
// the event type announces.
func (c *Client) VerifyEvent(ctx context.Context, ev *platformv1.PlatformCloudEventV1, want Expectation) (Evidence, error) {
	if err := want.validate(); err != nil {
		return Evidence{}, err
	}
	if ev == nil {
		return Evidence{}, ErrMissing
	}
	var state string
	switch ev.GetType() {
	case EventQualified:
		state = StateQualified
	case EventBlocked:
		state = StateBlocked
	default:
		return Evidence{}, fmt.Errorf("event type carries no attestation: %w", ErrMissing)
	}
	ref := ""
	if field, ok := ev.GetData().GetFields()["attestation_ref"]; ok {
		ref = field.GetStringValue()
	}
	if ref == "" {
		return Evidence{}, fmt.Errorf("event without attestation_ref: %w", ErrMissing)
	}
	if ev.GetTenantid() != want.TenantID {
		return Evidence{}, fmt.Errorf("event tenant: %w", ErrUnverifiable)
	}
	parts := strings.Split(ev.GetSubject(), "/")
	if len(parts) != 4 || parts[0] != "agent-version" || parts[2] != "qualification" || !uuidV7Pattern.MatchString(parts[1]) || !uuidV7Pattern.MatchString(parts[3]) {
		return Evidence{}, fmt.Errorf("event subject: %w", ErrUnverifiable)
	}
	if parts[1] != want.AgentVersionID {
		return Evidence{}, ErrFingerprintMismatch
	}
	if ref != AttestationRef(want.TenantID, parts[3]) {
		return Evidence{}, fmt.Errorf("event attestation_ref names another qualification: %w", ErrUnverifiable)
	}
	evidence, err := c.Verify(ctx, parts[3], want)
	if err != nil {
		return Evidence{}, err
	}
	if evidence.Envelope.AttestationRef != ref || evidence.State != state {
		return Evidence{}, fmt.Errorf("event disagrees with the attested evidence: %w", ErrUnverifiable)
	}
	return evidence, nil
}
