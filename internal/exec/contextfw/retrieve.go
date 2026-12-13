// Package contextfw is the P5 context-firewall retrieval proxy. It
// mediates every retrieval for the agp.context pack: the control plane authorizes the
// request against the source ACL (principal, purpose, classification maximum, labeled-PII
// region allowlist) through POST /v1/context/retrievals; the mediator then fetches chunks,
// enforces the authorization on every chunk, runs the injection scanner hook, stamps
// provenance on every chunk and stamps taint onto the ActionEnvelopeV1 (all before any
// model or tool call), and on delivery refuses untainted envelopes, unauthorized
// destinations and labeled PII bound for a region outside the allowlist before the
// DestinationGuard hook and the sink run. The scanner runs at the source's
// injection_threshold, and the source's on_injection action (deny, quarantine, label)
// decides what happens to a chunk it flags. A killed caller is refused first, at
// Retrieve and again at Deliver.
//
// It imports internal/shared only (tools/importcheck); the governance module is reached
// through its public HTTP API (HTTPAuthorizer), never by import.
package contextfw

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"time"

	platformv1 "github.com/pingalert/agent-guard/gen/go/platform/v1"
	"github.com/pingalert/agent-guard/internal/shared/kernel"
	"github.com/pingalert/agent-guard/internal/shared/kill"
	"github.com/pingalert/agent-guard/internal/shared/storage/object"
	"github.com/pingalert/agent-guard/internal/shared/taint"
	"github.com/pingalert/agent-guard/internal/shared/tenancy"
	"github.com/pingalert/agent-guard/internal/shared/types"
	"google.golang.org/protobuf/proto"
)

// Pack gates the context firewall. Off: every mediator call is ErrNotFound and no hook,
// authorizer, source or sink is reached.
const Pack kernel.PackID = "agp.context"

// Limits.
const (
	maxChunks       = 256
	maxResponseBody = 1 << 20
)

// Error classes. Deny errors are *DenyError values that match ErrDenied and, where
// relevant, ErrInjection, ErrDestinationDenied or ErrUntainted.
var (
	ErrNotFound          = errors.New("contextfw: not found")
	ErrDenied            = errors.New("contextfw: denied")
	ErrInvalid           = errors.New("contextfw: invalid request")
	ErrUnauthenticated   = errors.New("contextfw: unauthenticated")
	ErrUnavailable       = errors.New("contextfw: unavailable")
	ErrInjection         = errors.New("contextfw: injection scanner denied a chunk")
	ErrDestinationDenied = errors.New("contextfw: destination denied")
	ErrUntainted         = errors.New("contextfw: envelope does not carry the retrieval taint")
)

// DenyError is a deny with a fixed, content-free reason.
type DenyError struct {
	Reason string
	Cause  error
}

func (e *DenyError) Error() string { return "contextfw: denied: " + e.Reason }

func (e *DenyError) Unwrap() []error {
	if e.Cause == nil {
		return []error{ErrDenied}
	}
	return []error{ErrDenied, e.Cause}
}

// knownDenyReasons are the control-plane deny reasons (governance acl.go) the adapter
// passes through; anything else collapses to "denied".
var knownDenyReasons = []string{"principal_not_allowed", "purpose_not_allowed", "classification_exceeds_max",
	"classification_unknown", "region_not_allowed", "destination_invalid", "acl_invalid"}

// On-injection actions of a source (governance context_source_acls.on_injection).
const (
	OnInjectionDeny       = "deny"
	OnInjectionQuarantine = "quarantine"
	OnInjectionLabel      = "label"
)

// InjectionSuspectLabel is the taint label a quarantined chunk carries onto the envelope.
// No policy reads it yet; one that does will act on every run that carries it.
const InjectionSuspectLabel taint.Label = "injection-suspect"

// injectionPolicy is a source's injection threshold (1..100) and on_injection action.
type injectionPolicy struct {
	threshold int
	action    string
}

// injectionPolicyOf reads the injection terms the control plane recorded with the
// authorization. Neither present (a control plane before) is the platform default:
// deny at DefaultInjectionThreshold. One without the other, a threshold outside 1..100 or an
// unknown action is not usable.
func injectionPolicyOf(auth Authorization) (injectionPolicy, bool) {
	if auth.InjectionThreshold == 0 && auth.OnInjection == "" {
		return injectionPolicy{threshold: DefaultInjectionThreshold, action: OnInjectionDeny}, true
	}
	if !validThreshold(auth.InjectionThreshold) {
		return injectionPolicy{}, false
	}
	switch auth.OnInjection {
	case OnInjectionDeny, OnInjectionQuarantine, OnInjectionLabel:
		return injectionPolicy{threshold: auth.InjectionThreshold, action: auth.OnInjection}, true
	}
	return injectionPolicy{}, false
}

// Provenance is stamped on every returned chunk.
type Provenance struct {
	SourceID     string    `json:"source_id"`
	RetrievedAt  time.Time `json:"retrieved_at"`
	PolicyDigest string    `json:"policy_digest"`
	RetrievalID  string    `json:"retrieval_id"`
}

// ContextChunk is one mediated retrieval result. InjectionSuspect marks a chunk the scanner
// flagged and the source's on_injection action delivered (quarantine or label).
type ContextChunk struct {
	ID               string     `json:"id"`
	SourceID         string     `json:"source_id"`
	Digest           string     `json:"digest"`
	Classification   string     `json:"classification"`
	Purpose          []string   `json:"purpose"`
	Provenance       Provenance `json:"provenance"`
	Taint            []string   `json:"taint"`
	InjectionSuspect bool       `json:"injection_suspect,omitempty"`
	Content          string     `json:"content"`
}

// RetrievalRequest mirrors the governance RetrievalRequest. Tenant and idempotency key
// come from the authenticated context; QueryRef is an object key under the tenant prefix.
type RetrievalRequest struct {
	TenantID       string
	Principal      string
	Purpose        string
	SourceID       string
	QueryRef       string
	Classification []string
	Destination    Destination
	IdempotencyKey string
}

// Authorization is the control plane's recorded decision (the governance Retrieval JSON),
// with the source's injection terms (absent from a control plane before it).
type Authorization struct {
	ID                 string      `json:"id"`
	SourceID           string      `json:"source_id"`
	Purpose            string      `json:"purpose"`
	Classification     []string    `json:"classification"`
	Destination        Destination `json:"destination"`
	Decision           string      `json:"decision"`
	Reason             string      `json:"reason,omitempty"`
	MaxClassification  string      `json:"max_classification"`
	AllowRegions       []string    `json:"allow_regions"`
	InjectionThreshold int         `json:"injection_threshold,omitempty"`
	OnInjection        string      `json:"on_injection,omitempty"`
	PolicyDigest       string      `json:"policy_digest"`
	CreatedAt          time.Time   `json:"created_at"`
}

// Authorizer authorizes a retrieval against the source ACL before any chunk is read.
type Authorizer interface {
	Authorize(ctx context.Context, req RetrievalRequest) (Authorization, error)
}

// RawChunk is what a retrieval source returns, before mediation.
type RawChunk struct {
	ID             string
	Content        string
	Classification string
	Purpose        []string
	Taint          []string
}

// Source is the retrieval backend (vector store, search index, document store).
type Source interface {
	Fetch(ctx context.Context, auth Authorization, queryRef string) ([]RawChunk, error)
}

// Sink is the model or tool the context would be forwarded to.
type Sink interface {
	Send(ctx context.Context, envelope *platformv1.ActionEnvelopeV1, dest Destination, chunks []ContextChunk) error
}

// Retrieval is a mediated result: the authorization and the stamped chunks.
type Retrieval struct {
	Authorization Authorization
	Chunks        []ContextChunk
}

// Option configures a Mediator.
type Option func(*Mediator)

// WithPack supplies the agp.context entitlement check; without it the mediator is off.
func WithPack(enabled func(context.Context) bool) Option {
	return func(m *Mediator) { m.pack = enabled }
}

// WithClock overrides the provenance clock.
func WithClock(now func() time.Time) Option { return func(m *Mediator) { m.now = now } }

// WithLogger records denies (fixed reasons only, never content or identifiers).
func WithLogger(logger *slog.Logger) Option { return func(m *Mediator) { m.logger = logger } }

// WithKillGuard supplies the shared kill guard that Retrieve and Deliver check first. Without
// it both answer ErrUnavailable once the pack is on, like the deny-closed hook defaults.
func WithKillGuard(guard *kill.Guard) Option { return func(m *Mediator) { m.kill = guard } }

// Mediator is the retrieval proxy.
type Mediator struct {
	authz  Authorizer
	source Source
	pack   func(context.Context) bool
	now    func() time.Time
	logger *slog.Logger
	kill   *kill.Guard
}

// NewMediator builds a mediator over a control-plane authorizer and a retrieval source.
func NewMediator(authz Authorizer, source Source, opts ...Option) *Mediator {
	m := &Mediator{authz: authz, source: source, now: time.Now, logger: slog.New(slog.DiscardHandler)}
	for _, opt := range opts {
		opt(m)
	}
	return m
}

func (m *Mediator) enabled(ctx context.Context) bool {
	return m != nil && m.pack != nil && m.pack(ctx)
}

var (
	purposeShape = regexp.MustCompile(`^[a-z][a-z0-9_-]*(\.[a-z][a-z0-9_-]*)*$`)
	regionShape  = regexp.MustCompile(`^[a-z][a-z0-9-]{1,31}$`)
	destIDShape  = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:/-]{0,127}$`)
	chunkIDShape = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:/-]{0,127}$`)
	safeKey      = regexp.MustCompile(`^[a-zA-Z0-9._:/-]{1,256}$`)
	digestShape  = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)
)

func validDestination(d Destination) bool {
	return (d.Kind == "model" || d.Kind == "tool") && destIDShape.MatchString(d.ID) && regionShape.MatchString(d.Region)
}

func sameDestination(a, b Destination) bool {
	return a.Kind == b.Kind && a.ID == b.ID && a.Region == b.Region
}

func (m *Mediator) deny(ctx context.Context, reason string, cause error) error {
	m.logger.WarnContext(ctx, "contextfw.deny", "reason", reason)
	return &DenyError{Reason: reason, Cause: cause}
}

// scope returns the authenticated tenant and checks the envelope belongs to it.
func scope(ctx context.Context, envelope *platformv1.ActionEnvelopeV1) (string, error) {
	s, ok := tenancy.FromContext(ctx)
	if !ok {
		return "", ErrUnauthenticated
	}
	if envelope == nil {
		return "", ErrInvalid
	}
	if envelope.GetTenantId() != s.TenantID {
		return "", ErrNotFound
	}
	return s.TenantID, nil
}

// validateRequest binds the request to the tenant and the envelope before anything leaves
// the process.
func (m *Mediator) validateRequest(ctx context.Context, tenant string, req RetrievalRequest, envelope *platformv1.ActionEnvelopeV1) ([]taint.Classification, error) {
	if req.TenantID != tenant {
		return nil, ErrNotFound
	}
	if !types.Valid(types.PrincipalID(req.SourceID)) || !safeKey.MatchString(req.IdempotencyKey) || !validDestination(req.Destination) {
		return nil, ErrInvalid
	}
	rel, ok := strings.CutPrefix(req.QueryRef, "tenants/"+tenant+"/")
	if !ok {
		return nil, ErrInvalid
	}
	if key, err := object.TenantKey(tenant, rel); err != nil || key != req.QueryRef {
		return nil, ErrInvalid
	}
	if len(req.Classification) == 0 {
		return nil, ErrInvalid
	}
	classes := make([]taint.Classification, 0, len(req.Classification))
	for _, raw := range req.Classification {
		c, err := taint.ParseClassification(raw)
		if err != nil {
			return nil, ErrInvalid
		}
		classes = append(classes, c)
	}
	if !types.Valid(types.PrincipalID(req.Principal)) || req.Principal != envelope.GetPrincipal().GetId() {
		return nil, m.deny(ctx, "principal_mismatch", nil)
	}
	if !purposeShape.MatchString(req.Purpose) || req.Purpose != envelope.GetPurpose() {
		return nil, m.deny(ctx, "purpose_mismatch", nil)
	}
	return classes, nil
}

// checkAuthorization accepts only an allow decision for exactly this request and returns the
// classification maximum and the source's injection policy it carries.
func (m *Mediator) checkAuthorization(ctx context.Context, req RetrievalRequest, auth Authorization) (taint.Classification, injectionPolicy, error) {
	if auth.Decision != "allow" {
		reason := "denied"
		if slices.Contains(knownDenyReasons, auth.Reason) {
			reason = auth.Reason
		}
		return "", injectionPolicy{}, m.deny(ctx, reason, nil)
	}
	max, err := taint.ParseClassification(auth.MaxClassification)
	if err != nil || !types.Valid(types.PrincipalID(auth.ID)) || auth.SourceID != req.SourceID || auth.Purpose != req.Purpose ||
		!digestShape.MatchString(auth.PolicyDigest) || !sameDestination(auth.Destination, req.Destination) {
		return "", injectionPolicy{}, ErrUnavailable
	}
	for _, r := range auth.AllowRegions {
		if !regionShape.MatchString(r) {
			return "", injectionPolicy{}, ErrUnavailable
		}
	}
	policy, usable := injectionPolicyOf(auth)
	if !usable {
		m.logger.WarnContext(ctx, "contextfw.injection_terms_invalid", "stage", "retrieve")
		return "", injectionPolicy{}, ErrUnavailable
	}
	return max, policy, nil
}

// Retrieve authorizes, fetches and mediates one retrieval and stamps the envelope's taint.
// On any error no chunk is returned and the envelope is unchanged.
func (m *Mediator) Retrieve(ctx context.Context, req RetrievalRequest, envelope *platformv1.ActionEnvelopeV1) (Retrieval, error) {
	if !m.enabled(ctx) {
		return Retrieval{}, ErrNotFound
	}
	tenant, err := scope(ctx, envelope)
	if err != nil {
		return Retrieval{}, err
	}
	classes, err := m.validateRequest(ctx, tenant, req, envelope)
	if err != nil {
		return Retrieval{}, err
	}
	// a killed caller is refused before the control plane records a retrieval and before any
	// source is read.
	if err = m.killCheck(ctx, tenant, envelope); err != nil {
		return Retrieval{}, err
	}
	if m.authz == nil || m.source == nil {
		return Retrieval{}, ErrUnavailable
	}
	auth, err := m.authz.Authorize(ctx, req)
	if err != nil {
		var deny *DenyError
		if errors.As(err, &deny) || errors.Is(err, ErrNotFound) || errors.Is(err, ErrInvalid) || errors.Is(err, ErrUnauthenticated) {
			return Retrieval{}, err
		}
		return Retrieval{}, fmt.Errorf("%w: authorize", ErrUnavailable)
	}
	max, policy, err := m.checkAuthorization(ctx, req, auth)
	if err != nil {
		return Retrieval{}, err
	}
	requested := slices.MaxFunc(classes, func(a, b taint.Classification) int { return a.Rank() - b.Rank() })
	raw, err := m.source.Fetch(ctx, auth, req.QueryRef)
	if err != nil || len(raw) > maxChunks {
		return Retrieval{}, fmt.Errorf("%w: source", ErrUnavailable)
	}
	hooks := currentP5()
	now := m.now().UTC()
	chunks := make([]ContextChunk, 0, len(raw))
	for _, rc := range raw {
		chunk, err := m.mediate(ctx, hooks, auth, max, requested, req.Purpose, rc, now, policy)
		if err != nil {
			return Retrieval{}, err
		}
		chunks = append(chunks, chunk)
	}
	stamped := proto.Clone(envelope).(*platformv1.ActionEnvelopeV1)
	for _, c := range chunks {
		if err = hooks.stamper.Stamp(stamped, c); err != nil {
			return Retrieval{}, m.deny(ctx, "taint_invalid", nil)
		}
		if !taint.Covers(stamped, c.Taint, c.Classification) {
			return Retrieval{}, m.deny(ctx, "envelope_untainted", ErrUntainted)
		}
	}
	envelope.Labels, envelope.Classification = stamped.Labels, stamped.Classification
	return Retrieval{Authorization: auth, Chunks: chunks}, nil
}

// mediate checks one chunk against the authorization, scans it at the source's injection
// threshold, applies the source's on_injection action and stamps provenance.
func (m *Mediator) mediate(ctx context.Context, hooks p5HookSet, auth Authorization, max, requested taint.Classification, purpose string, rc RawChunk, now time.Time, policy injectionPolicy) (ContextChunk, error) {
	if !chunkIDShape.MatchString(rc.ID) {
		return ContextChunk{}, m.deny(ctx, "chunk_invalid", nil)
	}
	class, err := taint.ParseClassification(rc.Classification)
	if err != nil {
		return ContextChunk{}, m.deny(ctx, "classification_unknown", nil)
	}
	if class.Rank() > max.Rank() {
		return ContextChunk{}, m.deny(ctx, "classification_exceeds_max", nil)
	}
	if class.Rank() > requested.Rank() {
		return ContextChunk{}, m.deny(ctx, "classification_exceeds_request", nil)
	}
	if !slices.Contains(rc.Purpose, purpose) {
		return ContextChunk{}, m.deny(ctx, "purpose_not_allowed", nil)
	}
	labels, err := taint.ParseLabels(append(slices.Clone(rc.Taint), string(taint.Retrieved)))
	if err != nil {
		return ContextChunk{}, m.deny(ctx, "taint_invalid", nil)
	}
	sum := sha256.Sum256([]byte(rc.Content))
	chunk := ContextChunk{
		ID: rc.ID, SourceID: auth.SourceID, Digest: "sha256:" + hex.EncodeToString(sum[:]), Classification: string(class),
		Purpose:    slices.Clone(rc.Purpose),
		Provenance: Provenance{SourceID: auth.SourceID, RetrievedAt: now, PolicyDigest: auth.PolicyDigest, RetrievalID: auth.ID},
		Content:    rc.Content,
	}
	for _, l := range labels {
		chunk.Taint = append(chunk.Taint, string(l))
	}
	suspect, err := m.scan(ctx, hooks, chunk, policy, "retrieve")
	if err != nil {
		return ContextChunk{}, err
	}
	if suspect {
		chunk.InjectionSuspect = true
		if policy.action == OnInjectionQuarantine {
			quarantined, err := taint.ParseLabels(append(slices.Clone(chunk.Taint), string(InjectionSuspectLabel)))
			if err != nil {
				return ContextChunk{}, m.deny(ctx, "taint_invalid", nil)
			}
			chunk.Taint = nil
			for _, l := range quarantined {
				chunk.Taint = append(chunk.Taint, string(l))
			}
		}
	}
	return chunk, nil
}

// scan runs the injection scanner at the source's threshold. An injection_probe deny is a
// deny under on_injection deny and a suspect chunk (true, nil) under quarantine and label.
// Every other scanner deny (not configured, oversized, unparseable, an unknown reason) is a
// deny whatever the action. stage ("retrieve" or "deliver") is logged with a suspect chunk.
func (m *Mediator) scan(ctx context.Context, hooks p5HookSet, chunk ContextChunk, policy injectionPolicy, stage string) (bool, error) {
	result := scanAt(hooks.scanner, chunk, policy.threshold)
	if !result.Deny {
		return false, nil
	}
	if result.Reason == reasonScannerNotConfigured {
		return false, m.deny(ctx, result.Reason, ErrScannerNotConfigured)
	}
	reason := result.Reason
	if !slices.Contains([]string{reasonProbe, reasonUnparseable, reasonOversized}, reason) {
		reason = reasonProbe
	}
	if result.Reason == reasonProbe && policy.action != OnInjectionDeny {
		m.logger.WarnContext(ctx, "contextfw.injection_suspect", "action", policy.action, "stage", stage)
		return true, nil
	}
	return false, m.deny(ctx, reason, ErrInjection)
}

// scanAt applies the threshold through ThresholdScanner. A scanner without it serves only
// the default threshold: any other threshold denies scanner_not_configured.
func scanAt(scanner InjectionScanner, chunk ContextChunk, threshold int) ScanResult {
	if ts, ok := scanner.(ThresholdScanner); ok {
		return ts.ScanAt(chunk, threshold)
	}
	if threshold != DefaultInjectionThreshold {
		return ScanResult{Deny: true, Reason: reasonScannerNotConfigured}
	}
	return scanner.Scan(chunk)
}

// Deliver forwards a mediated retrieval to its authorized destination. It refuses an
// envelope that does not carry every chunk's taint, re-scans every chunk, applies the
// labeled-PII region allowlist and then the DestinationGuard hook; only then is the sink
// called. Chunks are re-scanned at the source's threshold recorded on the authorization; a
// flagged chunk that lost its injection_suspect mark, or under quarantine its
// injection-suspect label, is refused.
func (m *Mediator) Deliver(ctx context.Context, envelope *platformv1.ActionEnvelopeV1, r Retrieval, dest Destination, sink Sink) error {
	if !m.enabled(ctx) {
		return ErrNotFound
	}
	if _, err := scope(ctx, envelope); err != nil {
		return err
	}
	if sink == nil || !validDestination(dest) || r.Authorization.Decision != "allow" {
		return ErrInvalid
	}
	// Deliver is the re-check before any chunk leaves: a kill engaged since Retrieve stops the
	// delivery before the scans, the destination guard (run taint, flow decision) and the sink.
	if err := m.killCheck(ctx, envelope.GetTenantId(), envelope); err != nil {
		return err
	}
	policy, valid := injectionPolicyOf(r.Authorization)
	if !valid {
		m.logger.WarnContext(ctx, "contextfw.injection_terms_invalid", "stage", "deliver")
		return ErrInvalid
	}
	if !sameDestination(dest, r.Authorization.Destination) {
		return m.deny(ctx, "destination_mismatch", ErrDestinationDenied)
	}
	hooks := currentP5()
	pii := taint.LabeledPII(envelope)
	for _, c := range r.Chunks {
		suspect, err := m.scan(ctx, hooks, c, policy, "deliver")
		if err != nil {
			return err
		}
		if suspect && !c.InjectionSuspect {
			return m.deny(ctx, reasonProbe, ErrInjection)
		}
		if suspect && policy.action == OnInjectionQuarantine && !slices.Contains(c.Taint, string(InjectionSuspectLabel)) {
			return m.deny(ctx, reasonProbe, ErrInjection)
		}
		if !taint.Covers(envelope, c.Taint, c.Classification) {
			return m.deny(ctx, "envelope_untainted", ErrUntainted)
		}
		labels, _ := taint.ParseLabels(c.Taint)
		class, _ := taint.ParseClassification(c.Classification)
		pii = pii || taint.IsPII([]taint.Classification{class}, labels)
	}
	if pii && !slices.Contains(r.Authorization.AllowRegions, dest.Region) {
		return m.deny(ctx, "region_not_allowed", ErrDestinationDenied)
	}
	if err := hooks.guard.Allow(ctx, envelope, dest); err != nil {
		return m.deny(ctx, "destination_guard", errors.Join(ErrDestinationDenied, err))
	}
	if err := sink.Send(ctx, envelope, dest, r.Chunks); err != nil {
		return fmt.Errorf("%w: sink", ErrUnavailable)
	}
	return nil
}

// HTTPAuthorizer calls the governance control plane: POST {base}/v1/context/retrievals.
// Authenticate attaches the caller's credentials (the platform authn transport); the
// idempotency key travels in the Idempotency-Key header. Responses decode strictly.
type HTTPAuthorizer struct {
	base         *url.URL
	client       *http.Client
	authenticate func(*http.Request) error
}

// NewHTTPAuthorizer validates the operator-configured base URL (http or https, no
// credentials, query or fragment).
func NewHTTPAuthorizer(base string, client *http.Client, authenticate func(*http.Request) error) (*HTTPAuthorizer, error) {
	u, err := url.Parse(base)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || (u.Path != "" && u.Path != "/") {
		return nil, errors.New("contextfw: invalid control-plane base URL")
	}
	if client == nil {
		client = &http.Client{Timeout: 10 * time.Second}
	}
	u.Path = "/v1/context/retrievals"
	return &HTTPAuthorizer{base: u, client: client, authenticate: authenticate}, nil
}

type wireDestination struct {
	Kind   string `json:"kind"`
	ID     string `json:"id"`
	Region string `json:"region"`
}

type wireRequest struct {
	Principal      string          `json:"principal"`
	Purpose        string          `json:"purpose"`
	SourceID       string          `json:"source_id"`
	QueryRef       string          `json:"query_ref"`
	Classification []string        `json:"classification"`
	Destination    wireDestination `json:"destination"`
}

// Authorize implements Authorizer.
func (h *HTTPAuthorizer) Authorize(ctx context.Context, req RetrievalRequest) (Authorization, error) {
	body, err := json.Marshal(wireRequest{Principal: req.Principal, Purpose: req.Purpose, SourceID: req.SourceID, QueryRef: req.QueryRef,
		Classification: req.Classification, Destination: wireDestination{Kind: req.Destination.Kind, ID: req.Destination.ID, Region: req.Destination.Region}})
	if err != nil {
		return Authorization{}, ErrInvalid
	}
	httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, h.base.String(), bytes.NewReader(body))
	if err != nil {
		return Authorization{}, ErrUnavailable
	}
	httpReq.Header.Set("Content-Type", "application/json")
	httpReq.Header.Set("Idempotency-Key", req.IdempotencyKey)
	if h.authenticate != nil {
		if err = h.authenticate(httpReq); err != nil {
			return Authorization{}, ErrUnauthenticated
		}
	}
	resp, err := h.client.Do(httpReq)
	if err != nil {
		return Authorization{}, ErrUnavailable
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxResponseBody+1))
	if err != nil || len(raw) > maxResponseBody {
		return Authorization{}, ErrUnavailable
	}
	switch resp.StatusCode {
	case http.StatusCreated:
		var auth Authorization
		dec := json.NewDecoder(bytes.NewReader(raw))
		dec.DisallowUnknownFields()
		if err = dec.Decode(&auth); err != nil {
			return Authorization{}, ErrUnavailable
		}
		if err = dec.Decode(new(any)); !errors.Is(err, io.EOF) {
			return Authorization{}, ErrUnavailable
		}
		return auth, nil
	case http.StatusForbidden:
		var e struct {
			Details []string `json:"details"`
		}
		reason := "denied"
		if json.Unmarshal(raw, &e) == nil && len(e.Details) > 0 && slices.Contains(knownDenyReasons, e.Details[0]) {
			reason = e.Details[0]
		}
		return Authorization{}, &DenyError{Reason: reason}
	case http.StatusNotFound:
		return Authorization{}, ErrNotFound
	case http.StatusBadRequest:
		return Authorization{}, ErrInvalid
	case http.StatusUnauthorized:
		return Authorization{}, ErrUnauthenticated
	default:
		return Authorization{}, ErrUnavailable
	}
}
