package archive

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/pingalert/agent-guard/internal/adapters/secrets"
	"github.com/pingalert/agent-guard/internal/shared/audit"
	"github.com/pingalert/agent-guard/internal/shared/tenancy"
)

// SinkKind is the SIEM destination kind.
type SinkKind string

const (
	SinkHTTPS     SinkKind = "https"
	SinkSplunkHEC SinkKind = "splunk_hec"

	HeaderTimestamp = "X-Ent-Timestamp"
	HeaderNonce     = "X-Ent-Nonce"
	HeaderSignature = "X-Ent-Signature"

	// HTTPSExportFormat versions the generic signed HTTPS batch.
	HTTPSExportFormat = "ent-harness/agent-trail-export/v1"
	// HECSourceType is the Splunk sourcetype of every HEC event.
	HECSourceType = "agent_guard:agent_trail"
	hecPath       = "/services/collector/event"
)

var (
	// ErrBadSignature is any missing, stale, replayed or mismatched X-Ent-* signature.
	ErrBadSignature = errors.New("bad export signature")
	// ErrDeliveryRejected is a non-retryable refusal by the destination (4xx, redirect).
	ErrDeliveryRejected = errors.New("export delivery rejected")

	idempotencyKeyPattern = regexp.MustCompile(`^[a-zA-Z0-9._:/-]{1,200}$`)
	credentialWord        = regexp.MustCompile(`(?i)(password|secret|token|authorization|credential|bearer|sk_live_|ghp_|AKIA)`)
	noncePattern          = regexp.MustCompile(`^[0-9a-f]{32}$`)
	signaturePattern      = regexp.MustCompile(`^v1=[0-9a-f]{64}$`)
	hecIndexPattern       = regexp.MustCompile(`^[a-z0-9_-]{1,80}$`)
	exportIDPattern       = regexp.MustCompile(`^trx-[0-9a-f]{32}$`)
)

// TrailExportSink is an observe-only SIEM destination. Secrets are references resolved
// through the SecretProvider; they are never stored with the sink.
type TrailExportSink struct {
	Kind        SinkKind `json:"kind"`
	Endpoint    string   `json:"endpoint"`
	SecretRef   string   `json:"secret_ref"`
	ObserveOnly bool     `json:"observe_only"`
	// Splunk HEC only.
	Index       string `json:"index,omitempty"`
	HECTokenRef string `json:"hec_token_ref,omitempty"`
}

// ExportRequest exports one bounded trail under a caller-chosen idempotency key.
type ExportRequest struct {
	IdempotencyKey string
	Sink           TrailExportSink
	Trail          Trail
}

// ExportResult is the (possibly replayed) outcome of an export.
type ExportResult struct {
	ExportID        string `json:"export_id"`
	IdempotencyKey  string `json:"idempotency_key"`
	DestinationKind string `json:"destination_kind"`
	BodySHA256      string `json:"body_sha256"`
	Result          string `json:"result"`
	Attempts        int    `json:"attempts"`
	StatusCode      int    `json:"status_code"`
	Replayed        bool   `json:"replayed"`
}

// SIEMExporter delivers redacted trail batches with HMAC-SHA256 signatures, bounded
// retries under one idempotency key, and an audited ledger entry for every attempt.
type SIEMExporter struct {
	Ledger       ExportLedger
	Secrets      secrets.SecretProvider
	Client       *http.Client
	AllowedHosts []string
	Now          func() time.Time
	MaxAttempts  int
	Backoff      func(attempt int) time.Duration
}

// ExportIDFor derives the stable export ID of (tenant, idempotency key).
func ExportIDFor(tenantID, idempotencyKey string) string {
	sum := sha256.Sum256([]byte("ent-harness/trail-export/v1\x00" + tenantID + "\x00" + idempotencyKey))
	return "trx-" + hex.EncodeToString(sum[:16])
}

// HeaderValueTime formats the X-Ent-Timestamp value (Unix seconds).
func HeaderValueTime(t time.Time) string { return strconv.FormatInt(t.Unix(), 10) }

// Sign returns the X-Ent-Signature value over "timestamp.nonce.body".
func Sign(secret []byte, timestamp, nonce string, body []byte) string {
	mac := hmac.New(sha256.New, secret)
	_, _ = mac.Write([]byte(timestamp + "." + nonce + "."))
	_, _ = mac.Write(body)
	return "v1=" + hex.EncodeToString(mac.Sum(nil))
}

// VerifySignature is the receiver-side check (the staging stub implements the same):
// well-formed headers, timestamp within maxSkew, unseen nonce, constant-time HMAC match.
func VerifySignature(secret []byte, h http.Header, body []byte, now time.Time, maxSkew time.Duration, seen func(nonce string) bool) error {
	ts, nonce, sig := h.Get(HeaderTimestamp), h.Get(HeaderNonce), h.Get(HeaderSignature)
	if len(secret) == 0 || !noncePattern.MatchString(nonce) || !signaturePattern.MatchString(sig) {
		return ErrBadSignature
	}
	unix, err := strconv.ParseInt(ts, 10, 64)
	if err != nil {
		return ErrBadSignature
	}
	if skew := now.Sub(time.Unix(unix, 0)); skew > maxSkew || skew < -maxSkew {
		return ErrBadSignature
	}
	if seen != nil && seen(nonce) {
		return ErrBadSignature
	}
	if !hmac.Equal([]byte(sig), []byte(Sign(secret, ts, nonce, body))) {
		return ErrBadSignature
	}
	return nil
}

type exportEvent struct {
	Sequence     int64           `json:"sequence"`
	ID           string          `json:"id"`
	OccurredAt   string          `json:"occurred_at"`
	Action       string          `json:"action"`
	Resource     string          `json:"resource"`
	Outcome      string          `json:"outcome"`
	RequestID    string          `json:"request_id"`
	TraceID      string          `json:"trace_id"`
	PreviousHash string          `json:"previous_hash"`
	EventHash    string          `json:"event_hash"`
	HashVerified bool            `json:"hash_verified"`
	Payload      json.RawMessage `json:"payload_redacted"`
}

// redactPayload re-applies the P0 redaction to an already-redacted payload (defense in
// depth); anything that still fails the secret scan is replaced wholesale.
func redactPayload(raw json.RawMessage) json.RawMessage {
	replaced := json.RawMessage(`{"payload":"[REDACTED]"}`)
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var v any
	if len(raw) == 0 || dec.Decode(&v) != nil {
		return replaced
	}
	clean, err := audit.Redact(v)
	if err != nil || audit.ScanSecrets(clean) != nil {
		return replaced
	}
	out, err := json.Marshal(clean)
	if err != nil {
		return replaced
	}
	return out
}

func exportEvents(trail Trail) []exportEvent {
	out := make([]exportEvent, 0, len(trail.Items))
	for _, it := range trail.Items {
		out = append(out, exportEvent{Sequence: it.Sequence, ID: it.ID, OccurredAt: it.OccurredAt, Action: it.Action, Resource: it.Resource,
			Outcome: it.Outcome, RequestID: it.RequestID, TraceID: it.TraceID, PreviousHash: it.PreviousHash, EventHash: it.EventHash,
			HashVerified: it.HashVerified, Payload: redactPayload(it.Payload)})
	}
	return out
}

// BuildHTTPSBody is the generic signed HTTPS batch (deterministic for a given input).
func BuildHTTPSBody(exportID, idempotencyKey string, trail Trail) ([]byte, error) {
	body, err := json.Marshal(struct {
		Format         string        `json:"format"`
		ExportID       string        `json:"export_id"`
		IdempotencyKey string        `json:"idempotency_key"`
		AgentID        string        `json:"agent_id"`
		From           string        `json:"from"`
		To             string        `json:"to"`
		RetentionClass string        `json:"retention_class"`
		EventCount     int           `json:"event_count"`
		Events         []exportEvent `json:"events"`
	}{HTTPSExportFormat, exportID, idempotencyKey, trail.AgentID, trail.From.UTC().Format(time.RFC3339), trail.To.UTC().Format(time.RFC3339),
		string(ClassAgentTrail), len(trail.Items), exportEvents(trail)})
	if err != nil {
		return nil, ErrInvalid
	}
	return body, nil
}

// BuildHECBody maps the batch to Splunk HEC /services/collector/event: one JSON event
// object per trail event, concatenated (newline separated), as HEC batching accepts.
func BuildHECBody(exportID, idempotencyKey, index string, trail Trail) ([]byte, error) {
	type hecInner struct {
		ExportID       string `json:"export_id"`
		IdempotencyKey string `json:"idempotency_key"`
		AgentID        string `json:"agent_id"`
		exportEvent
	}
	var buf bytes.Buffer
	for _, e := range exportEvents(trail) {
		at, err := time.Parse(time.RFC3339Nano, e.OccurredAt)
		if err != nil {
			return nil, ErrInvalid
		}
		line, err := json.Marshal(struct {
			Time       json.Number       `json:"time"`
			Host       string            `json:"host"`
			Source     string            `json:"source"`
			SourceType string            `json:"sourcetype"`
			Index      string            `json:"index"`
			Event      hecInner          `json:"event"`
			Fields     map[string]string `json:"fields"`
		}{json.Number(fmt.Sprintf("%d.%03d", at.Unix(), at.Nanosecond()/int(time.Millisecond))), "agent-guard", "agent-guard:audit", HECSourceType, index,
			hecInner{exportID, idempotencyKey, trail.AgentID, e}, map[string]string{"export_id": exportID, "action": e.Action, "outcome": e.Outcome}})
		if err != nil {
			return nil, ErrInvalid
		}
		buf.Write(line)
		buf.WriteByte('\n')
	}
	return buf.Bytes(), nil
}

func (x *SIEMExporter) validateSink(s TrailExportSink) error {
	if !s.ObserveOnly || s.SecretRef == "" || (s.Kind != SinkHTTPS && s.Kind != SinkSplunkHEC) {
		return ErrInvalid
	}
	u, err := url.Parse(s.Endpoint)
	if err != nil || u.Scheme != "https" || u.User != nil || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || u.Opaque != "" || u.Hostname() == "" || u.Path == "" {
		return ErrInvalid
	}
	if strings.Contains(u.Path, "..") || strings.Contains(u.Path, "%") {
		return ErrInvalid
	}
	allowed := false
	for _, h := range x.AllowedHosts {
		if h != "" && strings.EqualFold(h, u.Hostname()) {
			allowed = true
		}
	}
	if !allowed {
		return ErrInvalid
	}
	if s.Kind == SinkSplunkHEC && (!strings.HasSuffix(u.Path, hecPath) || !hecIndexPattern.MatchString(s.Index) || s.HECTokenRef == "") {
		return ErrInvalid
	}
	return nil
}

func (x *SIEMExporter) now() time.Time {
	if x.Now != nil {
		return x.Now().UTC()
	}
	return time.Now().UTC()
}

// Export delivers req.Trail to req.Sink. A key already delivered replays the prior result
// without redelivery; the same key with a different body is ErrConflict. Every attempt,
// replay and conflict is audited through the ledger before Export returns.
func (x *SIEMExporter) Export(ctx context.Context, req ExportRequest) (ExportResult, error) {
	scope, _, _, err := authorize(ctx)
	if err != nil {
		return ExportResult{}, err
	}
	return x.export(ctx, scope, req)
}

// export is Export after authorization. The export worker (exports_worker.go) calls it for an
// operation whose start was authorized; ctx carries the tenant and the starter's identity, which
// RecordAttempt names as the actor.
func (x *SIEMExporter) export(ctx context.Context, scope tenancy.Scope, req ExportRequest) (ExportResult, error) {
	var err error
	if req.Trail.TenantID != scope.TenantID {
		return ExportResult{}, ErrNotFound
	}
	if !idempotencyKeyPattern.MatchString(req.IdempotencyKey) || credentialWord.MatchString(req.IdempotencyKey) {
		return ExportResult{}, ErrInvalid
	}
	if err := x.validateSink(req.Sink); err != nil {
		return ExportResult{}, err
	}
	if x.Ledger == nil || x.Secrets == nil {
		return ExportResult{}, ErrUnavailable
	}
	exportID := ExportIDFor(scope.TenantID, req.IdempotencyKey)
	var body []byte
	contentType := "application/json"
	if req.Sink.Kind == SinkSplunkHEC {
		body, err = BuildHECBody(exportID, req.IdempotencyKey, req.Sink.Index, req.Trail)
	} else {
		body, err = BuildHTTPSBody(exportID, req.IdempotencyKey, req.Trail)
	}
	if err != nil {
		return ExportResult{}, err
	}
	secret, err := x.Secrets.Get(ctx, req.Sink.SecretRef)
	if err != nil || len(secret) == 0 {
		return ExportResult{}, ErrInvalid
	}
	var hecToken []byte
	if req.Sink.Kind == SinkSplunkHEC {
		if hecToken, err = x.Secrets.Get(ctx, req.Sink.HECTokenRef); err != nil || len(hecToken) == 0 {
			return ExportResult{}, ErrInvalid
		}
	}
	digest := sha256Hex(body)
	base := ExportAttempt{ExportID: exportID, IdempotencyKey: req.IdempotencyKey, DestinationKind: string(req.Sink.Kind), BodySHA256: digest}
	result := ExportResult{ExportID: exportID, IdempotencyKey: req.IdempotencyKey, DestinationKind: string(req.Sink.Kind), BodySHA256: digest}
	record, existed, err := x.Ledger.Begin(ctx, ExportRecord{TenantID: scope.TenantID, IdempotencyKey: req.IdempotencyKey, ExportID: exportID,
		DestinationKind: string(req.Sink.Kind), BodySHA256: digest})
	if err != nil && !errors.Is(err, ErrConflict) {
		return ExportResult{}, ErrUnavailable
	}
	// Conflict: another caller holds this key, or the key was used for different content.
	if errors.Is(err, ErrConflict) || (existed && (record.BodySHA256 != digest || record.DestinationKind != string(req.Sink.Kind))) {
		conflict := base
		conflict.Result = ResultConflict
		if err := x.Ledger.RecordAttempt(ctx, conflict); err != nil {
			return ExportResult{}, ErrUnavailable
		}
		return ExportResult{}, ErrConflict
	}
	if existed && record.State == StateDelivered {
		replay := base
		replay.Result, replay.RetryCount, replay.HTTPStatus = ResultReplayed, record.Attempts, record.ResponseStatus
		if err := x.Ledger.RecordAttempt(ctx, replay); err != nil {
			return ExportResult{}, ErrUnavailable
		}
		result.Result, result.Attempts, result.StatusCode, result.Replayed = ResultDelivered, record.Attempts, record.ResponseStatus, true
		return result, nil
	}
	max := x.MaxAttempts
	if max < 1 || max > 10 {
		max = 3
	}
	prior := record.Attempts
	for i := 0; i < max; i++ {
		status, deliverErr := x.deliver(ctx, req.Sink, secret, hecToken, req.IdempotencyKey, exportID, body, contentType)
		attempt := base
		attempt.RetryCount, attempt.HTTPStatus = prior+i, status
		switch {
		case deliverErr == nil && status >= 200 && status <= 299:
			attempt.Result = ResultDelivered
		case deliverErr == nil && status >= 300 && status <= 499 && status != 408 && status != 425 && status != 429:
			attempt.Result = ResultRejected
		case i == max-1:
			attempt.Result = ResultFailed
		default:
			attempt.Result = ResultRetrying
		}
		if err := x.Ledger.RecordAttempt(ctx, attempt); err != nil {
			return ExportResult{}, ErrUnavailable
		}
		result.Result, result.Attempts, result.StatusCode = attempt.Result, prior+i+1, status
		switch attempt.Result {
		case ResultDelivered:
			return result, nil
		case ResultRejected:
			return result, ErrDeliveryRejected
		case ResultFailed:
			return result, ErrUnavailable
		}
		wait := time.Duration(i+1) * 200 * time.Millisecond
		if x.Backoff != nil {
			wait = x.Backoff(i)
		}
		select {
		case <-ctx.Done():
			return result, ErrUnavailable
		case <-time.After(wait):
		}
	}
	return result, ErrUnavailable
}

// deliver makes one signed POST; redirects are never followed.
func (x *SIEMExporter) deliver(ctx context.Context, sink TrailExportSink, secret, hecToken []byte, key, exportID string, body []byte, contentType string) (int, error) {
	nonce, err := randomHex(16)
	if err != nil {
		return 0, err
	}
	ts := HeaderValueTime(x.now())
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, sink.Endpoint, bytes.NewReader(body))
	if err != nil {
		return 0, err
	}
	req.Header.Set("Content-Type", contentType)
	req.Header.Set("Idempotency-Key", key)
	req.Header.Set("X-Ent-Export-Id", exportID)
	req.Header.Set(HeaderTimestamp, ts)
	req.Header.Set(HeaderNonce, nonce)
	req.Header.Set(HeaderSignature, Sign(secret, ts, nonce, body))
	if sink.Kind == SinkSplunkHEC {
		req.Header.Set("Authorization", "Splunk "+string(hecToken))
	}
	client := http.Client{Timeout: 15 * time.Second}
	if x.Client != nil {
		client = *x.Client
	}
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	resp, err := client.Do(req)
	if err != nil {
		return 0, err
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 64<<10))
	return resp.StatusCode, nil
}
