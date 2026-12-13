package contextfw

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"slices"
	"time"

	platformv1 "github.com/pingalert/agent-guard/gen/go/platform/v1"
	"github.com/pingalert/agent-guard/internal/shared/taint"
	"github.com/pingalert/agent-guard/internal/shared/tenancy"
	"github.com/pingalert/agent-guard/internal/shared/types"
)

// IFC DestinationGuard. Registered through the frozen registrar
// (destination_register.go); it runs inside Mediator.Deliver after the hook checks and
// before the sink. For every delivery it:
//
//  1. binds the envelope to the authenticated tenant and validates the destination and
//     its optional visibility hint;
//  2. requires the AgentRun bound to the context (taint.WithRun) with a live lease, and
//     started in the run-taint store (RunStore.Start); a run whose taint key is missing
//     is denied (run_taint_lost), never treated as clean;
//  3. joins the envelope taint into the run taint (taint.Propagate: Valkey
//     taint:run:{agent_run_id}, union only) and stamps the joined taint on the envelope,
//     so taint never decreases across the run;
//  4. when the destination declares its visibility, applies taint.CheckFlow locally
//     (SECRET or pii to public is denied without a network call);
//  5. asks the control plane (POST /v1/context/flow-decisions) to decide against the
//     tenant's destination registry, which records the decision with audit and outbox;
//  6. accepts only an allow that echoes this destination and taint, whose registered
//     visibility matches any hint and itself passes CheckFlow.
//
// Every failure at any step is a deny (*FlowDeniedError) with a fixed reason; nothing is
// forwarded until Allow returns nil.

// ErrFlowDenied matches every IFC deny.
var ErrFlowDenied = errors.New("contextfw: information flow denied")

// Guard-local deny reasons (the policy reasons are taint.FlowReasons).
const (
	reasonEnvelopeInvalid     = "envelope_invalid"
	reasonRunUnbound          = "run_unbound"
	reasonRunTenantMismatch   = "run_tenant_mismatch"
	reasonRunTaintUnavailable = "run_taint_unavailable"
	reasonRunTaintLost        = "run_taint_lost"
	// The control plane's answer must be an allow that echoes exactly this request.
	reasonDecisionNotAllow       = "decision_not_allow"
	reasonDecisionDestination    = "decision_destination_mismatch"
	reasonDecisionClassification = "decision_classification_mismatch"
	reasonDecisionTaint          = "decision_taint_mismatch"
	reasonDecisionUnavailable    = "decision_unavailable"
	reasonDenied                 = "denied"
)

// FlowDeniedError is an IFC deny with a fixed, content-free reason.
type FlowDeniedError struct{ Reason string }

func (e *FlowDeniedError) Error() string { return "contextfw: information flow denied: " + e.Reason }
func (e *FlowDeniedError) Unwrap() error { return ErrFlowDenied }

// FlowRequest asks the control plane to decide one flow of the joined run taint.
type FlowRequest struct {
	Destination    Destination
	Classification []string
	Taint          []string
	IdempotencyKey string
}

// FlowDecision is the control plane's recorded decision (the governance FlowDecision JSON).
type FlowDecision struct {
	ID                 string      `json:"id"`
	Decision           string      `json:"decision"`
	Reason             string      `json:"reason,omitempty"`
	Destination        Destination `json:"destination"`
	Visibility         string      `json:"visibility"`
	Level              string      `json:"level"`
	Classification     []string    `json:"classification"`
	Taint              []string    `json:"taint"`
	DestinationVersion int         `json:"destination_version"`
	CreatedAt          time.Time   `json:"created_at"`
}

// FlowDecider decides a flow; a deny is a *FlowDeniedError, anything else that is not a
// FlowDecision is an error the guard treats as a deny.
type FlowDecider interface {
	Decide(ctx context.Context, req FlowRequest) (FlowDecision, error)
}

// GuardOption configures an IFCGuard.
type GuardOption func(*IFCGuard)

// WithGuardLogger records denies (fixed reasons only, never content or identifiers).
func WithGuardLogger(logger *slog.Logger) GuardOption {
	return func(g *IFCGuard) { g.logger = logger }
}

// IFCGuard is the taint information-flow DestinationGuard.
type IFCGuard struct {
	runs    taint.RunStore
	decider FlowDecider
	logger  *slog.Logger
}

// NewIFCGuard requires the run-taint store and the control-plane decider.
func NewIFCGuard(runs taint.RunStore, decider FlowDecider, opts ...GuardOption) (*IFCGuard, error) {
	if runs == nil || decider == nil {
		return nil, ErrNilHook
	}
	g := &IFCGuard{runs: runs, decider: decider, logger: slog.New(slog.DiscardHandler)}
	for _, opt := range opts {
		opt(g)
	}
	return g, nil
}

func (g *IFCGuard) deny(ctx context.Context, reason string) error {
	g.logger.WarnContext(ctx, "contextfw.ifc.deny", "reason", reason)
	return &FlowDeniedError{Reason: reason}
}

// Allow implements DestinationGuard.
func (g *IFCGuard) Allow(ctx context.Context, envelope *platformv1.ActionEnvelopeV1, dest Destination) error {
	scope, ok := tenancy.FromContext(ctx)
	if !ok || envelope == nil || envelope.GetTenantId() != scope.TenantID {
		return g.deny(ctx, reasonEnvelopeInvalid)
	}
	if !validDestination(dest) {
		return g.deny(ctx, taint.ReasonDestinationInvalid)
	}
	var hint taint.Visibility
	if dest.Visibility != "" {
		v, err := taint.ParseVisibility(dest.Visibility)
		if err != nil {
			return g.deny(ctx, taint.ReasonVisibilityUnknown)
		}
		hint = v
	}
	run, ok := taint.RunFrom(ctx)
	if !ok || !types.Valid(types.AgentRunID(run.ID)) || !run.LeaseUntil.After(time.Now()) {
		return g.deny(ctx, reasonRunUnbound)
	}
	joined, err := taint.Propagate(ctx, g.runs, scope.TenantID, run, envelope)
	switch {
	case errors.Is(err, taint.ErrRunTenantMismatch):
		return g.deny(ctx, reasonRunTenantMismatch)
	case errors.Is(err, taint.ErrRunTaintLost):
		return g.deny(ctx, reasonRunTaintLost)
	case errors.Is(err, taint.ErrInvalidTaint):
		return g.deny(ctx, taint.ReasonTaintInvalid)
	case err != nil:
		return g.deny(ctx, reasonRunTaintUnavailable)
	}
	if hint != "" {
		if reason := taint.CheckFlow(joined, hint); reason != "" {
			return g.deny(ctx, reason)
		}
	}
	req := FlowRequest{Destination: dest, Classification: levelsOf(joined), Taint: labelsOf(joined)}
	req.IdempotencyKey = flowKey(scope.TenantID, envelope.GetActionId(), req)
	decision, err := g.decider.Decide(ctx, req)
	if err != nil {
		var denied *FlowDeniedError
		if errors.As(err, &denied) {
			return g.deny(ctx, denied.Reason)
		}
		return g.deny(ctx, reasonDecisionUnavailable)
	}
	switch {
	case decision.Decision != "allow":
		return g.deny(ctx, reasonDecisionNotAllow)
	case !sameDestination(decision.Destination, dest):
		return g.deny(ctx, reasonDecisionDestination)
	case !slices.Equal(decision.Classification, req.Classification):
		return g.deny(ctx, reasonDecisionClassification)
	case !slices.Equal(decision.Taint, req.Taint):
		return g.deny(ctx, reasonDecisionTaint)
	}
	if hint != "" && decision.Visibility != string(hint) {
		return g.deny(ctx, taint.ReasonVisibilityMismatch)
	}
	if reason := taint.CheckFlow(joined, taint.Visibility(decision.Visibility)); reason != "" {
		return g.deny(ctx, reason)
	}
	return nil
}

func levelsOf(t taint.Taint) []string {
	out := make([]string, len(t.Classes))
	for i, c := range t.Classes {
		out[i] = string(c)
	}
	return out
}

func labelsOf(t taint.Taint) []string {
	out := make([]string, len(t.Labels))
	for i, l := range t.Labels {
		out[i] = string(l)
	}
	return out
}

// flowKey derives the decision's idempotency key from the action and the exact request,
// so a retry replays the recorded decision and a different taint is a different key.
func flowKey(tenant, actionID string, req FlowRequest) string {
	raw, _ := json.Marshal([]any{tenant, actionID, req.Destination.Kind, req.Destination.ID, req.Destination.Region,
		req.Destination.Visibility, req.Classification, req.Taint})
	sum := sha256.Sum256(raw)
	return "ifc-" + hex.EncodeToString(sum[:24])
}

// HTTPFlowDecider calls the governance control plane: POST {base}/v1/context/flow-decisions.
// Authenticate attaches the caller's credentials; the idempotency key travels in the
// Idempotency-Key header. Responses decode strictly.
type HTTPFlowDecider struct {
	base         *url.URL
	client       *http.Client
	authenticate func(*http.Request) error
}

// NewHTTPFlowDecider validates the operator-configured base URL (http or https, no
// credentials, path, query or fragment).
func NewHTTPFlowDecider(base string, client *http.Client, authenticate func(*http.Request) error) (*HTTPFlowDecider, error) {
	u, err := url.Parse(base)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || (u.Path != "" && u.Path != "/") {
		return nil, errors.New("contextfw: invalid control-plane base URL")
	}
	if client == nil {
		client = &http.Client{Timeout: 10 * time.Second}
	}
	u.Path = "/v1/context/flow-decisions"
	return &HTTPFlowDecider{base: u, client: client, authenticate: authenticate}, nil
}

type wireFlowDestination struct {
	Kind       string `json:"kind"`
	ID         string `json:"id"`
	Region     string `json:"region"`
	Visibility string `json:"visibility,omitempty"`
}

type wireFlowRequest struct {
	Destination    wireFlowDestination `json:"destination"`
	Classification []string            `json:"classification"`
	Taint          []string            `json:"taint"`
}

// Decide implements FlowDecider.
func (h *HTTPFlowDecider) Decide(ctx context.Context, req FlowRequest) (FlowDecision, error) {
	d := req.Destination
	body, err := json.Marshal(wireFlowRequest{Destination: wireFlowDestination{Kind: d.Kind, ID: d.ID, Region: d.Region, Visibility: d.Visibility},
		Classification: req.Classification, Taint: req.Taint})
	if err != nil {
		return FlowDecision{}, ErrInvalid
	}
	httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, h.base.String(), bytes.NewReader(body))
	if err != nil {
		return FlowDecision{}, ErrUnavailable
	}
	httpReq.Header.Set("Content-Type", "application/json")
	httpReq.Header.Set("Idempotency-Key", req.IdempotencyKey)
	if h.authenticate != nil {
		if err = h.authenticate(httpReq); err != nil {
			return FlowDecision{}, ErrUnauthenticated
		}
	}
	resp, err := h.client.Do(httpReq)
	if err != nil {
		return FlowDecision{}, ErrUnavailable
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxResponseBody+1))
	if err != nil || len(raw) > maxResponseBody {
		return FlowDecision{}, ErrUnavailable
	}
	switch resp.StatusCode {
	case http.StatusCreated:
		var decision FlowDecision
		dec := json.NewDecoder(bytes.NewReader(raw))
		dec.DisallowUnknownFields()
		if err = dec.Decode(&decision); err != nil {
			return FlowDecision{}, ErrUnavailable
		}
		if err = dec.Decode(new(any)); !errors.Is(err, io.EOF) {
			return FlowDecision{}, ErrUnavailable
		}
		return decision, nil
	case http.StatusForbidden:
		var e struct {
			Details []string `json:"details"`
		}
		reason := reasonDenied
		if json.Unmarshal(raw, &e) == nil && len(e.Details) == 1 && slices.Contains(taint.FlowReasons, e.Details[0]) {
			reason = e.Details[0]
		}
		return FlowDecision{}, &FlowDeniedError{Reason: reason}
	case http.StatusNotFound:
		return FlowDecision{}, ErrNotFound
	case http.StatusBadRequest:
		return FlowDecision{}, ErrInvalid
	case http.StatusUnauthorized:
		return FlowDecision{}, ErrUnauthenticated
	default:
		return FlowDecision{}, ErrUnavailable
	}
}
