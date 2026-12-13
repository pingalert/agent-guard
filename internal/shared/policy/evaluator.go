package policy

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"reflect"
	"time"

	platformv1 "github.com/pingalert/agent-guard/gen/go/platform/v1"
	"github.com/pingalert/agent-guard/internal/shared/contracts"
)

type Bundle struct {
	Version string `json:"version"`
	Digest  string `json:"digest"`
}

type Decision struct {
	DecisionID  string   `json:"decision_id"`
	Outcome     string   `json:"outcome"`
	Reasons     []string `json:"reasons"`
	Obligations []string `json:"obligations"`
	Bundle      Bundle   `json:"bundle"`
	// Reason and Alternative are set on a steer only (steer.go): the policy's own
	// explanation, bounded and sanitised, and the approved alternative it names.
	Reason      string       `json:"reason,omitempty"`
	Alternative *Alternative `json:"alternative,omitempty"`
}

type AuditPolicy struct {
	Bundle Bundle `json:"bundle"`
}

type AuditRecord struct {
	Outcome  string      `json:"outcome"`
	Reasons  []string    `json:"reasons"`
	Policy   AuditPolicy `json:"policy"`
	ActionID string      `json:"action_id,omitempty"`
	TraceID  string      `json:"trace_id,omitempty"`
	SpanID   string      `json:"span_id,omitempty"`
}

type AuditSink interface {
	Record(ctx context.Context, rec AuditRecord) error
}

// Authenticator supplies server-verified identity and a trusted risk assessment.
// The HTTP adapter never derives these fields from the request body or headers.
type Authenticator interface {
	Authenticate(*http.Request) (*TrustedContext, error)
}

type TrustedContext struct {
	TenantID      string
	PrincipalID   string
	PrincipalType platformv1.PrincipalTypeV1
	RiskLevel     platformv1.RiskLevelV1
	RiskScore     uint32
}

type Attrs struct {
	values map[string]string
}

func (a *Attrs) Set(key, value string) {
	if a == nil {
		return
	}
	if a.values == nil {
		a.values = map[string]string{}
	}
	a.values[key] = value
}

func (a *Attrs) Get(key string) string {
	if a == nil {
		return ""
	}
	return a.values[key]
}

type attrsKey struct{}

func WithAttrs(ctx context.Context, attrs *Attrs) context.Context {
	return context.WithValue(ctx, attrsKey{}, attrs)
}

var allowedReasons = map[string]struct{}{
	"capability_allowed":             {},
	"risk_high":                      {},
	"risk_medium":                    {},
	"unmatched":                      {},
	"unknown_outcome":                {},
	"evaluator_error":                {},
	"bundle_missing":                 {},
	"invalid_input":                  {},
	"input_not_authorization_subset": {},
	"secret_in_input":                {},
	"sanitized":                      {},
	// a steer, and the two ways a steer is refused.
	ReasonSteer:                 {},
	ReasonSteerTargetNotAllowed: {},
	ReasonSteerInvalid:          {},
	// the tool-history template's deny of an egress tool after a sensitive read
	// in the same run. A reason may not name a secret (safeText), hence sensitive_read.
	"egress_after_sensitive_read": {},
	// Its deny of an egress tool for an agent call without a history (no agent
	// identity the gateway could read a history for).
	"egress_without_history": {},
	// S3 (instruction.go): the instruction checks of the tool-injection template.
	ReasonPromptInjection:                  {},
	ReasonInstructionAuthorityViolated:     {},
	ReasonInstructionAuthorityNotCheckable: {},
	ReasonTaskMisaligned:                   {},
	ReasonInstructionSourceMissing:         {},
	ReasonInjectionModelUnavailable:        {},
}

var allowedObligations = map[string]struct{}{
	"human_approval": {},
}

func denied(bundle Bundle, reason string) Decision {
	return Decision{
		DecisionID:  newDecisionID(),
		Outcome:     "deny",
		Reasons:     []string{reason},
		Obligations: []string{},
		Bundle:      bundle,
	}
}

func annotate(ctx context.Context, decision Decision) Decision {
	attrs, _ := ctx.Value(attrsKey{}).(*Attrs)
	if attrs != nil {
		attrs.Set("outcome", decision.Outcome)
		attrs.Set("policy.bundle.digest", decision.Bundle.Digest)
	}
	return decision
}

func safeList(values []string) []string {
	out := make([]string, 0, len(values))
	for _, value := range values {
		if _, ok := allowedReasons[value]; ok && safeText(value) == value {
			out = append(out, value)
		}
	}
	return out
}

func safeObligations(values []string) []string {
	out := []string{}
	for _, value := range values {
		if _, ok := allowedObligations[value]; ok {
			out = append(out, value)
		}
	}
	return out
}

func stringList(value any) []string {
	switch typed := value.(type) {
	case []string:
		return append([]string(nil), typed...)
	case []any:
		out := make([]string, 0, len(typed))
		for _, item := range typed {
			text, ok := item.(string)
			if ok {
				out = append(out, text)
			}
		}
		return out
	default:
		return nil
	}
}

// NewHandler is an internal test adapter, not mounted on control-api until
// production authentication, risk assessment, and durable audit are available.
func NewHandler(eval *Evaluator, audit AuditSink, auth Authenticator) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.Path != "/v1/policy:decide" {
			writeError(w, http.StatusNotFound, "ERROR_CODE_V1_NOT_FOUND", "not found", newDecisionID())
			return
		}
		if auth == nil || reflect.ValueOf(auth).Kind() == reflect.Ptr && reflect.ValueOf(auth).IsNil() {
			writeError(w, http.StatusUnauthorized, "ERROR_CODE_V1_UNAUTHENTICATED", "unauthenticated", newDecisionID())
			return
		}
		trusted, authErr := auth.Authenticate(r)
		if authErr != nil || trusted == nil || trusted.TenantID == "" || trusted.PrincipalID == "" || trusted.PrincipalType == platformv1.PrincipalTypeV1_PRINCIPAL_TYPE_V1_UNSPECIFIED || trusted.RiskLevel == platformv1.RiskLevelV1_RISK_LEVEL_V1_UNSPECIFIED || trusted.RiskScore > 100 {
			writeError(w, http.StatusUnauthorized, "ERROR_CODE_V1_UNAUTHENTICATED", "unauthenticated", newDecisionID())
			return
		}
		body, err := io.ReadAll(io.LimitReader(r.Body, 1<<20))
		if err != nil {
			decision := denied(bundleOf(eval), "invalid_input")
			if writeAudit(r.Context(), audit, decision, "", "", "") != nil {
				writeError(w, http.StatusServiceUnavailable, "ERROR_CODE_V1_UNAVAILABLE", "unavailable", decision.DecisionID)
				return
			}
			writeError(w, http.StatusBadRequest, "ERROR_CODE_V1_INVALID_ARGUMENT", "invalid input", decision.DecisionID)
			return
		}
		envelope, err := contracts.ParseActionEnvelopeJSON(body)
		if err != nil {
			decision := denied(bundleOf(eval), "invalid_input")
			if writeAudit(r.Context(), audit, decision, "", "", "") != nil {
				writeError(w, http.StatusServiceUnavailable, "ERROR_CODE_V1_UNAVAILABLE", "unavailable", decision.DecisionID)
				return
			}
			writeError(w, http.StatusBadRequest, "ERROR_CODE_V1_INVALID_ARGUMENT", "invalid input", decision.DecisionID)
			return
		}
		if envelope.GetTenantId() != trusted.TenantID || envelope.GetPrincipal().GetId() != trusted.PrincipalID || envelope.GetPrincipal().GetType() != trusted.PrincipalType || envelope.GetRisk().GetLevel() != trusted.RiskLevel || envelope.GetRisk().GetScore() != trusted.RiskScore {
			decision := denied(bundleOf(eval), "invalid_input")
			if writeAudit(r.Context(), audit, decision, "", "", "") != nil {
				writeError(w, http.StatusServiceUnavailable, "ERROR_CODE_V1_UNAVAILABLE", "unavailable", decision.DecisionID)
				return
			}
			writeError(w, http.StatusForbidden, "ERROR_CODE_V1_PERMISSION_DENIED", "permission denied", decision.DecisionID)
			return
		}
		if eval == nil {
			writeError(w, http.StatusServiceUnavailable, "ERROR_CODE_V1_UNAVAILABLE", "unavailable", newDecisionID())
			return
		}
		decision := eval.Decide(r.Context(), InputFromEnvelope(envelope))
		traceID, spanID := "", ""
		if envelope.GetTrace() != nil {
			traceID = envelope.GetTrace().GetTraceId()
			spanID = envelope.GetTrace().GetSpanId()
		}
		if writeAudit(r.Context(), audit, decision, envelope.GetActionId(), traceID, spanID) != nil {
			writeError(w, http.StatusServiceUnavailable, "ERROR_CODE_V1_UNAVAILABLE", "unavailable", decision.DecisionID)
			return
		}
		if decision.Outcome == "deny" {
			writeError(w, http.StatusForbidden, "ERROR_CODE_V1_PERMISSION_DENIED", publicReason(decision.Reasons), decision.DecisionID)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_ = json.NewEncoder(w).Encode(decision)
	})
}

func bundleOf(eval *Evaluator) Bundle {
	if eval == nil {
		return Bundle{}
	}
	return eval.bundle
}

func writeAudit(ctx context.Context, audit AuditSink, decision Decision, actionID, traceID, spanID string) error {
	if audit == nil || reflect.ValueOf(audit).Kind() == reflect.Ptr && reflect.ValueOf(audit).IsNil() {
		return fmt.Errorf("audit unavailable")
	}
	return audit.Record(ctx, AuditRecord{
		Outcome:  decision.Outcome,
		Reasons:  append([]string(nil), decision.Reasons...),
		Policy:   AuditPolicy{Bundle: decision.Bundle},
		ActionID: actionID,
		TraceID:  traceID,
		SpanID:   spanID,
	})
}

// PublicReason reports whether reason is a policy reason the platform may name outside the decision log
// (the tool gateway's reason_code at the full level, as policy_<reason>): a member of the closed
// allowlist that safeText keeps as it is, other than the three publicReason hides (sanitized,
// input_not_authorization_subset and secret_in_input).
func PublicReason(reason string) bool {
	if _, ok := allowedReasons[reason]; !ok || reason == "sanitized" || reason == "input_not_authorization_subset" || reason == "secret_in_input" {
		return false
	}
	return safeText(reason) == reason
}

func publicReason(reasons []string) string {
	if len(reasons) == 0 {
		return "permission denied"
	}
	reason := safeText(reasons[0])
	if !PublicReason(reason) {
		return "permission denied"
	}
	return reason
}

func writeError(w http.ResponseWriter, status int, code, message, requestID string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]any{
		"code":       code,
		"message":    message,
		"request_id": requestID,
	})
}

func newDecisionID() string {
	now := time.Now().UTC()
	buf := make([]byte, 16)
	if _, err := rand.Read(buf); err != nil {
		return "018f0000-0000-7000-8000-000000000000"
	}
	millis := uint64(now.UnixMilli())
	for i := 5; i >= 0; i-- {
		buf[i] = byte(millis)
		millis >>= 8
	}
	buf[6] = (buf[6] & 0x0f) | 0x70
	buf[8] = (buf[8] & 0x3f) | 0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", buf[0:4], buf[4:6], buf[6:8], buf[8:10], buf[10:16])
}
