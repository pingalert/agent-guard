// Package preview serves the operator risk preview (spec §5;: a sub-package
// of risk so that risk.Score stays import-free, TestScoreIsNotAnLLMCall). preview
// imports risk; risk never imports preview.
package preview

// Risk preview (spec §5): POST /v1/risk/scores, exactly per
// api/openapi/fragments/p4-risk.yaml. A thin, display-only handler over risk.Score: no
// persistence, audit or event, and its result authorizes nothing (the Tool Gateway recomputes
// the score from trusted context on every invoke). Packs agp.identity + agp.tools (404 when
// either is off), capability agent.manage (403). The decision comes from the injected
// risk_map.rego mapper; without one the route is 503, never a lower decision.

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"time"

	"github.com/pingalert/agent-guard/internal/modules/governance/risk"
	"github.com/pingalert/agent-guard/internal/shared/audit"
	"github.com/pingalert/agent-guard/internal/shared/kernel"
	"github.com/pingalert/agent-guard/internal/shared/rbac"
	"github.com/pingalert/agent-guard/internal/shared/tenancy"
)

// PreviewRoute is the only pattern this handler serves.
const PreviewRoute = "POST /v1/risk/scores"

// PreviewPacks gate the preview (p4-risk.yaml: agp.identity plus agp.tools).
var PreviewPacks = []kernel.PackID{"agp.identity", "agp.tools"}

const (
	previewCapability = "agent.manage"
	maxPreviewBody    = 16 << 10
)

// Decider maps a score to allow / step_up / approve / deny (policies/governance/risk_map.rego;
// cmd/control-api wires the prepared query). Anything it cannot evaluate is deny.
type Decider interface {
	Decide(ctx context.Context, score int, present bool) string
}

var decisions = map[string]bool{"allow": true, "step_up": true, "approve": true, "deny": true}

// PreviewResponse is the 200 body.
type PreviewResponse struct {
	Score     int           `json:"score"`
	Breakdown []risk.Factor `json:"breakdown"`
	Decision  string        `json:"decision"`
}

var errInvalid = errors.New("invalid request")

// NewHandler serves PreviewRoute. enabled is the agp.identity AND agp.tools entitlement
// check; nil means off.
func NewHandler(decider Decider, enabled func(context.Context) bool) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		if enabled == nil || !enabled(r.Context()) || r.Method+" "+r.URL.Path != "POST /v1/risk/scores" {
			writeError(w, http.StatusNotFound, "ERROR_CODE_V1_NOT_FOUND", "not found")
			return
		}
		if _, ok := tenancy.FromContext(r.Context()); !ok {
			writeError(w, http.StatusUnauthorized, "ERROR_CODE_V1_UNAUTHENTICATED", "authentication required")
			return
		}
		role, _, ok := audit.VerifiedIdentityFrom(r.Context())
		if !ok {
			writeError(w, http.StatusUnauthorized, "ERROR_CODE_V1_UNAUTHENTICATED", "authentication required")
			return
		}
		if !rbac.Allowed(role, previewCapability) {
			writeError(w, http.StatusForbidden, "ERROR_CODE_V1_PERMISSION_DENIED", "permission denied")
			return
		}
		in, err := decodePreview(r)
		if err != nil {
			writeError(w, http.StatusBadRequest, "ERROR_CODE_V1_INVALID_ARGUMENT", "invalid request")
			return
		}
		result := risk.Score(in)
		if result.Invalid != "" {
			writeError(w, http.StatusBadRequest, "ERROR_CODE_V1_INVALID_ARGUMENT", "invalid request")
			return
		}
		if decider == nil {
			writeError(w, http.StatusServiceUnavailable, "ERROR_CODE_V1_UNAVAILABLE", "unavailable")
			return
		}
		decision := decider.Decide(r.Context(), result.Score, true)
		if !decisions[decision] {
			writeError(w, http.StatusServiceUnavailable, "ERROR_CODE_V1_UNAVAILABLE", "unavailable")
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_ = json.NewEncoder(w).Encode(PreviewResponse{Score: result.Score, Breakdown: result.Breakdown, Decision: decision})
	})
}

// previewFields are the exact-case required keys; each must appear exactly once.
var previewFields = []string{"tool_name", "base_risk", "labels", "environment", "blast_radius", "reversible", "trust_score", "chain_depth"}

// decodePreview decodes strictly: one JSON object, every field present exactly once with its
// exact-case name and JSON type (integers must be integral), no unknown key, no trailing data.
func decodePreview(r *http.Request) (risk.RiskInput, error) {
	raw, err := io.ReadAll(http.MaxBytesReader(nil, r.Body, maxPreviewBody))
	if err != nil {
		return risk.RiskInput{}, errInvalid
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	if tok, err := dec.Token(); err != nil || tok != json.Delim('{') {
		return risk.RiskInput{}, errInvalid
	}
	allowed := map[string]bool{}
	for _, f := range previewFields {
		allowed[f] = true
	}
	fields := map[string]json.RawMessage{}
	for dec.More() {
		k, err := dec.Token()
		key, ok := k.(string)
		if err != nil || !ok || !allowed[key] {
			return risk.RiskInput{}, errInvalid
		}
		if _, dup := fields[key]; dup {
			return risk.RiskInput{}, errInvalid
		}
		var v json.RawMessage
		if err = dec.Decode(&v); err != nil {
			return risk.RiskInput{}, errInvalid
		}
		fields[key] = v
	}
	if tok, err := dec.Token(); err != nil || tok != json.Delim('}') {
		return risk.RiskInput{}, errInvalid
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return risk.RiskInput{}, errInvalid
	}
	if len(fields) != len(previewFields) {
		return risk.RiskInput{}, errInvalid
	}
	var in risk.RiskInput
	if in.ToolName, err = str(fields["tool_name"]); err != nil {
		return risk.RiskInput{}, err
	}
	if in.Environment, err = str(fields["environment"]); err != nil {
		return risk.RiskInput{}, err
	}
	if in.BaseRisk, err = integer(fields["base_risk"]); err != nil {
		return risk.RiskInput{}, err
	}
	if in.BlastRadius, err = integer(fields["blast_radius"]); err != nil {
		return risk.RiskInput{}, err
	}
	if in.TrustScore, err = integer(fields["trust_score"]); err != nil {
		return risk.RiskInput{}, err
	}
	if in.ChainDepth, err = integer(fields["chain_depth"]); err != nil {
		return risk.RiskInput{}, err
	}
	if in.Reversible, err = boolean(fields["reversible"]); err != nil {
		return risk.RiskInput{}, err
	}
	if in.Labels, err = labels(fields["labels"]); err != nil {
		return risk.RiskInput{}, err
	}
	return in, nil
}

func str(raw json.RawMessage) (string, error) {
	var s string
	if len(raw) == 0 || raw[0] != '"' || json.Unmarshal(raw, &s) != nil {
		return "", errInvalid
	}
	return s, nil
}

func integer(raw json.RawMessage) (int, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || (trimmed[0] != '-' && (trimmed[0] < '0' || trimmed[0] > '9')) {
		return 0, errInvalid // a JSON string (even "3") or any non-number
	}
	var n json.Number
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	if err := dec.Decode(&n); err != nil {
		return 0, errInvalid
	}
	v, err := n.Int64()
	if err != nil || v < -1<<31 || v > 1<<31-1 {
		return 0, errInvalid
	}
	return int(v), nil
}

func boolean(raw json.RawMessage) (bool, error) {
	switch string(bytes.TrimSpace(raw)) {
	case "true":
		return true, nil
	case "false":
		return false, nil
	}
	return false, errInvalid
}

func labels(raw json.RawMessage) ([]string, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || trimmed[0] != '[' {
		return nil, errInvalid
	}
	var out []string
	if err := json.Unmarshal(trimmed, &out); err != nil || out == nil {
		return nil, errInvalid
	}
	if len(out) > 64 {
		return nil, errInvalid
	}
	for _, l := range out {
		if l == "" || len(l) > 64 {
			return nil, errInvalid
		}
	}
	return out, nil
}

// writeError is ErrorV1 {code, message, request_id}; the request id is a fresh UUIDv7.
func writeError(w http.ResponseWriter, status int, code, message string) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]string{"code": code, "message": message, "request_id": requestID()})
}

func requestID() string {
	var id [16]byte
	if _, err := rand.Read(id[:]); err != nil {
		return "00000000-0000-7000-8000-000000000000"
	}
	millis := uint64(time.Now().UnixMilli())
	for i := 5; i >= 0; i-- {
		id[i] = byte(millis)
		millis >>= 8
	}
	id[6] = id[6]&0x0f | 0x70
	id[8] = id[8]&0x3f | 0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", id[:4], id[4:6], id[6:8], id[8:10], id[10:])
}
