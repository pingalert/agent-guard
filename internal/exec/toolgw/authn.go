package toolgw

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"reflect"
	"regexp"
	"strings"

	platformv1 "github.com/pingalert/agent-guard/gen/go/platform/v1"
	"github.com/pingalert/agent-guard/internal/shared/contracts"
	"github.com/pingalert/agent-guard/internal/shared/policy"
)

// Invocation is the POST /v1/tool-gateway/invoke body. The envelope is the P0
// ActionEnvelopeV1; its capability names the tool (dotted capability name) and
// tool_version pins the immutable ToolVersion ordinal. Unknown fields are rejected.
type Invocation struct {
	Envelope    json.RawMessage `json:"envelope"`
	ToolVersion *int            `json:"tool_version"`
	Arguments   json.RawMessage `json:"arguments"`
	DryRun      bool            `json:"dry_run"`
	// S3 (instruction.go): the text the agent is acting on, as declared segments or one blob,
	// and the intent of its trusted instruction. All optional.
	Segments    []DeclaredSegment `json:"segments,omitempty"`
	Instruction *string           `json:"instruction,omitempty"`
	Intent      *DeclaredIntent   `json:"intent,omitempty"`
	// OutputMode is raw (the default) or spotlight (output_taint.go): spotlight returns the
	// output of a tool that ingests untrusted content datamarked and delimited.
	OutputMode string `json:"output_mode,omitempty"`
}

const maxBodyBytes = 1 << 20

var (
	// Outbox and audit reject other idempotency keys, so they are refused up front.
	idempotencyKey = regexp.MustCompile(`^[A-Za-z0-9._:/-]{1,256}$`)
	keyLeak        = regexp.MustCompile(`(?i)(password|secret|token|authorization|credential|bearer|api[_-]?key|sk_live_|ghp_|AKIA)`)
)

// authenticate returns the server-verified identity. The P0 policy.Authenticator
// contract is consumed unchanged: identity and risk are never taken from the body. A request
// that entered through the MCP endpoint was verified once, by AuthenticateMCP with this same
// authenticator, and that verification is the answer (mcp_entry.go).
func authenticate(r *http.Request, auth policy.Authenticator) (*policy.TrustedContext, error) {
	if trusted, ok := mcpEntered(r.Context(), auth); ok {
		return trusted, nil
	}
	return verifyCaller(r, auth)
}

// verifyCaller verifies the request's credential with auth.
func verifyCaller(r *http.Request, auth policy.Authenticator) (*policy.TrustedContext, error) {
	if auth == nil || reflect.ValueOf(auth).Kind() == reflect.Ptr && reflect.ValueOf(auth).IsNil() {
		return nil, ErrUnauthenticated
	}
	trusted, err := auth.Authenticate(r)
	if err != nil || trusted == nil || trusted.TenantID == "" || trusted.PrincipalID == "" ||
		trusted.PrincipalType == platformv1.PrincipalTypeV1_PRINCIPAL_TYPE_V1_UNSPECIFIED ||
		trusted.RiskLevel == platformv1.RiskLevelV1_RISK_LEVEL_V1_UNSPECIFIED || trusted.RiskScore > 100 {
		return nil, ErrUnauthenticated
	}
	return trusted, nil
}

// parseInvocation reads the body and validates the envelope with the P0 parser (every
// required field present, UUIDv7 identities including resource.id, canonical enums, UTC
// timestamp). Any missing or malformed field is ErrInvalidRequest (400).
func parseInvocation(r *http.Request) (Invocation, *platformv1.ActionEnvelopeV1, error) {
	body, err := io.ReadAll(io.LimitReader(r.Body, maxBodyBytes+1))
	if err != nil || len(body) == 0 || len(body) > maxBodyBytes {
		return Invocation{}, nil, ErrInvalidRequest
	}
	var inv Invocation
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.DisallowUnknownFields()
	if err = dec.Decode(&inv); err != nil || dec.More() {
		return Invocation{}, nil, ErrInvalidRequest
	}
	if len(inv.Envelope) == 0 || string(inv.Envelope) == "null" || inv.ToolVersion == nil || *inv.ToolVersion < 1 ||
		len(inv.Arguments) == 0 || string(inv.Arguments) == "null" || !inv.instructionValid() || !validOutputMode(inv.OutputMode) {
		return Invocation{}, nil, ErrInvalidRequest
	}
	envelope, err := contracts.ParseActionEnvelopeJSON(inv.Envelope)
	if err != nil {
		return Invocation{}, nil, ErrInvalidRequest
	}
	if !idempotencyKey.MatchString(envelope.GetIdempotencyKey()) || keyLeak.MatchString(envelope.GetIdempotencyKey()) ||
		strings.Trim(envelope.GetTrace().GetTraceId(), "0") == "" || strings.Trim(envelope.GetTrace().GetSpanId(), "0") == "" ||
		envelope.GetRisk() == nil {
		return Invocation{}, nil, ErrInvalidRequest
	}
	if _, labelled := envelope.GetLabels()[MCPMethodLabel]; labelled && !viaMCP(r.Context()) {
		return Invocation{}, nil, ErrInvalidRequest // only the MCP endpoint names an Mcp-Method
	}
	return inv, envelope, nil
}

// reasonTenantMismatch is the decision-row reason of an envelope that names another tenant. It
// is one of the reasons decisionlog reads as "decided before the capability was resolved in the
// registry" (unregistered), so it is named, never a default (denied).
const reasonTenantMismatch = "tenant_mismatch"

// tenantMismatchError is the indistinguishable 404 of an envelope naming another tenant: it is
// ErrNotFound to the HTTP mapping and carries its own reason for the decision row.
type tenantMismatchError struct{}

func (tenantMismatchError) Error() string        { return "toolgw: not found" }
func (tenantMismatchError) Is(target error) bool { return target == ErrNotFound }

// bindIdentity ties the envelope to the authenticated caller. A different tenant is an
// indistinguishable 404 (no existence disclosure); a different principal is a 403.
func bindIdentity(trusted *policy.TrustedContext, envelope *platformv1.ActionEnvelopeV1) error {
	if envelope.GetTenantId() != trusted.TenantID {
		return tenantMismatchError{}
	}
	if envelope.GetPrincipal().GetId() != trusted.PrincipalID || envelope.GetPrincipal().GetType() != trusted.PrincipalType {
		return deny("principal_mismatch")
	}
	return nil
}

// canonicalEnvironment maps the legacy workbook value prod to prod-saas; every other
// value is compared verbatim against the ToolVersion environments.
func canonicalEnvironment(environment string) string {
	if environment == "prod" {
		return "prod-saas"
	}
	return environment
}

// RejectAll is the fail-closed Authenticator cmd/tool-gw uses until a workload identity
// verifier exists: every request is 401 and nothing is authorized.
type RejectAll struct{}

func (RejectAll) Authenticate(*http.Request) (*policy.TrustedContext, error) {
	return nil, errors.New("toolgw: no authenticator configured")
}
