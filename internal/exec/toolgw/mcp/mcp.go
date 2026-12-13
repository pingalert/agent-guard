// Package mcp is the Tool Gateway's MCP endpoint (as the user accepted it in): a stateless
// Streamable-HTTP endpoint on MCP 2026-07-28, written without an MCP SDK. Each POST carries one JSON-RPC 2.0
// request and gets one JSON object back. Two methods are served:
//
//   - tools/list: the tools the agent is granted (toolgw.MCPTools), after the tenant's gateway quota is debited;
//   - tools/call: one invoke of the gateway (toolgw.Gateway.ServeHTTP) on the same request.
//
// It is a translator, never a second pipeline. The request is authenticated once, by toolgw.AuthenticateMCP with
// the gateway's own authenticator; a tools/call becomes an invoke body whose envelope takes the tenant and principal
// from that verification, the capability from Mcp-Name, the arguments from the call and the environment from the
// deployment, and the gateway decides it through every stage of POST /v1/tool-gateway/invoke. The response is the
// gateway's: a 200 becomes the tool result, anything else a JSON-RPC error carrying the gateway's ErrorV1 body; a
// 200 this endpoint cannot read is CodeOutcomeUnknown (the tool ran), never a retryable refusal.
//
// Every refusal is fail closed: a request this endpoint cannot read, whose MCP headers disagree with its body, or
// whose answer it cannot read is refused, never passed on or answered as a success.
package mcp

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"time"

	platformv1 "github.com/pingalert/agent-guard/gen/go/platform/v1"
	"github.com/pingalert/agent-guard/internal/exec/toolgw"
	"github.com/pingalert/agent-guard/internal/shared/delegation"
	"github.com/pingalert/agent-guard/internal/shared/policy"
	"github.com/pingalert/agent-guard/internal/shared/tenancy"
	"github.com/pingalert/agent-guard/internal/shared/types"
	"github.com/prometheus/client_golang/prometheus"
	"go.opentelemetry.io/otel/trace"
)

// RoutePattern is the endpoint's only route. Other methods on its path are 405 (net/http).
const RoutePattern = "POST /v1/tool-gateway/mcp"

// The protocol this endpoint speaks.
const (
	ProtocolVersion       = "2026-07-28"
	HeaderProtocolVersion = "MCP-Protocol-Version"
	HeaderMethod          = "Mcp-Method"
	HeaderName            = "Mcp-Name"
	MethodToolsList       = "tools/list"
	MethodToolsCall       = "tools/call"
)

// The _meta keys this endpoint reads on a tools/call and writes on its answers.
const (
	MetaToolVersion     = "io.pingalert.agentguard/tool_version"
	MetaPurpose         = "io.pingalert.agentguard/purpose"
	MetaDelegationChain = "io.pingalert.agentguard/delegation_chain"
	MetaIdempotencyKey  = "io.pingalert.agentguard/idempotency_key"
	MetaRequestID       = "io.pingalert.agentguard/request_id"
	MetaActionID        = "io.pingalert.agentguard/action_id"
	MetaRedactions      = "io.pingalert.agentguard/redactions"
)

// DefaultPurpose is the envelope purpose of a call whose _meta names none.
const DefaultPurpose = "mcp.tools.call"

// DefaultClassification is the envelope classification of every call, the SDKs' default (internal); the run-taint
// stage joins the run's own taint to it.
const DefaultClassification = "internal"

// JSON-RPC error codes. CodeUnauthenticated, CodeRefused and CodeOutcomeUnknown are this endpoint's own (the
// -32000 to -32099 range). CodeOutcomeUnknown is a gateway 200 this endpoint could not read: the tool ran and its
// completion was recorded, so the client must not retry.
const (
	CodeParseError      = -32700
	CodeInvalidRequest  = -32600
	CodeMethodNotFound  = -32601
	CodeInvalidParams   = -32602
	CodeUnauthenticated = -32001
	CodeRefused         = -32010
	CodeOutcomeUnknown  = -32011
)

// The fixed answer of CodeOutcomeUnknown. Its data carries no ErrorV1 code: the enum has none for it.
const outcomeUnknownMessage = "the tool ran but its answer could not be read; do not retry"

var outcomeUnknownData = json.RawMessage(`{"message":"the tool ran but its answer could not be read; do not retry"}`)

// maxBodyBytes is the gateway's own body bound.
const maxBodyBytes = 1 << 20

// outputHeaderPrefix names the gateway's output headers, copied onto a tools/call answer.
const outputHeaderPrefix = "X-Agent-Guard-Output-"

var purposePattern = regexp.MustCompile(`^[A-Za-z0-9._:/-]{1,128}$`)

// Options configures the endpoint. Gateway, Authenticator, Tools and Environment are required; Authenticator must
// be the gateway's own (cmd/tool-gw passes the same value to both).
type Options struct {
	Gateway       *toolgw.Gateway
	Authenticator policy.Authenticator
	Tools         toolgw.MCPTools
	// Environment is the deployment's canonical environment (TOOLGW_ENVIRONMENT): the envelope environment of every
	// call and the environment tools/list reads.
	Environment string
	// PackEnabled reports whether agp.tools is enabled for the tenant bound to ctx; nil is off: every request 404.
	PackEnabled func(context.Context) bool
	// Registerer receives toolgw_mcp_requests_total; nil registers nothing.
	Registerer prometheus.Registerer
}

// Handler serves RoutePattern.
type Handler struct {
	invoke      http.Handler
	auth        policy.Authenticator
	tools       toolgw.MCPTools
	environment string
	pack        func(context.Context) bool
	requests    *prometheus.CounterVec
}

// New validates options and builds the endpoint.
func New(opts Options) (*Handler, error) {
	if opts.Gateway == nil || opts.Authenticator == nil || opts.Tools == nil || opts.Environment == "" {
		return nil, errors.New("mcp: gateway, authenticator, tools and environment are required")
	}
	h := &Handler{invoke: opts.Gateway, auth: opts.Authenticator, tools: opts.Tools, environment: opts.Environment, pack: opts.PackEnabled}
	if opts.Registerer != nil {
		h.requests = prometheus.NewCounterVec(prometheus.CounterOpts{Name: "toolgw_mcp_requests_total",
			Help: "MCP endpoint requests by method (tools/list, tools/call, other) and result."}, []string{"method", "result"})
		if err := opts.Registerer.Register(h.requests); err != nil {
			return nil, err
		}
	}
	return h, nil
}

// The result label of toolgw_mcp_requests_total. refused is the gateway's refusal; unavailable and rate_limited are
// this endpoint's own (a registry or limiter failure, a tools/list quota denial); outcome_unknown is a gateway 200
// it could not read.
const (
	resultOK              = "ok"
	resultRefused         = "refused"
	resultUnavailable     = "unavailable"
	resultRateLimited     = "rate_limited"
	resultOutcomeUnknown  = "outcome_unknown"
	resultInvalid         = "invalid"
	resultUnauthenticated = "unauthenticated"
	resultNotFound        = "not_found"
	resultUnknownMethod   = "unknown_method"
	resultNotification    = "notification"
)

func (h *Handler) observe(method, result string) {
	if h.requests == nil {
		return
	}
	if method != MethodToolsList && method != MethodToolsCall {
		method = "other"
	}
	h.requests.WithLabelValues(method, result).Inc()
}

// request is one JSON-RPC 2.0 request; ID is absent for a notification.
type request struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id"`
	Method  string          `json:"method"`
	Params  json.RawMessage `json:"params"`
}

type rpcError struct {
	Code    int             `json:"code"`
	Message string          `json:"message"`
	Data    json.RawMessage `json:"data,omitempty"`
}

type response struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id"`
	Result  any             `json:"result,omitempty"`
	Error   *rpcError       `json:"error,omitempty"`
}

var nullID = json.RawMessage("null")

func write(w http.ResponseWriter, status int, resp response) {
	if resp.ID == nil {
		resp.ID = nullID
	}
	resp.JSONRPC = "2.0"
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(resp)
}

func writeError(w http.ResponseWriter, status int, id json.RawMessage, code int, message string, data json.RawMessage) {
	write(w, status, response{ID: id, Error: &rpcError{Code: code, Message: message, Data: data}})
}

func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	r, trusted, err := toolgw.AuthenticateMCP(r, h.auth)
	if err != nil {
		h.observe("", resultUnauthenticated)
		writeError(w, http.StatusUnauthorized, nil, CodeUnauthenticated, "authentication required", nil)
		return
	}
	ctx, err := tenancy.WithTenant(r.Context(), trusted.TenantID)
	if err != nil {
		h.observe("", resultUnauthenticated)
		writeError(w, http.StatusUnauthorized, nil, CodeUnauthenticated, "authentication required", nil)
		return
	}
	if h.pack == nil || !h.pack(ctx) {
		h.observe("", resultNotFound)
		writeError(w, http.StatusNotFound, nil, CodeRefused, "not found", nil)
		return
	}
	r = r.WithContext(ctx)
	if media, _, err := mime.ParseMediaType(r.Header.Get("Content-Type")); err != nil || media != "application/json" {
		h.observe("", resultInvalid)
		writeError(w, http.StatusUnsupportedMediaType, nil, CodeInvalidRequest, "content type must be application/json", nil)
		return
	}
	if r.Header.Get(HeaderProtocolVersion) != ProtocolVersion {
		h.observe("", resultInvalid)
		writeError(w, http.StatusBadRequest, nil, CodeInvalidRequest, "unsupported MCP protocol version", nil)
		return
	}
	req, code := readRequest(r)
	if code != 0 {
		h.observe("", resultInvalid)
		writeError(w, http.StatusBadRequest, nil, code, "invalid JSON-RPC request", nil)
		return
	}
	if methods := r.Header.Values(HeaderMethod); len(methods) != 1 || methods[0] != req.Method {
		h.observe(req.Method, resultInvalid)
		writeError(w, http.StatusBadRequest, req.ID, CodeInvalidRequest, "Mcp-Method does not match the request", nil)
		return
	}
	if req.Method != MethodToolsCall && len(r.Header.Values(HeaderName)) != 0 {
		h.observe(req.Method, resultInvalid)
		writeError(w, http.StatusBadRequest, req.ID, CodeInvalidRequest, "Mcp-Name is only for tools/call", nil)
		return
	}
	if req.ID == nil {
		h.observe(req.Method, resultNotification)
		w.WriteHeader(http.StatusAccepted) // a notification: nothing runs and nothing answers
		return
	}
	switch req.Method {
	case MethodToolsList:
		h.list(w, r, req, trusted)
	case MethodToolsCall:
		h.call(w, r, req, trusted)
	default:
		h.observe(req.Method, resultUnknownMethod)
		writeError(w, http.StatusOK, req.ID, CodeMethodNotFound, "method not found", nil)
	}
}

// readRequest reads one JSON-RPC request object: no batch, no unknown member, jsonrpc "2.0", a method, an id that
// is a string or a number when present, params an object when present. It returns a JSON-RPC error code on failure.
func readRequest(r *http.Request) (request, int) {
	body, err := io.ReadAll(io.LimitReader(r.Body, maxBodyBytes+1))
	if err != nil || len(body) > maxBodyBytes {
		return request{}, CodeInvalidRequest
	}
	if !json.Valid(body) {
		return request{}, CodeParseError
	}
	var req request
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.DisallowUnknownFields()
	if err = dec.Decode(&req); err != nil || dec.More() || req.JSONRPC != "2.0" || req.Method == "" {
		return request{}, CodeInvalidRequest
	}
	if req.ID != nil && !validID(req.ID) {
		return request{}, CodeInvalidRequest
	}
	if req.Params != nil && req.Params[0] != '{' {
		return request{}, CodeInvalidRequest
	}
	return req, 0
}

// validID accepts a JSON string or number.
func validID(id json.RawMessage) bool {
	return id[0] == '"' || id[0] == '-' || (id[0] >= '0' && id[0] <= '9')
}

type listedTool struct {
	Name        string          `json:"name"`
	Description string          `json:"description,omitempty"`
	InputSchema json.RawMessage `json:"inputSchema"`
	Meta        map[string]any  `json:"_meta"`
}

type listResult struct {
	Tools []listedTool `json:"tools"`
}

// list answers tools/list: the gateway quota first, then the agent's granted tools. A principal that is not an
// agent is granted nothing here.
func (h *Handler) list(w http.ResponseWriter, r *http.Request, req request, trusted *policy.TrustedContext) {
	var params struct {
		Cursor *string `json:"cursor"`
	}
	if req.Params != nil && json.Unmarshal(req.Params, &params) != nil || params.Cursor != nil {
		h.observe(req.Method, resultInvalid)
		writeError(w, http.StatusOK, req.ID, CodeInvalidParams, "invalid params", nil)
		return
	}
	out := listResult{Tools: []listedTool{}}
	if trusted.PrincipalType != platformv1.PrincipalTypeV1_PRINCIPAL_TYPE_V1_AGENT {
		h.observe(req.Method, resultOK)
		write(w, http.StatusOK, response{ID: req.ID, Result: out})
		return
	}
	if err := toolgw.LimitMCP(r.Context()); err != nil {
		h.refuse(w, req, localRefusal(err))
		return
	}
	tools, err := h.tools.List(r.Context(), trusted.PrincipalID, h.environment)
	if err != nil {
		h.refuse(w, req, localRefusal(toolgw.ErrDependency))
		return
	}
	for _, tool := range tools[:min(len(tools), toolgw.MaxMCPTools)] {
		out.Tools = append(out.Tools, listedTool{Name: tool.Name, Description: tool.Description, InputSchema: tool.InputSchema,
			Meta: map[string]any{MetaToolVersion: tool.ToolVersion}})
	}
	h.observe(req.Method, resultOK)
	write(w, http.StatusOK, response{ID: req.ID, Result: out})
}

type callParams struct {
	Name      string                     `json:"name"`
	Arguments json.RawMessage            `json:"arguments"`
	Meta      map[string]json.RawMessage `json:"_meta"`
}

type content struct {
	Type string `json:"type"`
	Text string `json:"text"`
}

type callResult struct {
	Content []content      `json:"content"`
	IsError bool           `json:"isError"`
	Meta    map[string]any `json:"_meta"`
}

// call answers tools/call with one invoke of the gateway on the same request.
func (h *Handler) call(w http.ResponseWriter, r *http.Request, req request, trusted *policy.TrustedContext) {
	var params callParams
	if req.Params == nil || json.Unmarshal(req.Params, &params) != nil || params.Name == "" {
		h.observe(req.Method, resultInvalid)
		writeError(w, http.StatusOK, req.ID, CodeInvalidParams, "invalid params", nil)
		return
	}
	if names := r.Header.Values(HeaderName); len(names) != 1 || names[0] != params.Name {
		h.observe(req.Method, resultInvalid)
		writeError(w, http.StatusBadRequest, req.ID, CodeInvalidRequest, "Mcp-Name does not match the tool", nil)
		return
	}
	body, ok, err := h.invocation(r.Context(), trusted, params)
	if err != nil {
		h.refuse(w, req, localRefusal(toolgw.ErrDependency))
		return
	}
	if !ok {
		h.observe(req.Method, resultInvalid)
		writeError(w, http.StatusOK, req.ID, CodeInvalidParams, "invalid params", nil)
		return
	}
	inner := r.Clone(r.Context())
	inner.Body, inner.ContentLength = io.NopCloser(bytes.NewReader(body)), int64(len(body))
	inner.Header.Set("Content-Type", "application/json")
	answer := newCapture()
	h.invoke.ServeHTTP(answer, inner)
	h.answer(w, req, answer)
}

// invocation builds the invoke body of a tools/call. ok is false for params the endpoint refuses; an error is a
// registry read that failed.
func (h *Handler) invocation(ctx context.Context, trusted *policy.TrustedContext, params callParams) ([]byte, bool, error) {
	if !delegation.ValidCapability(params.Name) {
		return nil, false, nil
	}
	arguments := json.RawMessage(`{}`)
	if params.Arguments != nil {
		if params.Arguments[0] != '{' {
			return nil, false, nil
		}
		arguments = params.Arguments
	}
	purpose := DefaultPurpose
	if raw, set := params.Meta[MetaPurpose]; set {
		if json.Unmarshal(raw, &purpose) != nil || !purposePattern.MatchString(purpose) {
			return nil, false, nil
		}
	}
	idempotencyKey := ""
	if raw, set := params.Meta[MetaIdempotencyKey]; set {
		if json.Unmarshal(raw, &idempotencyKey) != nil || !toolgw.ValidIdempotencyKey(idempotencyKey) {
			return nil, false, nil
		}
	}
	version := 0
	if raw, set := params.Meta[MetaToolVersion]; set {
		if json.Unmarshal(raw, &version) != nil || version < 1 {
			return nil, false, nil
		}
	} else {
		latest, found, err := h.tools.Latest(ctx, params.Name, h.environment)
		if err != nil {
			return nil, false, err
		}
		version = 1 // no version allowed here: the gateway decides, and records, the call it cannot resolve
		if found {
			version = latest
		}
	}
	actionID, err := types.NewUUIDv7()
	if err != nil {
		return nil, false, err
	}
	resourceID, err := types.NewUUIDv7()
	if err != nil {
		return nil, false, err
	}
	if idempotencyKey == "" {
		idempotencyKey = "mcp:" + actionID
	}
	traceID, spanID := traceOf(ctx)
	envelope := map[string]any{
		"version":         "1",
		"action_id":       actionID,
		"tenant_id":       trusted.TenantID,
		"principal":       map[string]any{"id": trusted.PrincipalID, "type": trusted.PrincipalType.String()},
		"purpose":         purpose,
		"capability":      params.Name,
		"resource":        map[string]any{"type": "mcp.tool", "id": resourceID},
		"environment":     h.environment,
		"classification":  []string{DefaultClassification},
		"labels":          map[string]string{toolgw.MCPMethodLabel: MethodToolsCall},
		"risk":            map[string]any{"level": trusted.RiskLevel.String(), "score": trusted.RiskScore},
		"policy":          map[string]any{"bundle_id": "tool-gw", "version": "mcp", "digest": "gateway"},
		"trace":           map[string]any{"trace_id": traceID, "span_id": spanID},
		"occurred_at":     time.Now().UTC().Format(time.RFC3339Nano),
		"idempotency_key": idempotencyKey,
	}
	if raw, set := params.Meta[MetaDelegationChain]; set {
		if raw[0] != '[' {
			return nil, false, nil
		}
		envelope["delegation_chain"] = raw
	} else if trusted.PrincipalType == platformv1.PrincipalTypeV1_PRINCIPAL_TYPE_V1_AGENT {
		chains, err := h.tools.Grants(ctx, trusted.PrincipalID, params.Name, h.environment)
		if err != nil {
			return nil, false, err
		}
		if len(chains) == 1 { // none or several: nothing is proposed, and the delegation gate denies delegation_missing
			envelope["delegation_chain"] = proposedChain(chains[0])
		}
	}
	body, err := json.Marshal(map[string]any{"envelope": envelope, "tool_version": version, "arguments": arguments})
	return body, err == nil, err
}

// proposedChain is the delegation_chain of the agent's one direct grant, as a caller would declare it: the root
// grantor a user, every later grantor an agent (the grantee of the grant before it). The gateway's delegation gate
// verifies it as any other chain.
func proposedChain(grantors []string) []map[string]string {
	chain := make([]map[string]string, 0, len(grantors))
	for i, id := range grantors {
		kind := platformv1.PrincipalTypeV1_PRINCIPAL_TYPE_V1_AGENT
		if i == 0 {
			kind = platformv1.PrincipalTypeV1_PRINCIPAL_TYPE_V1_USER
		}
		chain = append(chain, map[string]string{"id": id, "type": kind.String()})
	}
	return chain
}

// traceOf is the request's trace and span, or a fresh random pair when the request carries none.
func traceOf(ctx context.Context) (string, string) {
	if sc := trace.SpanContextFromContext(ctx); sc.IsValid() {
		return sc.TraceID().String(), sc.SpanID().String()
	}
	var b [24]byte
	_, _ = rand.Read(b[:])
	b[0], b[16] = b[0]|1, b[16]|1 // never all zero
	return hex.EncodeToString(b[:16]), hex.EncodeToString(b[16:])
}

// invokeAnswer is the part of the gateway's 200 body a tool result carries.
type invokeAnswer struct {
	RequestID   string          `json:"request_id"`
	ActionID    string          `json:"action_id"`
	ToolVersion int             `json:"tool_version"`
	Output      json.RawMessage `json:"output"`
	Redactions  int             `json:"redactions"`
}

// answer maps the gateway's response: 200 is the tool result, with the gateway's output headers (a 200 it cannot
// read is CodeOutcomeUnknown, with no header copied); 401 is the endpoint's 401; 400 is invalid params; every other
// status is CodeRefused. An error's data is the gateway's ErrorV1 body as it wrote it.
func (h *Handler) answer(w http.ResponseWriter, req request, answer *capture) {
	switch answer.status {
	case http.StatusOK:
		var out invokeAnswer
		if json.Unmarshal(answer.body.Bytes(), &out) != nil || len(out.Output) == 0 {
			h.observe(req.Method, resultOutcomeUnknown)
			writeError(w, http.StatusOK, req.ID, CodeOutcomeUnknown, outcomeUnknownMessage, outcomeUnknownData)
			return
		}
		for name, values := range answer.header {
			if strings.HasPrefix(name, outputHeaderPrefix) {
				w.Header()[name] = append([]string(nil), values...)
			}
		}
		h.observe(req.Method, resultOK)
		write(w, http.StatusOK, response{ID: req.ID, Result: callResult{Content: []content{{Type: "text", Text: string(out.Output)}},
			Meta: map[string]any{MetaRequestID: out.RequestID, MetaActionID: out.ActionID, MetaToolVersion: out.ToolVersion, MetaRedactions: out.Redactions}}})
	case http.StatusUnauthorized:
		h.observe(req.Method, resultUnauthenticated)
		writeError(w, http.StatusUnauthorized, req.ID, CodeUnauthenticated, "authentication required", nil)
	case http.StatusBadRequest:
		h.observe(req.Method, resultInvalid)
		writeError(w, http.StatusOK, req.ID, CodeInvalidParams, "invalid params", gatewayBody(answer))
	default:
		if retry := answer.header.Get("Retry-After"); retry != "" {
			w.Header().Set("Retry-After", retry)
		}
		h.observe(req.Method, resultRefused)
		writeError(w, http.StatusOK, req.ID, CodeRefused, "refused by the tool gateway", gatewayBody(answer))
	}
}

// refusal is an ErrorV1 body this endpoint writes itself, for a refusal that did not come from the gateway, and its
// result label.
type refusal struct {
	retryAfter time.Duration
	result     string
	body       json.RawMessage
}

// localRefusal is the gateway's own wording of a quota denial (429) or an unavailable dependency (503).
func localRefusal(err error) refusal {
	var limited *toolgw.RateLimitedError
	if errors.As(err, &limited) {
		return refusal{retryAfter: limited.RetryAfter, result: resultRateLimited,
			body: json.RawMessage(`{"code":"ERROR_CODE_V1_RESOURCE_EXHAUSTED","message":"rate limit exceeded"}`)}
	}
	return refusal{result: resultUnavailable, body: json.RawMessage(`{"code":"ERROR_CODE_V1_UNAVAILABLE","message":"unavailable"}`)}
}

func (h *Handler) refuse(w http.ResponseWriter, req request, why refusal) {
	if why.retryAfter > 0 {
		w.Header().Set("Retry-After", strconv.Itoa(int((why.retryAfter+time.Second-1)/time.Second)))
	}
	h.observe(req.Method, why.result)
	writeError(w, http.StatusOK, req.ID, CodeRefused, "refused by the tool gateway", why.body)
}

// gatewayBody is the gateway's error body when it is a JSON object, the endpoint's unavailable body otherwise.
func gatewayBody(answer *capture) json.RawMessage {
	body := bytes.TrimSpace(answer.body.Bytes())
	if len(body) == 0 || body[0] != '{' || !json.Valid(body) {
		return localRefusal(toolgw.ErrDependency).body
	}
	return json.RawMessage(body)
}

// capture is the in-process response of one gateway invoke.
type capture struct {
	header http.Header
	status int
	body   bytes.Buffer
}

func newCapture() *capture { return &capture{header: http.Header{}} }

func (c *capture) Header() http.Header { return c.header }

func (c *capture) WriteHeader(status int) {
	if c.status == 0 {
		c.status = status
	}
}

func (c *capture) Write(p []byte) (int, error) {
	if c.status == 0 {
		c.status = http.StatusOK
	}
	return c.body.Write(p)
}
