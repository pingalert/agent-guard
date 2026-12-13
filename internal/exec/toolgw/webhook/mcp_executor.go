package webhook

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net/http"
	"strings"
	"time"

	"github.com/pingalert/agent-guard/internal/exec/toolgw"
	"github.com/pingalert/agent-guard/internal/shared/audit/decisionlog"
	"github.com/pingalert/agent-guard/internal/shared/mcpdef"
	"go.opentelemetry.io/otel/trace"
)

// Upstream MCP servers as executors (: no MCP SDK, a stateless JSON-RPC subset on MCP
// 2026-07-28). A call whose version pins an upstream definition (toolgw.Call.Upstream) is not sent as a signed
// callback: Execute sends it to the server as a Streamable-HTTP tools/call, with the executor's own TLS client (no
// proxy, no redirect, no link-local, multicast or unspecified destination), host allowlist, breaker and credential
// broker. Per call:
//
//  0. the deployment binds the capability to the pinned server and tool (MCPBindingSecretName), as it names a
//     webhook capability's URL: otherwise nothing is sent (tool_not_bound);
//  1. the server's URL is resolved through the gateway-bound SecretProvider (MCPURLSecretName) on every call and
//     must be https to an allowlisted host:port (plain HTTP is refused: a token always travels);
//  2. the access token is the credential broker's: a token minted by the tool's RFC 8693 token exchange, or the
//     standing token MCPTokenSecretName names (static); it goes in Authorization: Bearer and is scrubbed from the
//     model-visible response either way;
//  3. tools/list (following nextCursor, at most maxMCPListPages pages, all within one Timeout) must list the
//     pinned tool exactly once with the pinned digest (internal/shared/mcpdef); otherwise the call fails with a
//     *toolgw.DefinitionChangedError and tools/call is never sent;
//  4. tools/call is sent once (never retried: a sent call may have run), with the call's W3C traceparent in
//     params._meta when the call has a span; the JSON-RPC result object, at most 1 MiB, is the call's output as
//     it is (content, isError, structuredContent), sanitized and scored by the gateway;
//  5. when Config.CheckOutputSchema is on (off by default) and the definition has an outputSchema, the result must
//     carry a structuredContent that conforms to it, or be an error report (isError true) with none (
//     conforms); otherwise the result is withheld and the call fails with toolgw.ErrOutputSchemaMismatch (the tool
//     ran). Off, the result is returned unchecked.
//
// Requests carry MCP-Protocol-Version 2026-07-28, Mcp-Method and, on tools/call, Mcp-Name. An answer is read as
// application/json or as a text/event-stream whose first JSON-RPC response with the request's id is the answer.
// A call holds at most two Timeouts: the whole tools/list, then tools/call. The breaker records one outcome per
// admitted call, of its last request. URLs, tokens and bodies are never logged; every error is a fixed sentinel
// with a fixed reason.

// MCPProtocolVersion is the MCP version the executor speaks.
const MCPProtocolVersion = "2026-07-28"

const (
	maxMCPListPages = 16
	mcpUserAgent    = "agent-guard-tool-gw/mcp-v1"
	mcpRequestID    = "1"
)

var (
	// ErrMCPUpstream: the upstream server failed or answered something unusable. For tools/list nothing ran; for
	// tools/call the outcome is unknown.
	ErrMCPUpstream = errors.New("webhook: mcp upstream failed")
	// ErrMCPRefused: the upstream answered tools/call with a JSON-RPC error.
	ErrMCPRefused = errors.New("webhook: mcp upstream refused the call")
)

// MCPURLSecretName is the SecretProvider name of one tenant's upstream MCP server URL.
func MCPURLSecretName(tenantID, server string) string {
	return "toolgw/mcp/" + tenantID + "/" + server + "/url"
}

// MCPTokenSecretName is the SecretProvider name of the standing access token of one tenant's upstream MCP server
// (the static credential mode).
func MCPTokenSecretName(tenantID, server string) string {
	return "toolgw/mcp/" + tenantID + "/" + server + "/access-token"
}

// MCPBindingSecretName is the SecretProvider name of the deployment's binding of one tenant's capability to an
// upstream tool; its value is "<server>/<upstream tool name>". A pinned call is sent only to the tool its capability
// is bound to, so a registry writer cannot point a granted capability at another tool or server.
func MCPBindingSecretName(tenantID, capability string) string {
	return "toolgw/mcp/" + tenantID + "/binding/" + capability
}

// executeMCP delivers one authorized live call to its upstream MCP server. Execute has checked the tenant, the dry
// run, the names and the breaker.
func (e *Executor) executeMCP(ctx context.Context, call toolgw.Call, target string) (toolgw.Result, error) {
	upstream := call.Upstream
	if !capabilityForm.MatchString(upstream.Server) || !mcpdef.NameForm.MatchString(upstream.Name) {
		return toolgw.Result{}, e.failMCP(ctx, call, "invalid_call", ErrInvalidCall)
	}
	bound, err := call.Secret(ctx, MCPBindingSecretName(call.TenantID, call.Capability))
	if err != nil || string(bound) != upstream.Server+"/"+upstream.Name {
		return toolgw.Result{}, e.failMCP(ctx, call, "tool_not_bound", ErrURLNotAllowed)
	}
	rawURL, err := call.Secret(ctx, MCPURLSecretName(call.TenantID, upstream.Server))
	if err != nil {
		return toolgw.Result{}, e.failMCP(ctx, call, "url_unavailable", toolgw.ErrSecretUnavailable)
	}
	endpoint, err := e.checkURL(string(rawURL))
	if err != nil || endpoint.Scheme != "https" {
		return toolgw.Result{}, e.failMCP(ctx, call, "url_not_allowed", ErrURLNotAllowed)
	}
	token, err := e.mcpToken(ctx, call)
	if err != nil {
		return toolgw.Result{}, e.failMCP(ctx, call, "credential_unavailable", err)
	}
	if err = e.breakers.allow(target, e.clock.Now()); err != nil {
		e.metrics.breakerOpen.Inc()
		return toolgw.Result{}, e.failMCP(ctx, call, "circuit_open", ErrCircuitOpen)
	}
	client := mcpClient{http: e.client, url: endpoint.String(), token: token, timeout: e.cfg.Timeout}
	live, reason, err := client.definition(ctx, upstream.Name)
	if err != nil {
		e.breakers.record(target, false, e.clock.Now())
		return toolgw.Result{}, e.failMCP(ctx, call, reason, err)
	}
	if live.Digest != upstream.Digest {
		e.breakers.record(target, true, e.clock.Now()) // the server answered; the definition is the gateway's concern
		e.scoreDrift(ctx, call, live)
		return toolgw.Result{}, e.failMCP(ctx, call, "definition_changed", &toolgw.DefinitionChangedError{Observed: live.Digest})
	}
	output, reason, err := client.call(ctx, upstream.Name, call.Arguments)
	if err == nil && e.cfg.CheckOutputSchema { // an unbudgeted validator, only when the operator opts in
		reason, err = conforms(output, live.OutputSchema) // the digests match, so this is the pinned outputSchema
	}
	// one record per admitted call, of its last request: a JSON-RPC error is an answer, not a failure.
	e.breakers.record(target, err == nil || errors.Is(err, ErrMCPRefused), e.clock.Now())
	if err != nil {
		return toolgw.Result{}, e.failMCP(ctx, call, reason, err)
	}
	e.metrics.mcp.WithLabelValues("ok").Inc()
	e.logger.InfoContext(ctx, "toolgw.mcp.delivered", "capability", call.Capability, "server", upstream.Server)
	return toolgw.Result{Output: output}, nil
}

// scoreDrift logs a changed definition the injection detector flags (mcpdef.ScoreInjection): a rug-pull that
// also carries instructions to the model. It changes nothing: the call is refused and the version quarantined either
// way, and a re-pin of the definition is scored and refused by the registry. A tool not listed exactly once, or
// unreadably, has the zero definition, whose empty text scores 0.
func (e *Executor) scoreDrift(ctx context.Context, call toolgw.Call, live mcpdef.Definition) {
	if found := mcpdef.ScoreInjection(live.Canonical); found.Flagged {
		e.logger.WarnContext(ctx, "toolgw.mcp.definition_flagged", "capability", call.Capability, "server", call.Upstream.Server,
			"injection_score", found.Score, "injection_signals", strings.Join(found.Signals, ","))
	}
}

// conforms checks a tools/call result against the outputSchema of the definition the call compared. Without
// an outputSchema nothing is checked. With one, the result's exact structuredContent member, when present and not
// null, must conform (toolgw.ValidateOutput); when absent the result must be an error report (its exact isError member
// is true), since a tool that declares an outputSchema returns its structured result. The members are read as the
// gateway's sanitizer reads them (the last of duplicated keys), so the output returned is the output checked.
func conforms(result, outputSchema json.RawMessage) (string, error) {
	if len(outputSchema) == 0 {
		return "", nil
	}
	var members map[string]json.RawMessage
	if json.Unmarshal(result, &members) != nil {
		return "upstream_invalid", ErrMCPUpstream
	}
	structured, present := members["structuredContent"]
	if !present || string(structured) == "null" {
		if string(members["isError"]) == "true" {
			return "", nil
		}
		return "output_schema_mismatch", toolgw.ErrOutputSchemaMismatch
	}
	switch err := toolgw.ValidateOutput(outputSchema, structured); {
	case errors.Is(err, toolgw.ErrOutputSchemaMismatch):
		return "output_schema_mismatch", err
	case err != nil:
		return "output_schema_unusable", err // not a schema the registry pins: withheld, as any executor failure
	}
	return "", nil
}

// failMCP counts and logs one fixed reason and returns err.
func (e *Executor) failMCP(ctx context.Context, call toolgw.Call, reason string, err error) error {
	e.metrics.mcp.WithLabelValues(reason).Inc()
	return e.fail(ctx, call, reason, 0, err)
}

// mcpToken is the call's access token: minted by the tool's token exchange, or the server's standing token. Both
// are scrubbed from the model-visible response (the broker conceals a minted token; Secret remembers the other).
func (e *Executor) mcpToken(ctx context.Context, call toolgw.Call) (string, error) {
	mode := e.broker.Mode(call)
	if mode == decisionlog.CredentialModeStatic {
		token, err := call.Secret(ctx, MCPTokenSecretName(call.TenantID, call.Upstream.Server))
		if err != nil || !accessTokenForm.MatchString(string(token)) {
			e.metrics.credentials.WithLabelValues(mode, "failed").Inc()
			return "", ErrCredentialUnavailable
		}
		e.metrics.credentials.WithLabelValues(mode, "minted").Inc()
		return string(token), nil
	}
	if mode == decisionlog.CredentialModeDynamicSecret { // no lease on the MCP route, refused before the mint
		e.metrics.credentials.WithLabelValues(mode, "failed").Inc()
		return "", ErrCredentialUnavailable
	}
	credential, err := e.broker.Mint(ctx, call)
	if err != nil || credential.AccessToken == "" {
		e.metrics.credentials.WithLabelValues(mode, "failed").Inc()
		return "", ErrCredentialUnavailable
	}
	e.metrics.credentials.WithLabelValues(credential.Mode, "minted").Inc()
	return credential.AccessToken, nil
}

// mcpClient speaks the JSON-RPC subset to one upstream server for one call.
type mcpClient struct {
	http    *http.Client
	url     string
	token   string
	timeout time.Duration
}

type rpcResponse struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id"`
	Result  json.RawMessage `json:"result"`
	Error   json.RawMessage `json:"error"`
	Method  json.RawMessage `json:"method"`
}

// definition reads the server's tools/list and returns the definition of the one tool named name (: the whole
// definition, whose outputSchema checks the result), the zero Definition (digest "") when the server lists it not
// exactly once or unreadably. A failure to list is an error with its reason, never a changed definition.
func (c mcpClient) definition(ctx context.Context, name string) (mcpdef.Definition, string, error) {
	ctx, cancel := context.WithTimeout(ctx, c.timeout) // every page of tools/list within one Timeout
	defer cancel()
	var found []json.RawMessage
	cursor := ""
	for page := 0; ; page++ {
		if page == maxMCPListPages {
			return mcpdef.Definition{}, "list_too_long", ErrMCPUpstream
		}
		params := map[string]any{}
		if cursor != "" {
			params["cursor"] = cursor
		}
		result, reason, err := c.roundTrip(ctx, "tools/list", "", params)
		if err != nil {
			return mcpdef.Definition{}, reason, err
		}
		var listed struct {
			Tools      []json.RawMessage `json:"tools"`
			NextCursor *string           `json:"nextCursor"`
		}
		if json.Unmarshal(result, &listed) != nil || listed.Tools == nil {
			return mcpdef.Definition{}, "upstream_invalid", ErrMCPUpstream
		}
		for _, tool := range listed.Tools {
			// The exact name member, as mcpdef.Parse reads it (a struct would also take a case-variant key).
			var members map[string]json.RawMessage
			var listedName string
			if json.Unmarshal(tool, &members) == nil && json.Unmarshal(members["name"], &listedName) == nil && listedName == name {
				found = append(found, tool)
			}
		}
		if listed.NextCursor == nil || *listed.NextCursor == "" {
			break
		}
		cursor = *listed.NextCursor
	}
	if len(found) != 1 {
		return mcpdef.Definition{}, "", nil
	}
	def, err := mcpdef.Parse(found[0])
	if err != nil {
		return mcpdef.Definition{}, "", nil
	}
	return def, "", nil
}

// call sends tools/call once and returns its result object.
func (c mcpClient) call(ctx context.Context, name string, arguments json.RawMessage) (json.RawMessage, string, error) {
	params := map[string]any{"name": name, "arguments": arguments}
	if sc := trace.SpanContextFromContext(ctx); sc.IsValid() {
		params["_meta"] = map[string]string{"traceparent": "00-" + sc.TraceID().String() + "-" + sc.SpanID().String() + "-" + sc.TraceFlags().String()}
	}
	result, reason, err := c.roundTrip(ctx, "tools/call", name, params)
	if err != nil {
		return nil, reason, err
	}
	var shape struct {
		Content []json.RawMessage `json:"content"`
	}
	if len(result) == 0 || result[0] != '{' || json.Unmarshal(result, &shape) != nil || shape.Content == nil {
		return nil, "upstream_invalid", ErrMCPUpstream
	}
	return result, "", nil
}

// roundTrip posts one JSON-RPC request and returns the result of its response.
func (c mcpClient) roundTrip(ctx context.Context, method, name string, params any) (json.RawMessage, string, error) {
	body, err := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": 1, "method": method, "params": params})
	if err != nil {
		return nil, "invalid_call", ErrInvalidCall
	}
	attemptCtx, cancel := context.WithTimeout(ctx, c.timeout)
	defer cancel()
	req, err := http.NewRequestWithContext(attemptCtx, http.MethodPost, c.url, bytes.NewReader(body))
	if err != nil {
		return nil, "url_not_allowed", ErrURLNotAllowed
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json, text/event-stream")
	req.Header.Set("User-Agent", mcpUserAgent)
	req.Header.Set("MCP-Protocol-Version", MCPProtocolVersion)
	req.Header.Set("Mcp-Method", method)
	if name != "" {
		req.Header.Set("Mcp-Name", name)
	}
	req.Header.Set("Authorization", "Bearer "+c.token)
	resp, err := c.http.Do(req)
	if err != nil {
		if errors.Is(err, errBlockedAddress) {
			return nil, "url_not_allowed", ErrURLNotAllowed
		}
		return nil, "upstream_unreachable", ErrMCPUpstream
	}
	defer func() { _ = resp.Body.Close() }() // never drained: an event stream may stay open after the answer
	if resp.StatusCode != http.StatusOK {
		return nil, "upstream_status", ErrMCPUpstream
	}
	media, _, err := mime.ParseMediaType(resp.Header.Get("Content-Type"))
	if err != nil {
		return nil, "upstream_invalid", ErrMCPUpstream
	}
	var answer rpcResponse
	switch media {
	case "application/json":
		raw, err := io.ReadAll(io.LimitReader(resp.Body, maxResponseBytes+1))
		if err != nil || len(raw) > maxResponseBytes || json.Unmarshal(raw, &answer) != nil || !answer.ours() {
			return nil, "upstream_invalid", ErrMCPUpstream
		}
	case "text/event-stream":
		if answer, err = readEventStream(io.LimitReader(resp.Body, maxResponseBytes+1)); err != nil {
			return nil, "upstream_invalid", ErrMCPUpstream
		}
	default:
		return nil, "upstream_invalid", ErrMCPUpstream
	}
	if len(answer.Error) != 0 && string(answer.Error) != "null" {
		return nil, "upstream_error", ErrMCPRefused
	}
	if len(answer.Result) == 0 || string(answer.Result) == "null" {
		return nil, "upstream_invalid", ErrMCPUpstream
	}
	return answer.Result, "", nil
}

// ours reports whether a decoded message is the JSON-RPC 2.0 response to the executor's request: a message with a
// method is a server request or notification, whatever its id.
func (r rpcResponse) ours() bool {
	return r.JSONRPC == "2.0" && string(r.ID) == mcpRequestID && len(r.Method) == 0
}

// readEventStream returns the first JSON-RPC response with the executor's id in an SSE stream; notifications,
// requests and other events before it are skipped. The stream is bounded by the caller.
func readEventStream(stream io.Reader) (rpcResponse, error) {
	reader := bufio.NewReader(stream)
	var data []string
	read := 0
	for {
		line, err := reader.ReadString('\n')
		read += len(line)
		if read > maxResponseBytes {
			return rpcResponse{}, ErrMCPUpstream
		}
		line = strings.TrimRight(line, "\r\n")
		switch {
		case line == "" && len(data) > 0:
			var answer rpcResponse
			if json.Unmarshal([]byte(strings.Join(data, "\n")), &answer) == nil && answer.ours() {
				return answer, nil
			}
			data = nil
		case strings.HasPrefix(line, "data:"):
			data = append(data, strings.TrimPrefix(strings.TrimPrefix(line, "data:"), " "))
		}
		if err != nil {
			return rpcResponse{}, ErrMCPUpstream
		}
	}
}
