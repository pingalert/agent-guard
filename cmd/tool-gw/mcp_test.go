package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// mcpPath is the MCP endpoint's path (internal/exec/toolgw/mcp.RoutePattern).
const mcpPath = "/v1/tool-gateway/mcp"

func postMCP(h http.Handler, body string, headers map[string]string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(http.MethodPost, mcpPath, strings.NewReader(body))
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

// TestMCPRouteMounted: with agp.tools and agp.identity on, the MCP endpoint is served behind the handler
// chain: without a credential it answers its own 401; with the agent's JWT-SVID a tools/list reaches it and is
// refused by the gateway's quota or registry (unavailable here: no limiter, no database), never 404; a tools/call
// reaches the gateway, whose authn stage reuses the endpoint's one verification (a second verification of the
// JWT-SVID would be 401) and whose own refusal carries its request id; another method on the path is 405. With
// identity off the route is absent.
func TestMCPRouteMounted(t *testing.T) {
	localFakeEnv(t)
	issuer := newLocalFakeIssuer(t)
	p := mustBoot(t, bootOptions{Identity: identityOptions{FakeIssuer: issuer}})
	list := `{"jsonrpc":"2.0","id":1,"method":"tools/list"}`
	headers := map[string]string{"Content-Type": "application/json", "MCP-Protocol-Version": "2026-07-28", "Mcp-Method": "tools/list"}
	type reply struct {
		Error *struct {
			Code int `json:"code"`
			Data struct {
				Code      string `json:"code"`
				RequestID string `json:"request_id"`
			} `json:"data"`
		} `json:"error"`
	}
	read := func(rec *httptest.ResponseRecorder) reply {
		t.Helper()
		var r reply
		if err := json.Unmarshal(rec.Body.Bytes(), &r); err != nil || r.Error == nil {
			t.Fatalf("not a JSON-RPC error: %d %s", rec.Code, rec.Body.String())
		}
		return r
	}
	rec := postMCP(p.Handler, list, headers)
	if r := read(rec); rec.Code != http.StatusUnauthorized || r.Error.Code != -32001 {
		t.Fatalf("MCP without a credential = %d %s, want 401 -32001", rec.Code, rec.Body.String())
	}
	headers["Authorization"] = "Bearer " + mintLocal(t, issuer)
	rec = postMCP(p.Handler, list, headers)
	if r := read(rec); rec.Code != http.StatusOK || r.Error.Code != -32010 || r.Error.Data.Code != "ERROR_CODE_V1_UNAVAILABLE" {
		t.Fatalf("MCP tools/list with the agent SVID = %d %s, want 200 -32010 unavailable", rec.Code, rec.Body.String())
	}
	call := `{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"kb.search","arguments":{},"_meta":{"io.pingalert.agentguard/tool_version":1,` +
		`"io.pingalert.agentguard/delegation_chain":[{"id":"01999999-0000-7000-8000-00000000e0f1","type":"PRINCIPAL_TYPE_V1_USER"}]}}}`
	headers["Mcp-Method"], headers["Mcp-Name"] = "tools/call", "kb.search"
	rec = postMCP(p.Handler, call, headers)
	if r := read(rec); rec.Code != http.StatusOK || r.Error.Code != -32010 || r.Error.Data.RequestID == "" {
		t.Fatalf("MCP tools/call with the agent SVID = %d %s, want 200 -32010 with the gateway's request id (401 means a second verification)", rec.Code, rec.Body.String())
	}
	delete(headers, "Mcp-Name")
	headers["Mcp-Method"] = "tools/list"
	if rec = serve(p.Handler, http.MethodGet, mcpPath, nil); rec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("GET %s = %d, want 405", mcpPath, rec.Code)
	}
	validBaseEnv(t)
	off := mustBoot(t, bootOptions{})
	if rec = postMCP(off.Handler, list, headers); rec.Code != http.StatusNotFound {
		t.Fatalf("MCP with identity off = %d, want 404 (no route)", rec.Code)
	}
}
