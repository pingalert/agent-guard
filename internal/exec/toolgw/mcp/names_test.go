package mcp

import (
	"strings"
	"testing"
)

// TestNamesUseTheAgentGuardNamespace pins the renamed wire names of the MCP endpoint: every _meta key it reads
// or writes is under io.pingalert.agentguard/, and the gateway output headers it copies onto an answer start with
// X-Agent-Guard-Output-.
func TestNamesUseTheAgentGuardNamespace(t *testing.T) {
	for _, key := range []string{MetaToolVersion, MetaPurpose, MetaDelegationChain, MetaIdempotencyKey, MetaRequestID,
		MetaActionID, MetaRedactions} {
		if !strings.HasPrefix(key, "io.pingalert.agentguard/") {
			t.Errorf("_meta key %q is not under io.pingalert.agentguard/", key)
		}
	}
	if outputHeaderPrefix != "X-Agent-Guard-Output-" {
		t.Errorf("output header prefix %q, want X-Agent-Guard-Output-", outputHeaderPrefix)
	}
}
