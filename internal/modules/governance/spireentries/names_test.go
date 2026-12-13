package spireentries

import (
	"strings"
	"testing"
)

// TestNamesUseTheAgentGuardNamespace pins the renamed SPIRE entry names: the object name prefix, the class
// and the label keys. The prefix keeps its length, 18 characters, because the chart's ValidatingAdmissionPolicy
// (templates/agent-spire-entries-rbac.yaml) reads the agent id as metadata.name.substring(18).
func TestNamesUseTheAgentGuardNamespace(t *testing.T) {
	if NamePrefix != "agent-guard-agent-" || len(NamePrefix) != 18 {
		t.Errorf("NamePrefix %q (%d characters), want agent-guard-agent- (18)", NamePrefix, len(NamePrefix))
	}
	if ClassName != "agent-guard" {
		t.Errorf("ClassName %q, want agent-guard", ClassName)
	}
	for _, label := range []string{ManagedByLabel, TenantLabel, AgentLabel} {
		if !strings.HasPrefix(label, "agentguard.pingalert.io/") {
			t.Errorf("label key %q is not under agentguard.pingalert.io/", label)
		}
	}
}
