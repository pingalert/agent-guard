package kill

import "testing"

// TestPeerCallAgentOfKill (F1-F3): an agent kill names its agent, an owned agent_version kill
// names the version's agent, and an unowned version kill and the tool, purpose and tenant
// scopes name no agent, so they suspend no PeerCall.
func TestPeerCallAgentOfKill(t *testing.T) {
	cases := map[string]struct {
		record KillRecord
		want   string
	}{
		"agent":           {rec(ScopeAgent, agentA), agentA},
		"owned version":   {owned(versionA2, agentA), agentA},
		"unowned version": {rec(ScopeAgentVersion, versionA2), ""},
		"tool":            {rec(ScopeTool, "github.pr.merge"), ""},
		"purpose":         {rec(ScopePurpose, "support.triage"), ""},
		"tenant":          {rec(ScopeTenant, tenantA), ""},
	}
	for name, c := range cases {
		if got := peerCallAgent(c.record); got != c.want {
			t.Errorf("%s: peerCallAgent = %q, want %q", name, got, c.want)
		}
	}
}

// TestHoldsSuspension: only a kill that names the agent (an agent kill, or an owned
// version kill) and is active at now (neither expired nor re-enabled) holds the agent's PeerCalls
// suspended.
func TestHoldsSuspension(t *testing.T) {
	cases := map[string]struct {
		records []KillRecord
		want    bool
	}{
		"active agent kill":        {[]KillRecord{rec(ScopeAgent, agentA)}, true},
		"active owned version":     {[]KillRecord{owned(versionA2, agentA)}, true},
		"expired agent kill":       {[]KillRecord{expiredAt(rec(ScopeAgent, agentA))}, false},
		"re-enabled agent kill":    {[]KillRecord{reenabledAt(rec(ScopeAgent, agentA))}, false},
		"other agent":              {[]KillRecord{rec(ScopeAgent, agentB)}, false},
		"active tool kill":         {[]KillRecord{rec(ScopeTool, "github.pr.merge")}, false},
		"active tenant kill":       {[]KillRecord{rec(ScopeTenant, tenantA)}, false},
		"unowned version kill":     {[]KillRecord{rec(ScopeAgentVersion, versionA2)}, false},
		"empty":                    {nil, false},
		"one holder among others":  {[]KillRecord{rec(ScopeTool, "github.pr.merge"), expiredAt(rec(ScopeAgent, agentA)), rec(ScopeAgent, agentA)}, true},
		"only inactive or unowned": {[]KillRecord{reenabledAt(owned(versionA2, agentA)), rec(ScopeAgent, agentB), rec(ScopeTenant, tenantA)}, false},
	}
	for name, c := range cases {
		if got := holdsSuspension(c.records, agentA, t0); got != c.want {
			t.Errorf("%s: holdsSuspension = %v, want %v", name, got, c.want)
		}
	}
}
