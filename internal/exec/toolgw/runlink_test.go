package toolgw

import (
	"testing"

	platformv1 "github.com/pingalert/agent-guard/gen/go/platform/v1"
)

// TestAuditLinkReadsOnlyValidatedIDs: the run-timeline link is the authenticated agent
// principal plus the two id labels, each only when it is a UUIDv7; nothing else is taken from
// the labels, and a user or service caller is never linked.
func TestAuditLinkReadsOnlyValidatedIDs(t *testing.T) {
	const (
		agent   = "01999999-0000-7000-8000-0000000000a1"
		run     = "01999999-0000-7000-8000-0000000000e1"
		version = "01999999-0000-7000-8000-0000000000c1"
	)
	agentType, userType := platformv1.PrincipalTypeV1_PRINCIPAL_TYPE_V1_AGENT, platformv1.PrincipalTypeV1_PRINCIPAL_TYPE_V1_USER
	envelope := func(labels map[string]string) *platformv1.ActionEnvelopeV1 {
		// The envelope claims another principal: the link must come from the authenticated one.
		return &platformv1.ActionEnvelopeV1{Principal: &platformv1.PrincipalRefV1{Id: principalB, Type: agentType}, Labels: labels}
	}
	cases := []struct {
		name                            string
		principal                       string
		kind                            platformv1.PrincipalTypeV1
		labels                          map[string]string
		wantAgent, wantRun, wantVersion string
	}{
		{"agent with both labels", agent, agentType, map[string]string{"agent_run_id": run, "agent_version_id": version, "team": "support"}, agent, run, version},
		{"agent without labels", agent, agentType, nil, agent, "", ""},
		{"malformed run label", agent, agentType, map[string]string{"agent_run_id": "run-1", "agent_version_id": version}, agent, "", version},
		{"uppercase and v4 ids are not UUIDv7", agent, agentType, map[string]string{"agent_run_id": "01999999-0000-7000-8000-0000000000E1",
			"agent_version_id": "01999999-0000-4000-8000-0000000000c1"}, agent, "", ""},
		{"user caller", agent, userType, map[string]string{"agent_run_id": run, "agent_version_id": version}, "", "", ""},
		{"agent principal that is not a UUIDv7", "agent-1", agentType, map[string]string{"agent_run_id": run}, "", "", ""},
	}
	for _, tc := range cases {
		gotAgent, gotRun, gotVersion := auditLink(tc.principal, tc.kind, envelope(tc.labels))
		if gotAgent != tc.wantAgent || gotRun != tc.wantRun || gotVersion != tc.wantVersion {
			t.Errorf("%s: link = (%q, %q, %q), want (%q, %q, %q)", tc.name, gotAgent, gotRun, gotVersion, tc.wantAgent, tc.wantRun, tc.wantVersion)
		}
	}
}
