package main

import (
	"context"
	"strings"
	"testing"
)

// TestAgentVersionFlag: --agent-version-id, or LOCAL_SVID_AGENT_VERSION_ID, mints the
// SVID of that version of the agent, which the gateway's verifier accepts with the version; without it
// the SVID names the agent only; a version that is not a lowercase UUIDv7 is exit 2 naming the flag.
func TestAgentVersionFlag(t *testing.T) {
	const version = "01999999-0000-7000-8000-000000000a03"
	f := newFixture(t)
	mint := func(args []string, env map[string]string) (int, string, string) {
		t.Helper()
		var out output
		code := realMain(context.Background(), args, f.env(env), out.host(nil, nil))
		return code, strings.TrimSuffix(out.stdout.String(), "\n"), out.stderr.String()
	}
	agentSub := "spiffe://" + testTD + "/tenant/" + testTenant + "/agent/" + testAgent
	for name, tc := range map[string]struct {
		args []string
		env  map[string]string
		sub  string
	}{
		"flag":    {[]string{"--once", "--stdout", "--agent-version-id", version}, nil, agentSub + "/version/" + version},
		"env":     {[]string{"--once", "--stdout"}, map[string]string{envAgentVersionID: version}, agentSub + "/version/" + version},
		"neither": {[]string{"--once", "--stdout"}, nil, agentSub},
	} {
		code, token, stderr := mint(tc.args, tc.env)
		if code != 0 {
			t.Fatalf("%s: exit %d: %s", name, code, stderr)
		}
		if sub := claimsOf(t, token)["sub"]; sub != tc.sub {
			t.Fatalf("%s: sub %v, want %s", name, sub, tc.sub)
		}
		id, err := f.gatewayVerifier(t, nil).VerifyJWT(token)
		if err != nil || id.SPIFFEID != tc.sub {
			t.Fatalf("%s: gateway verifier: %+v, %v", name, id, err)
		}
		f.assertNoSecrets(t, stderr, token)
	}
	for _, bad := range []string{"v1", "018f6b2a-7c3e-4a11-8b4d-9e0f1a2b3c4d", strings.ToUpper(version)} {
		code, token, stderr := mint([]string{"--once", "--stdout", "--agent-version-id", bad}, nil)
		if code != 2 || token != "" || !strings.Contains(stderr, "--agent-version-id") {
			t.Fatalf("version %q: exit %d, printed %d bytes, stderr %q; want 2, nothing, naming --agent-version-id", bad, code, len(token), stderr)
		}
	}
}
