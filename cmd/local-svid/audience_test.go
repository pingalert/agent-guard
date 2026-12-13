package main

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/pingalert/agent-guard/internal/shared/wim"
	"github.com/spiffe/go-spiffe/v2/spiffeid"
)

// --audience / LOCAL_SVID_AUDIENCE: a closed allowlist of tool-gw (default) and
// control-api. A token carries exactly one audience and a verifier for the other refuses it.

// verifierFor is the verifier a service with the given audience builds from the public half.
func (f *fixture) verifierFor(t *testing.T, audience string) *wim.Verifier {
	t.Helper()
	td := spiffeid.RequireTrustDomainFromString(testTD)
	bundles, err := wim.LocalIssuerBundles("local", td, &f.key.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	v, err := wim.NewVerifier(wim.Policy{Environment: "local", TrustDomain: td, Audience: audience, Issuer: testIssuer,
		MaxLifetime: wim.MaxTokenLifetime, ClockSkew: wim.DefaultClockSkew}, bundles)
	if err != nil {
		t.Fatal(err)
	}
	return v
}

// audienceSources give a value by flag and by variable.
var audienceSources = []struct {
	name string
	with func(value string) ([]string, map[string]string)
}{
	{"flag", func(value string) ([]string, map[string]string) {
		return []string{"--once", "--audience=" + value}, nil
	}},
	{"env", func(value string) ([]string, map[string]string) {
		return []string{"--once"}, map[string]string{envAudience: value}
	}},
}

// TestAudienceAllowlistIsClosed pins the allowlist itself: exactly the two names, the Tool
// Gateway first as the default. A third audience must be a reviewed change to this test.
func TestAudienceAllowlistIsClosed(t *testing.T) {
	if !slices.Equal(audiences, []string{"tool-gw", "control-api"}) {
		t.Fatalf("audiences = %v, want exactly [tool-gw control-api]", audiences)
	}
}

// TestAudienceSelectsTheOnlyVerifierThatAccepts: with no setting the audience is tool-gw;
// each allowlisted audience mints a token with exactly that one aud, which the verifier of
// that audience accepts and the verifier of the other refuses with ErrAudience.
func TestAudienceSelectsTheOnlyVerifierThatAccepts(t *testing.T) {
	type source struct {
		name string
		args []string
		env  map[string]string
		want string
	}
	cases := []source{{name: "default", args: []string{"--once"}, want: "tool-gw"}}
	for _, audience := range audiences {
		for _, s := range audienceSources {
			args, env := s.with(audience)
			cases = append(cases, source{name: s.name + "_" + audience, args: args, env: env, want: audience})
		}
	}
	// A flag wins over its variable, in both directions; an empty variable is the default.
	cases = append(cases,
		source{name: "flag_over_env_control", args: []string{"--once", "--audience", "control-api"}, env: map[string]string{envAudience: "tool-gw"}, want: "control-api"},
		source{name: "flag_over_env_gateway", args: []string{"--once", "--audience", "tool-gw"}, env: map[string]string{envAudience: "control-api"}, want: "tool-gw"},
		source{name: "empty_env", args: []string{"--once"}, env: map[string]string{envAudience: ""}, want: "tool-gw"},
	)
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := newFixture(t)
			var out output
			if code := realMain(context.Background(), tc.args, f.env(tc.env), out.host(nil, nil)); code != 0 {
				t.Fatalf("exit = %d: %s", code, out.stderr.String())
			}
			token := readToken(t, filepath.Join(f.dir, "token"))
			claims := claimsOf(t, token)
			if aud, _ := claims["aud"].([]any); len(aud) != 1 || aud[0] != tc.want {
				t.Fatalf("aud = %v, want exactly [%s]", claims["aud"], tc.want)
			}
			if len(claims) != 5 {
				t.Fatalf("claims = %v, want sub, aud, iss, iat, exp only", claims)
			}
			for _, audience := range audiences {
				id, err := f.verifierFor(t, audience).VerifyJWT(token)
				if audience == tc.want {
					if err != nil || id.Workload != (wim.WorkloadID{TenantID: testTenant, AgentID: testAgent}) {
						t.Fatalf("the %s verifier rejected its own audience: id=%+v err=%v", audience, id, err)
					}
					continue
				}
				if !errors.Is(err, wim.ErrAudience) {
					t.Fatalf("the %s verifier answered %v for a %s token, want ErrAudience", audience, err, tc.want)
				}
			}
			if !strings.Contains(out.stderr.String(), "audience "+tc.want) {
				t.Fatalf("the log line does not name the audience: %q", out.stderr.String())
			}
			f.assertNoSecrets(t, out.stderr.String(), token)
		})
	}
}

// TestAudienceOutsideTheAllowlistIsRefused: anything but the two exact names is exit 2 from
// the flag and from the variable, naming the setting, with nothing written or printed. The
// match is exact: no case folding, trimming, list or wildcard.
func TestAudienceOutsideTheAllowlistIsRefused(t *testing.T) {
	for _, value := range []string{
		"Tool-Gw", "TOOL-GW", "CONTROL-API", "Control-Api", "control_api", "controlapi", "toolgw",
		" tool-gw", "tool-gw ", " control-api", "control-api ", "control-api\n", "\tcontrol-api",
		"tool-gw,control-api", "control-api,tool-gw", "tool-gw control-api", `["control-api"]`,
		"*", "control-*", "model-gw", "worker-temporal", "demo-tools", "ui", "spiffe://platform.local/control-api",
		"https://control-api", "control-api/v1", "control-api.local", "x",
	} {
		for _, s := range audienceSources {
			t.Run(s.name+"_"+value, func(t *testing.T) {
				f := newFixture(t)
				args, env := s.with(value)
				var out output
				slept := false
				code := realMain(context.Background(), args, f.env(env), out.host(nil, func(context.Context, time.Duration) error {
					slept = true
					return context.Canceled
				}))
				if code != 2 {
					t.Fatalf("audience %q: exit = %d, want 2 (stderr %q)", value, code, out.stderr.String())
				}
				if !strings.Contains(out.stderr.String(), "--audience") || !strings.Contains(out.stderr.String(), envAudience) {
					t.Fatalf("stderr %q does not name the setting", out.stderr.String())
				}
				if out.stdout.Len() != 0 || slept {
					t.Fatalf("output or a loop for a refused audience: %q", out.stdout.String())
				}
				f.assertNoSecrets(t, out.stderr.String())
				if entries, err := os.ReadDir(f.dir); err != nil || len(entries) != 0 {
					t.Fatalf("audience %q: a file was written: %v %v", value, entries, err)
				}
			})
		}
	}
	// --stdout prints nothing for a refused audience either.
	f := newFixture(t)
	var out output
	if code := realMain(context.Background(), []string{"--once", "--stdout", "--audience", "model-gw"}, f.env(nil), out.host(nil, nil)); code != 2 || out.stdout.Len() != 0 {
		t.Fatalf("exit = %d, stdout %q", code, out.stdout.String())
	}
}

// TestAudienceIsNotReadOutsideLocal: the environment refusal still comes first, so a
// control-api audience cannot be minted (or even validated) anywhere but local.
func TestAudienceIsNotReadOutsideLocal(t *testing.T) {
	f := newFixture(t)
	for _, environment := range []string{"ci", "staging", "prod-saas", "dedicated", "hybrid-control", "hybrid-dp", "airgap", "", "prod", "Local"} {
		var out output
		code := realMain(context.Background(), []string{"--once", "--audience", "control-api"}, f.env(map[string]string{envEnvironment: environment}), out.host(nil, nil))
		if code != 2 || !strings.Contains(out.stderr.String(), envEnvironment) || strings.Contains(out.stderr.String(), "--audience") {
			t.Fatalf("environment %q: exit = %d, stderr %q", environment, code, out.stderr.String())
		}
		if entries, err := os.ReadDir(f.dir); err != nil || len(entries) != 0 {
			t.Fatalf("environment %q: a file was written: %v %v", environment, entries, err)
		}
	}
}
