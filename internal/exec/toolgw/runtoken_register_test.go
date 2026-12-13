package toolgw

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	platformv1 "github.com/pingalert/agent-guard/gen/go/platform/v1"
	"github.com/pingalert/agent-guard/internal/shared/policy"
	"github.com/pingalert/agent-guard/internal/shared/runtoken"
	"github.com/pingalert/agent-guard/internal/shared/wim"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/spiffe/go-spiffe/v2/spiffeid"
)

// unit tests: the run-token stage on the in-memory harness. Keys are generated at run time.

const (
	tokenVersion      = "01999999-0000-7000-8000-0000000000c8"
	otherRun          = "01999999-0000-7000-8000-0000000000e9"
	tokenOtherVersion = "01999999-0000-7000-8000-0000000000c9"
	tokenOtherAgent   = "01999999-0000-7000-8000-0000000000a9"
)

// runTokenKit is a keyring of one active key, its issuer (trust domain example.org) and its verifier.
type runTokenKit struct {
	key      *ecdsa.PrivateKey
	issuer   *runtoken.Issuer
	verifier *runtoken.Verifier
}

func newRunTokenKit(t *testing.T) runTokenKit {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	id, pub, err := runtoken.EncodePublicKey(&key.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := json.Marshal(map[string]any{"keys": []map[string]string{{"key_id": id, "public_key": pub, "status": runtoken.KeyActive}}})
	ring, err := runtoken.ParseKeyring(raw)
	if err != nil {
		t.Fatal(err)
	}
	issuer, err := runtoken.NewIssuer(key, ring, spiffeid.RequireTrustDomainFromString("example.org"), nil)
	if err != nil {
		t.Fatal(err)
	}
	verifier, err := runtoken.NewVerifier(ring, nil)
	if err != nil {
		t.Fatal(err)
	}
	return runTokenKit{key: key, issuer: issuer, verifier: verifier}
}

// token issues a token for agent of tenant in run, version tokenVersion, for an hour.
func (k runTokenKit) token(t *testing.T, tenant, agent, run string) string {
	t.Helper()
	token, _, err := k.issuer.Issue(runtoken.Subject{TenantID: tenant, AgentID: agent, AgentVersionID: tokenVersion, RunID: run}, time.Now().Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	return token
}

// svid is the verified identity of agent in tenant, trust domain td.
func svid(td, tenant, agent string) *wim.Identity {
	return &wim.Identity{Workload: wim.WorkloadID{TenantID: tenant, AgentID: agent}, SPIFFEID: "spiffe://" + td + "/tenant/" + tenant + "/agent/" + agent}
}

func installRunTokenForTest(t *testing.T, hook RunTokenHook) {
	t.Helper()
	if err := InstallRunToken(hook); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		runTokenRegistry.Lock()
		runTokenRegistry.hook = nil
		runTokenRegistry.Unlock()
	})
}

// postToken posts body through WithRunToken, with the given header values and, when id is set, the
// verified identity Wrap would have stored.
func postToken(t *testing.T, h *harness, body any, id *wim.Identity, tokens ...string) *httptest.ResponseRecorder {
	t.Helper()
	raw, err := json.Marshal(body)
	if err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodPost, "/v1/tool-gateway/invoke", bytes.NewReader(raw))
	for _, token := range tokens {
		req.Header.Add(runtoken.Header, token)
	}
	if id != nil {
		req = req.WithContext(context.WithValue(req.Context(), identityHolderKey{}, &identityHolder{id: *id, set: true}))
	}
	rec := httptest.NewRecorder()
	WithRunToken(h.gw).ServeHTTP(rec, req)
	return rec
}

func runTokenCounts(t *testing.T) func(result string) float64 {
	t.Helper()
	reg := prometheus.NewRegistry()
	if err := RegisterRunTokenMetrics(reg); err != nil {
		t.Fatal(err)
	}
	return func(result string) float64 {
		return counterValue(t, reg, "toolgw_run_token_total", map[string]string{"result": result})
	}
}

// TestRunTokenBeatsTheLabel (F15): a verified token names the call's run and version: the rows, the
// policy input's labels and the run taint read are the token's, a missing label is set from the token, and a
// matching label is accepted.
func TestRunTokenBeatsTheLabel(t *testing.T) {
	kit := newRunTokenKit(t)
	counts := runTokenCounts(t)
	for i, labels := range []map[string]any{nil, {AgentRunLabel: historyRun, AgentVersionLabel: tokenVersion}} {
		reader := &fakeRunReader{}
		installRunTaintForTest(t, RunTaintHook{Reader: reader})
		installRunTokenForTest(t, RunTokenHook{Verifier: kit.verifier})
		h := historyHarness(t, trustedAgent(tenantA, historyAgent), policyOf("allow", "capability_allowed"), &fakeHistory{}, 0)
		before := counts(runTokenVerified)
		rec := postToken(t, h, runTaintCall("rtok-beats-"+string(rune('a'+i)), labels, true), svid("example.org", tenantA, historyAgent), kit.token(t, tenantA, historyAgent, historyRun))
		if rec.Code != http.StatusOK {
			t.Fatalf("%d: status %d %s", i, rec.Code, rec.Body.String())
		}
		got := lastRecord(t, h)
		if got.AgentRunID != historyRun || got.AgentVersionID != tokenVersion {
			t.Fatalf("%d: row run %q version %q", i, got.AgentRunID, got.AgentVersionID)
		}
		if in := storedInput(t, got); in.Labels[AgentRunLabel] != historyRun || in.Labels[AgentVersionLabel] != tokenVersion {
			t.Fatalf("%d: policy input labels %v", i, in.Labels)
		}
		if reads := reader.calls(); !slices.Equal(reads, []string{tenantA + "/" + historyRun}) {
			t.Fatalf("%d: run taint reads %v", i, reads)
		}
		if counts(runTokenVerified) != before+1 {
			t.Fatalf("%d: verified not counted", i)
		}
	}
}

// TestRunTokenRefusals (F13, F14, F16, F17, F18, F24): each refusal is a 403 with a decision row at stage
// run_token, before the run taint is read and before the first gate; a label_mismatch row names the token's
// run and version, not the label's.
func TestRunTokenRefusals(t *testing.T) {
	kit, stranger := newRunTokenKit(t), newRunTokenKit(t)
	counts := runTokenCounts(t)
	good := kit.token(t, tenantA, historyAgent, historyRun)
	expiredVerifier := func() *runtoken.Verifier {
		raw, _ := json.Marshal(map[string]any{"keys": []map[string]string{{"key_id": mustKeyID(t, kit.key), "public_key": mustPub(t, kit.key), "status": runtoken.KeyActive}}})
		ring, _ := runtoken.ParseKeyring(raw)
		v, _ := runtoken.NewVerifier(ring, func() time.Time { return time.Now().Add(2 * time.Hour) })
		return v
	}()
	required := func(string) bool { return true }
	cases := []struct {
		name    string
		hook    RunTokenHook
		labels  map[string]any
		id      *wim.Identity
		tokens  []string
		reason  string
		counted string
	}{
		{"required, none sent", RunTokenHook{Verifier: kit.verifier, Required: required}, withRun(nil), svid("example.org", tenantA, historyAgent), nil, ReasonRunJWSRequired, runTokenRequired},
		{"two values", RunTokenHook{Verifier: kit.verifier}, nil, svid("example.org", tenantA, historyAgent), []string{good, good}, ReasonRunTokenInvalid, runTokenInvalid},
		{"empty value", RunTokenHook{Verifier: kit.verifier}, nil, svid("example.org", tenantA, historyAgent), []string{""}, ReasonRunTokenInvalid, runTokenInvalid},
		{"another keyring's token", RunTokenHook{Verifier: kit.verifier}, nil, svid("example.org", tenantA, historyAgent), []string{stranger.token(t, tenantA, historyAgent, historyRun)}, ReasonRunTokenInvalid, runTokenInvalid},
		{"expired", RunTokenHook{Verifier: expiredVerifier}, nil, svid("example.org", tenantA, historyAgent), []string{good}, ReasonRunTokenExpired, runTokenExpired},
		{"no verified identity", RunTokenHook{Verifier: kit.verifier}, nil, nil, []string{good}, ReasonRunJWSNotHolder, runTokenNotHolder},
		{"another trust domain", RunTokenHook{Verifier: kit.verifier}, nil, svid("other.example", tenantA, historyAgent), []string{good}, ReasonRunJWSNotHolder, runTokenNotHolder},
		{"another agent's token", RunTokenHook{Verifier: kit.verifier}, nil, svid("example.org", tenantA, historyAgent), []string{kit.token(t, tenantA, tokenOtherAgent, historyRun)}, ReasonRunJWSNotHolder, runTokenNotHolder},
		{"the SVID's agent is not the principal", RunTokenHook{Verifier: kit.verifier}, nil, svid("example.org", tenantA, tokenOtherAgent), []string{kit.token(t, tenantA, tokenOtherAgent, historyRun)}, ReasonRunJWSNotHolder, runTokenNotHolder},
		{"the SVID's tenant is not the principal's", RunTokenHook{Verifier: kit.verifier}, nil, svid("example.org", tenantB, historyAgent), []string{kit.token(t, tenantB, historyAgent, historyRun)}, ReasonRunJWSNotHolder, runTokenNotHolder},
		{"over MaxBytes", RunTokenHook{Verifier: kit.verifier}, nil, svid("example.org", tenantA, historyAgent), []string{good + "." + strings.Repeat("A", runtoken.MaxBytes)}, ReasonRunTokenInvalid, runTokenInvalid},
		{"run label differs", RunTokenHook{Verifier: kit.verifier}, map[string]any{AgentRunLabel: otherRun}, svid("example.org", tenantA, historyAgent), []string{good}, ReasonRunTokenLabelMismatch, runTokenLabelMismatch},
		{"version label differs", RunTokenHook{Verifier: kit.verifier}, map[string]any{AgentVersionLabel: tokenOtherVersion}, svid("example.org", tenantA, historyAgent), []string{good}, ReasonRunTokenLabelMismatch, runTokenLabelMismatch},
		{"run label not a UUIDv7", RunTokenHook{Verifier: kit.verifier}, map[string]any{AgentRunLabel: "run-1"}, svid("example.org", tenantA, historyAgent), []string{good}, ReasonRunTokenLabelMismatch, runTokenLabelMismatch},
	}
	for i, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			reader := &fakeRunReader{}
			installRunTaintForTest(t, RunTaintHook{Reader: reader})
			installRunTokenForTest(t, tc.hook)
			h := historyHarness(t, trustedAgent(tenantA, historyAgent), policyOf("allow", "capability_allowed"), &fakeHistory{}, 0)
			before := counts(tc.counted)
			assertErrorV1(t, postToken(t, h, runTaintCall("rtok-refuse-"+string(rune('a'+i)), tc.labels, true), tc.id, tc.tokens...), 403, "ERROR_CODE_V1_PERMISSION_DENIED")
			got := lastRecord(t, h)
			assertFacts(t, got, "denied", tc.reason, DecisionFacts{Stage: StageRunToken, Reasons: []string{tc.reason}, PrincipalType: "agent"})
			if tc.reason == ReasonRunTokenLabelMismatch && (got.AgentRunID != historyRun || got.AgentVersionID != tokenVersion) {
				t.Fatalf("the label_mismatch row names run %q version %q, want the token's", got.AgentRunID, got.AgentVersionID)
			}
			if reads := reader.calls(); len(reads) != 0 {
				t.Fatalf("the run taint was read: %v", reads)
			}
			if counts(tc.counted) != before+1 {
				t.Fatalf("%s not counted", tc.counted)
			}
		})
	}
}

// TestRunTokenAbsentOrUnverified (F20): without a token, where none is required, and with no
// keyring, the run is the label's as before, and the result is counted.
func TestRunTokenAbsentOrUnverified(t *testing.T) {
	kit := newRunTokenKit(t)
	counts := runTokenCounts(t)
	for i, tc := range []struct {
		hook    RunTokenHook
		tokens  []string
		counted string
	}{
		{RunTokenHook{Verifier: kit.verifier}, nil, runTokenAbsent},
		{RunTokenHook{}, []string{kit.token(t, tenantA, historyAgent, otherRun)}, runTokenUnverified},
		{RunTokenHook{}, []string{"not-a-token"}, runTokenUnverified},
	} {
		installRunTokenForTest(t, tc.hook)
		h := historyHarness(t, trustedAgent(tenantA, historyAgent), policyOf("allow", "capability_allowed"), &fakeHistory{}, 0)
		before := counts(tc.counted)
		rec := postToken(t, h, runTaintCall("rtok-absent-"+string(rune('a'+i)), withRun(nil), true), svid("example.org", tenantA, historyAgent), tc.tokens...)
		if rec.Code != http.StatusOK {
			t.Fatalf("%d: status %d %s", i, rec.Code, rec.Body.String())
		}
		if got := lastRecord(t, h); got.AgentRunID != historyRun {
			t.Fatalf("%d: row run %q, want the label's", i, got.AgentRunID)
		}
		if counts(tc.counted) != before+1 {
			t.Fatalf("%d: %s not counted", i, tc.counted)
		}
	}
}

// TestRunTokenOnlyForAgents (F19): a user's or a service's call is not checked, even where tokens are
// required.
func TestRunTokenOnlyForAgents(t *testing.T) {
	kit := newRunTokenKit(t)
	installRunTokenForTest(t, RunTokenHook{Verifier: kit.verifier, Required: func(string) bool { return true }})
	h := newHarness(t, trustedUser(tenantA, principalA, 1), policyOf("allow", "capability_allowed"))
	if rec := postToken(t, h, invocation(envelopeDoc("dataset.read", "staging", "RISK_LEVEL_V1_LOW"), 1, readArgs, true), nil); rec.Code != http.StatusOK {
		t.Fatalf("user: status %d %s", rec.Code, rec.Body.String())
	}
	service := &policy.TrustedContext{TenantID: tenantA, PrincipalID: principalA, PrincipalType: platformv1.PrincipalTypeV1_PRINCIPAL_TYPE_V1_SERVICE, RiskLevel: 1}
	h = newHarness(t, service, policyOf("allow", "capability_allowed"))
	env := envelopeDoc("dataset.read", "staging", "RISK_LEVEL_V1_LOW")
	env["principal"] = map[string]any{"id": principalA, "type": "PRINCIPAL_TYPE_V1_SERVICE"}
	if rec := postToken(t, h, invocation(env, 1, readArgs, true), nil); rec.Code != http.StatusOK {
		t.Fatalf("service: status %d %s", rec.Code, rec.Body.String())
	}
}

// TestRunTokenStageOrder: a killed caller is refused at the kill stage before its token is read (beside
// TestKillStageOrder, which pins the order; no plant of its own).
func TestRunTokenStageOrder(t *testing.T) {
	kit := newRunTokenKit(t)
	installRunTokenForTest(t, RunTokenHook{Verifier: kit.verifier, Required: func(string) bool { return true }})
	h := historyHarness(t, trustedAgent(tenantA, historyAgent), policyOf("allow", "capability_allowed"), &fakeHistory{}, 0)
	if err := RegisterKillPoller(killAll{}); err != nil {
		t.Fatal(err)
	}
	assertErrorV1(t, postToken(t, h, runTaintCall("rtok-order", withRun(nil), true), svid("example.org", tenantA, historyAgent)), 403, "ERROR_CODE_V1_PERMISSION_DENIED")
	if got := lastRecord(t, h); got.Decision.Stage != StageKill {
		t.Fatalf("decided at %q, want kill", got.Decision.Stage)
	}
}

// TestWithRunTokenStripsTheHeader (F21, F37): the header never reaches the handler behind WithRunToken; a
// value of exactly runtoken.MaxBytes is kept, one byte more is kept as no token.
func TestWithRunTokenStripsTheHeader(t *testing.T) {
	var seen []string
	var state *runTokenState
	handler := WithRunToken(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		seen = r.Header.Values(runtoken.Header)
		state, _ = r.Context().Value(runTokenStateKey{}).(*runTokenState)
	}))
	atLimit := strings.Repeat("A", runtoken.MaxBytes)
	for _, tc := range []struct{ value, kept string }{{"abc", "abc"}, {atLimit, atLimit}, {atLimit + "A", ""}} {
		seen, state = nil, nil
		req := httptest.NewRequest(http.MethodPost, "/v1/tool-gateway/invoke", nil)
		req.Header.Set(runtoken.Header, tc.value)
		handler.ServeHTTP(httptest.NewRecorder(), req)
		if len(seen) != 0 || state == nil || !state.present || state.token != tc.kept {
			t.Fatalf("a %d-byte value: header %v, state %v", len(tc.value), seen, state != nil && state.present && state.token == tc.kept)
		}
	}
}

// TestInstallRunTokenNeedsAVerifier (F22, F23): a required token without a keyring is refused at install.
func TestInstallRunTokenNeedsAVerifier(t *testing.T) {
	if err := InstallRunToken(RunTokenHook{Required: func(string) bool { return true }}); err == nil {
		t.Fatal("installed a required run token without a verifier")
	}
	if got := denyClass(ReasonRunTokenExpired); got != classIdentity {
		t.Fatalf("reason class %q, want identity", got)
	}
	if !errors.Is(deny(ReasonRunTokenInvalid), ErrForbidden) {
		t.Fatal("a run-token refusal is not a deny")
	}
}

func mustKeyID(t *testing.T, key *ecdsa.PrivateKey) string {
	t.Helper()
	id, err := runtoken.KeyID(&key.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	return id
}

func mustPub(t *testing.T, key *ecdsa.PrivateKey) string {
	t.Helper()
	_, pub, err := runtoken.EncodePublicKey(&key.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	return pub
}
