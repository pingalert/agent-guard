package toolgw

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	platformv1 "github.com/pingalert/agent-guard/gen/go/platform/v1"
	"github.com/pingalert/agent-guard/internal/shared/delegation"
	"github.com/pingalert/agent-guard/internal/shared/kill"
	"github.com/pingalert/agent-guard/internal/shared/policy"
)

const (
	agentA        = "01999999-0000-7000-8000-0000000000e1"
	agentB        = "01999999-0000-7000-8000-0000000000e2"
	agentVersionA = "01999999-0000-7000-8000-0000000000f1"
	// a second version of agentA and a version of agentB.
	agentVersionA2 = "01999999-0000-7000-8000-0000000000f5"
	agentVersionB  = "01999999-0000-7000-8000-0000000000f6"
	operatorP      = "01999999-0000-7000-8000-0000000000f9"
)

// memSnapshots is the Valkey stand-in for unit tests (the integration drill in
// internal/shared/kill runs against real Valkey 9.1.2).
type memSnapshots struct {
	mu    sync.Mutex
	items map[string][]byte
}

func (m *memSnapshots) Fetch(_ context.Context, tenant string) ([]byte, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	raw, ok := m.items[tenant]
	if !ok {
		return nil, kill.ErrNotPublished
	}
	return raw, nil
}

func (m *memSnapshots) Store(_ context.Context, tenant string, raw []byte) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.items[tenant] = append([]byte(nil), raw...)
	return nil
}

type testClock struct {
	mu  sync.Mutex
	now time.Time
}

func (c *testClock) Now() time.Time          { c.mu.Lock(); defer c.mu.Unlock(); return c.now }
func (c *testClock) Advance(d time.Duration) { c.mu.Lock(); c.now = c.now.Add(d); c.mu.Unlock() }

// killFabric is the shared fabric as tool-gw sees it: a publisher (the :kill API side)
// and the gateway's own poller over the same Valkey key and file fallback.
type killFabric struct {
	clock     *testClock
	records   *kill.MemoryRecords
	publisher *kill.Publisher
	poller    *kill.Poller
	pubPEM    []byte
	keyID     string
	dir       string
}

func newKillFabric(t *testing.T) *killFabric {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader) // generated per test; never committed
	if err != nil {
		t.Fatal(err)
	}
	f := &killFabric{clock: &testClock{now: time.Now().UTC()}, keyID: "kill-gw-test", dir: t.TempDir()}
	der, err := x509.MarshalPKIXPublicKey(&priv.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	f.pubPEM = pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})
	signer, err := kill.NewSigner(f.keyID, priv)
	if err != nil {
		t.Fatal(err)
	}
	verifier, err := kill.NewVerifier(map[string]*ecdsa.PublicKey{f.keyID: &priv.PublicKey})
	if err != nil {
		t.Fatal(err)
	}
	primary := &memSnapshots{items: map[string][]byte{}}
	files, err := kill.NewFileStore(f.dir)
	if err != nil {
		t.Fatal(err)
	}
	f.records = kill.NewMemoryRecords(tenantA, tenantB)
	if f.publisher, err = kill.NewPublisher(kill.PublisherConfig{Records: f.records, Primary: primary, Fallback: files, Signer: signer, Verifier: verifier, TTL: 2 * time.Second, Now: f.clock.Now}); err != nil {
		t.Fatal(err)
	}
	if f.poller, err = kill.NewPoller(kill.PollerConfig{Primary: primary, Fallback: files, Verifier: verifier, TTL: 2 * time.Second, Now: f.clock.Now}); err != nil {
		t.Fatal(err)
	}
	for _, tenant := range []string{tenantA, tenantB} {
		if _, err = f.publisher.Bootstrap(context.Background(), tenant); err != nil {
			t.Fatal(err)
		}
	}
	return f
}

// engage records a kill and republishes the tenant snapshot from the records, exactly as
// POST /v1/kill does after its commit.
func (f *killFabric) engage(t *testing.T, tenant string, scope kill.Scope, scopeID string) string {
	t.Helper()
	id, err := kill.NewID()
	if err != nil {
		t.Fatal(err)
	}
	f.records.Add(kill.KillRecord{ID: id, TenantID: tenant, Scope: scope, ScopeID: scopeID, Reason: "unit drill", ActorPrincipalID: operatorP, CreatedAt: f.clock.Now()})
	if _, err = f.publisher.Publish(context.Background(), tenant); err != nil {
		t.Fatal(err)
	}
	return id
}

// engageVersion records an agent_version kill that names its owning agent (: what
// POST /v1/kill records after resolving the version) and republishes the tenant snapshot.
func (f *killFabric) engageVersion(t *testing.T, tenant, version, agent string) string {
	t.Helper()
	id, err := kill.NewID()
	if err != nil {
		t.Fatal(err)
	}
	f.records.Add(kill.KillRecord{ID: id, TenantID: tenant, Scope: kill.ScopeAgentVersion, ScopeID: version, Reason: "unit drill",
		ActorPrincipalID: operatorP, CreatedAt: f.clock.Now(), AgentID: agent})
	if _, err = f.publisher.Publish(context.Background(), tenant); err != nil {
		t.Fatal(err)
	}
	return id
}

func allowAllPolicy() *policy.Evaluator {
	return policy.New("test-allow-all", map[string]string{"authz.rego": "package platform.authz\n\nimport rego.v1\n\ndecision := {\"outcome\": \"allow\", \"reasons\": [\"test_allow\"], \"obligations\": []}\n"})
}

func trustedAgent(tenant, agent string) *policy.TrustedContext {
	return &policy.TrustedContext{TenantID: tenant, PrincipalID: agent, PrincipalType: platformv1.PrincipalTypeV1_PRINCIPAL_TYPE_V1_AGENT, RiskLevel: platformv1.RiskLevelV1_RISK_LEVEL_V1_LOW}
}

func agentEnvelope(agent, version string) map[string]any {
	env := envelopeDoc("dataset.read", "staging", "RISK_LEVEL_V1_LOW")
	env["principal"] = map[string]any{"id": agent, "type": "PRINCIPAL_TYPE_V1_AGENT"}
	labels := map[string]any{"team": "support"}
	if version != "" {
		labels[AgentVersionLabel] = version
	}
	env["labels"] = labels
	return env
}

// TestKillRegisterPollerUsesSharedSnapshot: InstallKillPoller wires the gateway kill hook
// to the shared signed snapshot. A kill published to the fabric denies the next call once
// the poll interval passes (403 kill_switch, audited deny, kill metric) before any side
// effect; a missing or unverifiable snapshot fails closed (503);: a caller the
// envelope does not identify as an agent is denied while any agent kill is active.
func TestKillRegisterPollerUsesSharedSnapshot(t *testing.T) {
	h := newHarness(t, trustedUser(tenantA, principalA, platformv1.RiskLevelV1_RISK_LEVEL_V1_LOW), platformPolicy(t))
	f := newKillFabric(t)
	if err := InstallKillPoller(nil); err == nil {
		t.Fatal("nil poller accepted")
	}
	if err := InstallKillPoller(f.poller); err != nil {
		t.Fatal(err)
	}
	if _, ok := current().kill.(SharedKillPoller); !ok {
		t.Fatalf("kill hook = %T, want SharedKillPoller", current().kill)
	}
	body := invocation(envelopeDoc("dataset.read", "staging", "RISK_LEVEL_V1_LOW"), 1, readArgs, false)
	if rec := post(t, h.gw, body); rec.Code != 200 || h.sideEffects() != 2 {
		t.Fatalf("before kill: status=%d side effects=%d %s", rec.Code, h.sideEffects(), rec.Body.String())
	}

	f.engage(t, tenantA, kill.ScopeTool, "dataset.read")
	f.clock.Advance(1100 * time.Millisecond) // past half the 2s TTL: the gateway re-polls
	before := h.sideEffects()
	assertErrorV1(t, post(t, h.gw, body), 403, "ERROR_CODE_V1_PERMISSION_DENIED")
	dry := invocation(envelopeDoc("dataset.read", "staging", "RISK_LEVEL_V1_LOW"), 1, readArgs, true)
	assertErrorV1(t, post(t, h.gw, dry), 403, "ERROR_CODE_V1_PERMISSION_DENIED")
	if h.sideEffects() != before {
		t.Fatal("killed tool reached the executor")
	}
	outcomes := h.recorder.outcomes()
	if last := outcomes[len(outcomes)-1]; last != "denied:kill_switch" {
		t.Fatalf("audit = %v", outcomes)
	}
	if got := counterValue(t, h.registry, "toolgw_kill_hits_total", nil); got != 2 {
		t.Fatalf("kill hits = %v", got)
	}

	// Tenant B shares the gateway but not the kill.
	hb := newHarness(t, trustedUser(tenantB, principalA, platformv1.RiskLevelV1_RISK_LEVEL_V1_LOW), platformPolicy(t))
	if err := InstallKillPoller(f.poller); err != nil {
		t.Fatal(err)
	}
	envB := envelopeDoc("dataset.read", "staging", "RISK_LEVEL_V1_LOW")
	envB["tenant_id"] = tenantB
	if rec := post(t, hb.gw, invocation(envB, 1, readArgs, false)); rec.Code != 200 {
		t.Fatalf("tenant B denied by tenant A's kill: %d %s", rec.Code, rec.Body.String())
	}
	// An agent kill names one agent: a user principal (no agent) keeps working;
	// a purpose kill stops the user's calls for that purpose.
	f.engage(t, tenantB, kill.ScopeAgent, agentA)
	f.clock.Advance(1100 * time.Millisecond)
	if rec := post(t, hb.gw, invocation(envB, 1, readArgs, false)); rec.Code != 200 {
		t.Fatalf("user call denied by an agent kill: %d %s", rec.Code, rec.Body.String())
	}
	f.engage(t, tenantB, kill.ScopePurpose, "support.triage")
	f.clock.Advance(1100 * time.Millisecond)
	assertErrorV1(t, post(t, hb.gw, invocation(envB, 1, readArgs, false)), 403, "ERROR_CODE_V1_PERMISSION_DENIED")

	// Snapshot gone from Valkey and the fallback, cache past TTL: fail closed with 503.
	h2 := newHarness(t, trustedUser(tenantA, principalA, platformv1.RiskLevelV1_RISK_LEVEL_V1_LOW), platformPolicy(t))
	empty := newKillFabric(t)
	if err := os.RemoveAll(empty.dir); err != nil {
		t.Fatal(err)
	}
	gone, err := kill.NewPoller(kill.PollerConfig{Primary: &memSnapshots{items: map[string][]byte{}}, Fallback: mustFiles(t, empty.dir), Verifier: mustVerifier(t, empty), TTL: 2 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	if err = InstallKillPoller(gone); err != nil {
		t.Fatal(err)
	}
	assertErrorV1(t, post(t, h2.gw, body), 503, "ERROR_CODE_V1_UNAVAILABLE")
	if h2.sideEffects() != 0 {
		t.Fatal("unavailable snapshot let a call execute")
	}
}

func mustFiles(t *testing.T, dir string) *kill.FileStore {
	t.Helper()
	files, err := kill.NewFileStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	return files
}

func mustVerifier(t *testing.T, f *killFabric) *kill.Verifier {
	t.Helper()
	key, err := kill.ParsePublicKeyPEM(f.pubPEM)
	if err != nil {
		t.Fatal(err)
	}
	v, err := kill.NewVerifier(map[string]*ecdsa.PublicKey{f.keyID: key})
	if err != nil {
		t.Fatal(err)
	}
	return v
}

type captureKill struct {
	mu    sync.Mutex
	calls []Call
}

func (c *captureKill) Denied(_ context.Context, call Call) (bool, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.calls = append(c.calls, call)
	return false, nil
}

// TestKillRegisterCallCarriesEnvelopeFields (additive plumb): the kill hook's Call
// carries the agent (agent principals only), the agent version from the
// agent_version_id envelope label, and the envelope purpose.
func TestKillRegisterCallCarriesEnvelopeFields(t *testing.T) {
	h := newHarness(t, trustedAgent(tenantA, agentA), allowAllPolicy())
	capture := &captureKill{}
	if err := RegisterKillPoller(capture); err != nil {
		t.Fatal(err)
	}
	if rec := post(t, h.gw, invocation(agentEnvelope(agentA, agentVersionA), 1, readArgs, true)); rec.Code != 200 {
		t.Fatalf("status = %d %s", rec.Code, rec.Body.String())
	}
	bad := agentEnvelope(agentA, "not-a-uuid")
	bad["idempotency_key"] = "toolgw-test-2"
	if rec := post(t, h.gw, invocation(bad, 1, readArgs, true)); rec.Code != 200 {
		t.Fatalf("status = %d %s", rec.Code, rec.Body.String())
	}
	hu := newHarness(t, trustedUser(tenantA, principalA, platformv1.RiskLevelV1_RISK_LEVEL_V1_LOW), platformPolicy(t))
	if err := RegisterKillPoller(capture); err != nil {
		t.Fatal(err)
	}
	if rec := post(t, hu.gw, invocation(envelopeDoc("dataset.read", "staging", "RISK_LEVEL_V1_LOW"), 1, readArgs, true)); rec.Code != 200 {
		t.Fatalf("status = %d %s", rec.Code, rec.Body.String())
	}
	if len(capture.calls) != 6 { // every allowed call is checked twice, at the kill stage and the re-check
		t.Fatalf("kill hook calls = %d", len(capture.calls))
	}
	for i := 0; i < len(capture.calls); i += 2 { // the re-check gets the kill stage's Call, field for field
		if !reflect.DeepEqual(capture.calls[i], capture.calls[i+1]) {
			t.Fatalf("re-check call %d = %+v, want the kill stage's %+v", i+1, capture.calls[i+1], capture.calls[i])
		}
	}
	agent, malformed, user := capture.calls[0], capture.calls[2], capture.calls[4]
	if agent.AgentID != agentA || agent.AgentVersionID != agentVersionA || agent.Purpose != "support.triage" || agent.Capability != "dataset.read" || agent.TenantID != tenantA {
		t.Fatalf("agent call = %+v", agent)
	}
	if malformed.AgentID != agentA || malformed.AgentVersionID != "" {
		t.Fatalf("malformed version label carried: %+v", malformed)
	}
	if user.AgentID != "" || user.AgentVersionID != "" || user.Purpose != "support.triage" {
		t.Fatalf("user call = %+v", user)
	}
}

// TestKillRegisterMidRunDeniedBeforeSideEffect: an agent run is executing live tool calls
// when its agent is killed; the next call after the poll interval is denied through the
// gateway's existing deny path with zero further side effects, while another agent in
// the same tenant keeps executing. Agent-version kills behave the same way.
func TestKillRegisterMidRunDeniedBeforeSideEffect(t *testing.T) {
	f := newKillFabric(t)
	h := newHarness(t, trustedAgent(tenantA, agentA), allowAllPolicy())
	if err := InstallKillPoller(f.poller); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 3; i++ {
		env := agentEnvelope(agentA, agentVersionA)
		env["idempotency_key"] = "run-a-" + string(rune('0'+i))
		if rec := post(t, h.gw, invocation(env, 1, readArgs, false)); rec.Code != 200 {
			t.Fatalf("run call %d: %d %s", i, rec.Code, rec.Body.String())
		}
	}
	effects := h.sideEffects()
	f.engage(t, tenantA, kill.ScopeAgent, agentA)
	f.clock.Advance(1100 * time.Millisecond)
	for i := 3; i < 6; i++ {
		env := agentEnvelope(agentA, agentVersionA)
		env["idempotency_key"] = "run-a-" + string(rune('0'+i))
		assertErrorV1(t, post(t, h.gw, invocation(env, 1, readArgs, false)), 403, "ERROR_CODE_V1_PERMISSION_DENIED")
	}
	if h.sideEffects() != effects {
		t.Fatalf("side effects after kill: %d -> %d", effects, h.sideEffects())
	}

	hb := newHarness(t, trustedAgent(tenantA, agentB), allowAllPolicy())
	if err := InstallKillPoller(f.poller); err != nil {
		t.Fatal(err)
	}
	if rec := post(t, hb.gw, invocation(agentEnvelope(agentB, ""), 1, readArgs, false)); rec.Code != 200 {
		t.Fatalf("bystander agent denied: %d %s", rec.Code, rec.Body.String())
	}
	// Agent B without a version label: an agent_version kill anywhere in the tenant now
	// fails closed for it, and B with the killed version is denied directly.
	f.engage(t, tenantA, kill.ScopeAgentVersion, agentVersionA)
	f.clock.Advance(1100 * time.Millisecond)
	env := agentEnvelope(agentB, "")
	env["idempotency_key"] = "run-b-2"
	assertErrorV1(t, post(t, hb.gw, invocation(env, 1, readArgs, false)), 403, "ERROR_CODE_V1_PERMISSION_DENIED")
	env = agentEnvelope(agentB, agentVersionA)
	env["idempotency_key"] = "run-b-3"
	assertErrorV1(t, post(t, hb.gw, invocation(env, 1, readArgs, false)), 403, "ERROR_CODE_V1_PERMISSION_DENIED")
	if hb.sideEffects() != 2 {
		t.Fatalf("bystander side effects = %d", hb.sideEffects())
	}
}

// TestKillRegisterFromEnv (Q2): boot wiring through init() without editing main.go.
// Valid TOOLGW_KILL_* config installs the shared poller; with agp.tools on, missing or
// invalid config installs a deny-all poller (503, nothing executes); with agp.tools off
// nothing is registered.
func TestKillRegisterFromEnv(t *testing.T) {
	f := newKillFabric(t)
	keyFile := filepath.Join(t.TempDir(), "kill-public.pem")
	if err := os.WriteFile(keyFile, f.pubPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	badKey := filepath.Join(t.TempDir(), "bad.pem")
	if err := os.WriteFile(badKey, []byte("-----BEGIN PUBLIC KEY-----\nAAAA\n-----END PUBLIC KEY-----\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	valid := map[string]string{
		"AGP_TOOLS_ENABLED":           "true",
		"TOOLGW_KILL_VALKEY_ADDR":     "127.0.0.1:1",
		"TOOLGW_KILL_VALKEY_PASSWORD": "fixture-password",
		"TOOLGW_KILL_KEY_ID":          f.keyID,
		"TOOLGW_KILL_PUBLIC_KEY_FILE": keyFile,
		"TOOLGW_KILL_FALLBACK_DIR":    f.dir,
		"TOOLGW_KILL_TTL_SECONDS":     "2",
		"TOOLGW_KILL_SKEW_SECONDS":    "3",
	}
	env := func(over map[string]string) func(string) string {
		return func(k string) string {
			if v, ok := over[k]; ok {
				return v
			}
			return valid[k]
		}
	}

	t.Run("valid", func(t *testing.T) {
		installTestHooks(t)
		if err := installKillFromEnv(env(nil)); err != nil {
			t.Fatal(err)
		}
		if _, ok := current().kill.(SharedKillPoller); !ok {
			t.Fatalf("kill hook = %T", current().kill)
		}
	})
	t.Run("pack_off_registers_nothing", func(t *testing.T) {
		installTestHooks(t)
		if err := installKillFromEnv(env(map[string]string{"AGP_TOOLS_ENABLED": ""})); err != nil {
			t.Fatal(err)
		}
		if _, ok := current().kill.(notKilled); !ok {
			t.Fatalf("kill hook = %T with the pack off", current().kill)
		}
	})
	broken := map[string]map[string]string{}
	for _, key := range []string{"TOOLGW_KILL_VALKEY_ADDR", "TOOLGW_KILL_VALKEY_PASSWORD", "TOOLGW_KILL_KEY_ID", "TOOLGW_KILL_PUBLIC_KEY_FILE", "TOOLGW_KILL_FALLBACK_DIR"} {
		broken["missing_"+key] = map[string]string{key: ""}
	}
	broken["invalid_pem"] = map[string]string{"TOOLGW_KILL_PUBLIC_KEY_FILE": badKey}
	broken["unreadable_key"] = map[string]string{"TOOLGW_KILL_PUBLIC_KEY_FILE": filepath.Join(t.TempDir(), "absent.pem")}
	broken["ttl_over_30"] = map[string]string{"TOOLGW_KILL_TTL_SECONDS": "45"}
	broken["ttl_not_int"] = map[string]string{"TOOLGW_KILL_TTL_SECONDS": "soon"}
	broken["skew_over_30"] = map[string]string{"TOOLGW_KILL_SKEW_SECONDS": "31"}
	broken["skew_zero"] = map[string]string{"TOOLGW_KILL_SKEW_SECONDS": "0"}
	broken["relative_dir"] = map[string]string{"TOOLGW_KILL_FALLBACK_DIR": "kill-fallback"}
	broken["bad_key_id"] = map[string]string{"TOOLGW_KILL_KEY_ID": "bad key id!"}
	for name, over := range broken {
		t.Run(name, func(t *testing.T) {
			h := newHarness(t, trustedUser(tenantA, principalA, platformv1.RiskLevelV1_RISK_LEVEL_V1_LOW), platformPolicy(t))
			if err := installKillFromEnv(env(over)); err == nil {
				t.Fatal("broken config reported no error")
			}
			if _, ok := current().kill.(denyAllKill); !ok {
				t.Fatalf("kill hook = %T, want denyAllKill", current().kill)
			}
			body := invocation(envelopeDoc("dataset.read", "staging", "RISK_LEVEL_V1_LOW"), 1, readArgs, false)
			assertErrorV1(t, post(t, h.gw, body), 503, "ERROR_CODE_V1_UNAVAILABLE")
			if h.sideEffects() != 0 {
				t.Fatal("deny-all kill poller let a call execute")
			}
		})
	}
	// The default TTL is the 30s ceiling when unset.
	t.Run("default_ttl", func(t *testing.T) {
		installTestHooks(t)
		if err := installKillFromEnv(env(map[string]string{"TOOLGW_KILL_TTL_SECONDS": ""})); err != nil {
			t.Fatal(err)
		}
		if _, ok := current().kill.(SharedKillPoller); !ok {
			t.Fatalf("kill hook = %T", current().kill)
		}
	})
}

// chainLink is one delegation_chain link of a test envelope: its id and envelope type.
type chainLink struct{ id, kind string }

func userLink(id string) chainLink    { return chainLink{id, "PRINCIPAL_TYPE_V1_USER"} }
func agentLink(id string) chainLink   { return chainLink{id, "PRINCIPAL_TYPE_V1_AGENT"} }
func serviceLink(id string) chainLink { return chainLink{id, "PRINCIPAL_TYPE_V1_SERVICE"} }

// chainEnvelope is agent's envelope with the given delegation chain, root first, and key.
func chainEnvelope(agent, key string, links ...chainLink) map[string]any {
	env := agentEnvelope(agent, "")
	env["idempotency_key"] = key
	chain := []any{}
	for _, link := range links {
		chain = append(chain, map[string]any{"id": link.id, "type": link.kind})
	}
	env["delegation_chain"] = chain
	return env
}

// TestKillRegisterCallCarriesDelegationChain (plumb): the kill hook's Call carries the
// id of every delegation_chain link of the envelope, root first, whatever type the link was
// given; an empty chain gives no ids.
func TestKillRegisterCallCarriesDelegationChain(t *testing.T) {
	h := newHarness(t, trustedAgent(tenantA, agentB), allowAllPolicy())
	capture := &captureKill{}
	if err := RegisterKillPoller(capture); err != nil {
		t.Fatal(err)
	}
	for i, env := range []map[string]any{
		chainEnvelope(agentB, "chain-plumb-1", userLink(principalA), agentLink(agentA)),
		chainEnvelope(agentB, "chain-plumb-2"),
		chainEnvelope(agentB, "chain-plumb-3", userLink(principalA), serviceLink(agentA)),
	} {
		if rec := post(t, h.gw, invocation(env, 1, readArgs, true)); rec.Code != 200 {
			t.Fatalf("call %d: status = %d %s", i, rec.Code, rec.Body.String())
		}
	}
	if len(capture.calls) != 6 { // every allowed call is checked twice, at the kill stage and the re-check
		t.Fatalf("kill hook calls = %d", len(capture.calls))
	}
	for i := 0; i < len(capture.calls); i += 2 { // the re-check gets the kill stage's Call, field for field
		if !reflect.DeepEqual(capture.calls[i], capture.calls[i+1]) {
			t.Fatalf("re-check call %d = %+v, want the kill stage's %+v", i+1, capture.calls[i+1], capture.calls[i])
		}
	}
	want := []string{principalA, agentA}
	if got := capture.calls[0].DelegationChain; !reflect.DeepEqual(got, want) {
		t.Fatalf("chain = %v, want %v", got, want)
	}
	if got := capture.calls[2].DelegationChain; len(got) != 0 {
		t.Fatalf("empty chain carried %v", got)
	}
	if got := capture.calls[4].DelegationChain; !reflect.DeepEqual(got, want) {
		t.Fatalf("SERVICE-typed link: chain = %v, want %v", got, want)
	}
}

// TestKillRegisterDeniesKilledUpstream: with the real signed-snapshot poller, a worker
// (agentB) acting through agentA is denied 403 killed_upstream, before any side effect, once
// agentA is killed: live and dry run, with agentA's link relabelled USER or SERVICE, and with
// agentA as the chain's root. The decision row names the kill. A chain without agentA, and
// tenant B, are untouched; a kill on the caller itself stays kill_switch with its own kill.
func TestKillRegisterDeniesKilledUpstream(t *testing.T) {
	f := newKillFabric(t)
	h := newHarness(t, trustedAgent(tenantA, agentB), allowAllPolicy())
	if err := InstallKillPoller(f.poller); err != nil {
		t.Fatal(err)
	}
	hits := func(h *harness) float64 { return counterValue(t, h.registry, "toolgw_kill_hits_total", nil) }
	call := func(h *harness, env map[string]any, dryRun bool) (int, float64) {
		t.Helper()
		before := hits(h)
		rec := post(t, h.gw, invocation(env, 1, readArgs, dryRun))
		if rec.Code == 403 {
			assertErrorV1(t, rec, 403, "ERROR_CODE_V1_PERMISSION_DENIED")
		}
		return rec.Code, hits(h) - before
	}
	expect := func(step string, code int, delta float64, wantCode int, wantDelta float64) {
		t.Helper()
		if code != wantCode || delta != wantDelta {
			t.Fatalf("%s: status=%d kill-hits delta=%v, want %d and %v", step, code, delta, wantCode, wantDelta)
		}
	}
	lastOutcome := func(h *harness) string {
		outcomes := h.recorder.outcomes()
		return outcomes[len(outcomes)-1]
	}
	through := []chainLink{userLink(principalA), agentLink(agentA)}

	// 1. Before the kill the delegated call executes.
	code, delta := call(h, chainEnvelope(agentB, "upstream-1", through...), false)
	expect("1 before the kill", code, delta, 200, 0)

	// 2. agentA killed: the worker acting through it is denied killed_upstream.
	killA := f.engage(t, tenantA, kill.ScopeAgent, agentA)
	f.clock.Advance(1100 * time.Millisecond) // past half the 2s TTL: the gateway re-polls
	effects := h.sideEffects()
	code, delta = call(h, chainEnvelope(agentB, "upstream-2", through...), false)
	expect("2 after the kill", code, delta, 403, 1)
	if got := lastOutcome(h); got != "denied:killed_upstream" {
		t.Fatalf("2: audit = %s", got)
	}
	assertFacts(t, lastRecord(t, h), "denied", "killed_upstream",
		DecisionFacts{Stage: StageKill, Reasons: []string{"killed_upstream"}, PrincipalType: "agent", KillID: killA})

	// 3. The dry run is denied the same way.
	code, delta = call(h, chainEnvelope(agentB, "upstream-3", through...), true)
	expect("3 dry run", code, delta, 403, 1)

	// 4. Relabelling agentA's link does not evade the check.
	for i, relabel := range []chainLink{userLink(agentA), serviceLink(agentA)} {
		code, delta = call(h, chainEnvelope(agentB, "upstream-4"+string(rune('a'+i)), userLink(principalA), relabel), false)
		expect("4 relabelled "+relabel.kind, code, delta, 403, 1)
		if got := lastOutcome(h); got != "denied:killed_upstream" {
			t.Fatalf("4 %s: audit = %s", relabel.kind, got)
		}
	}

	// 5. Neither does placing agentA at the root.
	code, delta = call(h, chainEnvelope(agentB, "upstream-5", userLink(agentA)), false)
	expect("5 agentA as the root", code, delta, 403, 1)
	if got := lastOutcome(h); got != "denied:killed_upstream" {
		t.Fatalf("5: audit = %s", got)
	}
	if h.sideEffects() != effects {
		t.Fatalf("a killed_upstream deny reached the executor: %d -> %d", effects, h.sideEffects())
	}

	// 6. A chain that does not pass through agentA executes.
	code, delta = call(h, chainEnvelope(agentB, "upstream-6", userLink(principalA)), false)
	expect("6 chain without agentA", code, delta, 200, 0)

	// 7. Tenant B shares the gateway but not tenant A's kill.
	hb := newHarness(t, trustedAgent(tenantB, agentB), allowAllPolicy())
	if err := InstallKillPoller(f.poller); err != nil {
		t.Fatal(err)
	}
	envB := chainEnvelope(agentB, "upstream-7", through...)
	envB["tenant_id"] = tenantB
	code, delta = call(hb, envB, false)
	expect("7 tenant B through agentA", code, delta, 200, 0)

	// 8. The caller's own kill wins over the killed link: kill_switch with the caller's kill.
	killB := f.engage(t, tenantA, kill.ScopeAgent, agentB)
	f.clock.Advance(1100 * time.Millisecond)
	code, delta = call(h, chainEnvelope(agentB, "upstream-8", through...), false)
	expect("8 caller killed too", code, delta, 403, 1)
	assertFacts(t, lastRecord(t, h), "denied", "kill_switch",
		DecisionFacts{Stage: StageKill, Reasons: []string{"kill_switch"}, PrincipalType: "agent", KillID: killB})
}

// fixedKill is a kill hook with a fixed answer.
type fixedKill struct {
	killed bool
	err    error
}

func (k fixedKill) Denied(context.Context, Call) (bool, error) { return k.killed, k.err }

// TestKillHookReasonContract (spec): (true, *DeniedError) from the kill hook is a 403
// deny with that error's reason at stage kill, counted as a kill hit; (true, nil) stays
// kill_switch; any other error, and a *DeniedError with false, fails closed with 503 and writes
// no deny row. No case reaches the executor.
func TestKillHookReasonContract(t *testing.T) {
	cases := []struct {
		name      string
		hook      fixedKill
		status    int
		code      string
		outcome   string // the last audit outcome, "" for none written
		killDelta float64
	}{
		{"denied with killed_upstream", fixedKill{true, deny(ReasonKilledUpstream)}, 403, "ERROR_CODE_V1_PERMISSION_DENIED", "denied:killed_upstream", 1},
		{"DeniedError without the deny", fixedKill{false, deny(ReasonKilledUpstream)}, 503, "ERROR_CODE_V1_UNAVAILABLE", "", 0},
		{"denied with another error", fixedKill{true, errors.New("x")}, 503, "ERROR_CODE_V1_UNAVAILABLE", "", 0},
		{"denied without a reason", fixedKill{true, nil}, 403, "ERROR_CODE_V1_PERMISSION_DENIED", "denied:kill_switch", 1},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			h := newHarness(t, trustedAgent(tenantA, agentB), allowAllPolicy())
			if err := RegisterKillPoller(tc.hook); err != nil {
				t.Fatal(err)
			}
			before := counterValue(t, h.registry, "toolgw_kill_hits_total", nil)
			assertErrorV1(t, post(t, h.gw, invocation(chainEnvelope(agentB, "reason-contract", userLink(principalA), agentLink(agentA)), 1, readArgs, false)), tc.status, tc.code)
			if got := counterValue(t, h.registry, "toolgw_kill_hits_total", nil) - before; got != tc.killDelta {
				t.Fatalf("kill hits delta = %v, want %v", got, tc.killDelta)
			}
			if h.sideEffects() != 0 {
				t.Fatalf("side effects = %d", h.sideEffects())
			}
			for _, outcome := range h.recorder.outcomes() {
				if strings.HasPrefix(outcome, "denied:") && tc.outcome == "" {
					t.Fatalf("a fault wrote a deny row: %v", h.recorder.outcomes())
				}
			}
			if tc.outcome == "" {
				return
			}
			outcomes := h.recorder.outcomes()
			if len(outcomes) == 0 || outcomes[len(outcomes)-1] != tc.outcome {
				t.Fatalf("audit = %v, want last %s", outcomes, tc.outcome)
			}
			reason := strings.TrimPrefix(tc.outcome, "denied:")
			if rec := lastRecord(t, h); rec.Decision.Stage != StageKill || rec.Reason != reason {
				t.Fatalf("record = stage %s reason %s, want %s %s", rec.Decision.Stage, rec.Reason, StageKill, reason)
			}
		})
	}
}

// TestKillUpstreamAfterDelegationProof (spec F9): with agp.identity on and the real
// delegation checker, a worker whose chain [aliceP, agentA] is proven is denied killed_upstream
// once agentA is killed, and a worker that leaves agentA out of its chain does not get past the
// delegation check, before or after the kill. Since the kill stage runs before the
// delegation check: it decides on the chain as sent, and the delegation check still refuses the
// chain that leaves agentA out.
func TestKillUpstreamAfterDelegationProof(t *testing.T) {
	now := time.Date(2026, 9, 30, 12, 0, 0, 0, time.UTC)
	const (
		grantAliceA = "01999999-0000-7000-8000-00000000d101"
		grantAB     = "01999999-0000-7000-8000-00000000d102"
	)
	store := &memDelegations{sponsors: map[string]string{agentA: sponsorP, agentB: sponsorP}}
	store.grants = []delegation.Delegation{
		unitGrant(grantAliceA, aliceP, agentA, 1, "", now.Add(time.Hour)),
		unitGrant(grantAB, agentA, agentB, 2, grantAliceA, now.Add(time.Hour)),
	}
	h := newP4Harness(t, trustedAgent(tenantA, agentB), true)
	if err := RegisterDelegationChecker(SharedDelegationChecker{Checker: delegation.Checker{Resolver: store, Now: func() time.Time { return now }}}); err != nil {
		t.Fatal(err)
	}
	f := newKillFabric(t)
	if err := InstallKillPoller(f.poller); err != nil {
		t.Fatal(err)
	}
	proven := func(key string) map[string]any {
		return delegatedEnvelope(agentB, "dataset.read", "staging", key, aliceP, agentA)
	}
	omitted := func(key string) map[string]any {
		return delegatedEnvelope(agentB, "dataset.read", "staging", key, aliceP)
	}
	denyAt := func(step, stage, reason string) {
		t.Helper()
		rec := lastRecord(t, h)
		if rec.Outcome != "denied" || rec.Decision.Stage != stage || rec.Reason != reason {
			t.Fatalf("%s: record = %s/%s at stage %s, want denied/%s at %s", step, rec.Outcome, rec.Reason, rec.Decision.Stage, reason, stage)
		}
	}
	hits := func() float64 { return counterValue(t, h.registry, "toolgw_kill_hits_total", nil) }

	// 1. The proven chain executes.
	if rec := post(t, h.gw, invocation(proven("proof-1"), 1, readArgs, false)); rec.Code != 200 {
		t.Fatalf("1 proven chain: %d %s", rec.Code, rec.Body.String())
	}
	// 2. agentA left out: the kill hook finds no kill, then the delegation check denies.
	assertErrorV1(t, post(t, h.gw, invocation(omitted("proof-2"), 1, readArgs, false)), 403, "ERROR_CODE_V1_PERMISSION_DENIED")
	denyAt("2 agentA omitted", StageDelegation, "delegation_missing")
	if hits() != 0 {
		t.Fatalf("2: kill hits = %v", hits())
	}
	// 3. agentA killed: the proven chain is denied killed_upstream with agentA's kill.
	killA := f.engage(t, tenantA, kill.ScopeAgent, agentA)
	f.clock.Advance(1100 * time.Millisecond)
	effects := h.sideEffects()
	assertErrorV1(t, post(t, h.gw, invocation(proven("proof-3"), 1, readArgs, false)), 403, "ERROR_CODE_V1_PERMISSION_DENIED")
	denyAt("3 proven chain after the kill", StageKill, ReasonKilledUpstream)
	if got := lastRecord(t, h).Decision.KillID; got != killA {
		t.Fatalf("3: kill id = %q, want %q", got, killA)
	}
	// 4. The omission still does not get past the delegation check.
	assertErrorV1(t, post(t, h.gw, invocation(omitted("proof-4"), 1, readArgs, false)), 403, "ERROR_CODE_V1_PERMISSION_DENIED")
	denyAt("4 agentA omitted after the kill", StageDelegation, "delegation_missing")
	if h.sideEffects() != effects {
		t.Fatalf("a denied call reached the executor: %d -> %d", effects, h.sideEffects())
	}
}

// TestKillRegisterDeniesUnprovenVersion: with the real signed-snapshot
// poller, once an agent_version kill names a version of agentA, every call of agentA claiming
// another version is denied 403 version_unproven before any side effect, live and dry run, with
// the version kill in the decision row; the killed version itself and a missing label stay
// kill_switch; a worker acting through agentA is killed_upstream; agentB alone, tenant B and an
// unowned version kill are untouched.
func TestKillRegisterDeniesUnprovenVersion(t *testing.T) {
	f := newKillFabric(t)
	h := newHarness(t, trustedAgent(tenantA, agentA), allowAllPolicy())
	if err := InstallKillPoller(f.poller); err != nil {
		t.Fatal(err)
	}
	hits := func(h *harness) float64 { return counterValue(t, h.registry, "toolgw_kill_hits_total", nil) }
	call := func(h *harness, env map[string]any, dryRun bool) (int, float64) {
		t.Helper()
		before := hits(h)
		rec := post(t, h.gw, invocation(env, 1, readArgs, dryRun))
		if rec.Code == 403 {
			assertErrorV1(t, rec, 403, "ERROR_CODE_V1_PERMISSION_DENIED")
		}
		return rec.Code, hits(h) - before
	}
	expect := func(step string, code int, delta float64, wantCode int, wantDelta float64) {
		t.Helper()
		if code != wantCode || delta != wantDelta {
			t.Fatalf("%s: status=%d kill-hits delta=%v, want %d and %v", step, code, delta, wantCode, wantDelta)
		}
	}
	versioned := func(agent, version, key string) map[string]any {
		env := agentEnvelope(agent, version)
		env["idempotency_key"] = key
		return env
	}
	lastOutcome := func(h *harness) string {
		outcomes := h.recorder.outcomes()
		return outcomes[len(outcomes)-1]
	}

	// 1. Before the kill agentA executes.
	code, delta := call(h, versioned(agentA, agentVersionA, "unproven-1"), false)
	expect("1 before the kill", code, delta, 200, 0)

	// 2. A version kill of agentA: another claimed version is version_unproven, live and dry run.
	killV := f.engageVersion(t, tenantA, agentVersionA2, agentA)
	f.clock.Advance(1100 * time.Millisecond) // past half the 2s TTL: the gateway re-polls
	effects := h.sideEffects()
	unproven := DecisionFacts{Stage: StageKill, Reasons: []string{ReasonVersionUnproven}, PrincipalType: "agent", KillID: killV}
	code, delta = call(h, versioned(agentA, agentVersionA, "unproven-2"), false)
	expect("2 other version", code, delta, 403, 1)
	if got := lastOutcome(h); got != "denied:version_unproven" {
		t.Fatalf("2: audit = %s", got)
	}
	assertFacts(t, lastRecord(t, h), "denied", "version_unproven", unproven)
	code, delta = call(h, versioned(agentA, agentVersionA, "unproven-2d"), true)
	expect("2 dry run", code, delta, 403, 1)
	assertFacts(t, lastRecord(t, h), "denied", "version_unproven", unproven)

	// 3. The killed version itself is kill_switch with the same kill.
	switchFacts := DecisionFacts{Stage: StageKill, Reasons: []string{"kill_switch"}, PrincipalType: "agent", KillID: killV}
	code, delta = call(h, versioned(agentA, agentVersionA2, "unproven-3"), false)
	expect("3 killed version", code, delta, 403, 1)
	assertFacts(t, lastRecord(t, h), "denied", "kill_switch", switchFacts)

	// 4. No label: kill_switch.
	code, delta = call(h, versioned(agentA, "", "unproven-4"), false)
	expect("4 no label", code, delta, 403, 1)
	if got := lastOutcome(h); got != "denied:kill_switch" {
		t.Fatalf("4: audit = %s", got)
	}
	if h.sideEffects() != effects {
		t.Fatalf("a version-kill deny reached the executor: %d -> %d", effects, h.sideEffects())
	}

	// 5. agentB alone executes; agentB acting through agentA is killed_upstream by the version kill.
	hB := newHarness(t, trustedAgent(tenantA, agentB), allowAllPolicy())
	if err := InstallKillPoller(f.poller); err != nil {
		t.Fatal(err)
	}
	code, delta = call(hB, versioned(agentB, agentVersionB, "unproven-5a"), false)
	expect("5 agentB alone", code, delta, 200, 0)
	through := chainEnvelope(agentB, "unproven-5b", userLink(principalA), agentLink(agentA))
	through["labels"].(map[string]any)[AgentVersionLabel] = agentVersionB
	code, delta = call(hB, through, false)
	expect("5 agentB through agentA", code, delta, 403, 1)
	assertFacts(t, lastRecord(t, hB), "denied", ReasonKilledUpstream,
		DecisionFacts{Stage: StageKill, Reasons: []string{ReasonKilledUpstream}, PrincipalType: "agent", KillID: killV})

	// 6. Tenant B shares the gateway but not tenant A's kill.
	hT := newHarness(t, trustedAgent(tenantB, agentA), allowAllPolicy())
	if err := InstallKillPoller(f.poller); err != nil {
		t.Fatal(err)
	}
	envB := versioned(agentA, agentVersionA, "unproven-6")
	envB["tenant_id"] = tenantB
	code, delta = call(hT, envB, false)
	expect("6 tenant B", code, delta, 200, 0)

	// 7. An unowned version kill (engaged before shared 0021) is evaluated as today.
	legacy := newKillFabric(t)
	hL := newHarness(t, trustedAgent(tenantA, agentA), allowAllPolicy())
	if err := InstallKillPoller(legacy.poller); err != nil {
		t.Fatal(err)
	}
	legacy.engage(t, tenantA, kill.ScopeAgentVersion, agentVersionA2)
	legacy.clock.Advance(1100 * time.Millisecond)
	code, delta = call(hL, versioned(agentA, agentVersionA, "unproven-7"), false)
	expect("7 unowned version kill", code, delta, 200, 0)
}
